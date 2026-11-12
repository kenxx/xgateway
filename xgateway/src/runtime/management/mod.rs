//! Management bridge. The supervisor remains the sole configuration publisher.
use super::*;
use crate::api::{
    self, ApiResult, Backend, Command,
    auth::TokenSet,
    candidates::{self, Candidate, Candidates, Fetch, Inputs, Source},
    host::{HostAction, HostManager},
    persistence::{ApiError, CommitIntent, ControlStore, NewIntent, SelectionMutation},
    views::{GroupSnapshot, NodeHealthSnapshot, ReadMeta, ReadView},
};
use crate::proxy::{FlowControl, FlowIdentity, SessionProtocol, SessionState, node_definition_id};
use anyhow::ensure;
use futures::future::BoxFuture;
use serde_json::{Value, json};
use std::{
    net::SocketAddrV4,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
pub(super) struct ApiReload {
    pub candidate: Candidate<Option<PreparedReload>>,
    pub command: Command,
    pub staged: PathBuf,
    pub _resource: tokio::sync::OwnedMutexGuard<()>,
    pub _staged: Option<super::resources::StagedInputsGuard>,
    pub result: oneshot::Sender<ApiResult<Value>>,
}
pub(super) struct GatewayApi {
    pub selector: Arc<Selector>,
    pub bpf: Arc<Mutex<Bpf>>,
    pub telemetry: Arc<super::telemetry::Telemetry>,
    pub dns: Arc<DnsState>,
    pub dhcp: crate::dhcp::DhcpHandle,
    pub store: Store,
    pub control: ControlStore,
    pub runner: Arc<api::operation_runner::OperationRunner>,
    pub tokens: Arc<ArcSwap<TokenSet>>,
    pub config_path: PathBuf,
    pub effective: Mutex<Inputs>,
    pub candidates: Candidates<Option<PreparedReload>>,
    pub digest_key: [u8; 32],
    pub sender: mpsc::Sender<ApiReload>,
    pub commit_gate: Arc<AsyncMutex<()>>,
    pub resource_gate: Arc<AsyncMutex<()>>,
    pub resources: super::resources::ResourceLimits,
    pub host: Mutex<Arc<HostManager>>,
    pub metrics_addr: Option<SocketAddrV4>,
    pub started: Instant,
    pub started_at: String,
    pub loaded_at: Mutex<String>,
    pub provider_observations: Mutex<BTreeMap<String, Value>>,
    pub updating: AtomicBool,
    pub stopping: AtomicBool,
}
impl GatewayApi {
    fn current(&self) -> Arc<Snapshot> {
        self.selector.snapshot.load_full()
    }
    #[allow(clippy::too_many_arguments)]
    pub fn new_intent(
        &self,
        command: &Command,
        domain: &str,
        kind: &str,
        action: &str,
        target: Value,
        before: Value,
        after: Value,
        event: Option<&str>,
        advance: bool,
    ) -> NewIntent {
        NewIntent {
            domain: domain.into(),
            kind: kind.into(),
            action: action.into(),
            operation_id: Some(command.operation.id.clone()),
            expected_generation: self.current().generation,
            target_generation: None,
            advance_revision: advance,
            actor: command.identity.actor.clone(),
            credential_revision: Some(command.identity.credential_revision.clone()),
            request_id: Some(command.operation.request_id.clone()),
            target,
            before,
            after,
            event_type: event.map(str::to_owned),
            now: api::now(),
        }
    }
    pub async fn recover(&self) -> Result<()> {
        for intent in self.control.pending_intents().await? {
            if intent.domain == "config" {
                continue;
            }
            if intent.domain.starts_with("selection:") {
                let group = intent.after["group"]
                    .as_str()
                    .context("invalid selection recovery group")?;
                let member = intent.after["member"].as_str();
                match self.current().groups.set_selection_in_memory(group, member) {
                    Ok(()) => {
                        self.control.publish_intent(&intent.id,json!({"recovered":true,"group":group,"selected":self.current().groups.selected_member(group)}),api::now()).await?;
                    }
                    Err(_) => {
                        self.control.fail_intent(&intent.id,ApiError::new("interrupted","selection no longer belongs to the recovered configuration",409)
                        .with_details(json!({"group":group,"confirmed_effects":[],"unknown_effects":[]})),api::now()).await?;
                    }
                }
            } else if intent.kind == "dhcp" {
                let current = self.current();
                recover_dhcp_intent(&self.control, &current.config, &intent, api::now()).await?;
            } else {
                self.control.fail_intent(&intent.id,ApiError::new("interrupted","operation interrupted during daemon restart",503)
                    .with_details(json!({"confirmed_effects":[],"unknown_effects":["runtime publication"],"intent_id":intent.id})),api::now()).await?;
            }
        }
        self.control.recover_interrupted(api::now()).await?;
        Ok(())
    }
}

/// Confirm the persisted effect under its original scope after a daemon restart.
async fn recover_dhcp_intent(
    control: &ControlStore,
    config: &Config,
    intent: &CommitIntent,
    now: i64,
) -> Result<()> {
    // The guard and intent were committed together. Historical single-LAN
    // intents belong to default, even if another LAN is now the only one.
    let lan_id = intent.after["lan_id"]
        .as_str()
        .unwrap_or(crate::config::DEFAULT_LAN_NAME);
    let lan_active = config.lan(lan_id).is_some();
    control.publish_intent(
        &intent.id,
        json!({"recovered":true,"lan_id":lan_id,"lan_active":lan_active,"confirmed_effects":["persistent DHCP guard"]}),
        now,
    ).await?;
    Ok(())
}

mod arguments;
mod backend;
mod commands;
mod flow_control;
mod groups;
mod host;
mod preparation;
mod providers;
mod sessions;
mod views;

use arguments::*;
pub(super) use flow_control::{KernelFlowControl, flow_key};
#[cfg(test)]
use host::{combine_host_sync, include_attachment_plan};
use preparation::isolated_selector;
#[cfg(test)]
pub(super) use preparation::prepare_frozen;
pub(super) use preparation::restart_fields;
use sessions::session_matches;

#[cfg(test)]
mod tests;
