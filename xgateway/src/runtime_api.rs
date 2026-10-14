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
use crate::proxy::{
    FlowControl, FlowIdentity, SessionProtocol, SessionRegistry, SessionState, node_definition_id,
};
use anyhow::ensure;
use futures::future::BoxFuture;
use serde_json::{Value, json};
use std::{
    net::SocketAddrV4,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};

pub(super) fn flow_key(
    protocol: SessionProtocol,
    client: SocketAddr,
    destination: SocketAddr,
) -> Result<xgateway_common::FlowKey> {
    let (SocketAddr::V4(client), SocketAddr::V4(destination)) = (client, destination) else {
        bail!("IPv4 flow required")
    };
    Ok(xgateway_common::FlowKey {
        saddr: xgateway_common::ipv4_key(client.ip().octets()),
        daddr: xgateway_common::ipv4_key(destination.ip().octets()),
        sport: client.port(),
        dport: destination.port(),
        proto: match protocol {
            SessionProtocol::Tcp => 6,
            SessionProtocol::Udp => 17,
        },
        _pad: [0; 3],
    })
}
#[derive(Default)]
pub(super) struct KernelFlowControl {
    pub bpf: Mutex<Weak<Mutex<Bpf>>>,
}
impl KernelFlowControl {
    fn with<T>(&self, action: impl FnOnce(&mut Bpf) -> Result<T>) -> Result<T> {
        let bpf = self
            .bpf
            .lock()
            .map_err(|_| anyhow!("BPF bridge poisoned"))?
            .upgrade()
            .context("not_ready")?;
        let mut maps = bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
        action(&mut maps)
    }
}
impl FlowControl for KernelFlowControl {
    fn flow_cookie(
        &self,
        protocol: SessionProtocol,
        client: SocketAddr,
        destination: SocketAddr,
        target: u16,
    ) -> Result<Option<u64>> {
        let key = flow_key(protocol, client, destination)?;
        self.with(|maps| {
            let entry = maps.flow_identity(key)?;
            Ok(entry
                .filter(|entry| entry.target == target)
                .map(|entry| entry.cookie))
        })
    }
    fn claim_flow_cookie(
        &self,
        protocol: SessionProtocol,
        client: SocketAddr,
        destination: SocketAddr,
        target: u16,
        expected_cookie: Option<u64>,
    ) -> Result<Option<u64>> {
        let key = flow_key(protocol, client, destination)?;
        self.with(|maps| {
            let entry = maps
                .flow_identity(key)?
                .filter(|entry| entry.target == target);
            let cookie = entry.map(|entry| entry.cookie);
            ensure!(
                expected_cookie.is_none_or(|expected| cookie == Some(expected)),
                "flow_incarnation_changed"
            );
            if let Some(cookie) = cookie {
                maps.register_session(key, cookie)?;
            }
            Ok(cookie)
        })
    }
    fn tcp_termination_supported(&self) -> bool {
        self.with(|maps| Ok(maps.tcp_termination_supported()))
            .unwrap_or(false)
    }
    fn udp_termination_supported(&self) -> bool {
        self.with(|maps| Ok(maps.udp_termination_supported()))
            .unwrap_or(false)
    }
    fn prepare_tcp_termination(&self, identity: &FlowIdentity) -> Result<()> {
        self.with(|maps| {
            maps.reserve_tcp_guard(
                flow_key(identity.protocol, identity.client, identity.destination)?,
                identity.cookie,
            )
        })
        .map_err(|error| {
            if error.to_string().contains("capacity") {
                anyhow!("termination_guard_full")
            } else {
                error
            }
        })
    }
    fn prepare_tcp_termination_owned(&self, identity: &FlowIdentity) -> Result<bool> {
        self.with(|maps| {
            maps.reserve_tcp_guard_new(
                flow_key(identity.protocol, identity.client, identity.destination)?,
                identity.cookie,
            )
        })
        .map_err(|error| {
            if error.to_string().contains("capacity") {
                anyhow!("termination_guard_full")
            } else {
                error
            }
        })
    }
    fn cancel_tcp_reservation(&self, identity: &FlowIdentity) -> Result<bool> {
        self.with(|maps| {
            maps.cancel_tcp_guard(
                flow_key(identity.protocol, identity.client, identity.destination)?,
                identity.cookie,
            )
        })
    }
    fn invalidate_flow(&self, identity: &FlowIdentity) -> Result<bool> {
        self.with(|maps| {
            maps.invalidate_flow(
                flow_key(identity.protocol, identity.client, identity.destination)?,
                identity.cookie,
            )
        })
    }
    fn release_session(&self, identity: &FlowIdentity) -> Result<bool> {
        self.with(|maps| {
            maps.unregister_session(
                flow_key(identity.protocol, identity.client, identity.destination)?,
                identity.cookie,
            )
        })
    }
    fn finish_tcp_termination(&self, identity: &FlowIdentity) -> Result<()> {
        self.with(|maps| {
            maps.close_tcp_guard(
                flow_key(identity.protocol, identity.client, identity.destination)?,
                identity.cookie,
            )
        })
    }
}

pub(super) struct ApiReload {
    pub candidate: Candidate<Option<PreparedReload>>,
    pub command: Command,
    pub staged: PathBuf,
    pub _resource: tokio::sync::OwnedMutexGuard<()>,
    pub _staged: super::resources::StagedInputsGuard,
    pub result: oneshot::Sender<ApiResult<Value>>,
}
pub(super) struct GatewayApi {
    pub selector: Arc<Selector>,
    pub bpf: Arc<Mutex<Bpf>>,
    pub dns: Arc<DnsState>,
    pub dhcp: crate::dhcp::DhcpHandle,
    pub store: Store,
    pub control: ControlStore,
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
    pub commits: Mutex<Vec<Instant>>,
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
                // The allocator recovered its persisted guard before accepting commands.
                self.control
                    .publish_intent(
                        &intent.id,
                        json!({"recovered":true,"confirmed_effects":["persistent DHCP guard"]}),
                        api::now(),
                    )
                    .await?;
            } else {
                self.control.fail_intent(&intent.id,ApiError::new("interrupted","operation interrupted during daemon restart",503)
                    .with_details(json!({"confirmed_effects":[],"unknown_effects":["runtime publication"],"intent_id":intent.id})),api::now()).await?;
            }
        }
        self.control.recover_interrupted(api::now()).await?;
        Ok(())
    }
}

#[path = "runtime_api_views.rs"]
mod read_models;

impl Backend for GatewayApi {
    fn read_view(
        &self,
        endpoint: String,
        query: BTreeMap<String, String>,
    ) -> BoxFuture<'_, ApiResult<ReadView>> {
        Box::pin(async move { self.view(&endpoint, &query).await.map_err(api::map_error) })
    }
    fn prepare_command(&self, path: String, mut body: Value) -> BoxFuture<'_, ApiResult<Value>> {
        Box::pin(async move {
            if path == "/flows/terminate" && body.get("filter").is_some() {
                let current = self.current();
                if body_u32(&body, "expected_generation").map_err(api::map_error)?
                    != current.generation
                {
                    return Err(ApiError::new(
                        "generation_conflict",
                        "configuration changed",
                        409,
                    ));
                }
                let filter = &body["filter"];
                let limit = body_u32(&body, "max_sessions").map_err(api::map_error)? as usize;
                let include_closed = filter["state"] == "closed";
                let scan = self.selector.sessions.bounded_snapshot_filter(
                    include_closed,
                    limit.saturating_add(1),
                    |session| session_matches(session, filter, current.generation),
                );
                if scan.items.len() > limit {
                    return Err(ApiError::new(
                        "invalid_argument",
                        "matched session count exceeds max_sessions",
                        422,
                    ));
                }
                if !scan.complete {
                    return Err(ApiError::new(
                        "resource_limit",
                        "session filter scan incomplete; submit explicit IDs",
                        429,
                    ));
                }
                let ids = scan.items.into_iter().map(|s| s.id).collect::<Vec<_>>();
                body["accepted_ids"] = json!(ids);
            }
            Ok(body)
        })
    }
    fn execute(&self, command: Command) -> BoxFuture<'_, ApiResult<Value>> {
        Box::pin(async move { self.execute_inner(command).await.map_err(api::map_error) })
    }
    fn resolve_preview(
        &self,
        domain: String,
        expected_generation: u32,
        expected_revision: u64,
    ) -> BoxFuture<'_, ApiResult<crate::dns::DnsPreviewAnswer>> {
        Box::pin(async move {
            let (captured, private) = {
                let _commit = self.commit_gate.lock().await;
                self.control
                    .ensure_domain_ready("config")
                    .await
                    .map_err(api::map_error)?;
                let captured = self.current();
                let metadata = self.control.metadata().await.map_err(api::map_error)?;
                if captured.generation != expected_generation
                    || metadata.control_revision != expected_revision
                {
                    return Err(ApiError::new(
                        "generation_conflict",
                        "diagnostic snapshot changed",
                        409,
                    ));
                }
                let private =
                    isolated_selector(&captured, &captured.config).map_err(api::map_error)?;
                (captured, private)
            };
            let transport = Arc::new(ProxyDnsTransport::new_recording(private));
            let mut answer = match DnsState::resolve_preview_using(
                &domain,
                Arc::new(dns_snapshot(&captured)),
                transport.clone(),
            )
            .await
            {
                Ok(answer) => answer,
                Err(_) => {
                    let (attempts, truncated) = transport.preview_trace();
                    return Err(ApiError::new("dependency_unavailable","diagnostic DNS resolution failed",503)
                        .with_details(json!({"diagnostic":{"transport_attempts":attempts,"transport_attempts_truncated":truncated}})));
                }
            };
            (
                answer.transport_attempts,
                answer.transport_attempts_truncated,
            ) = transport.preview_trace();
            Ok(answer)
        })
    }
    fn metrics(&self) -> BoxFuture<'_, ApiResult<String>> {
        Box::pin(async move {
            GatewayMetrics {
                selector: self.selector.clone(),
                bpf: self.bpf.clone(),
                dns: self.dns.clone(),
                store: self.store.clone(),
            }
            .render()
            .await
            .map_err(api::map_error)
        })
    }
}

impl GatewayApi {
    async fn execute_inner(&self, command: Command) -> Result<Value> {
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        match command.path.as_str() {
            "/config/validate" => self.validate(&command).await,
            "/config/reload" => {
                let expected = body_u32(&command.body, "expected_generation")?;
                ensure!(self.current().generation == expected, "generation_conflict");
                let candidate = self.candidates.take(
                    body_string(&command.body, "candidate_id")?,
                    &command.identity.actor,
                    expected,
                )?;
                self.submit(candidate, command).await
            }
            "/rule-providers/update" => self.update_providers(command, None).await,
            "/system/host/reconcile" => self.reconcile(&command).await,
            "/dns/cache" => self.clear_dns(&command).await,
            "/flows/terminate" => self.terminate(&command, None).await,
            path if path.starts_with("/groups/") && path.ends_with("/selection") => {
                self.select(&command).await
            }
            path if path.ends_with("/healthcheck") => self.healthcheck(&command).await,
            path if path.starts_with("/rule-providers/") && path.ends_with("/update") => {
                let name = path
                    .strip_prefix("/rule-providers/")
                    .unwrap()
                    .strip_suffix("/update")
                    .unwrap()
                    .to_owned();
                self.update_providers(command, Some(name)).await
            }
            path if path.starts_with("/flows/") => {
                self.terminate(&command, Some(path.trim_start_matches("/flows/")))
                    .await
            }
            path if path.starts_with("/dhcp/leases/") => {
                self.revoke(&command, path.trim_start_matches("/dhcp/leases/"))
                    .await
            }
            _ => Err(ApiError::new("not_found", "resource not found", 404).into()),
        }
    }
    async fn update_providers(&self, command: Command, name: Option<String>) -> Result<Value> {
        let current = self.current();
        let expected = body_u32(&command.body, "expected_generation")?;
        ensure!(expected == current.generation, "generation_conflict");
        let names = if let Some(name) = name {
            let spec = current
                .config
                .rule_providers
                .get(&name)
                .ok_or_else(|| ApiError::new("not_found", "rule provider not found", 404))?;
            if spec.url.is_none() {
                return Err(ApiError::new(
                    "invalid_argument",
                    "local provider requires configuration reload",
                    422,
                )
                .into());
            }
            BTreeSet::from([name])
        } else {
            current
                .config
                .rule_providers
                .iter()
                .filter(|(_, p)| p.url.is_some())
                .map(|(n, _)| n.clone())
                .collect()
        };
        let effective = self
            .effective
            .lock()
            .map_err(|_| anyhow!("input lock poisoned"))?
            .clone();
        let attempt = chrono::Utc::now().to_rfc3339();
        let private = isolated_selector(&current, &current.config)?;
        let prepared = candidates::update_effective(
            &effective,
            &names,
            Arc::new(ProxyDownloader::new(private)),
            &self.digest_key,
        )
        .await;
        {
            let mut observations = self
                .provider_observations
                .lock()
                .map_err(|_| anyhow!("provider observation lock poisoned"))?;
            for name in &names {
                observations.insert(name.clone(),json!({"last_attempt_at":attempt,"status":if prepared.is_ok(){"ok"}else{"stale"},
                    "last_error":if prepared.is_ok(){Value::Null}else{json!("provider update failed; effective version retained")}}));
            }
        }
        let inputs = prepared.map_err(|_| {
            ApiError::new(
                "dependency_unavailable",
                "provider update failed; all effective versions retained",
                503,
            )
        })?;
        let prepared = prepare_frozen(&inputs, self.selector.clone(), false).await?;
        let candidate = Candidate {
            id: candidates::opaque_id("provider"),
            principal: command.identity.actor.clone(),
            base_generation: expected,
            inputs,
            restart_fields: vec![],
            expires: Instant::now() + Duration::from_secs(600),
            prepared: Some(prepared),
        };
        self.submit(candidate, command).await
    }
    async fn clear_dns(&self, command: &Command) -> Result<Value> {
        let _commit = self.commit_gate.lock().await;
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        let domain = command.query.get("domain").map(String::as_str);
        let record_type = command
            .query
            .get("type")
            .map(|kind| kind.parse::<hickory_proto::rr::RecordType>())
            .transpose()?;
        let all = command.query.get("all").is_some_and(|v| v == "true");
        let request = self.new_intent(
            command,
            "dns:cache",
            "dns",
            "dns.cache_cleared",
            json!({"domain":domain,"type":command.query.get("type")}),
            Value::Null,
            Value::Null,
            Some("dns.cache_cleared"),
            false,
        );
        let intent = self.control.prepare_intent(request).await?;
        let cleared = match self.dns.clear_cache(domain, record_type, all) {
            Ok(cleared) => cleared,
            Err(error) => {
                let error = api::map_error(error);
                self.control
                    .fail_intent(&intent.id, error.clone(), api::now())
                    .await?;
                return Err(error.into());
            }
        };
        let result = serde_json::to_value(cleared)?;
        self.control
            .publish_intent(&intent.id, result.clone(), api::now())
            .await?;
        Ok(result)
    }
    async fn revoke(&self, command: &Command, mac: &str) -> Result<Value> {
        let _commit = self.commit_gate.lock().await;
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        let expected = query_string(&command.query, "expected_lease_id")?;
        let request = self.new_intent(
            command,
            &format!("dhcp:{mac}"),
            "dhcp",
            "lease.revoked",
            json!({"mac":mac,"lease_id":expected}),
            Value::Null,
            json!({"lease_id":expected}),
            Some("dhcp.lease_revoked"),
            true,
        );
        let captured = Arc::new(Mutex::new(None::<CommitIntent>));
        let effect = captured.clone();
        let result = self
            .dhcp
            .revoke_with_effect(
                mac,
                expected,
                Some(Box::new(move |tx| {
                    let intent =
                        crate::api::persistence::prepare_intent_in_transaction(tx, &request)?;
                    *effect
                        .lock()
                        .map_err(|_| anyhow!("DHCP effect lock poisoned"))? = Some(intent);
                    Ok(())
                })),
            )
            .await?;
        let mut value = json!({"revoked":{"lease_id":result.revoked.lease_id,"mac":result.revoked.mac,"ip":result.revoked.ip},
            "already_revoked":result.already_revoked,"client_notified":result.client_notified,
            "hold_until":chrono::DateTime::from_timestamp(result.revoked.hold_until,0)
                .map(|time|time.to_rfc3339_opts(chrono::SecondsFormat::Secs,true)),"change_ids":[]});
        let intent = captured
            .lock()
            .map_err(|_| anyhow!("DHCP effect lock poisoned"))?
            .take();
        if let Some(intent) = intent {
            value["control_revision"] = json!(intent.control_revision.to_string());
            value["change_ids"] = json!([intent.change_id.to_string()]);
            self.control
                .publish_intent(&intent.id, value.clone(), api::now())
                .await?;
        } else {
            value["control_revision"] =
                json!(self.control.metadata().await?.control_revision.to_string());
        }
        Ok(value)
    }
    async fn terminate(&self, command: &Command, single: Option<&str>) -> Result<Value> {
        let _resource = self.resource_gate.lock().await;
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        let dry = command.body["dry_run"].as_bool().unwrap_or(false);
        let ids = if let Some(id) = single {
            vec![id.to_owned()]
        } else {
            let input = command
                .body
                .get("accepted_ids")
                .or_else(|| command.body.get("ids"))
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    ApiError::new("invalid_argument", "fixed session IDs required", 400)
                })?;
            input
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| anyhow!("invalid session ID"))
                })
                .collect::<Result<Vec<_>>>()?
        };
        let mut snapshots = Vec::new();
        for id in &ids {
            if id.starts_with("obs_") {
                return Err(ApiError::new(
                    "cannot_terminate_observation",
                    "FLOW observation is not a proxy session",
                    422,
                )
                .into());
            }
            snapshots.push(self.selector.sessions.get(id)?);
        }
        let blocked = snapshots
            .iter()
            .filter(|s| s.state != SessionState::Closed && !s.can_terminate)
            .map(|s| json!({"id":s.id,"reason":s.termination_unavailable_reason}))
            .collect::<Vec<_>>();
        if dry {
            return Ok(json!({"dry_run":true,"matched":ids.len(),"ids":ids,"blocked":blocked}));
        }
        if !blocked.is_empty() {
            return Err(ApiError::new(
                "feature_unavailable",
                "termination capability unavailable",
                501,
            )
            .with_details(json!({"blocked":blocked}))
            .into());
        }
        {
            let maps = self.bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
            let guards = maps.tcp_guards()?;
            let live = snapshots
                .iter()
                .filter(|s| s.protocol == SessionProtocol::Tcp && s.state != SessionState::Closed)
                .collect::<Vec<_>>();
            if !live.is_empty() && !maps.tcp_termination_supported() {
                bail!("feature_unavailable");
            }
            let mut needed = 0usize;
            for session in live {
                let key = flow_key(session.protocol, session.client, session.destination)?;
                if !guards.iter().any(|(existing, guard)| {
                    *existing == key
                        && Some(guard.cookie()) == session.flow_cookie
                        && guard.state() != xgateway_common::GUARD_RELEASED
                }) {
                    needed += 1;
                }
            }
            let used = guards
                .iter()
                .filter(|(_, guard)| guard.state() != xgateway_common::GUARD_RELEASED)
                .count();
            ensure!(
                used.saturating_add(needed) <= 65536,
                "termination_guard_full"
            );
        }
        let request = self.new_intent(
            command,
            "flow:terminate",
            "flow",
            "flow.terminated",
            json!({"ids":ids}),
            Value::Null,
            json!({"count":ids.len()}),
            Some("flow.terminated"),
            false,
        );
        let intent = self.control.prepare_intent(request).await?;
        let _reservation = match self.selector.sessions.prepare_termination_batch(&ids).await {
            Ok(reservation) => reservation,
            Err(error) => {
                let error = api::map_error(error);
                self.control
                    .fail_intent(&intent.id, error.clone(), api::now())
                    .await?;
                return Err(error.into());
            }
        };
        let mut items = Vec::new();
        let mut terminated = 0;
        let mut closed = 0;
        let mut errors = 0;
        let mut single_result = None;
        let mut first_error = None;
        for id in ids {
            match self.selector.sessions.terminate(&id).await {
                Ok(result) => {
                    if result.already_closed {
                        closed += 1
                    } else {
                        terminated += 1
                    }
                    single_result = Some(serde_json::to_value(&result)?);
                    items.push(json!({"id":id,"status":if result.already_closed{"already_closed"}else{"terminated"},"error":null}));
                }
                Err(error) => {
                    errors += 1;
                    let error = api::map_error(error);
                    if first_error.is_none() {
                        first_error = Some(error.clone());
                    }
                    items.push(json!({"id":id,"status":"failed","error":error}));
                }
            }
        }
        if single.is_some()
            && let Some(mut error) = first_error
        {
            error.details = json!({"confirmed_effects":items.iter().filter(|i|i["status"]!="failed").collect::<Vec<_>>(),
                "unknown_effects":items.iter().filter(|i|i["status"]=="failed").collect::<Vec<_>>()});
            self.control
                .fail_intent(&intent.id, error.clone(), api::now())
                .await?;
            return Err(error.into());
        }
        let result = if single.is_some() {
            let mut result = single_result.context("termination result missing")?;
            result["change_ids"] = json!([intent.change_id.to_string()]);
            result
        } else {
            json!({"dry_run":false,"partial":errors>0,"matched":snapshots.len(),"terminated":terminated,"already_closed":closed,
            "items":items,"change_ids":[intent.change_id.to_string()]})
        };
        self.control
            .publish_intent(&intent.id, result.clone(), api::now())
            .await?;
        Ok(result)
    }
    async fn reconcile(&self, command: &Command) -> Result<Value> {
        let expected = body_u32(&command.body, "expected_generation")?;
        ensure!(expected == self.current().generation, "generation_conflict");
        let host = self
            .host
            .lock()
            .map_err(|_| anyhow!("host lock poisoned"))?
            .clone();
        let dry = command.body["dry_run"]
            .as_bool()
            .context("dry_run required")?;
        let mut plan = host.plan(expected, dry).await;
        let attachment = self
            .bpf
            .lock()
            .map_err(|_| anyhow!("BPF lock poisoned"))?
            .host_metadata()
            .ok()
            .map(|metadata| (metadata.classifier_attached, metadata.protection_attached));
        include_attachment_plan(&mut plan, &self.current().config.lan.interface, attachment);
        if dry {
            return Ok(serde_json::to_value(plan)?);
        }
        let _resource = self.resource_gate.lock().await;
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        ensure!(expected == self.current().generation, "generation_conflict");
        if plan.in_sync.is_none() {
            return Err(
                ApiError::new("dependency_unavailable", "host inspection incomplete", 503).into(),
            );
        }
        let intent = self
            .control
            .prepare_intent(self.new_intent(
                command,
                "host",
                "host",
                "host.reconciled",
                json!({"generation":expected}),
                Value::Null,
                json!({"planned":plan.planned}),
                Some("host.reconciled"),
                false,
            ))
            .await?;
        for action in &plan.planned {
            if self.stopping.load(Ordering::Acquire) || expected != self.current().generation {
                plan.failed
                    .push(json!({"action":action,"error":"host repair interrupted"}));
                break;
            }
            let result = if matches!(action, HostAction::TcAttach { .. }) {
                let mut maps = self.bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
                maps.reconcile_attachment(&self.current().config.lan.interface)
                    .and_then(|()| {
                        let metadata = maps.host_metadata()?;
                        ensure!(
                            metadata.classifier_attached && metadata.protection_attached,
                            "tc attachment verification failed"
                        );
                        Ok(json!({"kind":"tc_attach","verified":true}))
                    })
            } else {
                host.apply_action(action).await
            };
            match result {
                Ok(value) => plan.applied.push(value),
                Err(_) => plan
                    .failed
                    .push(json!({"action":action,"error":"host repair failed"})),
            }
        }
        let host_sync = if self.stopping.load(Ordering::Acquire) {
            None
        } else {
            host.snapshot(expected).await.in_sync
        };
        let attachment_sync = self
            .bpf
            .lock()
            .map_err(|_| anyhow!("BPF lock poisoned"))?
            .host_metadata()
            .ok()
            .map(|metadata| metadata.classifier_attached && metadata.protection_attached);
        plan.in_sync = combine_host_sync(host_sync, attachment_sync);
        plan.change_ids.push(intent.change_id.to_string());
        let result = serde_json::to_value(&plan)?;
        if plan.failed.is_empty() && plan.in_sync == Some(true) {
            self.control
                .publish_intent(&intent.id, result.clone(), api::now())
                .await?;
            Ok(result)
        } else {
            self.control
                .fail_intent(
                    &intent.id,
                    ApiError::new("dependency_unavailable", "host repair incomplete", 503)
                        .with_details(json!({"partial_result":result})),
                    api::now(),
                )
                .await?;
            Err(ApiError::new("dependency_unavailable", "host repair incomplete", 503).into())
        }
    }
}
fn combine_host_sync(host: Option<bool>, attachment: Option<bool>) -> Option<bool> {
    match (host, attachment) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}
fn include_attachment_plan(
    plan: &mut crate::api::host::HostPlan,
    interface: &str,
    attachment: Option<(bool, bool)>,
) {
    let in_sync = attachment.map(|(classifier, protection)| classifier && protection);
    plan.in_sync = combine_host_sync(plan.in_sync, in_sync);
    if in_sync == Some(false) {
        plan.planned.push(HostAction::TcAttach {
            interface: interface.to_owned(),
        });
    }
}

fn session_matches(
    session: &crate::proxy::SessionSnapshot,
    filter: &Value,
    generation: u32,
) -> bool {
    filter.as_object().is_none_or(|fields| {
        fields.iter().all(|(key, value)| match key.as_str() {
            "kind" => value.as_str() == Some("proxy_session"),
            "target" => value.as_str() == Some(session.group.as_str()),
            "node" => value.as_str() == Some(session.node.as_str()),
            "protocol" => {
                value.as_str()
                    == Some(if session.protocol == SessionProtocol::Tcp {
                        "tcp"
                    } else {
                        "udp"
                    })
            }
            "client_ip" => value.as_str() == Some(session.client.ip().to_string().as_str()),
            "destination_ip" => {
                value.as_str() == Some(session.destination.ip().to_string().as_str())
            }
            "config_generation" => {
                value.as_u64() == session.attribution.config_generation.map(u64::from)
            }
            "stale" => {
                value.as_bool()
                    == session
                        .attribution
                        .config_generation
                        .map(|old| old != generation)
            }
            "state" => {
                value.as_str()
                    == Some(match session.state {
                        SessionState::Connecting => "connecting",
                        SessionState::Active => "active",
                        SessionState::Terminating => "terminating",
                        SessionState::Closed => "closed",
                    })
            }
            _ => false,
        })
    })
}

pub(super) fn restart_fields(old: &Config, next: &Config) -> Vec<String> {
    let mut changed = Vec::new();
    if old.lan.interface != next.lan.interface {
        changed.push("lan.interface".into());
    }
    if old.lan.address != next.lan.address {
        changed.push("lan.address".into());
    }
    if old.wan.interface != next.wan.interface {
        changed.push("wan.interface".into());
    }
    if old.storage.path != next.storage.path {
        changed.push("storage.path".into());
    }
    if old.routing.fwmark != next.routing.fwmark {
        changed.push("routing.fwmark".into());
    }
    if old.routing.table != next.routing.table {
        changed.push("routing.table".into());
    }
    if old.dns.listen_port != next.dns.listen_port {
        changed.push("dns.listen-port".into());
    }
    if old.proxy.port_base != next.proxy.port_base {
        changed.push("proxy.port-base".into());
    }
    match (&old.api, &next.api) {
        (None, Some(_)) | (Some(_), None) => changed.push("api".into()),
        (Some(a), Some(b)) => {
            if a.listen != b.listen {
                changed.push("api.listen".into());
            }
            if a.unix_socket != b.unix_socket {
                changed.push("api.unix-socket".into());
            }
            if a.allow_lan != b.allow_lan {
                changed.push("api.allow-lan".into());
            }
            if a.metrics_auth != b.metrics_auth {
                changed.push("api.metrics-auth".into());
            }
        }
        _ => (),
    }
    changed
}

fn isolated_selector(snapshot: &Arc<Snapshot>, config: &Config) -> Result<Arc<Selector>> {
    let groups = Arc::new(
        snapshot
            .groups
            .prepare_reload(&config.groups, &config.nodes)?,
    );
    let registry = snapshot
        .registry
        .prepare(&group_names(config), Instant::now())?;
    Ok(Arc::new(Selector {
        snapshot: ArcSwap::from_pointee(Snapshot {
            config: config.clone(),
            rules: snapshot.rules.clone(),
            providers: snapshot.providers.clone(),
            groups,
            registry,
            retired: snapshot.retired.clone(),
            generation: snapshot.generation,
        }),
        staging: ArcSwapOption::empty(),
        dns: Mutex::new(Weak::new()),
        sessions: SessionRegistry::new(candidates::opaque_id("diag")),
        flow_control: Arc::new(KernelFlowControl::default()),
        history: Mutex::new(BTreeMap::new()),
    }))
}

pub(super) async fn prepare_frozen(
    inputs: &Inputs,
    selector: Arc<Selector>,
    bind: bool,
) -> Result<PreparedReload> {
    let previous = selector.snapshot.load_full();
    let config = inputs.config.clone();
    let registry = previous
        .registry
        .prepare(&group_names(&config), Instant::now())?;
    let groups = Arc::new(
        previous
            .groups
            .prepare_reload(&config.groups, &config.nodes)?,
    );
    let rules = Arc::new(Rules::compile(
        &config.rules,
        &registry.target_map(),
        &inputs.providers,
    )?);
    let generation = previous
        .generation
        .checked_add(1)
        .context("rule generation exhausted")?;
    let mut retired = previous.retired.clone();
    for entry in &registry.removed {
        retired.insert(entry.name.clone(), previous.groups.clone());
    }
    for name in registry.target_map().keys() {
        retired.remove(name);
    }
    let next = Arc::new(Snapshot {
        config,
        rules,
        providers: inputs.providers.clone(),
        groups,
        registry,
        retired,
        generation,
    });
    struct NullSink;
    impl DnsMapSink for NullSink {
        fn upsert(&self, _: Ipv4Addr, _: &DnsIpRecord) -> Result<()> {
            Ok(())
        }
    }
    let _ = DnsState::new(
        dns_snapshot(&next),
        Arc::new(NullSink),
        Arc::new(crate::dns::DirectDnsTransport::default()),
    )?;
    let private = isolated_selector(&previous, &inputs.config)?;
    let manager = ProviderManager::new(
        &inputs.root.path,
        state_dir(&inputs.config),
        Arc::new(ProxyDownloader::new(private)),
    );
    let servers = if bind {
        new_listeners(&next, selector).await?
    } else {
        Vec::new()
    };
    Ok(PreparedReload {
        previous,
        next,
        manager,
        servers,
        inputs: Some(inputs.clone()),
    })
}

impl GatewayApi {
    async fn prepare_inputs(&self, source: Source, fetch: Fetch) -> Result<Inputs> {
        let current = self.current();
        let source = match source {
            Source::Disk(path) => {
                let root = candidates::FileInput::read(&path)?;
                let config = Config::parse(std::str::from_utf8(&root.bytes)?)?;
                Source::Frozen {
                    config: Box::new(config),
                    root,
                    verify_root: true,
                }
            }
            source => source,
        };
        let config = match &source {
            Source::Frozen { config, .. } | Source::Effective { config, .. } => *config.clone(),
            Source::Disk(_) => unreachable!("disk source was frozen"),
        };
        let private = isolated_selector(&current, &config)?;
        candidates::prepare(
            source,
            &self.config_path,
            &state_dir(&current.config).join("providers"),
            Arc::new(ProxyDownloader::new(private)),
            fetch,
            &self.digest_key,
        )
        .await
    }
    async fn validate(&self, command: &Command) -> Result<Value> {
        let inputs=self.prepare_inputs(Source::Disk(self.config_path.clone()),Fetch::Validate).await
            .map_err(|error|if error.to_string().contains("source_changed"){error}else{ApiError::new("config_invalid","configuration validation failed",422)
                .with_details(json!({"diagnostics":[{"phase":"prepare","code":"config_invalid","source":"config.yaml","line":null,"column":null,
                    "path":null,"severity":"error","message":"configuration or dependency is invalid"}]})).into()})?;
        let _tokens = candidates::token_set(&inputs)
            .map_err(|_| ApiError::new("config_invalid", "API token inputs are invalid", 422))?;
        let current = self.current();
        let structural = restart_fields(&current.config, &inputs.config);
        let prepared = prepare_frozen(&inputs, self.selector.clone(), false)
            .await
            .map_err(|_| {
                ApiError::new(
                    "config_invalid",
                    "configuration rules or resources are invalid",
                    422,
                )
            })?;
        let digest = inputs.digest.clone();
        let source_sha = inputs.root.sha256.clone();
        let mut difference = config_diff(&current.config, &inputs.config);
        let effective = self
            .effective
            .lock()
            .map_err(|_| anyhow!("input lock poisoned"))?
            .clone();
        difference["providers"] = json!(
            inputs
                .provider_bytes
                .iter()
                .map(|(name, bytes)| json!({"name":name,
            "content_changed":effective.provider_bytes.get(name).is_none_or(|old|**old!=**bytes),
            "before_sha256":effective.provider_bytes.get(name).map(|old|candidates::sha256(old)),
            "after_sha256":candidates::sha256(bytes)}))
                .collect::<Vec<_>>()
        );
        let id = self.candidates.insert(
            command.identity.actor.clone(),
            current.generation,
            inputs,
            structural.clone(),
            Some(prepared),
        )?;
        Ok(
            json!({"candidate_id":id,"base_generation":current.generation,"source_sha256":source_sha,
            "candidate_digest":digest,"expires_at":(chrono::Utc::now()+chrono::Duration::minutes(10)).to_rfc3339(),
            "restart_required":!structural.is_empty(),"restart_fields":structural,"diagnostics":[],"diff":difference}),
        )
    }
    async fn submit(
        &self,
        mut candidate: Candidate<Option<PreparedReload>>,
        command: Command,
    ) -> Result<Value> {
        if !candidate.restart_fields.is_empty() {
            return Err(
                ApiError::new("restart_required", "configuration requires restart", 422)
                    .with_details(json!({"fields":candidate.restart_fields}))
                    .into(),
            );
        }
        candidate.inputs.verify_sources()?;
        let staging_inputs = candidate.inputs.clone();
        let stage_parent = state_dir(&self.current().config).join("control-staging");
        let operation_id = command.operation.id.clone();
        let staged =
            tokio::task::spawn_blocking(move || staging_inputs.stage(&stage_parent, &operation_id))
                .await??;
        let stage_guard = super::resources::StagedInputsGuard::new(staged.clone());
        let resource = self.resource_gate.clone().lock_owned().await;
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        let current = self.current();
        ensure!(
            current.generation == candidate.base_generation,
            "generation_conflict"
        );
        ensure!(candidate.expires > Instant::now(), "candidate_expired");
        if candidate
            .prepared
            .as_ref()
            .is_some_and(|prepared| !Arc::ptr_eq(&prepared.previous, &current))
        {
            candidate.prepared.take();
            candidate.prepared =
                Some(prepare_frozen(&candidate.inputs, self.selector.clone(), true).await?);
        }
        if let Some(prepared) = &mut candidate.prepared
            && prepared.servers.is_empty()
        {
            prepared.servers = new_listeners(&prepared.next, self.selector.clone()).await?;
        }
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(ApiReload {
                candidate,
                command,
                staged,
                _resource: resource,
                _staged: stage_guard,
                result: tx,
            })
            .await
            .map_err(|_| anyhow!("not_ready"))?;
        rx.await
            .context("configuration supervisor stopped")?
            .map_err(Into::into)
    }
    async fn select(&self, command: &Command) -> Result<Value> {
        let _commit = self.commit_gate.lock().await;
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        let current = self.current();
        let name = command
            .path
            .strip_prefix("/groups/")
            .and_then(|p| p.strip_suffix("/selection"))
            .context("invalid group route")?;
        self.control
            .ensure_domain_ready(&format!("selection:{name}"))
            .await?;
        let group = current
            .config
            .groups
            .iter()
            .find(|g| g.name == name)
            .ok_or_else(|| ApiError::new("group_not_found", "proxy group not found", 404))?;
        let crate::config::GroupKind::Select { members, default } = &group.kind else {
            return Err(ApiError::new("group_not_selectable", "group is not select", 409).into());
        };
        let is_put = command.method == "PUT";
        let generation = if is_put {
            body_u32(&command.body, "expected_generation")?
        } else {
            query_u32(&command.query, "expected_generation")?
        };
        if generation != current.generation {
            return Err(ApiError::new("generation_conflict", "configuration changed", 409).into());
        };
        let revision: u64 = if is_put {
            body_string(&command.body, "expected_selection_revision")?.parse()?
        } else {
            query_string(&command.query, "expected_selection_revision")?.parse()?
        };
        let member = if is_put {
            Some(body_string(&command.body, "member")?.to_owned())
        } else {
            None
        };
        if member.as_ref().is_some_and(|m| !members.contains(m)) {
            return Err(ApiError::new("member_not_found", "select member not found", 404).into());
        }
        let selected = self.control.selection(name).await?;
        if selected.revision != revision {
            return Err(ApiError::new("selection_conflict", "select revision changed", 409).into());
        }
        if selected.member == member {
            return Ok(
                json!({"group":name,"selected":member.as_deref().unwrap_or(default),"selected_source":if member.is_some(){"api"}else{"default"},
            "selection_revision":revision.to_string(),"config_generation":current.generation,"changed":false}),
            );
        }
        let intent = self
            .control
            .prepare_selection(SelectionMutation {
                group: name.into(),
                member: member.clone(),
                expected_generation: generation,
                expected_revision: revision,
                operation_id: command.operation.id.clone(),
                now: api::now(),
            })
            .await?;
        current
            .groups
            .set_selection_in_memory(name, member.as_deref())?;
        let result = json!({"group":name,"selected":current.groups.selected_member(name),"selected_source":current.groups.selected_source(name),
            "selection_revision":intent.control_revision.to_string(),"config_generation":generation,"control_revision":intent.control_revision.to_string(),
            "changed":true,"change_ids":[intent.change_id.to_string()]});
        self.control
            .publish_intent(&intent.id, result.clone(), api::now())
            .await?;
        Ok(result)
    }
    async fn healthcheck(&self, command: &Command) -> Result<Value> {
        let current = self.current();
        ensure!(
            body_u32(&command.body, "expected_generation")? == current.generation,
            "generation_conflict"
        );
        let checks = if let Some(name) = command
            .path
            .strip_prefix("/groups/")
            .and_then(|p| p.strip_suffix("/healthcheck"))
        {
            current.groups.probe_nodes(name)?
        } else {
            let name = command
                .path
                .strip_prefix("/nodes/")
                .and_then(|p| p.strip_suffix("/healthcheck"))
                .context("invalid health route")?;
            vec![current.groups.node_for_probe(name)?]
        };
        use crate::group::HealthProbe;
        let probe = SsHealthProbe::default();
        let mut results = Vec::new();
        for (node, url) in checks {
            let result =
                tokio::time::timeout(Duration::from_secs(10), probe.probe(node.clone(), &url))
                    .await
                    .context("probe timeout")
                    .and_then(|v| v);
            let _commit = self.commit_gate.lock().await;
            ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
            let latest = self.current();
            let applied = latest.generation == current.generation
                && latest
                    .config
                    .nodes
                    .iter()
                    .any(|n| node_definition_id(n) == node_definition_id(&node));
            let value = json!({"node":node.name,"definition_id":node_definition_id(&node),"up":result.is_ok(),
                "latency_ms":result.as_ref().ok().map(|d|d.as_millis() as u64),"applied":applied,"reason":if applied{Value::Null}else{json!("stale_generation")},
                "error":if result.is_err(){json!("probe failed")}else{Value::Null}});
            if applied {
                latest.groups.report_probe(&node.name, result);
            }
            results.push(value);
        }
        Ok(json!({"config_generation":current.generation,"checks":results}))
    }
}

fn body_string<'a>(body: &'a Value, key: &str) -> Result<&'a str> {
    body[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::new("invalid_argument", format!("{key} required"), 400).into())
}
fn body_u32(body: &Value, key: &str) -> Result<u32> {
    body[key]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| ApiError::new("invalid_argument", format!("{key} must be u32"), 400).into())
}
fn query_string<'a>(query: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    query
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| ApiError::new("invalid_argument", format!("{key} required"), 400).into())
}
fn query_u32(query: &BTreeMap<String, String>, key: &str) -> Result<u32> {
    query_string(query, key)?
        .parse()
        .map_err(|_| ApiError::new("invalid_argument", format!("{key} must be u32"), 400).into())
}
fn config_diff(old: &Config, next: &Config) -> Value {
    let diff = |before: Vec<String>, after: Vec<String>| {
        json!({"added":after.iter().filter(|n|!before.contains(n)).collect::<Vec<_>>(),
        "removed":before.iter().filter(|n|!after.contains(n)).collect::<Vec<_>>()})
    };
    let mut difference = json!({"nodes":diff(old.nodes.iter().map(|n|n.name.clone()).collect(),next.nodes.iter().map(|n|n.name.clone()).collect()),
        "groups":diff(group_names(old),group_names(next)),"rules":{"before_count":old.rules.len(),"after_count":next.rules.len()},
        "dns_ip_reclassification":true,"host":{"changed":!restart_fields(old,next).is_empty()}});
    difference["nodes"]["changed"] = json!(
        next.nodes
            .iter()
            .filter(
                |node| old.nodes.iter().any(|before| before.name == node.name
                    && node_definition_id(before) != node_definition_id(node))
            )
            .map(|n| &n.name)
            .collect::<Vec<_>>()
    );
    difference["groups"]["changed"] = json!(
        next.groups
            .iter()
            .filter(
                |group| old.groups.iter().any(|before| before.name == group.name
                    && format!("{:?}", before.kind) != format!("{:?}", group.kind))
            )
            .map(|g| &g.name)
            .collect::<Vec<_>>()
    );
    difference["rules"]["changed"] = json!(old.rules != next.rules);
    difference
}

#[cfg(test)]
mod management_tests {
    use super::*;
    #[test]
    fn host_plan_requires_observed_classifier_and_protection_and_repairs_missing_attachment() {
        let mut plan = crate::api::host::HostPlan {
            dry_run: true,
            config_generation: 1,
            in_sync: Some(true),
            planned: vec![],
            applied: vec![],
            failed: vec![],
            change_ids: vec![],
        };
        include_attachment_plan(&mut plan, "lan0", Some((true, false)));
        assert_eq!(plan.in_sync, Some(false));
        assert!(matches!(&plan.planned[0],HostAction::TcAttach{interface} if interface=="lan0"));
        assert_eq!(combine_host_sync(Some(true), None), None);
        assert_eq!(combine_host_sync(Some(false), None), Some(false));
        assert_eq!(combine_host_sync(Some(true), Some(true)), Some(true));
    }
    #[test]
    fn termination_filters_keep_unknown_attribution_unknown_and_accept_only_proxy_kind() {
        let mut session = crate::proxy::SessionSnapshot {
            id: "session".into(),
            protocol: SessionProtocol::Tcp,
            client: "10.88.0.2:1000".parse().unwrap(),
            destination: "203.0.113.2:443".parse().unwrap(),
            target: 2,
            group: "pick".into(),
            node: "leaf".into(),
            attribution: Default::default(),
            state: SessionState::Active,
            created_at_ms: 1,
            last_activity_at_ms: 2,
            closed_at_ms: None,
            payload_from_client_total: 0,
            payload_to_client_total: 0,
            flow_cookie: None,
            can_terminate: false,
            termination_unavailable_reason: Some("unattributed".into()),
        };
        assert!(session_matches(
            &session,
            &json!({"kind":"proxy_session","target":"pick"}),
            2
        ));
        assert!(!session_matches(
            &session,
            &json!({"kind":"flow_observation"}),
            2
        ));
        assert!(!session_matches(&session, &json!({"stale":false}), 2));
        assert!(!session_matches(&session, &json!({"stale":true}), 2));
        session.attribution.config_generation = Some(1);
        assert!(session_matches(
            &session,
            &json!({"stale":true,"config_generation":1}),
            2
        ));
        assert!(!session_matches(
            &session,
            &json!({"config_generation":2}),
            2
        ));
    }
}
