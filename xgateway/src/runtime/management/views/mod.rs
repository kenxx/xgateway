//! Captured management observations. No sampler publishes business state.

use super::*;
use crate::proxy::AttributedSessionCountersSnapshot;
use xgateway_common::{FlowEntry, FlowKey, Stats, StatsKey};

mod dns;
mod flows;
mod formatting;
mod groups;
mod leases;
mod providers;
mod statistics;
mod system;

use formatting::*;
#[cfg(test)]
use groups::add_draining;
#[cfg(test)]
use statistics::{
    attach_dns_rule_counters, collect_rule_counters, dataplane_totals, measured_rule_counters,
};
#[cfg(test)]
use system::{attachment_health_status, inspect_inputs};

type FlowSample = crate::bpf::MapSample<(FlowKey, FlowEntry)>;
type StatsSample = crate::bpf::MapSample<(StatsKey, Stats)>;

/// One observation shares its configuration and bounded kernel samples across
/// all endpoint renderers. Renderers never publish or resample business state.
struct Observations {
    snapshot: Arc<Snapshot>,
    metadata: crate::api::persistence::ControlMetadata,
    selections: BTreeMap<String, crate::api::persistence::SelectionState>,
    choices: HashMap<String, crate::group::SelectionObservation>,
    health: HashMap<String, (crate::group::NodeHealth, SystemTime)>,
    history: BTreeMap<u32, Arc<HistoricalSnapshot>>,
    attributed: Vec<AttributedSessionCountersSnapshot>,
    flow_sample: Option<FlowSample>,
    stats_sample: Option<StatsSample>,
    flows_counted_at: String,
    stats_counted_at: String,
    stats_lost: Stats,
    dns_business: Option<crate::dns::DnsBusinessCounts>,
    needs_proxy: bool,
    need_stats: bool,
}

impl GatewayApi {
    pub(super) async fn view(
        &self,
        endpoint: &str,
        query: &BTreeMap<String, String>,
    ) -> Result<ReadView> {
        let (snapshot, metadata, selections, choices, health, pending) = {
            let _capture = self.commit_gate.lock().await;
            let snapshot = self.current();
            self.resources.track_initial(&snapshot, Instant::now());
            let metadata = self.control.metadata().await?;
            let names = snapshot
                .config
                .groups
                .iter()
                .map(|group| group.name.clone())
                .collect::<Vec<_>>();
            let selections = self.control.selections_for(&names).await?;
            let observations = snapshot.groups.observation_snapshot();
            let choices = observations.selections;
            let health = observations.health;
            let pending = self.control.pending_intents().await?;
            (snapshot, metadata, selections, choices, health, pending)
        };
        let targets = target_names(&snapshot);
        let meta = ReadMeta {
            instance_id: self.selector.sessions.instance_id().into(),
            config_generation: snapshot.generation,
            control_revision: metadata.control_revision,
            observed_at: chrono::Utc::now().to_rfc3339(),
            updating: self.updating.load(Ordering::Acquire)
                || metadata.config_generation != snapshot.generation
                || !pending.is_empty(),
        };
        let mut view = ReadView::new(
            meta,
            Arc::new(snapshot.config.clone()),
            snapshot.rules.clone(),
            targets.clone(),
        );
        let mut history = self
            .selector
            .history
            .lock()
            .map_err(|_| anyhow!("history lock poisoned"))?
            .clone();
        history
            .entry(snapshot.generation)
            .or_insert_with(|| snapshot.historical());
        if let Some(staging) = self.selector.staging.load_full() {
            history
                .entry(staging.generation)
                .or_insert_with(|| staging.historical());
        }
        view.historical_rules = history
            .iter()
            .map(|(generation, version)| (*generation, version.rules.clone()))
            .collect();
        if endpoint == "/rules"
            && let Some(requested) = query.get("generation")
        {
            let generation = requested
                .parse::<u32>()
                .map_err(|_| ApiError::new("invalid_argument", "invalid generation", 400))?;
            if generation != snapshot.generation
                && !history.contains_key(&generation)
                && let Some(rows) = self.control.load_archived_rules(generation).await?
            {
                view.historical_rule_rows.insert(generation, rows);
            }
        }
        if endpoint == "/rules/match" {
            crate::api::views::MatchQuery::parse(query).map_err(|error| {
                ApiError::new(error.code, error.message, error.status).with_details(error.details)
            })?;
        }
        if matches!(
            endpoint,
            "/flows"
                | "/rules"
                | "/nodes"
                | "/groups"
                | "/dns/mappings"
                | "/dns/cache"
                | "/dns/upstreams"
                | "/dhcp/leases"
                | "/rule-providers"
        ) {
            view.validate_list_query(endpoint, query).map_err(|error| {
                ApiError::new(error.code, error.message, error.status).with_details(error.details)
            })?;
        }

        let needs_proxy = matches!(
            endpoint,
            "/flows" | "/stats" | "/groups" | "/nodes" | "/rules"
        ) || endpoint.starts_with("/groups/")
            || endpoint.starts_with("/nodes/");
        let attributed = if needs_proxy {
            self.selector.sessions.attributed_counters()
        } else {
            vec![]
        };
        view.proxy_counters_complete = self.selector.sessions.attributed_counters_complete();
        let need_flow_map =
            matches!(endpoint, "/flows" | "/stats" | "/groups") || endpoint.starts_with("/groups/");
        let need_stats = matches!(endpoint, "/stats" | "/rules");
        let dns_business = if need_stats || endpoint == "/system/health" {
            Some(self.dns.business_counts()?)
        } else {
            None
        };
        let flows = if need_flow_map {
            Some(self.telemetry.flows(&self.bpf, snapshot.generation)?)
        } else {
            None
        };
        let stats = if need_stats {
            Some(self.telemetry.stats(&self.bpf, snapshot.generation)?)
        } else {
            None
        };
        let flow_sample = flows.as_ref().map(|sample| sample.value.clone());
        let stats_sample = stats.as_ref().map(|sample| sample.value.0.clone());
        let stats_lost = stats
            .as_ref()
            .map_or(Stats::default(), |sample| sample.value.1);
        let flows_counted_at = flows.as_ref().map_or_else(
            || view.meta.observed_at.clone(),
            |sample| sample.observed_at.clone(),
        );
        let stats_counted_at = stats.as_ref().map_or_else(
            || view.meta.observed_at.clone(),
            |sample| sample.observed_at.clone(),
        );
        let observations = Observations {
            snapshot,
            metadata,
            selections,
            choices,
            health,
            history,
            attributed,
            flow_sample,
            stats_sample,
            flows_counted_at,
            stats_counted_at,
            stats_lost,
            dns_business,
            needs_proxy,
            need_stats,
        };
        groups::populate(&mut view, &observations);
        self.populate_config(endpoint, &mut view, &observations)
            .await?;
        self.populate_health(endpoint, &mut view, &observations)
            .await?;
        self.populate_providers(endpoint, &mut view, &observations)?;
        self.populate_dns(endpoint, query, &mut view, &observations)?;
        self.populate_leases(endpoint, query, &mut view, &observations.snapshot.config)
            .await?;
        statistics::populate_rules(&mut view, &observations);
        self.populate_flows(endpoint, query, &mut view, &observations)?;
        self.populate_statistics(endpoint, &mut view, &observations)?;
        if endpoint == "/traffic" {
            let query = crate::traffic::TrafficQuery::parse(query, chrono::Utc::now().timestamp())
                .map_err(|error| ApiError::new(error.code, error.message, error.status))?;
            view.traffic = self.store.traffic(query).await?;
        }
        let metadata = &observations.metadata;
        let snapshot = &observations.snapshot;
        let after = self.control.metadata().await?;
        if after.control_revision != metadata.control_revision
            || after.config_generation != snapshot.generation
            || self.updating.load(Ordering::Acquire)
        {
            view.meta.updating = true;
        }
        if !self.control.pending_intents().await?.is_empty() {
            view.meta.updating = true;
        }
        if view.meta.updating && matches!(endpoint, "/system" | "/config") {
            for field in [
                "source_sha256",
                "candidate_digest",
                "source_changed",
                "dependency_changed",
                "loaded_at",
            ] {
                view.config_summary[field] = Value::Null;
                if endpoint == "/system" {
                    view.system["config"][field] = Value::Null;
                }
            }
            view.config_summary["source_error"] =
                json!("control publication changed during observation");
            if endpoint == "/system" {
                view.system["config"]["source_error"] =
                    json!("control publication changed during observation");
            }
        }
        Ok(view)
    }
}

#[cfg(test)]
mod tests;
