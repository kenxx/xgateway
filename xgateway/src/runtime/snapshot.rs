//! Immutable published configuration and group attribution.

use super::*;

pub(super) struct Snapshot {
    pub(super) config: Config,
    pub(super) rules: Arc<Rules>,
    pub(super) providers: Arc<BTreeMap<String, RuleSet>>,
    pub(super) groups: Arc<GroupManager>,
    pub(super) registry: GroupRegistry,
    pub(super) retired: BTreeMap<String, Arc<GroupManager>>,
    pub(super) generation: u32,
}

/// History keeps attribution and old transport state, never provider content
/// or a compiled matcher. A delayed FLOW accept can still select its old node.
#[derive(serde::Serialize)]
pub(super) struct HistoricalConfig {
    pub(super) nodes: Vec<crate::config::NodeConfig>,
    pub(super) groups: Vec<crate::config::GroupConfig>,
    pub(super) proxy: crate::config::ProxyConfig,
}
pub(super) struct HistoricalSnapshot {
    metadata_estimate: usize,
    pub(super) config: HistoricalConfig,
    pub(super) rules: Arc<crate::rules::RuleMetadata>,
    runtime: Mutex<Option<Arc<GroupManager>>>,
    pub(super) node_definition_ids: BTreeMap<String, String>,
    pub(super) registry: GroupRegistry,
    pub(super) generation: u32,
}
impl HistoricalSnapshot {
    pub(super) fn metadata_bytes(&self) -> usize {
        self.metadata_estimate
    }
    fn measure_metadata_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.config.nodes.capacity() * std::mem::size_of::<crate::config::NodeConfig>()
            + self.config.groups.capacity() * std::mem::size_of::<crate::config::GroupConfig>()
            + serde_json::to_vec(&self.config)
                .map_or(0, |bytes| bytes.len())
                .saturating_mul(2)
            + self
                .node_definition_ids
                .iter()
                .map(|(name, id)| name.capacity() + id.capacity() + 96)
                .sum::<usize>()
    }
    pub(super) fn groups(&self) -> Option<Arc<GroupManager>> {
        self.runtime
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    pub(super) fn release_runtime(&self) {
        self.runtime
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
    }
}
impl Snapshot {
    pub(super) fn historical(&self) -> Arc<HistoricalSnapshot> {
        let node_definition_ids = self
            .config
            .nodes
            .iter()
            .map(|node| (node.name.clone(), crate::proxy::node_definition_id(node)))
            .collect();
        let config = HistoricalConfig {
            nodes: self
                .config
                .nodes
                .iter()
                .map(|node| {
                    let mut node = node.clone();
                    node.password = String::new();
                    node.prepared.store(None);
                    node
                })
                .collect(),
            groups: self.config.groups.clone(),
            proxy: self.config.proxy.clone(),
        };
        let mut snapshot = HistoricalSnapshot {
            metadata_estimate: 0,
            config,
            rules: self.rules.metadata(),
            runtime: Mutex::new(Some(self.groups.clone())),
            node_definition_ids,
            registry: self.registry.clone(),
            generation: self.generation,
        };
        snapshot.metadata_estimate = snapshot.measure_metadata_bytes();
        Arc::new(snapshot)
    }
}
