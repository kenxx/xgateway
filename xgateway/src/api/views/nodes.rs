//! Group and node summaries, definition counters and membership references.
use super::{
    ReadView,
    rendering::{duration_ms, group_type, sanitize_url, strategy_name},
};
use crate::config::GroupKind;
use serde_json::{Value, json};
use std::collections::BTreeSet;

impl ReadView {
    pub(super) fn group_rows(&self) -> Vec<Value> {
        self.config.groups.iter().map(|group| {
            let state = self.groups.get(&group.name).cloned().unwrap_or_default();
            let mut row = json!({"name":group.name,"config_generation":self.meta.config_generation,
                "type":group_type(&group.kind),"members":group.kind.members(),"status":"active",
                "selected":if matches!(group.kind,GroupKind::Lb{..}){None}else{state.selected.clone()},"selected_source":state.selected_source,
                "selection_revision":if self.meta.updating{None}else{Some(state.selection_revision.to_string())},"drain_deadline":null,
                "listen_port":state.listen_port,"proxy_sessions_open":state.proxy_sessions_open,
                "flow_observations":{"count":state.flow_observations,"approximate":true},
                "resolution":self.preview_node(&group.name,None,None,None)});
            match &group.kind {
                GroupKind::Select { default, .. } => row["default"] = json!(default),
                GroupKind::Auto { url, interval, tolerance, .. } => {
                    row["probe_url"] = json!(sanitize_url(url)); row["interval_ms"] = json!(duration_ms(*interval));
                    row["tolerance_ms"] = json!(duration_ms(*tolerance));
                },
                GroupKind::Fallback { url, interval, .. } => {
                    row["probe_url"] = json!(sanitize_url(url)); row["interval_ms"] = json!(duration_ms(*interval));
                },
                GroupKind::Lb { url, interval, strategy, .. } => {
                    row["strategy"] = json!(strategy_name(*strategy)); row["probe_url"] = json!(sanitize_url(url));
                    row["interval_ms"] = json!(duration_ms(*interval));
                },
            }
            if !matches!(group.kind, GroupKind::Select { .. }) {
                row["available_members"] = json!(group.kind.members().iter().filter(|member| self.usable(member, &mut BTreeSet::new())).collect::<Vec<_>>());
            }
            row
        }).collect()
    }

    pub(super) fn node_rows(&self) -> Vec<Value> {
        self.config.nodes.iter().map(|node| {
            let address = node.address.rsplit_once(':');
            let health = self.node_health.get(&node.name).cloned().unwrap_or_default();
            json!({"name":node.name,"config_generation":self.meta.config_generation,"status":"active",
                "definition_id":self.node_definition_ids.get(&node.name),"type":node.node_type,
                "server":address.map(|(host,_)|host).unwrap_or(&node.address),
                "port":address.and_then(|(_,port)|port.parse::<u16>().ok()),"cipher":node.method,"health":health,
                "used_by":self.config.groups.iter().filter(|group|self.references_node(&group.name,&node.name,&mut BTreeSet::new())).map(|group|&group.name).collect::<Vec<_>>(),
                "proxy_sessions_open":self.node_definition_ids.get(&node.name).and_then(|id|self.node_sessions_open.get(id)),
                "proxy_counters_complete":self.proxy_counters_complete,
                "payload_from_client_sample":self.node_definition_ids.get(&node.name).and_then(|id|self.node_counters.get(id)).map(|counts|counts.0.to_string()),
                "payload_to_client_sample":self.node_definition_ids.get(&node.name).and_then(|id|self.node_counters.get(id)).map(|counts|counts.1.to_string()),
                "payload_from_client_total":self.node_definition_ids.get(&node.name).and_then(|id|self.node_counters.get(id)).filter(|_|self.proxy_counters_complete).map(|counts|counts.0.to_string()),"payload_to_client_total":self.node_definition_ids.get(&node.name).and_then(|id|self.node_counters.get(id)).filter(|_|self.proxy_counters_complete).map(|counts|counts.1.to_string())})
        }).collect()
    }

    fn references_node(&self, name: &str, node: &str, seen: &mut BTreeSet<String>) -> bool {
        if name == node {
            return true;
        }
        if !seen.insert(name.to_owned()) {
            return false;
        }
        let found = self
            .config
            .groups
            .iter()
            .find(|group| group.name == name)
            .is_some_and(|group| {
                group
                    .kind
                    .members()
                    .iter()
                    .any(|member| self.references_node(member, node, seen))
            });
        seen.remove(name);
        found
    }
}
