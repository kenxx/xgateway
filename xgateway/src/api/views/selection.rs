//! Pure group resolution and load-balancing previews over captured health.
use super::{ReadView, rendering::strategy_name};
use crate::config::{GroupKind, LbStrategy};
use serde_json::{Value, json};
use std::{collections::BTreeSet, net::Ipv4Addr};

impl ReadView {
    pub fn preview_node(
        &self,
        name: &str,
        client: Option<Ipv4Addr>,
        destination: Option<Ipv4Addr>,
        domain: Option<&str>,
    ) -> Value {
        let mut trace = vec![];
        let result = self.resolve_preview(
            name,
            client,
            destination,
            domain,
            &mut trace,
            &mut BTreeSet::new(),
        );
        json!({"status":result.status,"node":result.node,"candidates":result.candidates,
            "missing_inputs":result.missing,"reason":result.reason,"trace":trace})
    }
    pub(super) fn usable(&self, name: &str, seen: &mut BTreeSet<String>) -> bool {
        if !seen.insert(name.to_owned()) {
            return false;
        }
        let result = if self.config.nodes.iter().any(|node| node.name == name) {
            self.node_health.get(name).and_then(|health| health.up) != Some(false)
        } else if let Some(group) = self.config.groups.iter().find(|group| group.name == name) {
            match &group.kind {
                GroupKind::Select { default, .. } => self.usable(
                    self.groups
                        .get(name)
                        .and_then(|state| state.selected.as_deref())
                        .unwrap_or(default),
                    seen,
                ),
                _ => group
                    .kind
                    .members()
                    .iter()
                    .any(|member| self.usable(member, seen)),
            }
        } else {
            false
        };
        seen.remove(name);
        result
    }
    fn leaves(&self, name: &str, result: &mut BTreeSet<String>, seen: &mut BTreeSet<String>) {
        if !seen.insert(name.to_owned()) {
            return;
        }
        if self.config.nodes.iter().any(|node| node.name == name)
            && self.usable(name, &mut BTreeSet::new())
        {
            result.insert(name.to_owned());
        } else if let Some(group) = self.config.groups.iter().find(|group| group.name == name) {
            match &group.kind {
                GroupKind::Select { default, .. } => self.leaves(
                    self.groups
                        .get(name)
                        .and_then(|state| state.selected.as_deref())
                        .unwrap_or(default),
                    result,
                    seen,
                ),
                _ => {
                    for member in group.kind.members() {
                        self.leaves(member, result, seen);
                    }
                }
            }
        }
        seen.remove(name);
    }
    fn resolve_preview(
        &self,
        name: &str,
        client: Option<Ipv4Addr>,
        destination: Option<Ipv4Addr>,
        domain: Option<&str>,
        trace: &mut Vec<Value>,
        seen: &mut BTreeSet<String>,
    ) -> Preview {
        if !seen.insert(name.to_owned()) {
            return Preview::unavailable("group_cycle");
        }
        let result = if self.config.nodes.iter().any(|node| node.name == name) {
            if self.usable(name, &mut BTreeSet::new()) {
                Preview::determined(name)
            } else {
                Preview::unavailable("node_unavailable")
            }
        } else if let Some(group) = self.config.groups.iter().find(|group| group.name == name) {
            let available = group
                .kind
                .members()
                .iter()
                .filter(|member| self.usable(member, &mut BTreeSet::new()))
                .collect::<Vec<_>>();
            match &group.kind {
                GroupKind::Select { default, .. } => {
                    let member = self
                        .groups
                        .get(name)
                        .and_then(|state| state.selected.as_deref())
                        .unwrap_or(default);
                    trace.push(json!({"group":name,"type":"select","member":member}));
                    self.resolve_preview(member, client, destination, domain, trace, seen)
                }
                GroupKind::Fallback { .. } => {
                    if let Some(member) = available.first() {
                        trace.push(json!({"group":name,"type":"fallback","member":member}));
                        self.resolve_preview(member, client, destination, domain, trace, seen)
                    } else {
                        Preview::unavailable("no_available_members")
                    }
                }
                GroupKind::Auto { .. } => {
                    let selected = self
                        .groups
                        .get(name)
                        .and_then(|state| state.selected.as_ref())
                        .filter(|selected| available.contains(selected));
                    let member = selected.or_else(|| {
                        available
                            .iter()
                            .min_by_key(|member| self.member_latency(member))
                            .copied()
                    });
                    if let Some(member) = member {
                        trace.push(json!({"group":name,"type":"auto","member":member}));
                        self.resolve_preview(member, client, destination, domain, trace, seen)
                    } else {
                        Preview::unavailable("no_available_members")
                    }
                }
                GroupKind::Lb { strategy, .. } => {
                    trace.push(
                        json!({"group":name,"type":"lb","strategy":strategy_name(*strategy)}),
                    );
                    if available.is_empty() {
                        Preview::unavailable("no_available_members")
                    } else if *strategy == LbStrategy::RoundRobin
                        || client.is_none()
                        || (domain.is_none() && destination.is_none())
                    {
                        let mut candidates = BTreeSet::new();
                        self.leaves(name, &mut candidates, &mut BTreeSet::new());
                        Preview {
                            status: "indeterminate",
                            node: None,
                            candidates: candidates.into_iter().collect(),
                            missing: if *strategy == LbStrategy::ConsistentHashing {
                                let mut fields = vec![];
                                if client.is_none() {
                                    fields.push("client_ip");
                                }
                                if domain.is_none() && destination.is_none() {
                                    fields.push("ip");
                                }
                                fields
                            } else {
                                vec![]
                            },
                            reason: Some(if *strategy == LbStrategy::RoundRobin {
                                "round_robin_depends_on_future_sessions"
                            } else {
                                "missing_hash_inputs"
                            }),
                        }
                    } else {
                        let hash = crate::group::connection_hash(
                            client.expect("validated client"),
                            destination.unwrap_or(Ipv4Addr::UNSPECIFIED),
                            domain,
                        );
                        let ring = crate::group::make_ring(group.kind.members());
                        let start = ring.partition_point(|(token, _)| *token < hash) % ring.len();
                        let member = (0..ring.len())
                            .map(|offset| &ring[(start + offset) % ring.len()].1)
                            .find(|member| available.contains(member))
                            .expect("nonempty available ring");
                        self.resolve_preview(member, client, destination, domain, trace, seen)
                    }
                }
            }
        } else {
            Preview::unavailable("unknown_member")
        };
        seen.remove(name);
        result
    }
    fn member_latency(&self, member: &str) -> u64 {
        let mut leaves = BTreeSet::new();
        self.leaves(member, &mut leaves, &mut BTreeSet::new());
        leaves
            .iter()
            .filter_map(|node| {
                self.node_health
                    .get(node)
                    .and_then(|health| health.latency_ms)
            })
            .min()
            .unwrap_or(u64::MAX)
    }
}
struct Preview {
    status: &'static str,
    node: Option<String>,
    candidates: Vec<String>,
    missing: Vec<&'static str>,
    reason: Option<&'static str>,
}
impl Preview {
    fn determined(node: &str) -> Self {
        Self {
            status: "determined",
            node: Some(node.to_owned()),
            candidates: vec![node.to_owned()],
            missing: vec![],
            reason: None,
        }
    }
    fn unavailable(reason: &'static str) -> Self {
        Self {
            status: "unavailable",
            node: None,
            candidates: vec![],
            missing: vec![],
            reason: Some(reason),
        }
    }
}
