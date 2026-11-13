//! Pure group resolution and load-balancing previews over captured health.
use super::{ReadView, rendering::strategy_name};
use crate::{
    config::{GroupKind, LbStrategy},
    group::{AutoCandidate, AutoChoiceError, auto_choice},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    time::Duration,
};

type PreviewInputs<'a> = (Option<Ipv4Addr>, Option<Ipv4Addr>, Option<&'a str>);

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
            (client, destination, domain),
            &mut trace,
            &mut BTreeSet::new(),
            &mut BTreeMap::new(),
        );
        json!({"status":result.status,"node":result.node,"target":result.target,"candidates":result.candidates,
            "missing_inputs":result.missing,"reason":result.reason,"trace":trace})
    }
    pub(super) fn usable(&self, name: &str, seen: &mut BTreeSet<String>) -> bool {
        self.usable_cached(name, seen, &mut BTreeMap::new())
    }
    fn usable_cached(
        &self,
        name: &str,
        seen: &mut BTreeSet<String>,
        cache: &mut BTreeMap<String, bool>,
    ) -> bool {
        if let Some(result) = cache.get(name) {
            return *result;
        }
        if !seen.insert(name.to_owned()) {
            return false;
        }
        let result = if name == "REJECT" {
            true
        } else if name == "DIRECT" || self.config.nodes.iter().any(|node| node.name == name) {
            self.node_health.get(name).and_then(|health| health.up) != Some(false)
        } else if let Some(group) = self.config.groups.iter().find(|group| group.name == name) {
            match &group.kind {
                GroupKind::Select { default, .. } => self.usable_cached(
                    self.groups
                        .get(name)
                        .and_then(|state| state.selected.as_deref())
                        .unwrap_or(default),
                    seen,
                    cache,
                ),
                _ => group
                    .kind
                    .members()
                    .iter()
                    .any(|member| self.usable_cached(member, seen, cache)),
            }
        } else {
            false
        };
        seen.remove(name);
        cache.insert(name.to_owned(), result);
        result
    }
    fn resolve_preview(
        &self,
        name: &str,
        input: PreviewInputs<'_>,
        trace: &mut Vec<Value>,
        seen: &mut BTreeSet<String>,
        cache: &mut BTreeMap<String, (Preview, Vec<Value>)>,
    ) -> Preview {
        if let Some((preview, captured_trace)) = cache.get(name) {
            trace.extend(captured_trace.iter().cloned());
            return preview.clone();
        }
        if !seen.insert(name.to_owned()) {
            return Preview::unavailable("group_cycle");
        }
        let (client, destination, domain) = input;
        let trace_start = trace.len();
        let result = if matches!(name, "DIRECT" | "REJECT") {
            if self.usable(name, &mut BTreeSet::new()) {
                Preview::builtin(name)
            } else {
                Preview::unavailable("direct_unavailable")
            }
        } else if self.config.nodes.iter().any(|node| node.name == name) {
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
                    self.resolve_preview(member, input, trace, seen, cache)
                }
                GroupKind::Fallback { .. } => {
                    if let Some(member) = available.first() {
                        trace.push(json!({"group":name,"type":"fallback","member":member}));
                        self.resolve_preview(member, input, trace, seen, cache)
                    } else {
                        Preview::unavailable("no_available_members")
                    }
                }
                GroupKind::Auto { tolerance, .. } => {
                    let candidates = available
                        .iter()
                        .filter_map(|member| {
                            let mut member_trace = Vec::new();
                            let preview =
                                self.resolve_preview(member, input, &mut member_trace, seen, cache);
                            (preview.status != "unavailable").then_some((
                                *member,
                                preview,
                                member_trace,
                            ))
                        })
                        .collect::<Vec<_>>();
                    // A nested round-robin choice can alter both the rejection
                    // rank and latency. Do not pick a fictitious terminal target
                    // without consuming the live selector's cursor.
                    if candidates
                        .iter()
                        .any(|(_, preview, _)| preview.status == "indeterminate")
                    {
                        trace.push(json!({"group":name,"type":"auto"}));
                        let missing = candidates
                            .iter()
                            .flat_map(|(_, preview, _)| preview.missing.iter().copied())
                            .collect::<BTreeSet<_>>();
                        let leaves = candidates
                            .iter()
                            .flat_map(|(_, preview, _)| preview.candidates.iter().cloned())
                            .collect::<BTreeSet<_>>();
                        Preview {
                            status: "indeterminate",
                            node: None,
                            target: None,
                            candidates: leaves.into_iter().collect(),
                            missing: missing.into_iter().collect(),
                            reason: Some("nested_group_depends_on_future_sessions"),
                        }
                    } else {
                        let ranks = candidates
                            .iter()
                            .map(|(member, preview, _)| {
                                let (rejected, latency) = self.preview_rank(preview);
                                AutoCandidate {
                                    member,
                                    rejected,
                                    latency,
                                }
                            })
                            .collect::<Vec<_>>();
                        let state = self.groups.get(name);
                        match auto_choice(
                            &ranks,
                            state.and_then(|state| state.selected.as_deref()),
                            state.and_then(|state| state.auto_timing),
                            *tolerance,
                        ) {
                            Ok(index) => {
                                let (member, preview, member_trace) = &candidates[index];
                                trace.push(json!({"group":name,"type":"auto","member":member}));
                                trace.extend(member_trace.iter().cloned());
                                preview.clone()
                            }
                            Err(AutoChoiceError::Unavailable) => {
                                Preview::unavailable("no_available_members")
                            }
                            Err(AutoChoiceError::MissingTiming) => {
                                trace.push(json!({"group":name,"type":"auto"}));
                                Preview {
                                    status: "indeterminate",
                                    node: None,
                                    target: None,
                                    candidates: candidates
                                        .iter()
                                        .flat_map(|(_, preview, _)| {
                                            preview.candidates.iter().cloned()
                                        })
                                        .collect::<BTreeSet<_>>()
                                        .into_iter()
                                        .collect(),
                                    missing: vec![],
                                    reason: Some("missing_auto_timing"),
                                }
                            }
                        }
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
                        for member in &available {
                            let preview =
                                self.resolve_preview(member, input, &mut Vec::new(), seen, cache);
                            candidates.extend(preview.candidates);
                        }
                        Preview {
                            status: "indeterminate",
                            node: None,
                            target: None,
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
                            .map(|offset| {
                                &group.kind.members()[ring[(start + offset) % ring.len()].1]
                            })
                            .find(|member| available.contains(member))
                            .expect("nonempty available ring");
                        self.resolve_preview(member, input, trace, seen, cache)
                    }
                }
            }
        } else {
            Preview::unavailable("unknown_member")
        };
        seen.remove(name);
        cache.insert(
            name.to_owned(),
            (result.clone(), trace[trace_start..].to_vec()),
        );
        result
    }
    fn preview_rank(&self, preview: &Preview) -> (bool, Duration) {
        let target = preview.target.as_ref();
        let rejected = target.is_some_and(|target| target["type"] == "reject");
        let latency = target
            .and_then(|target| target["name"].as_str())
            .and_then(|name| self.node_health.get(name))
            .and_then(|health| {
                health
                    .latency
                    .or_else(|| health.latency_ms.map(Duration::from_millis))
            })
            .unwrap_or(Duration::MAX);
        (rejected, latency)
    }
}
#[derive(Clone)]
struct Preview {
    status: &'static str,
    node: Option<String>,
    target: Option<Value>,
    candidates: Vec<String>,
    missing: Vec<&'static str>,
    reason: Option<&'static str>,
}
impl Preview {
    fn determined(node: &str) -> Self {
        Self {
            status: "determined",
            node: Some(node.to_owned()),
            target: Some(json!({"type":"node","name":node})),
            candidates: vec![node.to_owned()],
            missing: vec![],
            reason: None,
        }
    }
    fn builtin(name: &str) -> Self {
        Self {
            status: "not_applicable",
            node: None,
            target: Some(
                json!({"type":if name == "DIRECT" {"direct"} else {"reject"},"name":name}),
            ),
            candidates: vec![name.to_owned()],
            missing: vec![],
            reason: None,
        }
    }
    fn unavailable(reason: &'static str) -> Self {
        Self {
            status: "unavailable",
            node: None,
            target: None,
            candidates: vec![],
            missing: vec![],
            reason: Some(reason),
        }
    }
}
