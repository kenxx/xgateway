//! Configuration source inspection and bounded host/system health.

use super::*;

impl GatewayApi {
    pub(super) async fn populate_config(
        &self,
        endpoint: &str,
        view: &mut ReadView,
        observations: &Observations,
    ) -> Result<()> {
        let selections = &observations.selections;
        let snapshot = &observations.snapshot;
        let metadata = &observations.metadata;
        if matches!(endpoint, "/system" | "/config") {
            let effective = self
                .effective
                .lock()
                .map_err(|_| anyhow!("input lock poisoned"))?
                .clone();
            let inspection = effective.clone();
            let (source_changed, dependency_changed, source_error) =
                tokio::task::spawn_blocking(move || inspect_inputs(&inspection)).await?;
            let loaded = self
                .loaded_at
                .lock()
                .map_err(|_| anyhow!("loaded timestamp lock poisoned"))?
                .clone();
            view.config_summary = json!({"path":self.config_path,"source_sha256":effective.root.sha256,"candidate_digest":effective.digest,
            "source_changed":source_changed,"dependency_changed":dependency_changed,"source_error":source_error,"loaded_at":loaded});
            view.persistent_overrides = json!(
                selections
                    .iter()
                    .filter_map(
                        |(group, selection)| selection.member.as_ref().map(|member| (
                            group.clone(),
                            json!({"member":member,"revision":selection.revision.to_string()})
                        ))
                    )
                    .collect::<BTreeMap<_, _>>()
            );
            if endpoint == "/system" {
                let (tcp, udp, guards) = self.guard_summary()?;
                let lans = snapshot.config.lans.iter().map(|lan| json!({"lan_id":lan.name,"name":lan.name,"interface":lan.interface,"address":lan.address.to_string()})).collect::<Vec<_>>();
                let legacy_lan = (snapshot.config.lans.len() == 1).then(|| json!({"name":snapshot.config.lans[0].interface,"address":snapshot.config.lans[0].address.to_string()}));
                view.system = json!({"version":env!("CARGO_PKG_VERSION"),"git_commit":option_env!("XGATEWAY_GIT_COMMIT").unwrap_or("unknown"),
                "api_version":"v1","started_at":self.started_at,"uptime_ms":self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                "kernel":std::fs::read_to_string("/proc/sys/kernel/osrelease").ok().map(|value|value.trim().to_owned()),
                "config":view.config_summary,"interfaces":{"lans":lans,"lan":legacy_lan,"wan":{"name":snapshot.config.wan.interface}},
                "capabilities":{"terminate_tcp":tcp,"terminate_udp":udp,"generation_scoped_stats":true,"candidate_commit":true,"sse_replay":true},
                "termination_guards":guards,"events":{"epoch":metadata.event_epoch,"published_frontier":metadata.published_frontier.to_string(),"pruned_through":metadata.pruned_through.to_string()}});
                view.system["config"]["generation"] = json!(snapshot.generation);
            }
        }
        Ok(())
    }

    pub(super) async fn populate_health(
        &self,
        endpoint: &str,
        view: &mut ReadView,
        observations: &Observations,
    ) -> Result<()> {
        let snapshot = &observations.snapshot;
        let health = &observations.health;
        let dns_business = &observations.dns_business;
        if endpoint == "/system/health" {
            let actual = self
                .bpf
                .lock()
                .map_err(|_| anyhow!("BPF lock poisoned"))?
                .host_metadata();
            let attached = actual
                .as_ref()
                .ok()
                .map(|metadata| metadata.classifier_attached);
            let ebpf_status = attachment_health_status(attached);
            let protection_attached = actual
                .as_ref()
                .ok()
                .map(|metadata| metadata.protection_attached);
            let nodes_down = health
                .values()
                .filter(|(state, _)| !state.available)
                .count();
            let pending = self.control.pending_intents().await?;
            // A live host observation is bounded; failed commands remain unknown.
            let host = self
                .host
                .lock()
                .map_err(|_| anyhow!("host lock poisoned"))?
                .clone();
            let host_state = host
                .snapshot_with_budget(snapshot.generation, Duration::from_secs(2))
                .await;
            let host_bad = host_state.in_sync != Some(true);
            let overdue=snapshot.registry.all_entries().iter().any(|entry|matches!(entry.status,crate::lifecycle::GroupStatus::Draining{since} if since.elapsed()>=snapshot.config.flow.group_drain_max));
            let orphaned = self.selector.sessions.orphaned_reservations();
            let stats_loss = self
                .bpf
                .lock()
                .map_err(|_| anyhow!("BPF lock poisoned"))?
                .stats_lost();
            let lost_packets = stats_loss
                .as_ref()
                .ok()
                .map(|stats| stats.packets.to_string());
            let dns_overflow = dns_business
                .as_ref()
                .map_or(0, |counts| counts.decision_overflow_total);
            let statistics_degraded =
                !stats_loss.as_ref().is_ok_and(|stats| stats.packets == 0) || dns_overflow > 0;

            view.health = json!({"status":if attached==Some(false) {"failed"}else if attached.is_none()||protection_attached!=Some(true)||nodes_down>0||host_bad||!pending.is_empty()||overdue||orphaned>0||statistics_degraded{"degraded"}else{"ok"},
            "components":{"ebpf":{"status":ebpf_status,"attached":attached,"checked_at":view.meta.observed_at,
                "message":if actual.is_err(){json!("kernel attachment inspection failed")}else{Value::Null}},
                "termination_enforcement":{"status":if protection_attached==Some(true){"ok"}else{"degraded"},"attached":protection_attached},"dns":{"status":"ok"},"dhcp":{"status":"ok"},"proxy":{"status":"ok"},"storage":{"status":"ok"},
                "host_state":{"status":if host_bad{"degraded"}else{"ok"},"checked_at":host_state.checked_at},
                "control":{"status":if pending.is_empty()&&!overdue&&orphaned==0{"ok"}else{"degraded"},"orphaned_reservations":orphaned,"safe_close_delayed":overdue},"statistics":{"status":if statistics_degraded{"degraded"}else{"ok"},"lost_packets_total":lost_packets,"dns_decision_overflow_total":dns_overflow.to_string()},"nodes":{"status":if nodes_down==0{"ok"}else{"degraded"}}}});
        }
        if endpoint == "/system/host" {
            view.host = self.host_view(snapshot).await?;
        }
        Ok(())
    }

    pub(in crate::runtime::management::views) fn guard_summary(
        &self,
    ) -> Result<(bool, bool, Value)> {
        let bpf = self.bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
        let sample = bpf.bounded_tcp_guards(10_000)?;
        Ok((
            bpf.tcp_termination_supported(),
            bpf.udp_termination_supported(),
            json!({"used":if sample.complete{Some(sample.items.len())}else{None},
            "captured":sample.items.len(),"count_complete":sample.complete,"capacity":xgateway_common::GUARD_CAPACITY}),
        ))
    }
    async fn host_view(&self, snapshot: &Snapshot) -> Result<Value> {
        let started = Instant::now();
        let (metadata, flows, dns, stats, guards) = {
            let bpf = self.bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
            (
                bpf.host_metadata(),
                bpf.bounded_flows(10_000).ok(),
                bpf.bounded_dns(10_000).ok(),
                bpf.bounded_stats(10_000).ok(),
                bpf.bounded_tcp_guards(10_000).ok(),
            )
        };
        let host = self
            .host
            .lock()
            .map_err(|_| anyhow!("host lock poisoned"))?
            .clone();
        let mut observation = host
            .snapshot_with_budget(
                snapshot.generation,
                Duration::from_secs(5).saturating_sub(started.elapsed()),
            )
            .await;
        let observed = chrono::Utc::now().to_rfc3339();
        let metadata = match metadata {
            Ok(metadata) => metadata,
            Err(_) => {
                observation.tc = snapshot.config.lans.iter().map(|lan|
                    json!({"lan_id":lan.name,"interface":lan.interface,"direction":"ingress","attach_type":"tcx","program":"xgateway_ingress","prog_id":null,"link_id":null,"attached":null,"error":"kernel attachment inspection failed"})
                ).collect();
                observation.termination_enforcement = json!({"attached":null,"link_id":null,"pin":null,"guards":null,"guard_count_complete":false,"persistent":null,"error":"kernel attachment inspection failed"});
                if observation.in_sync != Some(false) {
                    observation.in_sync = None;
                }
                let mut result = serde_json::to_value(observation)?;
                result["bpf_observation_error"] = json!("kernel attachment inspection failed");
                return Ok(result);
            }
        };
        observation.tc = snapshot.config.lans.iter().map(|lan| {
            let attachment = metadata.interfaces.iter().find(|item| item.interface == lan.interface);
            json!({"lan_id":lan.name,"interface":lan.interface,"direction":"ingress","attach_type":"tcx",
                "program":"xgateway_ingress","prog_id":metadata.programs.iter().find(|program|program.name=="xgateway_ingress").map(|program|program.id),
                "link_id":attachment.and_then(|item| item.classifier_link_id),"attached":attachment.map(|item| item.classifier_attached),
                "traffic_egress":{"attached":attachment.map(|item|item.traffic_egress_attached),"link_id":attachment.and_then(|item|item.traffic_egress_link_id)}})
        }).collect();
        observation.termination_enforcement = json!({"attached":metadata.protection_attached,"link_id":metadata.protection_link_id,"pin":metadata.protection_pin,
            "interfaces":metadata.interfaces.iter().map(|item| json!({"interface":item.interface,"attached":item.protection_attached,"link_id":item.protection_link_id,"pin":item.protection_pin,"persistent":item.protection_pin.is_some()})).collect::<Vec<_>>(),
            "guards":guards.as_ref().filter(|sample|sample.complete).map(|sample|sample.items.len()),"guard_count_complete":guards.as_ref().is_some_and(|sample|sample.complete),"persistent":metadata.interfaces.iter().all(|item| item.protection_pin.is_some())});
        observation.bpf_maps=metadata.maps.iter().map(|map|{
            let sampled = match map.name.as_str(){"FLOW"=>flows.as_ref().map(|sample|(sample.items.len(),sample.complete)),"DNS_IP"=>dns.as_ref().map(|sample|(sample.items.len(),sample.complete)),
                "STATS"=>stats.as_ref().map(|sample|(sample.items.len(),sample.complete)),"TCP_GUARD"=>guards.as_ref().map(|sample|(sample.items.len(),sample.complete)),_=>map.logical_entries.map(|entries|(entries,true))};
            let (entries,complete)=sampled.map_or((None,false),|(entries,complete)|(Some(entries),complete));
            json!({"name":map.name,"id":map.id,"type":map.map_type,"key_size":map.key_size,"value_size":map.value_size,"max_entries":map.max_entries,
                "pinned":map.pinned,"entries":if complete{entries}else{None},"captured_entries":entries,"counted_at":observed,"count_complete":complete,"count_source":if map.logical_entries.is_some(){"write_manifest"}else{"bounded_scan"}})
        }).collect();
        if !metadata.classifier_attached
            || !metadata.protection_attached
            || metadata
                .interfaces
                .iter()
                .any(|item| !item.traffic_egress_attached)
        {
            observation.in_sync = Some(false);
        }
        Ok(serde_json::to_value(observation)?)
    }
}

pub(super) fn attachment_health_status(attached: Option<bool>) -> &'static str {
    match attached {
        Some(true) => "ok",
        Some(false) => "failed",
        None => "degraded",
    }
}

pub(super) fn inspect_inputs(inputs: &Inputs) -> (Option<bool>, Option<bool>, Option<String>) {
    let classify = |input: &candidates::FileInput| match candidates::FileInput::read(&input.path) {
        Ok(current) => (Some(current.sha256 != input.sha256), None),
        Err(error) if error.to_string() == "source_changed" => (Some(true), None),
        Err(_) => (
            None,
            Some("configured local input could not be inspected".to_owned()),
        ),
    };
    let (source, error) = classify(&inputs.root);
    let mut dependency = Some(false);
    let mut errors = error;
    for input in &inputs.local {
        let (changed, error) = classify(input);
        if changed == Some(true) {
            dependency = Some(true);
        } else if changed.is_none() && dependency != Some(true) {
            dependency = None;
        }
        if error.is_some() {
            errors = error;
        }
    }
    (source, dependency, errors)
}
