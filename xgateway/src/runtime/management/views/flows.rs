//! Proxy sessions and approximate kernel flow observations.

use super::*;

impl GatewayApi {
    pub(super) fn populate_flows(
        &self,
        endpoint: &str,
        query: &BTreeMap<String, String>,
        view: &mut ReadView,
        observations: &Observations,
    ) -> Result<()> {
        let flow_sample = &observations.flow_sample;
        let snapshot = &observations.snapshot;
        let history = &observations.history;
        if endpoint == "/flows" {
            let sample = flow_sample.as_ref().expect("requested FLOW sampling");
            let scan = self.selector.sessions.bounded_snapshot_filter(
            query.get("state").is_some_and(|state|state=="closed"),10_000,
            |session|crate::api::views::flow_matches(&json!({"kind":"proxy_session","protocol":session.protocol,
                "state":session.state,"client":{"ip":session.client.ip()},"destination":{"ip":session.destination.ip()},
                "node":session.node,"target":{"type":"group","name":session.group},"config_generation":session.attribution.config_generation}),query,snapshot.generation));
            if !scan.complete
                && query
                    .get("kind")
                    .is_none_or(|kind| kind != "flow_observation")
                && query.get("state").is_none_or(|state| state != "observed")
            {
                view.scan_limits.insert(
                    "/flows".into(),
                    scan.truncated_reason.unwrap_or("source_incomplete").into(),
                );
            }
            let registered = self.selector.sessions.registered_cookies();
            let cache_cookies = sample
                .items
                .iter()
                .map(|(_, flow)| flow.cookie)
                .collect::<BTreeSet<_>>();
            for session in scan.items.into_iter().filter(|_| {
                query
                    .get("kind")
                    .is_none_or(|kind| kind != "flow_observation")
                    && query.get("state").is_none_or(|state| state != "observed")
            }) {
                let generation = session.attribution.config_generation;
                let index = session.attribution.rule_index;
                let cache_present = session
                    .flow_cookie
                    .map(|cookie| cache_cookies.contains(&cookie));
                let cache_present = if cache_present == Some(false) && !sample.complete {
                    None
                } else {
                    cache_present
                };
                view.flows.push(json!({"id":session.id,"kind":"proxy_session","protocol":session.protocol,
                "client":endpoint_json(session.client),"destination":endpoint_json(session.destination),"state":session.state,
                "created_at":millis_time(session.created_at_ms),"last_activity_at":millis_time(session.last_activity_at_ms),
                "config_generation":generation,"rule":index.map(|index|json!({"index":index,"text":session.attribution.rule_text})),
                "target":{"type":"group","name":session.group},"node":session.node,"node_definition_id":session.attribution.node_definition_id,
                "domain":session.attribution.domain,"domain_source":session.attribution.domain_source,
                "attribution":if generation.is_some()&&index.is_some(){"known"}else{"unattributed"},
                "payload_from_client_total":session.payload_from_client_total.to_string(),"payload_to_client_total":session.payload_to_client_total.to_string(),
                "stale_generation":generation.map(|generation|generation!=snapshot.generation),"flow_cache_present":cache_present,
                "can_terminate":session.can_terminate,"termination_unavailable_reason":session.termination_unavailable_reason}));
            }
            if query.get("kind").is_none_or(|kind| kind != "proxy_session")
                && query.get("state").is_none_or(|state| state == "observed")
            {
                let mono = monotonic_ns()?;
                let wall = chrono::Utc::now().timestamp_millis();
                for (key, flow) in &sample.items {
                    if registered.contains(&flow.cookie) {
                        continue;
                    }
                    if view.flows.len() >= 10_000 {
                        view.scan_limits.insert("/flows".into(), "row_limit".into());
                        break;
                    }
                    if !crate::api::views::flow_matches(
                        &json!({"kind":"flow_observation","protocol":if key.proto==6{"tcp"}else{"udp"},"state":"observed",
                    "client":{"ip":Ipv4Addr::from(key.saddr.to_ne_bytes())},"destination":{"ip":Ipv4Addr::from(key.daddr.to_ne_bytes())},
                    "node":Value::Null,"target":target_at(flow.target,flow.generation,history),"config_generation":if flow.generation==0{None}else{Some(flow.generation)}}),
                        query,
                        snapshot.generation,
                    ) {
                        continue;
                    }
                    let rule = rule_json(flow.generation, flow.rule_id, history);
                    let timeout = if flow.closing() {
                        xgateway_common::FIN_TIMEOUT_NS
                    } else if key.proto == 6 {
                        nanos(snapshot.config.flow.tcp_idle)
                    } else {
                        nanos(snapshot.config.flow.udp_idle)
                    };
                    let expiry = flow.timestamp().saturating_add(timeout);
                    view.flows.push(json!({"id":format!("obs_{}_{}",view.meta.instance_id,flow.cookie),"kind":"flow_observation",
                    "protocol":if key.proto==6{"tcp"}else{"udp"},"client":{"ip":Ipv4Addr::from(key.saddr.to_ne_bytes()),"port":key.sport},
                    "destination":{"ip":Ipv4Addr::from(key.daddr.to_ne_bytes()),"port":key.dport},"state":"observed",
                    "config_generation":if flow.generation==0{None}else{Some(flow.generation)},"rule":rule,
                    "target":target_at(flow.target,flow.generation,history),"node":Value::Null,"domain":Value::Null,
                    "attribution":if flow.generation==0||rule.is_null(){"unattributed"}else{"known"},"can_terminate":false,
                    "stale_generation":if flow.generation==0{None}else{Some(flow.generation!=snapshot.generation)},"flow_cache_present":true,
                    "first_observed_at":Value::Null,"last_observed_at":view.meta.observed_at,"cache_expires_at":boot_time_to_utc(expiry,mono,wall),
                    "last_activity_at":boot_time_to_utc(flow.timestamp(),mono,wall),"unknown_fields":{"first_observed_at":"FLOW stores last activity only"}}));
                }
            }
            if !sample.complete && query.get("kind").is_none_or(|kind| kind != "proxy_session") {
                view.scan_limits
                    .entry("/flows".into())
                    .or_insert_with(|| "scan_limit".into());
            }
        }
        Ok(())
    }
}
