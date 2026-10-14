//! Session termination admission and fixed filter matching.

use super::*;

impl GatewayApi {
    pub(super) async fn terminate(&self, command: &Command, single: Option<&str>) -> Result<Value> {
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
}

pub(super) fn session_matches(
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
