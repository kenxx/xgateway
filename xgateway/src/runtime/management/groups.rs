//! Durable select overrides and generation-aware health probes.

use super::*;

impl GatewayApi {
    pub(super) async fn select(&self, command: &Command, name: &str) -> Result<Value> {
        let _commit = self.commit_gate.lock().await;
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        let current = self.current();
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
    pub(super) async fn healthcheck(
        &self,
        command: &Command,
        name: &str,
        group: bool,
    ) -> Result<Value> {
        let current = self.current();
        ensure!(
            body_u32(&command.body, "expected_generation")? == current.generation,
            "generation_conflict"
        );
        let checks = if group {
            current.groups.probe_targets(name)?
        } else {
            let (node, url) = current.groups.node_for_probe(name)?;
            vec![(crate::group::ResolvedTarget::Proxy(node), url)]
        };
        use crate::group::HealthProbe;
        let probe = SsHealthProbe::default();
        let mut results = Vec::new();
        for (target, url) in checks {
            let result = probe
                .probe_target_with_timeout(target.clone(), &url, Duration::from_secs(10))
                .await;
            let _commit = self.commit_gate.lock().await;
            ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
            let latest = self.current();
            let matching_definition = latest.generation == current.generation
                && latest
                    .groups
                    .target_for_probe(target.name())
                    .is_ok_and(|(latest, _)| latest.same_definition(&target));
            let health = if matching_definition {
                latest.groups.health(target.name())
            } else {
                current.groups.health(target.name())
            };
            let value = healthcheck_value(&target, &result, matching_definition, health.as_ref());
            if matching_definition {
                // Resource exhaustion advances the probe schedule but leaves
                // health unchanged; `applied` describes a health observation.
                latest.groups.report_probe(target.name(), result);
            }
            results.push(value);
        }
        Ok(json!({"config_generation":current.generation,"checks":results}))
    }
}

fn healthcheck_value(
    target: &crate::group::ResolvedTarget,
    result: &Result<Duration>,
    matching_definition: bool,
    previous: Option<&crate::group::NodeHealth>,
) -> Value {
    let local_resource = result
        .as_ref()
        .is_err_and(crate::resources::is_local_resource_error);
    let up = if local_resource {
        previous.and_then(|health| health.last_checked_at.map(|_| health.available))
    } else {
        Some(result.is_ok())
    };
    let reason = if !matching_definition {
        Some("stale_generation")
    } else if local_resource {
        Some("local_resource_exhausted")
    } else {
        None
    };
    let error = result
        .as_ref()
        .err()
        .map(crate::proxy::health_error_message);
    json!({
        "node": target.node().map(|node| &node.name),
        "target": {
            "type": match target {
                crate::group::ResolvedTarget::Direct => "direct",
                crate::group::ResolvedTarget::Reject => "reject",
                crate::group::ResolvedTarget::Proxy(_) => "node",
            },
            "name": target.name(),
        },
        "definition_id": crate::proxy::resolved_target_definition_id(target),
        "up": up,
        "latency_ms": result.as_ref().ok().map(|d| d.as_millis().min(u64::MAX as u128) as u64),
        "applied": matching_definition && !local_resource,
        "reason": reason,
        "error": error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::{NodeHealth, ResolvedTarget};

    fn observed(available: bool) -> NodeHealth {
        NodeHealth {
            available,
            latency: Some(Duration::from_millis(7)),
            consecutive_failures: if available { 0 } else { 3 },
            last_checked_at: Some(SystemTime::now()),
            last_error: None,
        }
    }

    #[test]
    fn manual_probe_local_resources_preserve_known_health_and_unknown() {
        for code in [libc::EMFILE, libc::ENFILE] {
            let result = Err(std::io::Error::from_raw_os_error(code).into());
            for up in [true, false] {
                let value =
                    healthcheck_value(&ResolvedTarget::Direct, &result, true, Some(&observed(up)));
                assert_eq!(value["up"], up);
                assert_eq!(value["applied"], false);
                assert_eq!(value["reason"], "local_resource_exhausted");
                assert!(value["latency_ms"].is_null());
            }
        }
        let budget = crate::resources::FdBudget::with_capacity(0, 0, 0);
        let result = Err(budget
            .try_acquire(crate::resources::FdClass::Proxy, 1)
            .unwrap_err()
            .into());
        let mut unknown = observed(true);
        unknown.last_checked_at = None;
        for previous in [None, Some(&unknown)] {
            let value = healthcheck_value(&ResolvedTarget::Direct, &result, true, previous);
            assert!(value["up"].is_null());
            assert_eq!(value["reason"], "local_resource_exhausted");
            assert_eq!(value["applied"], false);
        }
        let stale = healthcheck_value(
            &ResolvedTarget::Direct,
            &result,
            false,
            Some(&observed(true)),
        );
        assert_eq!(stale["reason"], "stale_generation");
        assert_eq!(stale["up"], true);
        assert_eq!(stale["applied"], false);
    }

    #[test]
    fn manual_probe_real_results_keep_success_failure_and_stale_semantics() {
        let result = Err(anyhow!("remote connection refused"));
        let failure = healthcheck_value(
            &ResolvedTarget::Direct,
            &result,
            true,
            Some(&observed(true)),
        );
        assert_eq!(failure["up"], false);
        assert_eq!(failure["applied"], true);
        assert!(failure["reason"].is_null());
        let result = Ok(Duration::from_millis(23));
        let success = healthcheck_value(&ResolvedTarget::Direct, &result, true, None);
        assert_eq!(success["up"], true);
        assert_eq!(success["applied"], true);
        assert_eq!(success["latency_ms"], 23);
        let stale = healthcheck_value(&ResolvedTarget::Direct, &result, false, None);
        assert_eq!(stale["up"], true);
        assert_eq!(stale["applied"], false);
        assert_eq!(stale["reason"], "stale_generation");
    }

    #[test]
    fn manual_probe_returns_safe_specific_error() {
        let result = Err(
            anyhow::Error::new(std::io::Error::from_raw_os_error(libc::ECONNREFUSED))
                .context("ss://secret@host/"),
        );
        let value = healthcheck_value(&ResolvedTarget::Direct, &result, true, None);
        assert_eq!(value["error"], "node transport: connection refused");
    }
}
