//! Durable select overrides and generation-aware health probes.

use super::*;

impl GatewayApi {
    pub(super) async fn select(&self, command: &Command) -> Result<Value> {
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
    pub(super) async fn healthcheck(&self, command: &Command) -> Result<Value> {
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
            current.groups.probe_targets(name)?
        } else {
            let name = command
                .path
                .strip_prefix("/nodes/")
                .and_then(|p| p.strip_suffix("/healthcheck"))
                .context("invalid health route")?;
            let (node, url) = current.groups.node_for_probe(name)?;
            vec![(crate::group::ResolvedTarget::Proxy(node), url)]
        };
        use crate::group::HealthProbe;
        let probe = SsHealthProbe::default();
        let mut results = Vec::new();
        for (target, url) in checks {
            let result = tokio::time::timeout(
                Duration::from_secs(10),
                probe.probe_target(target.clone(), &url),
            )
            .await
            .context("probe timeout")
            .and_then(|v| v);
            let _commit = self.commit_gate.lock().await;
            ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
            let latest = self.current();
            let applied = latest.generation == current.generation
                && latest
                    .groups
                    .target_for_probe(target.name())
                    .is_ok_and(|(latest, _)| latest.same_definition(&target));
            let value = json!({"node":target.node().map(|node| &node.name),"target":{"type":match &target {crate::group::ResolvedTarget::Direct=>"direct",crate::group::ResolvedTarget::Reject=>"reject",crate::group::ResolvedTarget::Proxy(_)=>"node"},"name":target.name()},"definition_id":crate::proxy::resolved_target_definition_id(&target),"up":result.is_ok(),
                "latency_ms":result.as_ref().ok().map(|d|d.as_millis() as u64),"applied":applied,"reason":if applied{Value::Null}else{json!("stale_generation")},
                "error":if result.is_err(){json!("probe failed")}else{Value::Null}});
            if applied {
                latest.groups.report_probe(target.name(), result);
            }
            results.push(value);
        }
        Ok(json!({"config_generation":current.generation,"checks":results}))
    }
}
