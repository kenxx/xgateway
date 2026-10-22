//! Bounded host reconciliation with durable intents.

use super::*;

impl GatewayApi {
    pub(super) async fn reconcile(&self, command: &Command) -> Result<Value> {
        let expected = body_u32(&command.body, "expected_generation")?;
        ensure!(expected == self.current().generation, "generation_conflict");
        self.validate_host_interface_instances()?;
        let host = self
            .host
            .lock()
            .map_err(|_| anyhow!("host lock poisoned"))?
            .clone();
        let dry = command.body["dry_run"]
            .as_bool()
            .context("dry_run required")?;
        let mut plan = host.plan(expected, dry).await;
        let metadata = self
            .bpf
            .lock()
            .map_err(|_| anyhow!("BPF lock poisoned"))?
            .host_metadata()
            .ok();
        for lan in &self.current().config.lans {
            let attachment = metadata.as_ref().and_then(|metadata| {
                metadata
                    .interfaces
                    .iter()
                    .find(|item| item.interface == lan.interface)
                    .map(|item| {
                        (
                            item.classifier_attached && item.traffic_egress_attached,
                            item.protection_attached,
                        )
                    })
            });
            include_attachment_plan(&mut plan, &lan.interface, attachment);
        }
        if dry {
            return Ok(serde_json::to_value(plan)?);
        }
        let _resource = self.resource_gate.lock().await;
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        ensure!(expected == self.current().generation, "generation_conflict");
        self.validate_host_interface_instances()?;
        if plan.in_sync.is_none() {
            return Err(
                ApiError::new("dependency_unavailable", "host inspection incomplete", 503).into(),
            );
        }
        let intent = self
            .control
            .prepare_intent(self.new_intent(
                command,
                "host",
                "host",
                "host.reconciled",
                json!({"generation":expected}),
                Value::Null,
                json!({"planned":plan.planned}),
                Some("host.reconciled"),
                false,
            ))
            .await?;
        for action in &plan.planned {
            if self.validate_host_interface_instances().is_err() {
                plan.failed
                    .push(json!({"action":action,"error":"restart_required"}));
                break;
            }
            if self.stopping.load(Ordering::Acquire) || expected != self.current().generation {
                plan.failed
                    .push(json!({"action":action,"error":"host repair interrupted"}));
                break;
            }
            let result = if let HostAction::TcAttach { interface } = action {
                let mut maps = self.bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
                maps.reconcile_attachment(interface).and_then(|()| {
                    let metadata = maps.host_metadata()?;
                    ensure!(
                        metadata
                            .interfaces
                            .iter()
                            .any(|item| item.interface == *interface
                                && item.classifier_attached
                                && item.protection_attached),
                        "tc attachment verification failed"
                    );
                    Ok(json!({"kind":"tc_attach","interface":interface,"verified":true}))
                })
            } else {
                host.apply_action(action).await
            };
            match result {
                Ok(value) => plan.applied.push(value),
                Err(_) => plan
                    .failed
                    .push(json!({"action":action,"error":"host repair failed"})),
            }
        }
        let host_sync = if self.stopping.load(Ordering::Acquire) {
            None
        } else {
            host.snapshot(expected).await.in_sync
        };
        let attachment_sync = self
            .bpf
            .lock()
            .map_err(|_| anyhow!("BPF lock poisoned"))?
            .host_metadata()
            .ok()
            .map(|metadata| metadata.classifier_attached && metadata.protection_attached);
        plan.in_sync = combine_host_sync(host_sync, attachment_sync);
        plan.change_ids.push(intent.change_id.to_string());
        let result = serde_json::to_value(&plan)?;
        if plan.failed.is_empty() && plan.in_sync == Some(true) {
            self.control
                .publish_intent(&intent.id, result.clone(), api::now())
                .await?;
            Ok(result)
        } else {
            self.control
                .fail_intent(
                    &intent.id,
                    ApiError::new("dependency_unavailable", "host repair incomplete", 503)
                        .with_details(json!({"partial_result":result})),
                    api::now(),
                )
                .await?;
            Err(ApiError::new("dependency_unavailable", "host repair incomplete", 503).into())
        }
    }

    fn validate_host_interface_instances(&self) -> Result<()> {
        self.bpf
            .lock()
            .map_err(|_| anyhow!("BPF lock poisoned"))?
            .validate_interface_instances()
            .map_err(|_| {
                ApiError::new(
                    "restart_required",
                    "LAN interface instance changed; restart to recreate all LAN resources",
                    422,
                )
                .into()
            })
    }
}
pub(super) fn combine_host_sync(host: Option<bool>, attachment: Option<bool>) -> Option<bool> {
    match (host, attachment) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}
pub(super) fn include_attachment_plan(
    plan: &mut crate::api::host::HostPlan,
    interface: &str,
    attachment: Option<(bool, bool)>,
) {
    let in_sync = attachment.map(|(classifier, protection)| classifier && protection);
    plan.in_sync = combine_host_sync(plan.in_sync, in_sync);
    if in_sync == Some(false) {
        plan.planned.push(HostAction::TcAttach {
            interface: interface.to_owned(),
        });
    }
}
