//! Command dispatch and DNS/DHCP mutations.

use super::*;

impl GatewayApi {
    pub(super) async fn execute_inner(&self, command: Command) -> Result<Value> {
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        match command.path.as_str() {
            "/config/validate" => self.validate(&command).await,
            "/config/reload" => {
                let expected = body_u32(&command.body, "expected_generation")?;
                ensure!(self.current().generation == expected, "generation_conflict");
                let candidate = self.candidates.take(
                    body_string(&command.body, "candidate_id")?,
                    &command.identity.actor,
                    expected,
                )?;
                self.submit(candidate, command).await
            }
            "/rule-providers/update" => self.update_providers(command, None).await,
            "/system/host/reconcile" => self.reconcile(&command).await,
            "/dns/cache" => self.clear_dns(&command).await,
            "/flows/terminate" => self.terminate(&command, None).await,
            path if path.starts_with("/groups/") && path.ends_with("/selection") => {
                self.select(&command).await
            }
            path if path.ends_with("/healthcheck") => self.healthcheck(&command).await,
            path if path.starts_with("/rule-providers/") && path.ends_with("/update") => {
                let name = path
                    .strip_prefix("/rule-providers/")
                    .unwrap()
                    .strip_suffix("/update")
                    .unwrap()
                    .to_owned();
                self.update_providers(command, Some(name)).await
            }
            path if path.starts_with("/flows/") => {
                self.terminate(&command, Some(path.trim_start_matches("/flows/")))
                    .await
            }
            path if path.starts_with("/dhcp/leases/") => {
                self.revoke(&command, path.trim_start_matches("/dhcp/leases/"))
                    .await
            }
            _ => Err(ApiError::new("not_found", "resource not found", 404).into()),
        }
    }
}

impl GatewayApi {
    pub(super) async fn clear_dns(&self, command: &Command) -> Result<Value> {
        let _commit = self.commit_gate.lock().await;
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        let domain = command.query.get("domain").map(String::as_str);
        let record_type = command
            .query
            .get("type")
            .map(|kind| kind.parse::<hickory_proto::rr::RecordType>())
            .transpose()?;
        let all = command.query.get("all").is_some_and(|v| v == "true");
        let request = self.new_intent(
            command,
            "dns:cache",
            "dns",
            "dns.cache_cleared",
            json!({"domain":domain,"type":command.query.get("type")}),
            Value::Null,
            Value::Null,
            Some("dns.cache_cleared"),
            false,
        );
        let intent = self.control.prepare_intent(request).await?;
        let cleared = match self.dns.clear_cache(domain, record_type, all) {
            Ok(cleared) => cleared,
            Err(error) => {
                let error = api::map_error(error);
                self.control
                    .fail_intent(&intent.id, error.clone(), api::now())
                    .await?;
                return Err(error.into());
            }
        };
        let result = serde_json::to_value(cleared)?;
        self.control
            .publish_intent(&intent.id, result.clone(), api::now())
            .await?;
        Ok(result)
    }
    pub(super) async fn revoke(&self, command: &Command, mac: &str) -> Result<Value> {
        let _commit = self.commit_gate.lock().await;
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        let expected = query_string(&command.query, "expected_lease_id")?;
        let current = self.current();
        let lan = match command.query.get("lan") {
            Some(name) if current.config.lans.iter().any(|lan| lan.name == *name) => name.as_str(),
            Some(_) => {
                return Err(ApiError::new("invalid_argument", "unknown LAN name", 400).into());
            }
            None if current.config.lans.len() == 1 => current.config.lans[0].name.as_str(),
            None => return Err(ApiError::new(
                "invalid_argument",
                "lan is required when multiple LANs are configured",
                400,
            )
            .with_details(
                json!({"lans":current.config.lans.iter().map(|lan| &lan.name).collect::<Vec<_>>()}),
            )
            .into()),
        };
        let handle = self.dhcp.lan(lan)?;
        let request = self.new_intent(
            command,
            &format!("dhcp:{lan}:{mac}"),
            "dhcp",
            "lease.revoked",
            json!({"lan_id":lan,"mac":mac,"lease_id":expected}),
            Value::Null,
            json!({"lan_id":lan,"lease_id":expected}),
            Some("dhcp.lease_revoked"),
            true,
        );
        let captured = Arc::new(Mutex::new(None::<CommitIntent>));
        let effect = captured.clone();
        let result = handle
            .revoke_with_effect(
                mac,
                expected,
                Some(Box::new(move |tx| {
                    let intent =
                        crate::api::persistence::prepare_intent_in_transaction(tx, &request)?;
                    *effect
                        .lock()
                        .map_err(|_| anyhow!("DHCP effect lock poisoned"))? = Some(intent);
                    Ok(())
                })),
            )
            .await?;
        let mut value = json!({"revoked":{"lan_id":result.revoked.lan_id,"lease_id":result.revoked.lease_id,"mac":result.revoked.mac,"ip":result.revoked.ip},
            "already_revoked":result.already_revoked,"client_notified":result.client_notified,
            "hold_until":chrono::DateTime::from_timestamp(result.revoked.hold_until,0)
                .map(|time|time.to_rfc3339_opts(chrono::SecondsFormat::Secs,true)),"change_ids":[]});
        let intent = captured
            .lock()
            .map_err(|_| anyhow!("DHCP effect lock poisoned"))?
            .take();
        if let Some(intent) = intent {
            value["control_revision"] = json!(intent.control_revision.to_string());
            value["change_ids"] = json!([intent.change_id.to_string()]);
            self.control
                .publish_intent(&intent.id, value.clone(), api::now())
                .await?;
        } else {
            value["control_revision"] =
                json!(self.control.metadata().await?.control_revision.to_string());
        }
        Ok(value)
    }
}
