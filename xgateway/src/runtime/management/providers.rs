//! Provider refresh against the frozen effective configuration.

use super::*;

impl GatewayApi {
    pub(in crate::runtime) fn mark_providers_applied(
        &self,
        inputs: &Inputs,
        previous: &Inputs,
    ) -> Result<()> {
        let now = chrono::Utc::now();
        let old_loaded = self
            .loaded_at
            .lock()
            .map_err(|_| anyhow!("loaded timestamp lock poisoned"))?
            .clone();
        let mut observations = self
            .provider_observations
            .lock()
            .map_err(|_| anyhow!("provider observation lock poisoned"))?;
        for (name, spec) in &inputs.config.rule_providers {
            let changed = inputs.provider_bytes.get(name).is_some_and(|bytes| {
                previous
                    .provider_bytes
                    .get(name)
                    .is_none_or(|old| old.as_slice() != bytes.as_slice())
            });
            let entry = observations
                .entry(name.clone())
                .or_insert_with(|| json!({"loaded_at":old_loaded}));
            if changed {
                entry["loaded_at"] = json!(now.to_rfc3339());
            }
            if inputs.checked_providers.contains(name) {
                entry["status"] = json!("ok");
                entry["last_error"] = Value::Null;
                entry["next_update_at"] = json!(
                    (now + chrono::Duration::from_std(spec.interval).unwrap_or_default())
                        .to_rfc3339()
                );
            }
        }
        Ok(())
    }
    pub(super) async fn update_providers(
        &self,
        command: Command,
        name: Option<String>,
        selected: Option<BTreeSet<String>>,
        expected: u32,
    ) -> Result<Value> {
        let _preparing = self.resources.prepare().await?;
        let current = self.current();
        self.resources.track_initial(&current, Instant::now());
        ensure!(expected == current.generation, "generation_conflict");
        let names = if let Some(names) = selected {
            ensure!(
                names.iter().all(|name| current
                    .config
                    .rule_providers
                    .get(name)
                    .is_some_and(|spec| spec.url.is_some())),
                "generation_conflict"
            );
            names
        } else if let Some(name) = name {
            let spec = current
                .config
                .rule_providers
                .get(&name)
                .ok_or_else(|| ApiError::new("not_found", "rule provider not found", 404))?;
            if spec.url.is_none() {
                return Err(ApiError::new(
                    "invalid_argument",
                    "local provider requires configuration reload",
                    422,
                )
                .into());
            }
            BTreeSet::from([name])
        } else {
            current
                .config
                .rule_providers
                .iter()
                .filter(|(_, p)| p.url.is_some())
                .map(|(n, _)| n.clone())
                .collect()
        };
        let effective = self
            .effective
            .lock()
            .map_err(|_| anyhow!("input lock poisoned"))?
            .clone();
        let attempt = chrono::Utc::now().to_rfc3339();
        let private = isolated_selector(&current, &current.config)?;
        let prepared = candidates::update_effective(
            &effective,
            &names,
            Arc::new(crate::providers::MemoryLimitedDownloader {
                inner: Arc::new(ProxyDownloader::new(private)),
                maximum: self.resources.available(),
            }),
            &self.digest_key,
        )
        .await;
        let loaded_before = self
            .loaded_at
            .lock()
            .map_err(|_| anyhow!("loaded timestamp lock poisoned"))?
            .clone();
        {
            let mut observations = self
                .provider_observations
                .lock()
                .map_err(|_| anyhow!("provider observation lock poisoned"))?;
            for name in &names {
                let loaded = observations
                    .get(name)
                    .and_then(|value| value.get("loaded_at"))
                    .cloned()
                    .unwrap_or_else(|| json!(loaded_before));
                observations.insert(name.clone(),json!({"loaded_at":loaded,"last_attempt_at":attempt,"status":if prepared.is_ok(){"ok"}else{"stale"},
                    "last_error":if prepared.is_ok(){Value::Null}else{json!("provider update failed; effective version retained")}}));
            }
        }
        let inputs = prepared?;
        self.resources.track_inputs(&inputs)?;
        let prepared = if inputs.changed_from(&effective) {
            let prepared = self.prepare_candidate(&inputs, false).await?;
            self.resources.track_prepared(&prepared.next)?;
            Some(prepared)
        } else {
            None
        };
        let candidate = Candidate {
            id: candidates::opaque_id("provider"),
            principal: command.identity.actor.clone(),
            base_generation: expected,
            inputs,
            restart_fields: vec![],
            expires: Instant::now() + Duration::from_secs(600),
            prepared,
        };
        self.submit(candidate, command).await
    }
}
