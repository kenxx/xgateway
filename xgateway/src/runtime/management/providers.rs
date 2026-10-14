//! Provider refresh against the frozen effective configuration.

use super::*;

impl GatewayApi {
    pub(super) async fn update_providers(
        &self,
        command: Command,
        name: Option<String>,
    ) -> Result<Value> {
        let current = self.current();
        let expected = body_u32(&command.body, "expected_generation")?;
        ensure!(expected == current.generation, "generation_conflict");
        let names = if let Some(name) = name {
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
            Arc::new(ProxyDownloader::new(private)),
            &self.digest_key,
        )
        .await;
        {
            let mut observations = self
                .provider_observations
                .lock()
                .map_err(|_| anyhow!("provider observation lock poisoned"))?;
            for name in &names {
                observations.insert(name.clone(),json!({"last_attempt_at":attempt,"status":if prepared.is_ok(){"ok"}else{"stale"},
                    "last_error":if prepared.is_ok(){Value::Null}else{json!("provider update failed; effective version retained")}}));
            }
        }
        let inputs = prepared.map_err(|_| {
            ApiError::new(
                "dependency_unavailable",
                "provider update failed; all effective versions retained",
                503,
            )
        })?;
        let prepared = prepare_frozen(&inputs, self.selector.clone(), false).await?;
        let candidate = Candidate {
            id: candidates::opaque_id("provider"),
            principal: command.identity.actor.clone(),
            base_generation: expected,
            inputs,
            restart_fields: vec![],
            expires: Instant::now() + Duration::from_secs(600),
            prepared: Some(prepared),
        };
        self.submit(candidate, command).await
    }
}
