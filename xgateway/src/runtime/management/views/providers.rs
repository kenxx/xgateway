//! Effective provider contents and refresh status.

use super::*;

impl GatewayApi {
    pub(super) fn populate_providers(
        &self,
        endpoint: &str,
        view: &mut ReadView,
        observations: &Observations,
    ) -> Result<()> {
        let snapshot = &observations.snapshot;
        if endpoint == "/rule-providers" {
            let effective = self
                .effective
                .lock()
                .map_err(|_| anyhow!("input lock poisoned"))?;
            let observations = self
                .provider_observations
                .lock()
                .map_err(|_| anyhow!("provider status lock poisoned"))?;
            let loaded = self
                .loaded_at
                .lock()
                .map_err(|_| anyhow!("loaded timestamp lock poisoned"))?
                .clone();
            for (name, spec) in &snapshot.config.rule_providers {
                let bytes = effective.provider_bytes.get(name);
                let observation = observations.get(name);
                let has_loaded = effective.providers.contains_key(name);
                let default_status = if effective.provider_errors.contains_key(name) {
                    if has_loaded { "stale" } else { "failed" }
                } else {
                    "ok"
                };
                view.providers.push(json!({"name":name,"type":spec.provider_type,"behavior":spec.behavior,
                "source":if let Some(path)=&spec.path{json!({"kind":"file","path":path})}else{json!({"kind":"url","url":spec.url.as_deref().map(crate::config::redact_url)})},
                "via":spec.via,"loaded_sha256":bytes.map(|bytes|candidates::sha256(bytes)),
                "loaded_at":observation.and_then(|value|value.get("loaded_at")).cloned().unwrap_or_else(||json!(loaded)),
                "last_attempt_at":observation.and_then(|value|value.get("last_attempt_at")),"next_update_at":observation.and_then(|value|value.get("next_update_at")),
                "interval_ms":spec.interval.as_millis().min(u128::from(u64::MAX)) as u64,
                "entries":effective.providers.get(name).map(|provider| provider_entries(provider)),"size_bytes":bytes.map(|bytes|bytes.len().to_string()),
                "status":observation.and_then(|value|value["status"].as_str()).unwrap_or(default_status),
                "last_error":observation.and_then(|value|value.get("last_error")).cloned().unwrap_or_else(||
                    if effective.provider_errors.contains_key(name){json!("provider download failed; validated previous content retained")}else{Value::Null})}));
            }
        }
        Ok(())
    }
}

pub(super) fn provider_entries(provider: &RuleSet) -> usize {
    if !provider.geosite_entries.is_empty() {
        provider.geosite_entries.values().map(Vec::len).sum()
    } else if !provider.categories.is_empty() {
        provider.categories.values().map(|rules| rules.len()).sum()
    } else {
        provider.rules.len()
    }
}
