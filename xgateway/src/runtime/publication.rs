//! Durable candidate admission and publication through the supervisor.

use super::*;

pub(super) async fn apply_candidate(
    request: &mut management::ApiReload,
    api: &Arc<GatewayApi>,
    context: ReloadContext<'_>,
) -> Result<Value> {
    let _commit = api.commit_gate.lock().await;
    let current = api.selector.snapshot.load_full();
    anyhow::ensure!(
        request.candidate.base_generation == current.generation,
        "generation_conflict"
    );
    anyhow::ensure!(
        request.candidate.expires > Instant::now()
            && request.candidate.principal == request.command.identity.actor,
        "candidate_expired"
    );
    request.candidate.inputs.verify_sources_async().await?;
    reload_compatible(&current.config, &request.candidate.inputs.config)?;
    let inputs = request.candidate.inputs.clone();
    let previous_inputs = api
        .effective
        .lock()
        .map_err(|_| anyhow!("input lock poisoned"))?
        .clone();
    let comparison = inputs.clone();
    let comparison_previous = previous_inputs.clone();
    let previous_source_sha = previous_inputs.root.sha256.clone();
    let changed =
        candidates::blocking(move || Ok(comparison.changed_from(&comparison_previous))).await?;
    if !changed {
        context
            .manager
            .publish_frozen(
                &inputs.config.rule_providers,
                &inputs.provider_bytes,
                &inputs.refreshed_providers,
            )
            .await?;
        api.mark_providers_applied(&inputs, &previous_inputs)?;
        let result = json!({"changed":false,"config_generation":current.generation,"source_sha256":inputs.root.sha256,"candidate_digest":inputs.digest});
        api.control
            .append_change(
                api.new_intent(
                    &request.command,
                    "config",
                    "config",
                    "reload_noop",
                    json!({"config":api.config_path}),
                    json!({"config_generation":current.generation}),
                    result.clone(),
                    None,
                    false,
                ),
                "noop",
                None,
            )
            .await?;
        // A byte-identical reload can still recover a provider that previously
        // fell back to its cache. Keep shared payloads and publish its new status.
        publish_provider_observations(api, &inputs)?;
        if !request.staged.as_os_str().is_empty() {
            let _ = tokio::fs::remove_dir_all(&request.staged).await;
        }
        return Ok(result);
    }
    let mut prepared = request
        .candidate
        .prepared
        .take()
        .context("prepared candidate missing")?;
    if !candidate_is_current(&prepared.previous, &api.selector) {
        // Maintenance can release an ID without changing generation. Rebind
        // against the current registry after dropping obsolete staged sockets.
        drop(prepared);
        prepared = api.prepare_candidate(&inputs, true).await?;
    }
    let host = Arc::new(HostManager::open(&prepared.next.config, api.metrics_addr).await?);
    let record_inputs = inputs.clone();
    let staged = request.staged.clone();
    let targets = prepared.next.registry.target_map();
    let (token_set, mut record) = candidates::blocking(move || {
        Ok((
            candidates::token_set(&record_inputs)?,
            staged_record(&record_inputs, staged, 0, targets)?,
        ))
    })
    .await?;
    let invalidated_overrides =
        invalid_overrides(&prepared.next.config, api.store.load_selections().await?);
    let mut reservation = api
        .resources
        .reserve_commit(&prepared.next, Instant::now())?;
    let generation = api.control.reserve_generation(current.generation).await?;
    record.generation = generation;
    prepared.next = Arc::new(Snapshot {
        config: prepared.next.config.clone(),
        rules: prepared.next.rules.clone(),
        providers: prepared.next.providers.clone(),
        groups: prepared.next.groups.clone(),
        registry: prepared.next.registry.clone(),
        retired: prepared.next.retired.clone(),
        generation,
    });
    let next = prepared.next.clone();
    let mut intent_request = api.new_intent(&request.command,"config","config","reloaded",json!({"config":api.config_path}),
        json!({"config_generation":current.generation,"source_sha256":previous_source_sha}),
        json!({"config_generation":generation,"source_sha256":inputs.root.sha256,"candidate_digest":inputs.digest,"staging_path":request.staged,"manifest_sha256":record.manifest_sha256,"invalidated_overrides":invalidated_overrides,"group_targets":next.registry.target_map()}),Some("config.reloaded"),true);
    intent_request.target_generation = Some(generation);
    request
        ._staged
        .as_mut()
        .context("changed candidate has no staged inputs")?
        .preserve();
    let archive_labels = next.rules.rule_labels().to_vec();
    let archive_names = archive_targets(&next);
    let intent = match api
        .control
        .prepare_intent_with(intent_request, move |tx| {
            crate::api::history::archive_in_transaction(
                tx,
                generation,
                &archive_labels,
                &archive_names,
                api::now(),
            )
        })
        .await
    {
        Ok((intent, ())) => intent,
        Err(error) => {
            let pending = api.control.pending_intents().await;
            if pending.as_ref().is_err()
                || pending.as_ref().is_ok_and(|intents| {
                    intents.iter().any(|intent| {
                        intent.operation_id.as_deref()
                            == Some(request.command.operation.id.as_str())
                    })
                })
            {
                return Err(FatalReloadError(format!(
                    "configuration intent durability is uncertain: {error}"
                ))
                .into());
            }
            api.control
                .discard_generation_reservation(generation)
                .await?;
            if !request.staged.as_os_str().is_empty() {
                let _ = tokio::fs::remove_dir_all(&request.staged).await;
            }
            return Err(error);
        }
    };
    reservation.retain_generation(generation, Instant::now());
    begin_publication(
        &api.control,
        &api.updating,
        &intent.id,
        &request.command.operation.id,
        || {
            // Keep identities for packets classified while the candidate is staged.
            let historical = next.historical();
            api.resources.track_history(&historical);
            api.selector
                .history
                .lock()
                .map_err(|_| anyhow!("history lock poisoned"))?
                .insert(generation, historical);
            Ok(())
        },
    )
    .await?;
    let committed = commit_reload(
        prepared,
        ReloadContext {
            selector: context.selector,
            dns: context.dns,
            bpf: context.bpf,
            listeners: context.listeners,
            manager: &mut *context.manager,
            store: context.store,
            dhcp: context.dhcp,
        },
    )
    .await;
    match committed {
        Ok(true) => {}
        Ok(false) => {
            let error = ApiError::new(
                "generation_conflict",
                "registry changed before configuration publication",
                409,
            );
            return Err(close_rejected_publication(
                &api.control,
                &api.updating,
                &intent.id,
                error.into(),
            )
            .await);
        }
        Err(error) => {
            if error.is::<FatalReloadError>() {
                return Err(error);
            }
            return Err(
                close_rejected_publication(&api.control, &api.updating, &intent.id, error).await,
            );
        }
    }
    // Provider bytes become official only after their runtime generation did.
    // A cache/confirmation failure keeps the durable intent fenced for restart.
    // No later mutation may pretend that this ambiguous commit rolled back.
    let published = async {
        api.mark_providers_applied(&inputs, &previous_inputs)?;
        *api.effective.lock().map_err(|_| anyhow!("input lock poisoned"))? = inputs.clone();
        api.tokens.store(Arc::new(token_set));
        *api.host.lock().map_err(|_| anyhow!("host lock poisoned"))? = host;
        *api.loaded_at.lock().map_err(|_| anyhow!("loaded timestamp lock poisoned"))? = chrono::Utc::now().to_rfc3339();
        let published = api.selector.snapshot.load_full();
        api.resources.track_initial(&published, Instant::now());
        let historical = published.historical();
        api.resources.track_history(&historical);
        api.selector.history.lock().map_err(|_| anyhow!("history lock poisoned"))?
            .insert(generation, historical);
        context.manager.publish_frozen(&inputs.config.rule_providers,&inputs.provider_bytes,&inputs.refreshed_providers).await?;
        publish_provider_observations(api, &inputs)?;
        let result = json!({"changed":true,"config_generation":generation,"control_revision":intent.control_revision.to_string(),
            "source_sha256":inputs.root.sha256,"candidate_digest":inputs.digest,"change_ids":[intent.change_id.to_string()],"restart_required":false});
        api.control.publish_intent_with(&intent.id,result.clone(),api::now(),move|tx| {
            write_effective_record(tx,&record)?;
            // The short commit rebased live overrides; invalidated ones must
            // advance revision so deleting/recreating a group cannot cause ABA.
            remove_invalid_overrides(tx,&invalidated_overrides)?;
            Ok(())
        }).await?;
        Ok::<_,anyhow::Error>(result)
    }.await;
    match confirm_publication(published, generation) {
        Ok(result) => {
            api.updating
                .store(false, std::sync::atomic::Ordering::Release);
            reservation.committed(Instant::now());
            Ok(result)
        }
        Err(error) => Err(error),
    }
}

/// Return the original typed error only after rollback/absence of effects has
/// been durably recorded. Otherwise the supervisor must stop for recovery.
async fn close_rejected_publication(
    control: &ControlStore,
    updating: &std::sync::atomic::AtomicBool,
    intent: &str,
    error: anyhow::Error,
) -> anyhow::Error {
    let reported = if let Some(error) = error.downcast_ref::<ApiError>() {
        error.clone()
    } else {
        ApiError::new(
            "config_apply_failed",
            "configuration was not published; previous state retained",
            503,
        )
        .with_details(
            json!({"confirmed_effects":["previous runtime retained"],"unknown_effects":[]}),
        )
    };
    match control.fail_intent(intent, reported, api::now()).await {
        Ok(_) => {
            updating.store(false, std::sync::atomic::Ordering::Release);
            error
        }
        Err(_) => {
            FatalReloadError("configuration rejection could not be durably confirmed".into()).into()
        }
    }
}

async fn begin_publication(
    control: &ControlStore,
    updating: &std::sync::atomic::AtomicBool,
    intent: &str,
    operation: &str,
    retain_identity: impl FnOnce() -> Result<()>,
) -> Result<()> {
    updating.store(true, std::sync::atomic::Ordering::Release);
    let beginning = async {
        retain_identity()?;
        control.set_phase(operation, "applying").await?;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    match beginning {
        Ok(()) => Ok(()),
        Err(error) => Err(close_rejected_publication(control, updating, intent, error).await),
    }
}

fn confirm_publication(result: Result<Value>, generation: u32) -> Result<Value> {
    result.map_err(|error| {
        FatalReloadError(format!(
            "active generation {generation} has an unresolved durable publication: {error}"
        ))
        .into()
    })
}

#[cfg(test)]
#[path = "publication/tests.rs"]
mod tests;

/// Reconcile transport observations with the candidate actually accepted by the
/// publisher, including successful refreshes whose bytes did not change.
fn publish_provider_observations(api: &GatewayApi, inputs: &Inputs) -> Result<()> {
    let mut effective = api
        .effective
        .lock()
        .map_err(|_| anyhow!("input lock poisoned"))?;
    let mut observations = api
        .provider_observations
        .lock()
        .map_err(|_| anyhow!("provider observation lock poisoned"))?;
    reconcile_provider_status(&mut effective, &mut observations, inputs);
    Ok(())
}

fn reconcile_provider_status(
    effective: &mut Inputs,
    observations: &mut BTreeMap<String, Value>,
    inputs: &Inputs,
) {
    effective
        .provider_errors
        .clone_from(&inputs.provider_errors);
    observations.retain(|name, _| inputs.config.rule_providers.contains_key(name));
    for name in inputs.refreshed_providers.keys() {
        let observation = observations
            .entry(name.clone())
            .or_insert_with(|| json!({}));
        observation["status"] = json!("ok");
        observation["last_error"] = Value::Null;
    }
    for name in inputs.provider_errors.keys() {
        let observation = observations
            .entry(name.clone())
            .or_insert_with(|| json!({}));
        observation["status"] = json!("stale");
        observation["last_error"] =
            json!("provider download failed; validated previous content retained");
    }
}
