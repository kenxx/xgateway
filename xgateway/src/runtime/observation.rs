//! Runtime observations and historical snapshot collection.

use super::*;

pub(super) async fn observe_runtime(
    api: Arc<GatewayApi>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut generation = api.selector.snapshot.load_full().generation;
    let mut health: BTreeMap<String, bool> = api
        .selector
        .snapshot
        .load_full()
        .groups
        .node_health()
        .into_iter()
        .map(|(name, value)| (name, value.available))
        .collect();
    let mut selections: BTreeMap<String, Option<String>> = api
        .selector
        .snapshot
        .load_full()
        .config
        .groups
        .iter()
        .map(|group| {
            (
                group.name.clone(),
                api.selector
                    .snapshot
                    .load_full()
                    .groups
                    .selected_member(&group.name),
            )
        })
        .collect();
    let mut drift: Option<Option<bool>> = None;
    let mut next_host = Instant::now() + Duration::from_secs(60);
    let mut next_history = Instant::now();
    let mut next_prune = Instant::now() + Duration::from_secs(60);
    loop {
        tokio::select! {
            changed=shutdown.changed()=>{if changed.is_err() || *shutdown.borrow() {return Ok(());}},
            _=tick.tick()=>{}
        }
        if *shutdown.borrow() {
            return Ok(());
        }
        let snapshot = api.selector.snapshot.load_full();
        let observed_health: BTreeMap<_, _> = snapshot
            .groups
            .node_health()
            .into_iter()
            .map(|(name, value)| (name, value.available))
            .collect();
        let observed_selections: BTreeMap<_, _> = snapshot
            .config
            .groups
            .iter()
            .map(|group| {
                (
                    group.name.clone(),
                    snapshot.groups.selected_member(&group.name),
                )
            })
            .collect();
        if generation != snapshot.generation {
            generation = snapshot.generation;
            health = observed_health;
            selections = observed_selections;
        } else {
            for (name, up) in &observed_health {
                if health.get(name).is_some_and(|old| old != up) {
                    append_observation(
                        &api,
                        &snapshot,
                        "node",
                        "health_changed",
                        json!({"node":name}),
                        json!({"up":health[name]}),
                        json!({"up":up}),
                        "node.health_changed",
                    )
                    .await?;
                }
            }
            for (name, member) in &observed_selections {
                let auto = snapshot
                    .config
                    .groups
                    .iter()
                    .find(|group| group.name == *name)
                    .is_some_and(|group| {
                        matches!(
                            group.kind,
                            crate::config::GroupKind::Auto { .. }
                                | crate::config::GroupKind::Fallback { .. }
                        )
                    });
                if auto && selections.get(name).is_some_and(|old| old != member) {
                    append_observation(
                        &api,
                        &snapshot,
                        "group",
                        "switched",
                        json!({"group":name}),
                        json!({"selected":selections[name]}),
                        json!({"selected":member}),
                        "group.switched",
                    )
                    .await?;
                }
            }
            health = observed_health;
            selections = observed_selections;
        }
        if Instant::now() >= next_host {
            next_host = Instant::now() + Duration::from_secs(60);
            let host = api
                .host
                .lock()
                .map_err(|_| anyhow!("host lock poisoned"))?
                .clone();
            let observation = host.snapshot(snapshot.generation).await;
            if drift.is_some_and(|old| old != observation.in_sync)
                || (drift.is_none() && observation.in_sync != Some(true))
            {
                append_observation(
                    &api,
                    &snapshot,
                    "host",
                    "drift_changed",
                    json!({"host":"managed"}),
                    json!({"in_sync":drift.flatten()}),
                    json!({"in_sync":observation.in_sync,"checked_at":observation.checked_at}),
                    "host.drift_changed",
                )
                .await?;
            }
            drift = Some(observation.in_sync);
        }
        if Instant::now() >= next_history {
            next_history = Instant::now() + Duration::from_secs(1);
            if let Err(error) = collect_runtime_history(&api).await {
                tracing::warn!(%error, "historical metadata cleanup deferred");
            }
        }
        if Instant::now() >= next_prune {
            next_prune = Instant::now() + Duration::from_secs(60);
            if let Err(error) = api.control.prune(api::now()).await {
                tracing::warn!(%error, "control history cleanup deferred; will retry");
            }
            if let Err(error) = api.store.maintain_capacity(api::now()).await {
                tracing::warn!(%error, "database capacity maintenance deferred; will retry");
            }
            if let Err(error) = resources::gc_staging(
                &api.control,
                &state_dir(&snapshot.config).join("control-staging"),
                SystemTime::now(),
            )
            .await
            {
                tracing::warn!(%error,"staging cleanup deferred");
            }
        }
    }
}

pub(super) fn archive_targets(snapshot: &Snapshot) -> BTreeMap<u16, String> {
    snapshot
        .registry
        .target_map()
        .into_iter()
        .map(|(name, target)| (target, name))
        .chain([(0, "DIRECT".into()), (1, "REJECT".into())])
        .collect()
}

pub(super) async fn collect_runtime_history(api: &GatewayApi) -> Result<()> {
    let commit = api.commit_gate.lock().await;
    let snapshot = api.selector.snapshot.load_full();
    let sync_archive = api.resources.should_sync_archive();
    if !sync_archive
        && !snapshot.registry.has_draining()
        && snapshot.retired.is_empty()
        && api.selector.staging.load().is_none()
    {
        let history = api
            .selector
            .history
            .lock()
            .map_err(|_| anyhow!("history lock poisoned"))?;
        // Publication holds the same commit gate, so no old generation can be
        // introduced between this check and the early return. Nothing is
        // collected here: old kernel references still receive a complete sweep
        // at the archive interval, and any retained/draining generation keeps
        // the one-second collection cadence.
        if history.len() == 1 && history.contains_key(&snapshot.generation) {
            return Ok(());
        }
    }
    let (references, complete) = lifecycle_references(&api.selector, &api.bpf).await?;
    let referenced = references.generations;
    api.resources.note_reference_scan(complete);
    if !complete {
        return Ok(());
    }
    {
        let mut history = api
            .selector
            .history
            .lock()
            .map_err(|_| anyhow!("history lock poisoned"))?;
        api.resources.gc_history(
            &mut history,
            snapshot.generation,
            &referenced,
            complete,
            Instant::now(),
        );
    }
    drop(commit);
    if sync_archive {
        api.control
            .sync_archived_references(snapshot.generation, referenced, complete, api::now())
            .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn append_observation(
    api: &GatewayApi,
    snapshot: &Snapshot,
    kind: &str,
    action: &str,
    target: Value,
    before: Value,
    after: Value,
    event: &str,
) -> Result<()> {
    let _commit = api.commit_gate.lock().await;
    if api.selector.snapshot.load_full().generation != snapshot.generation {
        return Ok(());
    }
    if let Err(error) = api
        .control
        .append_change(
            NewIntent {
                domain: format!("observation:{kind}"),
                kind: kind.into(),
                action: action.into(),
                operation_id: None,
                expected_generation: snapshot.generation,
                target_generation: None,
                advance_revision: false,
                actor: "system:observer".into(),
                credential_revision: None,
                request_id: None,
                target,
                before,
                after,
                event_type: Some(event.into()),
                now: api::now(),
            },
            "observed",
            None,
        )
        .await
    {
        tracing::warn!(%error, kind, action, "runtime observation could not be persisted; gateway remains active");
    }
    Ok(())
}
