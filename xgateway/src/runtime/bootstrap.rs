//! Startup preparation and durable configuration publication.

use super::*;

pub(super) async fn bootstrap_inputs(
    config_path: &Path,
    selector: &Arc<Selector>,
    control: &ControlStore,
    digest_key: &[u8; 32],
) -> Result<Bootstrap> {
    let previous = effective_record(control.store()).await?;
    let current = selector.snapshot.load_full();
    let pending = control.pending_intents().await?;
    if let Some(intent) = pending.into_iter().find(|intent| intent.domain == "config") {
        let recovery_intent = intent.clone();
        let recovery_path = config_path.to_owned();
        let recovery_directory = state_dir(&current.config).to_owned();
        match candidates::blocking(move || {
            restore_staged(&recovery_intent, &recovery_path, &recovery_directory)
        })
        .await
        {
            Ok(inputs) => {
                anyhow::ensure!(
                    inputs.config.storage.path == current.config.storage.path,
                    "recovery database path mismatch"
                );
                let generation = intent.target_generation.unwrap_or(intent.base_generation);
                let group_targets = if let Some(targets) = intent.after.get("group_targets") {
                    serde_json::from_value(targets.clone())?
                } else {
                    GroupRegistry::from_names(&group_names(&inputs.config), Instant::now())?
                        .target_map()
                };
                return Ok(Bootstrap {
                    inputs,
                    previous,
                    recovering: Some(intent),
                    recovered: true,
                    generation,
                    group_targets,
                });
            }
            Err(error) => {
                tracing::error!(%error, intent=%intent.id, "frozen configuration recovery failed");
                control.fail_intent(&intent.id, ApiError::new("interrupted", "frozen configuration recovery could not be verified", 503)
                    .with_details(json!({"confirmed_effects":[],"unknown_effects":["previous runtime publication"],"intent_id":intent.id})), api::now()).await?;
            }
        }
    }
    let Source::Frozen { config, root, .. } =
        candidates::freeze_source(Source::Disk(config_path.to_owned())).await?
    else {
        unreachable!()
    };
    let config = *config;
    anyhow::ensure!(
        config.storage.path == current.config.storage.path,
        "source_changed: storage path changed during startup"
    );
    let private_config = config.clone();
    let private_live = selector.clone();
    let private =
        candidates::blocking(move || private_selector(&private_config, &private_live)).await?;
    let inputs = candidates::prepare(
        Source::Frozen {
            config: Box::new(config),
            root,
            verify_root: true,
        },
        config_path,
        &state_dir(&current.config).join("providers"),
        Arc::new(ProxyDownloader::new(private)),
        Fetch::Validate,
        digest_key,
    )
    .await?;
    let metadata = control.metadata().await?;
    let fingerprint_inputs = inputs.clone();
    let fingerprint = candidates::blocking(move || input_fingerprint(&fingerprint_inputs)).await?;
    let unchanged = previous.as_ref().is_some_and(|previous| {
        previous.fingerprint == fingerprint && previous.generation == metadata.config_generation
    });
    let generation = if unchanged || (previous.is_none() && metadata.published_frontier == 0) {
        metadata.config_generation
    } else {
        control
            .reserve_generation(metadata.config_generation)
            .await?
    };
    let group_targets = if unchanged {
        previous
            .as_ref()
            .expect("unchanged has record")
            .group_targets
            .clone()
    } else {
        GroupRegistry::from_names(&group_names(&inputs.config), Instant::now())?.target_map()
    };
    Ok(Bootstrap {
        inputs,
        previous,
        recovering: None,
        recovered: false,
        generation,
        group_targets,
    })
}

pub(super) async fn prepare_bootstrap_publication(
    api: &Arc<GatewayApi>,
    bootstrap: &mut Bootstrap,
) -> Result<()> {
    if bootstrap.recovering.is_some() {
        return Ok(());
    }
    bootstrap.inputs.verify_sources_async().await?;
    let generation = bootstrap.generation;
    let current = api.control.metadata().await?.config_generation;
    let fingerprint_inputs = bootstrap.inputs.clone();
    let fingerprint = candidates::blocking(move || input_fingerprint(&fingerprint_inputs)).await?;
    if bootstrap
        .previous
        .as_ref()
        .is_some_and(|record| record.fingerprint == fingerprint && current == generation)
    {
        return Ok(());
    }
    let staging_inputs = bootstrap.inputs.clone();
    let targets = bootstrap.group_targets.clone();
    let (staging, record) = candidates::blocking(move || {
        let staging = staging_inputs.stage(
            &state_dir(&staging_inputs.config).join("control-staging"),
            &candidates::opaque_id("startup"),
        )?;
        let record = staged_record(&staging_inputs, staging.clone(), generation, targets)?;
        Ok((staging, record))
    })
    .await?;
    let invalidated =
        invalid_overrides(&bootstrap.inputs.config, api.store.load_selections().await?);
    let rule_labels = api
        .selector
        .snapshot
        .load_full()
        .rules
        .rule_labels()
        .to_vec();
    let targets = archive_targets(&api.selector.snapshot.load_full());
    bootstrap.recovering = Some(api.control.prepare_intent_with(NewIntent {
        domain:"config".into(),kind:"config".into(),action:"startup".into(),operation_id:None,
        expected_generation:current,target_generation:(current!=generation).then_some(generation),advance_revision:true,actor:"system:startup".into(),credential_revision:None,request_id:None,
        target:json!({"config":api.config_path}),before:json!({"config_generation":current}),after:json!({"config_generation":generation,"staging_path":staging,"manifest_sha256":record.manifest_sha256,"candidate_digest":bootstrap.inputs.digest,"group_targets":bootstrap.group_targets,"invalidated_overrides":invalidated}),event_type:Some("config.reloaded".into()),now:api::now(),
    },move|tx|crate::api::history::archive_in_transaction(tx,generation,&rule_labels,&targets,api::now())).await?.0);
    Ok(())
}

pub(super) async fn publish_bootstrap(
    api: &Arc<GatewayApi>,
    bootstrap: &Bootstrap,
    manager: &mut ProviderManager,
) -> Result<()> {
    manager
        .publish_frozen(
            &bootstrap.inputs.config.rule_providers,
            &bootstrap.inputs.provider_bytes,
            &bootstrap.inputs.refreshed_providers,
        )
        .await?;
    if let Some(intent) = &bootstrap.recovering {
        let record_inputs = bootstrap.inputs.clone();
        let staging = PathBuf::from(
            intent.after["staging_path"]
                .as_str()
                .context("recovery path missing")?,
        );
        let generation = bootstrap.generation;
        let targets = bootstrap.group_targets.clone();
        let record = candidates::blocking(move || {
            staged_record(&record_inputs, staging, generation, targets)
        })
        .await?;
        let invalidated =
            invalid_overrides(&bootstrap.inputs.config, api.store.load_selections().await?);
        api.control
            .publish_intent_with(
                &intent.id,
                json!({"recovered":bootstrap.recovered,"config_generation":bootstrap.generation}),
                api::now(),
                move |tx| {
                    write_effective_record(tx, &record)?;
                    remove_invalid_overrides(tx, &invalidated)
                },
            )
            .await?;
    }
    api.updating
        .store(false, std::sync::atomic::Ordering::Release);
    Ok(())
}
