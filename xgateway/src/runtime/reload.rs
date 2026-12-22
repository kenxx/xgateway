//! Prepared configuration transactions and dataplane rollback.

use super::*;

pub(super) fn reload_compatible(previous: &Config, next: &Config) -> Result<()> {
    if !management::restart_fields(previous, next).is_empty() {
        bail!(
            "live changes to interfaces, LAN address, database path, routing, DHCP enablement or listener ports are not yet supported; previous configuration retained"
        )
    }
    Ok(())
}
pub(super) struct PreparedReload {
    pub(super) inputs: Option<Inputs>,
    pub(super) previous: Arc<Snapshot>,
    pub(super) next: Arc<Snapshot>,
    pub(super) servers: Vec<(u16, ProxyServer)>,
}
#[cfg(test)]
pub(super) async fn prepare_reload(
    config_path: &Path,
    selector: Arc<Selector>,
) -> Result<PreparedReload> {
    let root = FileInput::read(config_path)?;
    let config = Config::parse(std::str::from_utf8(&root.bytes)?)?;
    reload_compatible(&selector.snapshot.load_full().config, &config)?;
    let private = private_selector(&config, &selector)?;
    let inputs = candidates::prepare(
        Source::Frozen {
            config: Box::new(config.clone()),
            root,
            verify_root: true,
        },
        config_path,
        &state_dir(&config).join("providers"),
        Arc::new(ProxyDownloader::new(private)),
        Fetch::Validate,
        &rand::random(),
    )
    .await?;
    management::prepare_frozen(&inputs, selector, true).await
}

pub(super) fn private_selector(config: &Config, live: &Arc<Selector>) -> Result<Arc<Selector>> {
    let previous = live.snapshot.load_full();
    let dns = live
        .dns
        .lock()
        .map_err(|_| anyhow!("DNS lock poisoned"))?
        .clone();
    Selector::isolated(&previous, config, dns)
}

#[derive(Debug)]
pub(super) struct FatalReloadError(pub(super) String);
impl std::fmt::Display for FatalReloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "configuration publication requires recovery; gateway must stop: {}",
            self.0
        )
    }
}
impl std::error::Error for FatalReloadError {}

/// A failed map write must either restore all previous state or stop the
/// gateway. Reporting a failed rollback as an ordinary rejected reload would
/// keep serving a configuration whose maps and user state no longer agree.
pub(super) fn transactional_write(
    apply: impl FnOnce() -> Result<()>,
    rollback: impl FnOnce() -> Result<()>,
) -> Result<()> {
    match apply() {
        Ok(()) => Ok(()),
        Err(error) => match rollback() {
            Ok(()) => Err(error),
            Err(rollback) => Err(FatalReloadError(format!("{error}; restore: {rollback}")).into()),
        },
    }
}

pub(super) struct StagingGuard(pub(super) Arc<Selector>);
impl Drop for StagingGuard {
    fn drop(&mut self) {
        self.0.staging.store(None);
    }
}

pub(super) fn candidate_is_current(previous: &Arc<Snapshot>, selector: &Selector) -> bool {
    Arc::ptr_eq(previous, &selector.snapshot.load_full())
}

pub(super) struct ReloadContext<'a> {
    pub(super) selector: &'a Arc<Selector>,
    pub(super) dns: &'a Arc<DnsState>,
    pub(super) bpf: &'a Arc<Mutex<Bpf>>,
    pub(super) listeners: &'a mut HashMap<u16, Listener>,
    pub(super) manager: &'a mut ProviderManager,
    pub(super) store: &'a Store,
    pub(super) dhcp: &'a BTreeMap<String, tokio::sync::mpsc::Sender<DhcpUpdate>>,
}
pub(super) async fn commit_reload(
    prepared: PreparedReload,
    context: ReloadContext<'_>,
) -> Result<bool> {
    let ReloadContext {
        selector,
        dns,
        bpf,
        listeners,
        manager: _,
        store: _,
        dhcp,
    } = context;
    let PreparedReload {
        inputs: frozen_inputs,
        previous,
        next,
        servers,
    } = prepared;
    if let Some(inputs) = &frozen_inputs {
        anyhow::ensure!(
            inputs.config.rules == next.config.rules,
            "prepared inputs mismatch"
        );
    }
    // Maintenance may release a draining ID without changing rule generation.
    // Do not resurrect a released listener or use an obsolete ID allocation.
    if !candidate_is_current(&previous, selector) {
        return Ok(false);
    }
    // Health and node selections may have advanced while providers downloaded.
    // Refresh that mutable state immediately before persistence/publication.
    let next = Arc::new(Snapshot {
        config: next.config.clone(),
        rules: next.rules.clone(),
        providers: next.providers.clone(),
        groups: Arc::new(
            previous
                .groups
                .prepare_reload(&next.config.groups, &next.config.nodes)?,
        ),
        registry: next.registry.clone(),
        retired: next.retired.clone(),
        generation: next.generation,
    });
    // A preparation rejection happens before candidate routing can be used.
    // DHCP actors keep serving the old state after an abandoned preparation.
    let dhcp_activation = if previous.config.lans != next.config.lans {
        Some(prepare_dhcp(dhcp, &next.config).await?)
    } else {
        None
    };
    let blocked_before: Vec<u16> = next
        .registry
        .target_map()
        .values()
        .copied()
        .filter(|target| selector.sessions.target_blocked(*target))
        .collect();
    for target in next.registry.target_map().values() {
        selector.sessions.unblock_target(*target);
    }
    // This manager includes selections that changed after validation. Session
    // attribution must use exactly the same group state while candidate maps
    // become visible before CONFIG's generation switches.
    selector
        .history
        .lock()
        .map_err(|_| anyhow!("history lock poisoned"))?
        .insert(next.generation, next.historical());
    selector.staging.store(Some(next.clone()));
    let staging = StagingGuard(selector.clone());
    // Both protocols are already bound and serving before an eBPF map can
    // classify a new connection into a newly added group.
    launch(servers, listeners);
    let applied = transactional_write(
        || {
            {
                let mut maps = bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
                for entry in &next.registry.added {
                    maps.set_group_port(entry.id as u32, next.config.proxy.port_base + entry.id)?;
                }
                maps.apply_cidr(&cidrs(&next.rules, next.generation))?;
            }
            dns.update_snapshot_at_generation(dns_snapshot(&next), next.generation)?;
            bpf.lock()
                .map_err(|_| anyhow!("BPF lock poisoned"))?
                .set_lan_configs(&bpf_configs(&next))
        },
        || restore_maps(&previous, &next, dns, bpf),
    );
    if let Err(error) = applied {
        drop(dhcp_activation);
        for target in blocked_before {
            selector.sessions.block_target(target);
        }
        drop(staging);
        let mut failures = Vec::new();
        for entry in &next.registry.added {
            if let Some(listener) = listeners.remove(&entry.target)
                && let Err(error) = listener.stop().await
            {
                failures.push(format!("listener: {error}"));
            }
        }
        // A packet racing listener shutdown can recover a just-removed FLOW.
        if let Ok(mut maps) = bpf.lock() {
            for entry in &next.registry.added {
                if let Err(error) = maps.remove_target_flows(entry.target) {
                    failures.push(format!("FLOW after shutdown: {error}"));
                }
            }
        } else {
            failures.push("BPF lock poisoned after listener shutdown".into());
        }
        if error.is::<FatalReloadError>() || !failures.is_empty() {
            return Err(FatalReloadError(format!("{error}; {}", failures.join("; "))).into());
        }
        tracing::warn!(%error, generation = next.generation, "candidate routing restored after publication failure");
        return Err(ApiError::new(
            "config_apply_failed",
            "previous routing was restored after a candidate publication failure",
            503,
        )
        .with_details(json!({
            "confirmed_effects": ["previous routing configuration restored", "candidate DHCP configuration was not activated"],
            "unknown_effects": ["connections and DNS replies observed while candidate routing was visible"],
            "candidate_generation": next.generation,
        }))
        .into());
    }
    selector.snapshot.store(next.clone());
    if let Some(activation) = dhcp_activation {
        activation.send_replace(true);
    }
    drop(staging);
    tracing::info!(
        generation = next.generation,
        "rules/groups/configuration updated; existing flows remain pinned"
    );
    Ok(true)
}

pub(super) async fn apply_api_reload(
    mut request: management::ApiReload,
    api: &Arc<GatewayApi>,
    context: ReloadContext<'_>,
) -> Result<bool> {
    let outcome = apply_candidate(&mut request, api, context).await;
    match outcome {
        Ok(result) => {
            let changed = result["changed"].as_bool().unwrap_or(true);
            let _ = request.result.send(Ok(result));
            Ok(changed)
        }
        Err(error) => {
            let fatal = error.is::<FatalReloadError>();
            let response = if fatal {
                ApiError::new("interrupted", "runtime publication could not be durably confirmed", 503)
                    .with_details(json!({
                        "confirmed_effects": ["configuration publication attempted"],
                        "unknown_effects": ["runtime and durable publication agreement", "connections, DHCP leases, and DNS replies observed during publication"],
                        "recovery_required": true,
                    }))
            } else {
                reload_api_error(&error)
            };
            let _ = request.result.send(Err(response));
            if fatal {
                Err(error)
            } else {
                tracing::warn!(%error,"configuration request rejected");
                Ok(false)
            }
        }
    }
}

pub(super) fn reload_api_error(error: &anyhow::Error) -> ApiError {
    api::map_error_ref(error)
}
