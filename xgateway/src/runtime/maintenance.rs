//! DHCP publication and safe retirement of draining proxy targets.

use super::*;

pub(super) async fn update_dhcp(
    senders: &BTreeMap<String, tokio::sync::mpsc::Sender<DhcpUpdate>>,
    config: &Config,
) -> Result<()> {
    anyhow::ensure!(
        senders.len() == config.lans.len()
            && config
                .lans
                .iter()
                .all(|lan| senders.contains_key(&lan.name)),
        "DHCP actor set does not match configured LANs"
    );
    // Await every LAN even after a rejection. The same operation restores the
    // previous configuration after failure, so one unavailable actor must not
    // prevent healthy LANs from receiving their rollback. Concurrent ACK waits
    // keep the transaction deadline independent of the number of LANs.
    let updates = config.lans.iter().map(|lan| async move {
        let sender = senders
            .get(&lan.name)
            .with_context(|| format!("DHCP actor missing for LAN {}", lan.name))?;
        update_dhcp_lan(sender, lan)
            .await
            .map_err(|error| anyhow!("DHCP update for LAN {} failed: {error:#}", lan.name))
    });
    let failures = futures::future::join_all(updates)
        .await
        .into_iter()
        .filter_map(Result::err)
        .map(|error| error.to_string())
        .collect::<Vec<_>>();
    if !failures.is_empty() {
        bail!("{}", failures.join("; "));
    }
    Ok(())
}

async fn update_dhcp_lan(
    sender: &tokio::sync::mpsc::Sender<DhcpUpdate>,
    lan: &crate::config::LanNetwork,
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (tx, rx) = tokio::sync::oneshot::channel();
        sender
            .send(DhcpUpdate {
                config: lan.dhcp.clone(),
                lan: lan.lan_config(),
                result: tx,
            })
            .await
            .context("DHCP command channel closed")?;
        rx.await
            .context("DHCP actor stopped before acknowledging update")?
    })
    .await
    .context("DHCP update acknowledgment timed out")?
}
pub(super) fn restore_maps(
    previous: &Snapshot,
    next: &Snapshot,
    dns: &DnsState,
    bpf: &Arc<Mutex<Bpf>>,
) -> Result<()> {
    let mut failures = Vec::new();
    // Restore DNS first while candidate sockets can still accept any reply
    // already in flight, then withdraw candidate map targets and ports.
    if let Err(error) =
        dns.update_snapshot_at_generation(dns_snapshot(previous), previous.generation)
    {
        failures.push(format!("DNS: {error}"));
    }
    match bpf.lock() {
        Ok(mut maps) => {
            if let Err(error) = maps.apply_cidr(&cidrs(&previous.rules, previous.generation)) {
                failures.push(format!("CIDR: {error}"));
            }
            if let Err(error) = maps.set_lan_configs(&bpf_configs(previous)) {
                failures.push(format!("CONFIG: {error}"));
            }
            for entry in &next.registry.added {
                if let Err(error) = maps.remove_target_flows(entry.target) {
                    failures.push(format!("FLOW: {error}"));
                }
                if let Err(error) = maps.set_group_port(entry.id as u32, 0) {
                    failures.push(format!("GROUP_PORT: {error}"));
                }
            }
        }
        Err(_) => failures.push("BPF lock poisoned".into()),
    }
    if failures.is_empty() {
        Ok(())
    } else {
        bail!("{}", failures.join("; "))
    }
}

pub(super) async fn safely_close_target(
    selector: &Arc<Selector>,
    bpf: &Arc<Mutex<Bpf>>,
    target: u16,
) -> Result<Option<Vec<(xgateway_common::FlowKey, u64)>>> {
    selector.sessions.block_target(target);
    let ids = selector.sessions.target_session_ids(target);
    let _sessions = match selector.sessions.prepare_termination_batch(&ids).await {
        Ok(reservation) => reservation,
        Err(error) => {
            tracing::warn!(%error,target,"proxy group close delayed: session termination protection unavailable");
            return Ok(None);
        }
    };
    // Authoritative owners do not cover queued SYNs or naturally closed FLOW
    // cache entries. Protect those incarnations before removing the cache.
    let kernel = bpf.clone();
    let orphaned = tokio::task::spawn_blocking(move || -> Result<Option<Vec<_>>> {
        let mut maps = kernel.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
        // Current rules no longer target this group. Withdraw any older DNS
        // entries whose reverse metadata was evicted, before protecting FLOW.
        // Otherwise they could classify new SYNs into an ID being retired.
        maps.withdraw_target_dns(target)?;
        let flows = maps.target_tcp_flows(target)?;
        maps.prepare_tcp_guard_batch()?;
        let mut orphaned = Vec::new();
        for (key, flow) in flows {
            match maps.reserve_tcp_guard_new_prepared(key, flow.cookie) {
                Ok(installed) => {
                    orphaned.push((key, flow.cookie, installed));
                }
                Err(error) => {
                    for (key, cookie, installed) in &orphaned {
                        if *installed && let Err(rollback) = maps.cancel_tcp_guard(*key, *cookie) {
                            tracing::warn!(%rollback,target,"termination reservation remains protected");
                        }
                    }
                    tracing::warn!(%error,target,"proxy group close delayed: FLOW termination protection unavailable");
                    return Ok(None);
                }
            }
        }
        Ok(Some(orphaned))
    }).await.context("target protection sweep failed")??;
    let Some(orphaned) = orphaned else {
        return Ok(None);
    };
    for id in &ids {
        if let Err(error) = selector.sessions.terminate(id).await {
            if let Ok(mut maps) = bpf.lock() {
                for (key, cookie, installed) in &orphaned {
                    if *installed {
                        let _ = maps.cancel_tcp_guard(*key, *cookie);
                    }
                }
            }
            tracing::warn!(%error,target,"proxy group close delayed: owner termination not confirmed");
            return Ok(None);
        }
    }
    // Caller keeps orphan guards TERMINATING until listener shutdown confirms
    // queued/unregistered accepted sockets and tasks are all gone.
    Ok(Some(
        orphaned
            .into_iter()
            .map(|(key, cookie, _)| (key, cookie))
            .collect(),
    ))
}

/// Capture source maps and FLOW under one userspace writer lock. Session
/// attribution is read on both sides: owners may close during the sweep, and
/// an in-flight registration is covered either by its kernel proof or by its
/// completed registry entry. Unknown attribution remains conservative.
pub(super) async fn lifecycle_references(
    selector: &Arc<Selector>,
    bpf: &Arc<Mutex<Bpf>>,
) -> Result<(crate::bpf::LifecycleReferences, bool)> {
    let sessions = selector.sessions.clone();
    let kernel = bpf.clone();
    tokio::task::spawn_blocking(move || {
        let before = sessions.lifecycle_references();
        let mut references = kernel
            .lock()
            .map_err(|_| anyhow!("BPF lock poisoned"))?
            .lifecycle_references(monotonic_ns()?)?;
        let after = sessions.lifecycle_references();
        let complete = !before.unknown_generation && !after.unknown_generation;
        references.targets.extend(before.targets);
        references.targets.extend(after.targets);
        references.generations.extend(before.generations);
        references.generations.extend(after.generations);
        Ok((references, complete))
    })
    .await
    .context("lifecycle reference sweep failed")?
}

pub(super) async fn maintenance(
    selector: &Arc<Selector>,
    dns: &Arc<DnsState>,
    bpf: &Arc<Mutex<Bpf>>,
    listeners: &mut HashMap<u16, Listener>,
) -> Result<()> {
    let current = selector.snapshot.load_full();
    {
        let mut maps = bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
        maps.cleanup(
            monotonic_ns()?,
            nanos(current.config.flow.tcp_idle),
            nanos(current.config.flow.udp_idle),
        )?;
    }
    dns.clean_expired()?;
    // No full lifecycle sweep is needed during ordinary steady-state ticks.
    if !current.registry.has_draining() {
        return Ok(());
    }
    let (references, _) = lifecycle_references(selector, bpf).await?;
    let active = references.targets;
    let mut registry = current.registry.clone();
    let released =
        registry.release_drained(&active, Instant::now(), current.config.flow.group_drain_max);
    if released.is_empty() {
        return Ok(());
    }
    let mut retired = current.retired.clone();
    let mut retained = active.clone();
    let mut closed = BTreeSet::new();
    for entry in released {
        let protection = if entry.forced {
            match safely_close_target(selector, bpf, entry.target).await? {
                Some(protection) => protection,
                None => {
                    retained.insert(entry.target);
                    continue;
                }
            }
        } else {
            Vec::new()
        };
        retained.remove(&entry.target);
        closed.insert(entry.target);
        if let Some(listener) = listeners.remove(&entry.target) {
            listener.stop().await?
        }
        // Remove any recovery write raced with forced shutdown before ID reuse.
        let kernel = bpf.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut maps = kernel.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
            for (key, cookie) in protection {
                maps.close_tcp_guard(key, cookie)?;
                maps.invalidate_flow(key, cookie)?;
            }
            maps.remove_target_flows(entry.target)?;
            maps.set_group_port(entry.id as u32, 0)?;
            Ok(())
        })
        .await
        .context("target retirement sweep failed")??;
        retired.remove(&entry.name);
    }
    if closed.is_empty() {
        return Ok(());
    }
    registry = current.registry.clone();
    // All successful forced closes now have no owner/observation reference.
    // Failed closes stay occupied even after the configured drain deadline.
    registry.release_drained(&retained, Instant::now(), Duration::MAX);
    selector.snapshot.store(Arc::new(Snapshot {
        config: current.config.clone(),
        rules: current.rules.clone(),
        providers: current.providers.clone(),
        groups: current.groups.clone(),
        registry,
        retired,
        generation: current.generation,
    }));
    Ok(())
}
