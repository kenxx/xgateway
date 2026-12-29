//! Daemon startup, task supervision, and coordinated shutdown.

use super::*;

pub async fn run(
    config_path: &Path,
    object: &Path,
    metrics_addr: Option<SocketAddr>,
) -> Result<()> {
    let fd_budget = crate::resources::initialize().context("initialize file descriptor budget")?;
    tracing::info!(budget=?fd_budget.snapshot(),"file descriptor budget initialized");
    if let Err(error) = crate::proxy::prepare_http_tls() {
        tracing::warn!(%error, "DIRECT HTTPS trust initialization failed; HTTPS requests will report this error");
    }
    let config_path = match std::fs::canonicalize(config_path) {
        Ok(path) => path,
        Err(_) => config_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?
            .join(
                config_path
                    .file_name()
                    .context("configuration filename missing")?,
            ),
    };
    let config = load_startup_config(&config_path).await?;
    if unsafe { libc::geteuid() } != 0 {
        bail!(
            "gateway mode requires root and CAP_NET_ADMIN/CAP_BPF; --check validates without changing networking"
        )
    }
    let metrics_addr = metrics_addr
        .map(|address| match address {
            SocketAddr::V4(address) => Ok(address),
            SocketAddr::V6(_) => Err(anyhow!("management metrics supports IPv4 only")),
        })
        .transpose()?;
    if let Some(address) = metrics_addr {
        crate::network::validate_management_listener(&config, address)?;
    }
    tokio::fs::create_dir_all("/run/xgateway").await?;
    let _network_lock =
        crate::process_lock::ProcessLock::acquire(Path::new("/run/xgateway/daemon.lock"))?;
    tokio::fs::create_dir_all(state_dir(&config)).await?;
    let store = Store::open(&config.storage.path).await?;
    let control = ControlStore::open(store.clone()).await?;
    write_state_locator(&config_path, &config.storage.path)?;
    let generation = control.metadata().await?.config_generation;
    let digest_key = rand::random();
    let registry = GroupRegistry::from_names(&group_names(&config), Instant::now())?;
    let groups =
        Arc::new(GroupManager::with_store(&config.groups, &config.nodes, store.clone()).await?);
    let rules = Arc::new(Rules::compile(
        &["MATCH,DIRECT".into()],
        &BTreeMap::new(),
        &BTreeMap::new(),
    )?);
    let selector = Arc::new(Selector {
        snapshot: ArcSwap::from_pointee(Snapshot {
            config: config.clone(),
            rules,
            providers: Arc::new(BTreeMap::new()),
            groups,
            registry,
            retired: BTreeMap::new(),
            generation,
        }),
        staging: ArcSwapOption::empty(),
        dns: Mutex::new(Weak::new()),
        sessions: crate::proxy::SessionRegistry::new(candidates::opaque_id("inst")),
        flow_control: Arc::new(KernelFlowControl::default()),
        history: Mutex::new(BTreeMap::new()),
    });
    let bootstrap = bootstrap_inputs(&config_path, &selector, &control, &digest_key).await?;
    let config = bootstrap.inputs.config.clone();
    let groups =
        Arc::new(GroupManager::with_store(&config.groups, &config.nodes, store.clone()).await?);
    let registry = GroupRegistry::from_targets(&bootstrap.group_targets)?;
    let rule_config = config.clone();
    let targets = registry.target_map();
    let providers = bootstrap.inputs.providers.clone();
    let rules = candidates::blocking(move || {
        Ok(Arc::new(Rules::compile(
            &rule_config.rules,
            &targets,
            &providers,
        )?))
    })
    .await?;
    let snapshot = Arc::new(Snapshot {
        config: config.clone(),
        rules,
        providers: bootstrap.inputs.providers.clone(),
        groups,
        registry,
        retired: BTreeMap::new(),
        generation: bootstrap.generation,
    });
    selector.snapshot.store(snapshot.clone());
    selector
        .history
        .lock()
        .map_err(|_| anyhow!("history lock poisoned"))?
        .insert(snapshot.generation, snapshot.historical());
    let mut manager = ProviderManager::new(state_dir(&config));
    // Load/verify the object before changing routing/firewall state.
    let bpf = Arc::new(Mutex::new(Bpf::load(object)?));
    *selector
        .flow_control
        .bpf
        .lock()
        .map_err(|_| anyhow!("BPF bridge poisoned"))? = Arc::downgrade(&bpf);
    let mut network = NetworkState::setup_with_metrics(&config, metrics_addr).await?;
    let result = run_initialized(
        &config_path,
        metrics_addr,
        selector,
        store,
        control,
        digest_key,
        bootstrap,
        bpf.clone(),
        &mut manager,
    )
    .await;
    bpf.lock()
        .map_err(|_| anyhow!("BPF lock poisoned"))?
        .detach();
    let cleaned = if result
        .as_ref()
        .is_err_and(|error| error.is::<FatalShutdownError>())
    {
        Ok(())
    } else {
        network.cleanup().await
    };
    result.and(cleaned)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_initialized(
    config_path: &Path,
    metrics_addr: Option<std::net::SocketAddrV4>,
    selector: Arc<Selector>,
    store: Store,
    control: ControlStore,
    digest_key: [u8; 32],
    mut bootstrap: Bootstrap,
    bpf: Arc<Mutex<Bpf>>,
    manager: &mut ProviderManager,
) -> Result<()> {
    let snapshot = selector.snapshot.load_full();
    let dns = Arc::new(DnsState::new(
        dns_snapshot(&snapshot),
        Arc::new(MapSink { bpf: bpf.clone() }),
        Arc::new(ProxyDnsTransport::new(selector.clone())),
    )?);
    dns.update_snapshot_at_generation(dns_snapshot(&snapshot), snapshot.generation)?;
    *selector
        .dns
        .lock()
        .map_err(|_| anyhow!("DNS selector lock poisoned"))? = Arc::downgrade(&dns);
    let mut dns_servers = Vec::new();
    let mut dhcp_actors = Vec::new();
    let mut dhcp_handles = BTreeMap::new();
    let mut dhcp_tx = BTreeMap::new();
    for lan in &snapshot.config.lans {
        dns_servers.push(
            DnsServer::bind_transparent(SocketAddr::new(
                lan.address.addr().into(),
                snapshot.config.dns.listen_port,
            ))
            .await
            .with_context(|| format!("bind DNS on LAN {}", lan.name))?,
        );
        let Some(dhcp_config) = &lan.dhcp else {
            continue;
        };
        let mut dhcp =
            DhcpService::new_for_lan(&lan.name, dhcp_config, &lan.lan_config(), store.clone())
                .await
                .with_context(|| format!("prepare DHCP on LAN {}", lan.name))?;
        dhcp_handles.insert(lan.name.clone(), dhcp.management_handle());
        let socket_permit =
            crate::resources::global().try_acquire(crate::resources::FdClass::Control, 1)?;
        let socket = dhcp
            .bind()
            .with_context(|| format!("bind DHCP on LAN {}", lan.name))?;
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        dhcp_tx.insert(lan.name.clone(), sender);
        // Keep the permit after the socket in this tuple, so cancellation
        // before launch closes the prebound socket before returning capacity.
        dhcp_actors.push((dhcp, socket, receiver, socket_permit));
    }
    let dhcp_handle = crate::dhcp::DhcpHandle::aggregate(dhcp_handles);
    let servers = new_listeners(&snapshot, selector.clone()).await?;
    let metrics_listener = if let Some(addr) = metrics_addr {
        Some(api::server::bind_tcp(addr.into()).await?)
    } else {
        None
    };
    let api_listener = if let Some(addr) = snapshot.config.api.as_ref().and_then(|api| api.listen) {
        Some(api::server::bind_tcp(addr.into()).await?)
    } else {
        None
    };
    let unix_listener = snapshot
        .config
        .api
        .as_ref()
        .map(|api| api::server::bind_unix(&api.unix_socket))
        .transpose()?;
    let tokens = Arc::new(ArcSwap::from_pointee(candidates::token_set(
        &bootstrap.inputs,
    )?));
    let host = Arc::new(HostManager::open(&snapshot.config, metrics_addr).await?);
    let (reload_tx, mut reload_rx) = tokio::sync::mpsc::channel(8);
    let started_at = chrono::Utc::now().to_rfc3339();
    let api = Arc::new(GatewayApi {
        selector: selector.clone(),
        bpf: bpf.clone(),
        telemetry: Default::default(),
        dns: dns.clone(),
        dhcp: dhcp_handle,
        store: store.clone(),
        control: control.clone(),
        runner: Arc::new(api::operation_runner::OperationRunner::default()),
        tokens: tokens.clone(),
        config_path: config_path.to_owned(),
        effective: Mutex::new(bootstrap.inputs.clone()),
        candidates: Default::default(),
        digest_key,
        sender: reload_tx,
        resources: resources::ResourceLimits::new(&snapshot.config.runtime),
        commit_gate: Arc::new(tokio::sync::Mutex::new(())),
        resource_gate: Arc::new(tokio::sync::Mutex::new(())),
        host: Mutex::new(host),
        metrics_addr,
        started: Instant::now(),
        started_at: started_at.clone(),
        loaded_at: Mutex::new(started_at),
        provider_observations: Mutex::new(BTreeMap::new()),
        updating: std::sync::atomic::AtomicBool::new(true),
        stopping: std::sync::atomic::AtomicBool::new(false),
    });
    api.recover().await?;
    prepare_bootstrap_publication(&api, &mut bootstrap).await?;
    api.control
        .archive_generation(
            snapshot.generation,
            snapshot.rules.rule_labels().to_vec(),
            archive_targets(&snapshot),
            api::now(),
        )
        .await?;
    api.resources.track_initial(&snapshot, Instant::now());
    if let Err(error) = api.resources.track_inputs(&bootstrap.inputs) {
        tracing::warn!(%error, "initial configuration exceeds memory budget; hot updates are restricted");
    }
    for old in api
        .selector
        .history
        .lock()
        .map_err(|_| anyhow!("history lock poisoned"))?
        .values()
    {
        api.resources.track_history(old);
    }
    {
        let mut maps = bpf.lock().map_err(|_| anyhow!("BPF map lock poisoned"))?;
        maps.set_local_tcp_endpoints(&local_management_endpoints(&snapshot.config, metrics_addr)?)?;
        maps.set_lan_prefixes(&lan_prefixes(&snapshot.config))?;
        maps.set_lan_configs(&bpf_configs(&snapshot))?;
        for lan in &snapshot.config.lans {
            for route in &lan.internal_routes {
                maps.install_internal_route(&lan.interface, route.destination)?;
            }
        }
        for (lan, net) in snapshot.config.return_scopes() {
            maps.install_return_network(&lan.interface, net)?;
        }
        for entry in snapshot.registry.all_entries() {
            maps.set_group_port(entry.id as u32, snapshot.config.proxy.port_base + entry.id)?;
        }
        for (lan, lease, _) in snapshot.config.egress_bindings() {
            let target = snapshot
                .registry
                .active_target(crate::config::DHCP_EGRESS_LISTENER)
                .context("DHCP egress listener allocation missing")?;
            maps.install_dhcp_egress(&lan.interface, lease.ip, target)?;
        }
        maps.apply_cidr(&cidrs(&snapshot.rules, snapshot.generation))?;
    }
    let app = api::server::App::new(
        api.clone(),
        control.clone(),
        tokens,
        SnapshotCache::new(selector.sessions.instance_id()),
    )
    .with_runner(api.runner.clone())
    .with_ui_directory(
        snapshot
            .config
            .api
            .as_ref()
            .and_then(|api| api.ui_directory.clone()),
    );
    // Every fallible supervisor preflight is complete before launching tasks or
    // attaching tc. Sockets drop automatically if one of these steps fails.
    let (event_tx, mut event_rx) = tokio::sync::mpsc::channel(128);
    let rescan = Arc::new(tokio::sync::Notify::new());
    let watch_rescan = rescan.clone();
    let mut watcher = notify::recommended_watcher(move |result| {
        config_watch::enqueue(&event_tx, &watch_rescan, result);
    })?;
    let mut watched_parents = BTreeSet::new();
    config_watch::sync_parents(
        &mut watcher,
        &mut watched_parents,
        std::iter::once(config_path).chain(
            bootstrap
                .inputs
                .local
                .iter()
                .map(|input| input.path.as_path()),
        ),
    )?;
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    for dns_server in dns_servers {
        tasks.spawn(dns_server.run(dns.clone(), shutdown_rx.clone()));
    }
    for actor in dhcp_actors {
        tasks.spawn(serve_dhcp_actor(actor, shutdown_rx.clone()));
    }
    if let Some(listener) = metrics_listener {
        tasks.spawn(api::server::serve_metrics(
            listener,
            app.clone(),
            snapshot
                .config
                .api
                .as_ref()
                .is_some_and(|api| api.metrics_auth),
            shutdown_rx.clone(),
        ));
    }
    if let Some(listener) = api_listener {
        tasks.spawn(api::server::serve_tcp(
            listener,
            app.clone(),
            shutdown_rx.clone(),
        ));
    }
    if let Some(listener) = unix_listener {
        tasks.spawn(api::server::serve_unix(listener, app, shutdown_rx.clone()));
    }
    let mut listeners = HashMap::new();
    launch(servers, &mut listeners);
    let (mut health_tx, health_rx) = watch::channel(false);
    let mut health_task = AbortTask::new(tokio::spawn(
        snapshot
            .groups
            .clone()
            .run_health_checks(Arc::new(SsHealthProbe::default()), health_rx),
    ));
    let attached = bpf
        .lock()
        .map_err(|_| anyhow!("BPF map lock poisoned"))
        .and_then(|mut maps| {
            maps.attach_interfaces(
                &snapshot
                    .config
                    .lans
                    .iter()
                    .map(|lan| lan.interface.clone())
                    .collect::<Vec<_>>(),
            )
        });
    let mut automatic: Option<AbortTask<Result<()>>> = None;
    let outcome = if let Err(error) = attached {
        Err(error)
    } else if let Err(error) = publish_bootstrap(&api, &bootstrap, manager).await {
        Err(error)
    } else {
        tracing::info!(
            generation = snapshot.generation,
            "gateway listeners ready; tc attached; management state published"
        );
        tasks.spawn(observe_runtime(api.clone(), shutdown_rx.clone()));
        tasks.spawn(super::traffic::observe_traffic(
            api.clone(),
            shutdown_rx.clone(),
        ));
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut reload_actor: Option<String> = None;
        let mut retry_at = Instant::now();
        let mut automatic_providers = BTreeSet::new();
        let mut endpoint_refresh = Instant::now() + Duration::from_secs(10);
        loop {
            tokio::select! {
                _=interrupt.recv()=>{break Ok(())},
                _=term.recv()=>{break Ok(())},
                _=hup.recv()=>{reload_actor=Some("signal:SIGHUP".into())},
                result=tasks.join_next(),if !tasks.is_empty()=>{break Err(match result {Some(Ok(Err(error)))=>error,Some(Err(error))=>error.into(),_=>anyhow!("gateway service stopped unexpectedly")})},
                _=rescan.notified()=>{reload_actor=Some("system:inotify".into());},
                event=event_rx.recv()=>{
                    if let Some(event)=event && event.paths.iter().any(|path|watched_input(path,config_path,&api)){reload_actor=Some("system:inotify".into());}
                },
                request=reload_rx.recv()=>{
                    if let Some(request)=request {
                        match apply_api_reload(request,&api,ReloadContext {selector:&selector,dns:&dns,bpf:&bpf,listeners:&mut listeners,manager,store:&store,dhcp:&dhcp_tx}).await {
                            Ok(true)=>{
                                let next=selector.snapshot.load_full();
                                if let Ok(inputs)=api.effective.lock()
                                    && let Err(error)=config_watch::sync_parents(&mut watcher,&mut watched_parents,
                                        std::iter::once(config_path).chain(inputs.local.iter().map(|input|input.path.as_path()))) {
                                    tracing::warn!(%error,"cannot synchronize configuration dependency watches");
                                }
                                let _=health_tx.send(true);
                                stop_background(&mut health_task.task).await;
                                let(tx,rx)=watch::channel(false);health_tx=tx;
                                health_task=AbortTask::new(tokio::spawn(next.groups.clone().run_health_checks(Arc::new(SsHealthProbe::default()),rx)));
                            },
                            Ok(false)=>{},
                            Err(error)=>{break Err(error)},
                        }
                    }
                },
                prepared=next_automatic(&mut automatic),if automatic.is_some()=>{
                    automatic.take();
                    if let Err(error)=prepared {
                        let resource_blocked=error.downcast_ref::<ApiError>().is_some_and(|error| error.code=="resource_limit");
                        let wait=manager.record_failure(&automatic_providers, selector.snapshot.load().config.runtime.provider_retry_max, resource_blocked);
                        if let Ok(mut observations)=api.provider_observations.lock() { for name in &automatic_providers { let entry=observations.entry(name.clone()).or_insert_with(||json!({})); entry["status"]=json!("stale"); entry["last_error"]=json!(error.downcast_ref::<ApiError>().map(|e|e.message.as_str()).unwrap_or("provider update failed")); entry["next_update_at"]=json!((chrono::Utc::now()+chrono::Duration::from_std(wait).unwrap_or_default()).to_rfc3339()); } }
                        tracing::error!(%error,retry_seconds=wait.as_secs(),"automatic update rejected");
                        if automatic_providers.is_empty() { retry_at=Instant::now()+Duration::from_secs(5); }
                    }
                    automatic_providers.clear();
                },
                _=tick.tick()=>{
                    if let Err(error)=api.runner.check() {break Err(error);}
                    let current=selector.snapshot.load_full();
                    if automatic.is_none() && Instant::now()>=retry_at {
                        let providers=if reload_actor.is_none() {manager.next_due(&current.config.rule_providers).into_iter().collect::<BTreeSet<_>>()} else {BTreeSet::new()};
                        if reload_actor.is_some() || !providers.is_empty() {
                            let actor=reload_actor.take().unwrap_or_else(||"scheduler:providers".into());
                            let api=api.clone();
                            automatic_providers=providers.clone();
                            automatic=Some(AbortTask::new(tokio::spawn(automatic_reload(api,actor,providers))));
                        }
                    }
                    // Maintenance shares the resource gate with prepared API
                    // listeners; it cannot invalidate an ID while they commit.
                    if let Ok(_resources)=api.resource_gate.try_lock()
                        && let Err(error)=maintenance(&selector,&dns,&bpf,&mut listeners).await {break Err(error)}
                    if Instant::now()>=endpoint_refresh {
                        endpoint_refresh=Instant::now()+Duration::from_secs(10);
                        if let Err(error)=refresh_local_management(&api) {break Err(error);}
                    }
                    selector.sessions.prune();
                    api.candidates.prune()?;
                    if listeners.values().any(|listener|listener.task.is_finished()){break Err(anyhow!("proxy listener stopped unexpectedly"))}
                }
            }
        }
    };
    if let Some(mut automatic) = automatic.take() {
        automatic.task.abort();
        let _ = (&mut automatic.task).await;
    }
    api.stopping
        .store(true, std::sync::atomic::Ordering::Release);
    api.updating
        .store(true, std::sync::atomic::Ordering::Release);
    reload_rx.close();
    while let Ok(request) = reload_rx.try_recv() {
        let _ = request
            .result
            .send(Err(ApiError::new("not_ready", "gateway is stopping", 503)));
    }
    // Accepted host/config mutations finish their current bounded step before
    // networking cleanup. Stopping checks prevent starting another step.
    let mutation_barrier = tokio::time::timeout(Duration::from_secs(6), async {
        let resource = api.resource_gate.lock().await;
        let commit = api.commit_gate.lock().await;
        (resource, commit)
    })
    .await;
    let mut outcome = outcome;
    if mutation_barrier.is_err() {
        tracing::error!(
            "management mutation did not acknowledge shutdown; keep owned host state for restart reconciliation"
        );
        outcome = Err(FatalShutdownError.into());
    }
    if mutation_barrier.is_ok() {
        // Validation downloads/probes may still be in flight after all mutation
        // owners are quiescent. Their execution can stop; their runner must finish.
        api.runner.cancel_executions();
    }
    // Queued jobs must acquire the gates to observe stopping and finalize.
    // Every mutation rechecks stopping after acquiring its gate.
    drop(mutation_barrier);
    match tokio::time::timeout(Duration::from_secs(6), api.runner.drain()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) if outcome.is_ok() => outcome = Err(error),
        Ok(Err(_)) => {}
        Err(_) => outcome = Err(FatalShutdownError.into()),
    }
    // Persistent TCP protection remains pinned when the classifier detaches.
    bpf.lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .detach();
    selector.staging.store(None);
    let _ = shutdown_tx.send(true);
    let _ = health_tx.send(true);
    for (_, listener) in listeners {
        if let Err(error) = listener.stop().await {
            tracing::warn!(%error,"proxy shutdown")
        }
    }
    let drained = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(result) = tasks.join_next().await {
            if let Ok(Err(error)) = result {
                tracing::warn!(%error,"service shutdown")
            }
        }
    })
    .await;
    if drained.is_err() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    stop_background(&mut health_task.task).await;
    if let Err(error) = async {
        let captured = super::traffic::collect_traffic(&api).await;
        let flushed = api.store.flush_traffic().await;
        captured.and(flushed)
    }
    .await
    {
        tracing::error!(%error,"final traffic checkpoint failed");
        if outcome.is_ok() {
            outcome = Err(error);
        }
    }
    if let Some(api) = &snapshot.config.api {
        let _ = tokio::fs::remove_file(&api.unix_socket).await;
    }
    outcome
}

async fn serve_dhcp_actor(
    actor: (
        DhcpService,
        tokio::net::UdpSocket,
        tokio::sync::mpsc::Receiver<DhcpUpdate>,
        crate::resources::FdPermit,
    ),
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    // The async argument is one owner even before the first poll; tuple field
    // order closes the socket before releasing the permit on early abort.
    let (dhcp, socket, commands, socket_permit) = actor;
    let _socket_permit = socket_permit;
    dhcp.serve_with_commands(socket, shutdown, commands).await
}

#[derive(Debug)]
pub(super) struct FatalShutdownError;
impl std::fmt::Display for FatalShutdownError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "management shutdown acknowledgement timed out; owned host state retained for reconciliation"
        )
    }
}
impl std::error::Error for FatalShutdownError {}

pub(super) async fn stop_background<T>(task: &mut JoinHandle<T>) {
    if tokio::time::timeout(Duration::from_secs(3), &mut *task)
        .await
        .is_err()
    {
        task.abort();
        let _ = task.await;
    }
}

pub(super) async fn next_automatic(automatic: &mut Option<AbortTask<Result<()>>>) -> Result<()> {
    (&mut automatic
        .as_mut()
        .expect("automatic branch requires task")
        .task)
        .await
        .context("automatic update task failed")?
}

pub(super) fn watched_input(path: &Path, config_path: &Path, api: &GatewayApi) -> bool {
    if path == config_path || path.file_name() == config_path.file_name() {
        return true;
    }
    api.effective
        .lock()
        .is_ok_and(|inputs| inputs.local.iter().any(|input| input.path == path))
}

#[cfg(test)]
pub(super) async fn next_preparation(
    preparation: &mut Option<AbortTask<Result<PreparedReload>>>,
) -> Result<PreparedReload> {
    (&mut preparation
        .as_mut()
        .expect("preparation branch enabled only while present")
        .task)
        .await
        .context("reload preparation task failed")?
}

#[cfg(test)]
mod fd_tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[tokio::test]
    async fn unpolled_dhcp_actor_releases_prebound_socket_and_budget() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(&directory.path().join("dhcp.db"))
            .await
            .unwrap();
        let config = Config::parse(include_str!("../../../config.example.yaml")).unwrap();
        let lan = &config.lans[0];
        let dhcp = DhcpService::new_for_lan(
            &lan.name,
            lan.dhcp.as_ref().unwrap(),
            &lan.lan_config(),
            store,
        )
        .await
        .unwrap();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fd_path = format!("/proc/self/fd/{}", socket.as_raw_fd());
        let socket_identity = std::fs::read_link(&fd_path).unwrap();
        let budget = crate::resources::FdBudget::with_capacity(1, 0, 0);
        let permit = budget
            .try_acquire(crate::resources::FdClass::Control, 1)
            .unwrap();
        let (_, commands) = tokio::sync::mpsc::channel(1);
        let (_, shutdown) = watch::channel(false);
        let actor = serve_dhcp_actor((dhcp, socket, commands, permit), shutdown);
        assert_eq!(budget.snapshot().used_control, 1);
        drop(actor);
        // Parallel tests may reuse the descriptor number; the original socket
        // identity must be gone regardless of what owns that number afterward.
        assert_ne!(std::fs::read_link(&fd_path).ok(), Some(socket_identity));
        assert_eq!(budget.snapshot().used_total, 0);
    }
}
