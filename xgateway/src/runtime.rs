use crate::{
    bpf::Bpf,
    config::Config,
    dhcp::{DhcpService, DhcpUpdate},
    dns::{DnsIpRecord, DnsMapSink, DnsServer, DnsSnapshot, DnsState, RulesResolver},
    group::GroupManager,
    lifecycle::GroupRegistry,
    metrics::{MetricsFuture, MetricsSource, sample},
    network::NetworkState,
    providers::ProviderManager,
    proxy::{
        NodeSelector, ProxyDnsTransport, ProxyDownloader, ProxyServer, SelectedNode, SsHealthProbe,
    },
    rules::{RuleSet, Rules},
    store::Store,
};
use anyhow::{Context, Result, anyhow, bail};
use arc_swap::{ArcSwap, ArcSwapOption};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::watch,
    task::{JoinHandle, JoinSet},
};

struct Snapshot {
    config: Config,
    rules: Arc<Rules>,
    providers: Arc<BTreeMap<String, RuleSet>>,
    groups: Arc<GroupManager>,
    registry: GroupRegistry,
    retired: BTreeMap<String, Arc<GroupManager>>,
    generation: u32,
}
struct Selector {
    snapshot: ArcSwap<Snapshot>,
    staging: ArcSwapOption<Snapshot>,
    dns: Mutex<Weak<DnsState>>,
}
impl Selector {
    fn groups_for(&self, group: &str) -> Result<Arc<GroupManager>> {
        // Prepared groups already have listeners before a map can reference
        // them. A query using next DNS upstream policy can select them as well.
        if let Some(staging) = self.staging.load_full()
            && staging.registry.target_map().contains_key(group)
        {
            return Ok(staging.groups.clone());
        }
        let snapshot = self.snapshot.load_full();
        if snapshot.registry.target_map().contains_key(group) {
            Ok(snapshot.groups.clone())
        } else {
            snapshot
                .retired
                .get(group)
                .cloned()
                .context("proxy group is unavailable")
        }
    }
}
impl NodeSelector for Selector {
    fn select(
        &self,
        group: &str,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> Result<SelectedNode> {
        let groups = self.groups_for(group)?;
        let (SocketAddr::V4(client), SocketAddr::V4(destination)) = (client, destination) else {
            bail!("only IPv4 proxy connections are supported")
        };
        let domain = if let Some(dns) = self
            .dns
            .lock()
            .map_err(|_| anyhow!("DNS selector lock poisoned"))?
            .upgrade()
        {
            dns.domain_for_ip(*destination.ip())?
        } else {
            None
        };
        let node = groups.select_node(group, *client.ip(), *destination.ip(), domain.as_deref())?;
        Ok(SelectedNode { node, groups })
    }
    fn select_hostname(
        &self,
        group: &str,
        client: SocketAddr,
        hostname: &str,
        _port: u16,
    ) -> Result<SelectedNode> {
        let SocketAddr::V4(client) = client else {
            bail!("only IPv4 proxy connections are supported")
        };
        let groups = self.groups_for(group)?;
        let node =
            groups.select_node(group, *client.ip(), Ipv4Addr::UNSPECIFIED, Some(hostname))?;
        Ok(SelectedNode { node, groups })
    }
    fn udp_idle(&self) -> Option<Duration> {
        Some(self.snapshot.load().config.flow.udp_idle)
    }
}
struct MapSink {
    bpf: Arc<Mutex<Bpf>>,
}
impl DnsMapSink for MapSink {
    fn upsert(&self, ip: Ipv4Addr, record: &DnsIpRecord) -> Result<()> {
        let remaining = record.expires_at.saturating_duration_since(Instant::now());
        let expiry = monotonic_ns()?.saturating_add(nanos(remaining));
        self.bpf
            .lock()
            .map_err(|_| anyhow!("BPF map lock poisoned"))?
            .upsert_dns(
                xgateway_common::ipv4_key(ip.octets()),
                xgateway_common::DnsEntry::new(record.target, record.rule_id, expiry),
            )
    }
}
pub fn monotonic_ns() -> Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // bpf_ktime_get_ns and CLOCK_MONOTONIC use the same boot-relative clock.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64))
}
fn nanos(duration: Duration) -> u64 {
    duration.as_nanos().min(u64::MAX as u128) as u64
}
fn group_names(config: &Config) -> Vec<String> {
    config.groups.iter().map(|g| g.name.clone()).collect()
}
fn cidrs(rules: &Rules) -> Vec<(xgateway_common::CidrPrefix, xgateway_common::CidrEntry)> {
    rules
        .cidrs()
        .iter()
        .map(|(net, decision)| {
            (
                xgateway_common::CidrPrefix {
                    prefix_len: net.prefix_len() as u32,
                    address: xgateway_common::ipv4_key(net.network().octets()),
                },
                xgateway_common::CidrEntry {
                    target: decision.target,
                    rule_id: decision.rule_id,
                },
            )
        })
        .collect()
}
fn bpf_config(snapshot: &Snapshot) -> xgateway_common::Config {
    let default = snapshot.rules.default_decision();
    xgateway_common::Config {
        lan_addr: xgateway_common::ipv4_key(snapshot.config.lan.address.addr().octets()),
        dns_port: snapshot.config.dns.listen_port,
        default_target: default.target,
        flags: if snapshot.config.proxy.block_quic {
            xgateway_common::BLOCK_QUIC
        } else {
            0
        },
        generation: snapshot.generation,
        fwmark: snapshot.config.routing.fwmark,
        default_rule_id: default.rule_id,
        _pad: 0,
    }
}
fn dns_snapshot(snapshot: &Snapshot) -> DnsSnapshot {
    DnsSnapshot {
        config: snapshot.config.dns.clone(),
        resolver: Arc::new(RulesResolver::new(
            snapshot.rules.clone(),
            snapshot.providers.clone(),
        )),
    }
}
fn state_dir(config: &Config) -> &Path {
    config.storage.path.parent().unwrap_or(Path::new("."))
}

pub async fn check(path: &Path) -> Result<()> {
    let config = Config::load(path)?;
    let groups = Arc::new(GroupManager::new(&config.groups, &config.nodes)?);
    let registry = GroupRegistry::from_names(&group_names(&config), Instant::now())?;
    // A temporary selector permits provider bootstrap via configured SS nodes.
    let empty = Arc::new(Rules::compile(
        &["MATCH,DIRECT".into()],
        &BTreeMap::new(),
        &BTreeMap::new(),
    )?);
    let selector = Arc::new(Selector {
        snapshot: ArcSwap::from_pointee(Snapshot {
            config: config.clone(),
            rules: empty,
            providers: Arc::new(BTreeMap::new()),
            groups,
            registry: registry.clone(),
            retired: BTreeMap::new(),
            generation: 1,
        }),
        staging: ArcSwapOption::empty(),
        dns: Mutex::new(Weak::new()),
    });
    let mut manager = ProviderManager::new(
        path,
        state_dir(&config),
        Arc::new(ProxyDownloader::new(selector)),
    );
    let providers = Arc::new(manager.load(&config.rule_providers).await?);
    let rules = Arc::new(Rules::compile(
        &config.rules,
        &registry.target_map(),
        &providers,
    )?);
    let resolver = RulesResolver::new(rules, providers);
    for pattern in config.dns.policy.keys() {
        use crate::dns::DnsDecisionResolver;
        resolver.matches_policy(pattern, "validation.invalid")?;
    }
    Ok(())
}

struct Listener {
    shutdown: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}
impl Listener {
    async fn stop(mut self) -> Result<()> {
        let _ = self.shutdown.send(true);
        match tokio::time::timeout(Duration::from_secs(5), &mut self.task).await {
            Ok(result) => result.context("proxy listener task panic")?,
            Err(_) => {
                self.task.abort();
                let _ = (&mut self.task).await;
                Ok(())
            }
        }
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}
struct AbortTask<T> {
    task: JoinHandle<T>,
}
impl<T> Drop for AbortTask<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl<T> AbortTask<T> {
    fn new(task: JoinHandle<T>) -> Self {
        Self { task }
    }
}
async fn new_listeners(
    next: &Snapshot,
    selector: Arc<Selector>,
) -> Result<Vec<(u16, ProxyServer)>> {
    let mut result = Vec::new();
    for entry in &next.registry.added {
        let address = SocketAddr::new(
            next.config.lan.address.addr().into(),
            next.config.proxy.port_base + entry.id,
        );
        result.push((
            entry.target,
            ProxyServer::bind(
                entry.name.clone(),
                entry.target,
                address,
                selector.clone(),
                next.config.flow.udp_idle,
            )
            .await?,
        ));
    }
    Ok(result)
}
fn launch(servers: Vec<(u16, ProxyServer)>, listeners: &mut HashMap<u16, Listener>) {
    for (target, server) in servers {
        let (tx, rx) = watch::channel(false);
        listeners.insert(
            target,
            Listener {
                shutdown: tx,
                task: tokio::spawn(server.run(rx)),
            },
        );
    }
}

pub async fn run(
    config_path: &Path,
    object: &Path,
    metrics_addr: Option<SocketAddr>,
) -> Result<()> {
    let config = Config::load(config_path)?;
    if unsafe { libc::geteuid() } != 0 {
        bail!(
            "gateway mode requires root and CAP_NET_ADMIN/CAP_BPF; --check validates without changing networking"
        )
    }
    tokio::fs::create_dir_all("/run/xgateway").await?;
    let _network_lock =
        crate::process_lock::ProcessLock::acquire(Path::new("/run/xgateway/daemon.lock"))?;
    let registry = GroupRegistry::from_names(&group_names(&config), Instant::now())?;
    tokio::fs::create_dir_all(state_dir(&config)).await?;
    let store = Store::open(&config.storage.path).await?;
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
            groups: groups.clone(),
            registry: registry.clone(),
            retired: BTreeMap::new(),
            generation: 1,
        }),
        staging: ArcSwapOption::empty(),
        dns: Mutex::new(Weak::new()),
    });
    let mut manager = ProviderManager::new(
        config_path,
        state_dir(&config),
        Arc::new(ProxyDownloader::new(selector.clone())),
    );
    let providers = Arc::new(manager.load(&config.rule_providers).await?);
    let rules = Arc::new(Rules::compile(
        &config.rules,
        &registry.target_map(),
        &providers,
    )?);
    selector.snapshot.store(Arc::new(Snapshot {
        config: config.clone(),
        rules,
        providers,
        groups,
        registry,
        retired: BTreeMap::new(),
        generation: 1,
    }));
    // Load/verify the object before changing routing/firewall state.
    let bpf = Arc::new(Mutex::new(Bpf::load(object)?));
    let mut network = NetworkState::setup(&config).await?;
    let result = run_initialized(
        config_path,
        metrics_addr,
        selector,
        store,
        bpf.clone(),
        &mut manager,
    )
    .await;
    bpf.lock()
        .map_err(|_| anyhow!("BPF lock poisoned"))?
        .detach();
    let cleaned = network.cleanup().await;
    result.and(cleaned)
}

async fn run_initialized(
    config_path: &Path,
    metrics_addr: Option<SocketAddr>,
    selector: Arc<Selector>,
    store: Store,
    bpf: Arc<Mutex<Bpf>>,
    manager: &mut ProviderManager,
) -> Result<()> {
    let snapshot = selector.snapshot.load_full();
    {
        let mut maps = bpf.lock().map_err(|_| anyhow!("BPF map lock poisoned"))?;
        maps.set_config(bpf_config(&snapshot))?;
        for entry in snapshot.registry.all_entries() {
            maps.set_group_port(entry.id as u32, snapshot.config.proxy.port_base + entry.id)?
        }
        maps.apply_cidr(&cidrs(&snapshot.rules))?;
    }
    let dns = Arc::new(DnsState::new(
        dns_snapshot(&snapshot),
        Arc::new(MapSink { bpf: bpf.clone() }),
        Arc::new(ProxyDnsTransport::new(selector.clone())),
    )?);
    *selector
        .dns
        .lock()
        .map_err(|_| anyhow!("DNS selector lock poisoned"))? = Arc::downgrade(&dns);
    let dns_server = DnsServer::bind_transparent(SocketAddr::new(
        snapshot.config.lan.address.addr().into(),
        snapshot.config.dns.listen_port,
    ))
    .await?;
    let dhcp = DhcpService::new(&snapshot.config.dhcp, &snapshot.config.lan, store.clone()).await?;
    let dhcp_socket = dhcp.bind()?;
    let servers = new_listeners(&snapshot, selector.clone()).await?;
    let metrics_listener = if let Some(addr) = metrics_addr {
        Some(tokio::net::TcpListener::bind(addr).await?)
    } else {
        None
    };
    // Every fallible supervisor preflight is complete before launching tasks or
    // attaching tc. Sockets drop automatically if one of these steps fails.
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    use notify::Watcher;
    let mut watcher = notify::recommended_watcher(move |result| {
        let _ = event_tx.send(result);
    })?;
    watcher.watch(
        config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
        notify::RecursiveMode::NonRecursive,
    )?;
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (dhcp_tx, dhcp_rx) = tokio::sync::mpsc::channel(4);
    let mut tasks = JoinSet::new();
    tasks.spawn(dns_server.run(dns.clone(), shutdown_rx.clone()));
    tasks.spawn(dhcp.serve_with_commands(dhcp_socket, shutdown_rx.clone(), dhcp_rx));
    if let Some(listener) = metrics_listener {
        tasks.spawn(crate::metrics::serve(
            listener,
            Arc::new(GatewayMetrics {
                selector: selector.clone(),
                bpf: bpf.clone(),
                dns: dns.clone(),
                store: store.clone(),
            }),
            shutdown_rx.clone(),
        ));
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
        .and_then(|mut maps| maps.attach(&snapshot.config.lan.interface));
    let mut preparation: Option<AbortTask<Result<PreparedReload>>> = None;
    let outcome = if let Err(error) = attached {
        Err(error)
    } else {
        tracing::info!(
            generation = snapshot.generation,
            "gateway listeners ready; tc attached"
        );
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut reload_needed = false;
        let mut retry_at = Instant::now();
        loop {
            tokio::select! {
                _=interrupt.recv()=>{break Ok(())},
                _=term.recv()=>{break Ok(())},
                _=hup.recv()=>{reload_needed=true},
                result=tasks.join_next(),if !tasks.is_empty()=>{break Err(match result {Some(Ok(Err(error)))=>error,Some(Err(error))=>error.into(),_=>anyhow!("gateway service stopped unexpectedly")})},
                event=event_rx.recv()=>{if let Some(Ok(event))=event && event.paths.iter().any(|p|p.file_name()==config_path.file_name()){reload_needed=true}},
                prepared=next_preparation(&mut preparation),if preparation.is_some()=>{
                    preparation.take();
                    match prepared {
                        Ok(prepared)=>match commit_reload(prepared,ReloadContext{selector:&selector,dns:&dns,bpf:&bpf,listeners:&mut listeners,manager,store:&store,dhcp:&dhcp_tx}).await {
                            Ok(false)=>{reload_needed=true;}, // Maintenance changed the captured registry.
                            Ok(true)=>{
                                let next=selector.snapshot.load_full();
                                let _=health_tx.send(true);let _=(&mut health_task.task).await;
                                let (tx,rx)=watch::channel(false);health_tx=tx;
                                health_task=AbortTask::new(tokio::spawn(next.groups.clone().run_health_checks(Arc::new(SsHealthProbe::default()),rx)));
                            },
                            Err(error)=>{
                                if error.is::<FatalReloadError>() {break Err(error);}
                                tracing::error!(%error,"reload rejected; previous configuration remains active");
                                retry_at=Instant::now()+Duration::from_secs(5);
                            }
                        },
                        Err(error)=>{tracing::error!(%error,"reload preparation rejected; previous configuration remains active");retry_at=Instant::now()+Duration::from_secs(5);}
                    }
                },
                _=tick.tick()=>{
                    let current=selector.snapshot.load_full();
                    if preparation.is_none() && Instant::now()>=retry_at && manager.due(&current.config.rule_providers){reload_needed=true}
                    if reload_needed && preparation.is_none() {
                        reload_needed=false;
                        let path=config_path.to_owned();let selector=selector.clone();
                        preparation=Some(AbortTask::new(tokio::spawn(async move {prepare_reload(&path,selector).await})));
                    }
                    if let Err(error)=maintenance(&selector,&dns,&bpf,&mut listeners).await {break Err(error)}
                    if listeners.values().any(|l|l.task.is_finished()){break Err(anyhow!("proxy listener stopped unexpectedly"))}
                }
            }
        }
    };
    // A preparation has not written maps or SQLite choices. Cancel it before
    // detaching and awaiting service shutdown; it cannot publish a late result.
    if let Some(mut preparing) = preparation.take() {
        preparing.task.abort();
        let _ = (&mut preparing.task).await;
    }
    // Recover a poisoned mutex for cleanup so tc is detached before any socket.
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
    while let Some(result) = tasks.join_next().await {
        if let Ok(Err(error)) = result {
            tracing::warn!(%error,"service shutdown")
        }
    }
    let _ = (&mut health_task.task).await;
    outcome
}

async fn next_preparation(
    preparation: &mut Option<AbortTask<Result<PreparedReload>>>,
) -> Result<PreparedReload> {
    (&mut preparation
        .as_mut()
        .expect("preparation branch enabled only while present")
        .task)
        .await
        .context("reload preparation task failed")?
}

fn reload_compatible(previous: &Config, next: &Config) -> Result<()> {
    if previous.lan.interface != next.lan.interface
        || previous.lan.address != next.lan.address
        || previous.wan.interface != next.wan.interface
        || previous.storage.path != next.storage.path
        || previous.routing.fwmark != next.routing.fwmark
        || previous.routing.table != next.routing.table
        || previous.dns.listen_port != next.dns.listen_port
        || previous.proxy.port_base != next.proxy.port_base
    {
        bail!(
            "live changes to interfaces, LAN address, database path, routing or listener ports are not yet supported; previous configuration retained"
        )
    }
    Ok(())
}
struct PreparedReload {
    previous: Arc<Snapshot>,
    next: Arc<Snapshot>,
    manager: ProviderManager,
    servers: Vec<(u16, ProxyServer)>,
}
async fn prepare_reload(config_path: &Path, selector: Arc<Selector>) -> Result<PreparedReload> {
    let previous = selector.snapshot.load_full();
    let config = Config::load(config_path)?;
    reload_compatible(&previous.config, &config)?;
    let registry = previous
        .registry
        .prepare(&group_names(&config), Instant::now())?;
    let groups = Arc::new(
        previous
            .groups
            .prepare_reload(&config.groups, &config.nodes)?,
    );
    let mut retired = previous.retired.clone();
    for entry in &registry.removed {
        retired.insert(entry.name.clone(), previous.groups.clone());
    }
    for name in registry.target_map().keys() {
        retired.remove(name);
    }
    // Provider bootstrap uses a private candidate selector. It cannot alter
    // node selection for traffic on the running gateway during a slow download.
    let staged = Arc::new(Selector {
        snapshot: ArcSwap::from_pointee(Snapshot {
            config: config.clone(),
            rules: previous.rules.clone(),
            providers: previous.providers.clone(),
            groups: groups.clone(),
            registry: registry.clone(),
            retired: retired.clone(),
            generation: previous.generation,
        }),
        staging: ArcSwapOption::empty(),
        dns: Mutex::new(
            selector
                .dns
                .lock()
                .map_err(|_| anyhow!("DNS lock poisoned"))?
                .clone(),
        ),
    });
    let mut manager = ProviderManager::new(
        config_path,
        state_dir(&config),
        Arc::new(ProxyDownloader::new(staged)),
    );
    let providers = Arc::new(manager.load(&config.rule_providers).await?);
    let rules = Arc::new(Rules::compile(
        &config.rules,
        &registry.target_map(),
        &providers,
    )?);
    let generation = previous
        .generation
        .checked_add(1)
        .context("rule generation exhausted")?;
    let next = Arc::new(Snapshot {
        config,
        rules,
        providers,
        groups,
        registry,
        retired,
        generation,
    });
    struct NullSink;
    impl DnsMapSink for NullSink {
        fn upsert(&self, _: Ipv4Addr, _: &DnsIpRecord) -> Result<()> {
            Ok(())
        }
    }
    // Validate and compile policy before touching live maps or SQLite choices.
    let _ = DnsState::new(
        dns_snapshot(&next),
        Arc::new(NullSink),
        Arc::new(crate::dns::DirectDnsTransport::default()),
    )?;
    let servers = new_listeners(&next, selector).await?;
    Ok(PreparedReload {
        previous,
        next,
        manager,
        servers,
    })
}

#[derive(Debug)]
struct FatalReloadError(String);
impl std::fmt::Display for FatalReloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "reload rollback failed; gateway must stop: {}", self.0)
    }
}
impl std::error::Error for FatalReloadError {}

/// A failed map write must either restore all previous state or stop the
/// gateway. Reporting a failed rollback as an ordinary rejected reload would
/// keep serving a configuration whose maps and user state no longer agree.
fn transactional_write(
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

struct StagingGuard(Arc<Selector>);
impl Drop for StagingGuard {
    fn drop(&mut self) {
        self.0.staging.store(None);
    }
}

fn candidate_is_current(previous: &Arc<Snapshot>, selector: &Selector) -> bool {
    Arc::ptr_eq(previous, &selector.snapshot.load_full())
}

struct ReloadContext<'a> {
    selector: &'a Arc<Selector>,
    dns: &'a Arc<DnsState>,
    bpf: &'a Arc<Mutex<Bpf>>,
    listeners: &'a mut HashMap<u16, Listener>,
    manager: &'a mut ProviderManager,
    store: &'a Store,
    dhcp: &'a tokio::sync::mpsc::Sender<DhcpUpdate>,
}
async fn commit_reload(prepared: PreparedReload, context: ReloadContext<'_>) -> Result<bool> {
    let ReloadContext {
        selector,
        dns,
        bpf,
        listeners,
        manager,
        store,
        dhcp,
    } = context;
    let PreparedReload {
        previous,
        next,
        manager: next_manager,
        servers,
    } = prepared;
    // Maintenance may release a draining ID without changing rule generation.
    // Do not resurrect a released listener or use an obsolete ID allocation.
    if !candidate_is_current(&previous, selector) {
        return Ok(false);
    }
    let old_choices = store.load_selections().await?;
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
    next.groups.persist_choices().await?;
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
                maps.apply_cidr(&cidrs(&next.rules))?;
            }
            dns.update_snapshot(dns_snapshot(&next))?;
            bpf.lock()
                .map_err(|_| anyhow!("BPF lock poisoned"))?
                .set_config(bpf_config(&next))
        },
        || restore_maps(&previous, &next, dns, bpf),
    );
    let dhcp_attempted = applied.is_ok();
    let applied = match applied {
        Ok(()) => match update_dhcp(dhcp, &next.config).await {
            Ok(()) => Ok(()),
            Err(error) => match restore_maps(&previous, &next, dns, bpf) {
                Ok(()) => Err(error),
                Err(rollback) => Err(FatalReloadError(format!(
                    "DHCP update: {error}; map restore: {rollback}"
                ))
                .into()),
            },
        },
        Err(error) => Err(error),
    };
    if let Err(error) = applied {
        drop(staging);
        let mut failures = Vec::new();
        if dhcp_attempted && let Err(restore) = update_dhcp(dhcp, &previous.config).await {
            failures.push(format!("DHCP: {restore}"));
        }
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
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if let Err(restore) = store.replace_selections(old_choices, now).await {
            failures.push(format!("SQLite: {restore}"));
        }
        if error.is::<FatalReloadError>() || !failures.is_empty() {
            return Err(FatalReloadError(format!("{error}; {}", failures.join("; "))).into());
        }
        return Err(error);
    }
    selector.snapshot.store(next.clone());
    drop(staging);
    *manager = next_manager;
    tracing::info!(
        generation = next.generation,
        "rules/groups/configuration updated; existing flows remain pinned"
    );
    Ok(true)
}

async fn update_dhcp(
    sender: &tokio::sync::mpsc::Sender<DhcpUpdate>,
    config: &Config,
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (tx, rx) = tokio::sync::oneshot::channel();
        sender
            .send(DhcpUpdate {
                config: config.dhcp.clone(),
                lan: config.lan.clone(),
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
fn restore_maps(
    previous: &Snapshot,
    next: &Snapshot,
    dns: &DnsState,
    bpf: &Arc<Mutex<Bpf>>,
) -> Result<()> {
    let mut failures = Vec::new();
    // Restore DNS first while candidate sockets can still accept any reply
    // already in flight, then withdraw candidate map targets and ports.
    if let Err(error) = dns.update_snapshot(dns_snapshot(previous)) {
        failures.push(format!("DNS: {error}"));
    }
    match bpf.lock() {
        Ok(mut maps) => {
            if let Err(error) = maps.apply_cidr(&cidrs(&previous.rules)) {
                failures.push(format!("CIDR: {error}"));
            }
            if let Err(error) = maps.set_config(bpf_config(previous)) {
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

async fn maintenance(
    selector: &Arc<Selector>,
    dns: &Arc<DnsState>,
    bpf: &Arc<Mutex<Bpf>>,
    listeners: &mut HashMap<u16, Listener>,
) -> Result<()> {
    let current = selector.snapshot.load_full();
    let active = {
        let mut maps = bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
        maps.cleanup(
            monotonic_ns()?,
            nanos(current.config.flow.tcp_idle),
            nanos(current.config.flow.udp_idle),
        )?;
        maps.flows()?
            .into_iter()
            .map(|(_, flow)| flow.target)
            .collect::<BTreeSet<_>>()
    };
    dns.clean_expired()?;
    let mut registry = current.registry.clone();
    let released =
        registry.release_drained(&active, Instant::now(), current.config.flow.group_drain_max);
    if released.is_empty() {
        return Ok(());
    }
    let mut retired = current.retired.clone();
    for entry in released {
        if entry.forced {
            bpf.lock()
                .map_err(|_| anyhow!("BPF lock poisoned"))?
                .remove_target_flows(entry.target)?;
        }
        if let Some(listener) = listeners.remove(&entry.target) {
            listener.stop().await?
        }
        // Remove any recovery write raced with forced shutdown before ID reuse.
        let mut maps = bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
        maps.remove_target_flows(entry.target)?;
        maps.set_group_port(entry.id as u32, 0)?;
        retired.remove(&entry.name);
    }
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

struct GatewayMetrics {
    selector: Arc<Selector>,
    bpf: Arc<Mutex<Bpf>>,
    dns: Arc<DnsState>,
    store: Store,
}
impl MetricsSource for GatewayMetrics {
    fn render(&self) -> MetricsFuture<'_> {
        Box::pin(async move {
            let snapshot = self.selector.snapshot.load_full();
            let mut text = String::new();
            let (stats, flows) = {
                let maps = self.bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
                (maps.stats()?, maps.flows()?)
            };
            let names: BTreeMap<_, _> = snapshot
                .registry
                .all_entries()
                .into_iter()
                .map(|e| (e.target, e.name))
                .collect();
            let target = |id: u16| match id {
                0 => "DIRECT".into(),
                1 => "REJECT".into(),
                _ => names
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| format!("group-{id}")),
            };
            for (key, stats) in stats {
                let rule = snapshot
                    .rules
                    .rule_labels()
                    .get(key.rule_id as usize)
                    .cloned()
                    .unwrap_or_else(|| "recovered".into());
                let labels = [("rule", rule), ("target", target(key.target))];
                sample(
                    &mut text,
                    "xgateway_rule_hits_total",
                    &labels,
                    stats.packets,
                );
                sample(&mut text, "xgateway_rule_bytes_total", &labels, stats.bytes);
            }
            let mut group_traffic = BTreeMap::<String, (u64, u64)>::new();
            let mut node_traffic = BTreeMap::<String, (u64, u64)>::new();
            for traffic in crate::proxy::traffic_snapshot() {
                let bytes = traffic
                    .bytes_from_client
                    .saturating_add(traffic.bytes_to_client);
                for (table, name) in [
                    (&mut group_traffic, traffic.group),
                    (&mut node_traffic, traffic.node),
                ] {
                    let counters = table.entry(name).or_default();
                    counters.0 = counters.0.saturating_add(traffic.hits);
                    counters.1 = counters.1.saturating_add(bytes);
                }
            }
            for (group, (hits, bytes)) in group_traffic {
                let labels = [("group", group)];
                sample(&mut text, "xgateway_group_hits_total", &labels, hits);
                sample(&mut text, "xgateway_group_bytes_total", &labels, bytes);
            }
            for (node, (hits, bytes)) in node_traffic {
                let labels = [("node", node)];
                sample(&mut text, "xgateway_node_hits_total", &labels, hits);
                sample(&mut text, "xgateway_node_bytes_total", &labels, bytes);
            }
            for group in &snapshot.config.groups {
                if let Some(member) = snapshot.groups.selected_member(&group.name) {
                    sample(
                        &mut text,
                        "xgateway_group_selected",
                        &[("group", group.name.clone()), ("member", member)],
                        1,
                    )
                }
            }
            for (node, health) in snapshot.groups.node_health() {
                let labels = [("node", node)];
                sample(
                    &mut text,
                    "xgateway_node_up",
                    &labels,
                    u8::from(health.available),
                );
                if let Some(latency) = health.latency {
                    sample(
                        &mut text,
                        "xgateway_node_latency_ms",
                        &labels,
                        latency.as_secs_f64() * 1000.0,
                    )
                }
            }
            for ((upstream, rcode), total) in self.dns.query_totals()? {
                sample(
                    &mut text,
                    "xgateway_dns_queries_total",
                    &[("upstream", upstream), ("rcode", rcode.to_string())],
                    total,
                )
            }
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
            sample(
                &mut text,
                "xgateway_dhcp_leases_active",
                &[],
                self.store.load_leases(now).await?.len(),
            );
            let mut counts: BTreeMap<(u8, u16), usize> = BTreeMap::new();
            let mut stale = 0;
            for (key, flow) in flows {
                *counts.entry((key.proto, flow.target)).or_default() += 1;
                if flow.generation != snapshot.generation {
                    stale += 1
                }
            }
            for ((proto, id), count) in counts {
                sample(
                    &mut text,
                    "xgateway_flows",
                    &[
                        (
                            "proto",
                            if proto == 6 {
                                "tcp".into()
                            } else {
                                "udp".into()
                            },
                        ),
                        ("target", target(id)),
                    ],
                    count,
                )
            }
            sample(&mut text, "xgateway_flows_stale_generation", &[], stale);
            Ok(text)
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn monotonic_clock_is_shared_and_increases() {
        let a = monotonic_ns().unwrap();
        let b = monotonic_ns().unwrap();
        assert!(b >= a);
        assert!(b < xgateway_common::CLOSING);
    }
    #[test]
    fn reload_network_fields_reject_before_publication() {
        let old = Config::parse(include_str!("../../config.example.yaml")).unwrap();
        let mut next = old.clone();
        next.routing.fwmark += 1;
        assert!(reload_compatible(&old, &next).is_err());
        next = old.clone();
        next.rules = vec!["MATCH,DIRECT".into()];
        assert!(reload_compatible(&old, &next).is_ok());
    }
    #[test]
    fn lpm_keys_keep_network_byte_order() {
        let rules = Rules::compile(
            &["IP-CIDR,10.0.0.0/8,DIRECT".into(), "MATCH,REJECT".into()],
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap();
        let entry = cidrs(&rules)[0];
        assert_eq!(entry.0.address.to_ne_bytes(), [10, 0, 0, 0]);
        assert_eq!(entry.0.prefix_len, 8);
    }
}

#[cfg(test)]
mod reload_tests {
    use super::*;
    use crate::config::{GroupConfig, GroupKind};
    use tokio::sync::oneshot;

    fn snapshot(config: Config) -> Arc<Snapshot> {
        let registry = GroupRegistry::from_names(&group_names(&config), Instant::now()).unwrap();
        let groups = Arc::new(GroupManager::new(&config.groups, &config.nodes).unwrap());
        let rules = Arc::new(
            Rules::compile(&config.rules, &registry.target_map(), &BTreeMap::new()).unwrap(),
        );
        Arc::new(Snapshot {
            config,
            rules,
            providers: Arc::new(BTreeMap::new()),
            groups,
            registry,
            retired: BTreeMap::new(),
            generation: 1,
        })
    }
    fn config() -> Config {
        Config::parse(include_str!("../../config.example.yaml")).unwrap()
    }
    fn selector(snapshot: Arc<Snapshot>) -> Arc<Selector> {
        Arc::new(Selector {
            snapshot: ArcSwap::from(snapshot),
            staging: ArcSwapOption::empty(),
            dns: Mutex::new(Weak::new()),
        })
    }

    #[test]
    fn staging_serves_new_groups_before_publication_and_clears_on_rollback() {
        let live = snapshot(config());
        let selector = selector(live.clone());
        let mut next_config = live.config.clone();
        next_config.groups.push(GroupConfig {
            name: "added".into(),
            kind: GroupKind::Select {
                members: vec!["jp1".into()],
                default: "jp1".into(),
            },
        });
        let next = snapshot(next_config);
        let client = "10.88.0.100:5555".parse().unwrap();
        let destination = "1.1.1.1:53".parse().unwrap();
        assert!(selector.select("added", client, destination).is_err());
        selector.staging.store(Some(next.clone()));
        let guard = StagingGuard(selector.clone());
        assert_eq!(
            selector
                .select("added", client, destination)
                .unwrap()
                .node
                .name,
            "jp1"
        );
        assert!(Arc::ptr_eq(&selector.snapshot.load_full(), &live));
        drop(guard);
        assert!(selector.select("added", client, destination).is_err());
        selector.staging.store(Some(next.clone()));
        let guard = StagingGuard(selector.clone());
        selector.snapshot.store(next);
        drop(guard);
        assert_eq!(
            selector
                .select("added", client, destination)
                .unwrap()
                .node
                .name,
            "jp1"
        );
        assert!(selector.staging.load_full().is_none());
    }

    #[test]
    fn hostname_selector_uses_domain_hash_and_preserves_ipv4_scope() {
        let live = snapshot(config());
        let selector = selector(live.clone());
        let client = "10.88.0.101:1000".parse::<SocketAddr>().unwrap();
        let mut chosen = BTreeSet::new();
        for number in 0..64 {
            let domain = format!("site-{number}.example");
            let expected = live
                .groups
                .select_node(
                    "lb",
                    Ipv4Addr::new(10, 88, 0, 101),
                    Ipv4Addr::UNSPECIFIED,
                    Some(&domain),
                )
                .unwrap();
            let actual = selector
                .select_hostname("lb", client, &domain, 443)
                .unwrap();
            assert_eq!(actual.node.name, expected.name);
            chosen.insert(actual.node.name.clone());
        }
        assert_eq!(chosen.len(), 2);
        assert!(
            selector
                .select_hostname("lb", "[::1]:1000".parse().unwrap(), "site.example", 443)
                .is_err()
        );
    }

    #[test]
    fn partial_map_transaction_restores_old_data_and_failed_restore_is_fatal() {
        let maps =
            std::cell::RefCell::new(BTreeMap::from([("CIDR", 0), ("DNS_IP", 0), ("CONFIG", 1)]));
        let failed = transactional_write(
            || {
                maps.borrow_mut().insert("CIDR", 2);
                maps.borrow_mut().insert("DNS_IP", 2);
                bail!("injected CONFIG failure")
            },
            || {
                *maps.borrow_mut() = BTreeMap::from([("CIDR", 0), ("DNS_IP", 0), ("CONFIG", 1)]);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!failed.is::<FatalReloadError>());
        assert_eq!(
            *maps.borrow(),
            BTreeMap::from([("CIDR", 0), ("DNS_IP", 0), ("CONFIG", 1)])
        );
        let failed = transactional_write(
            || bail!("injected DNS failure"),
            || bail!("injected restoration failure"),
        )
        .unwrap_err();
        assert!(failed.is::<FatalReloadError>());
    }

    #[tokio::test]
    async fn prepared_rules_do_not_publish_until_commit_and_invalid_rules_preserve_live() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("config.yaml");
        let original = include_str!("../../config.example.yaml");
        let live = snapshot(config());
        let selector = selector(live.clone());
        tokio::fs::write(&path, original.replace("MATCH,proxy", "MATCH,DIRECT"))
            .await
            .unwrap();
        let prepared = prepare_reload(&path, selector.clone()).await.unwrap();
        assert_eq!(prepared.next.generation, 2);
        assert_eq!(prepared.next.rules.default_decision().target, 0);
        assert!(prepared.servers.is_empty());
        assert!(Arc::ptr_eq(&live, &selector.snapshot.load_full()));
        assert!(selector.staging.load_full().is_none());
        tokio::fs::write(
            &path,
            original.replace("MATCH,proxy", "MATCH,unknown-group"),
        )
        .await
        .unwrap();
        assert!(prepare_reload(&path, selector.clone()).await.is_err());
        assert!(Arc::ptr_eq(&live, &selector.snapshot.load_full()));
    }

    #[test]
    fn maintenance_registry_release_invalidates_preparation_without_generation_change() {
        let initial = snapshot(config());
        let mut draining = initial
            .registry
            .prepare(&["auto".into(), "lb".into()], Instant::now())
            .unwrap();
        let captured = Arc::new(Snapshot {
            config: initial.config.clone(),
            rules: initial.rules.clone(),
            providers: initial.providers.clone(),
            groups: initial.groups.clone(),
            registry: draining.clone(),
            retired: BTreeMap::from([("proxy".into(), initial.groups.clone())]),
            generation: 1,
        });
        let selector = selector(captured.clone());
        assert!(candidate_is_current(&captured, &selector));
        let released =
            draining.release_drained(&BTreeSet::new(), Instant::now(), Duration::from_secs(86400));
        assert_eq!(released.len(), 1);
        selector.snapshot.store(Arc::new(Snapshot {
            config: captured.config.clone(),
            rules: captured.rules.clone(),
            providers: captured.providers.clone(),
            groups: captured.groups.clone(),
            registry: draining,
            retired: BTreeMap::new(),
            generation: 1,
        }));
        assert_eq!(
            selector.snapshot.load_full().generation,
            captured.generation
        );
        assert!(!candidate_is_current(&captured, &selector));
    }

    #[tokio::test]
    async fn dhcp_update_waits_for_acknowledgment_and_propagates_rejection() {
        let (tx, mut commands) = tokio::sync::mpsc::channel(4);
        let mut desired = config();
        desired.dhcp.lease = Duration::from_secs(3600);
        let actor = tokio::spawn(async move {
            let command: DhcpUpdate = commands.recv().await.unwrap();
            assert_eq!(command.config.lease, Duration::from_secs(3600));
            command
                .result
                .send(Err(anyhow!("injected lease ownership rejection")))
                .unwrap();
        });
        let error = update_dhcp(&tx, &desired).await.unwrap_err();
        assert!(error.to_string().contains("ownership rejection"));
        actor.await.unwrap();
        let (tx, mut commands) = tokio::sync::mpsc::channel(4);
        let desired = config();
        let task = tokio::spawn(async move { update_dhcp(&tx, &desired).await });
        let command: DhcpUpdate = commands.recv().await.unwrap();
        assert!(!task.is_finished());
        command.result.send(Ok(())).unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn dhcp_actor_disappearance_rejects_reload_instead_of_publishing() {
        let (tx, receiver) = tokio::sync::mpsc::channel::<DhcpUpdate>(4);
        drop(receiver);
        assert!(update_dhcp(&tx, &config()).await.is_err());
        let (tx, mut receiver) = tokio::sync::mpsc::channel::<DhcpUpdate>(4);
        let task = tokio::spawn(async move {
            let command = receiver.recv().await.unwrap();
            drop(command.result);
        });
        let error = update_dhcp(&tx, &config()).await.unwrap_err();
        assert!(error.to_string().contains("acknowledging"));
        task.await.unwrap();
    }
    struct Dropped(Option<oneshot::Sender<()>>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }

    #[tokio::test]
    async fn listener_drop_aborts_tasks_instead_of_detaching_them() {
        let (started_tx, started_rx) = oneshot::channel();
        let (dropped_tx, dropped_rx) = oneshot::channel();
        let (shutdown, _) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _dropped = Dropped(Some(dropped_tx));
            let _ = started_tx.send(());
            std::future::pending::<Result<()>>().await
        });
        let listener = Listener { shutdown, task };
        started_rx.await.unwrap();
        drop(listener);
        tokio::time::timeout(Duration::from_secs(1), dropped_rx)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn shutdown_remains_responsive_during_pending_preparation() {
        let (started_tx, started_rx) = oneshot::channel();
        let (dropped_tx, dropped_rx) = oneshot::channel();
        let (stop_tx, mut stop_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _dropped = Dropped(Some(dropped_tx));
            let _ = started_tx.send(());
            std::future::pending::<Result<PreparedReload>>().await
        });
        let mut preparation = Some(AbortTask::new(task));
        started_rx.await.unwrap();
        stop_tx.send(()).unwrap();
        tokio::select! {
            _=&mut stop_rx=>{drop(preparation.take());},
            _=next_preparation(&mut preparation)=>panic!("preparation unexpectedly completed"),
        }
        tokio::time::timeout(Duration::from_secs(1), dropped_rx)
            .await
            .unwrap()
            .unwrap();
    }
}
