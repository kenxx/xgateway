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
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::watch,
    task::{JoinHandle, JoinSet},
};
#[path = "runtime_api.rs"]
mod management;
#[path = "runtime_api_resources.rs"]
mod resources;
use crate::api::{
    self, Backend, Command,
    auth::Identity,
    candidates::{self, Fetch, FileInput, Inputs, Source},
    host::HostManager,
    persistence::{ApiError, CommitIntent, ControlStore, NewIntent, NewOperation},
    snapshots::SnapshotCache,
};
use management::{GatewayApi, KernelFlowControl};
use serde_json::{Value, json};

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
    sessions: Arc<crate::proxy::SessionRegistry>,
    flow_control: Arc<KernelFlowControl>,
    history: Mutex<BTreeMap<u32, Arc<Snapshot>>>,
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
        let attribution = crate::proxy::SessionAttribution {
            node_definition_id: crate::proxy::node_definition_id(&node),
            ..Default::default()
        };
        Ok(SelectedNode {
            node,
            groups,
            attribution,
        })
    }
    fn select_flow(
        &self,
        group: &str,
        client: SocketAddr,
        destination: SocketAddr,
        protocol: crate::proxy::SessionProtocol,
    ) -> Result<SelectedNode> {
        let key = management::flow_key(protocol, client, destination)?;
        let evidence = self
            .flow_control
            .bpf
            .lock()
            .map_err(|_| anyhow!("BPF bridge poisoned"))?
            .upgrade()
            .map(|bpf| {
                bpf.lock()
                    .map_err(|_| anyhow!("BPF lock poisoned"))?
                    .flow_identity(key)
            })
            .transpose()?
            .flatten();
        let history = self
            .history
            .lock()
            .map_err(|_| anyhow!("history lock poisoned"))?;
        let historical = evidence.and_then(|flow| history.get(&flow.generation).cloned());
        drop(history);
        let groups = historical
            .as_ref()
            .filter(|snapshot| {
                evidence.is_some_and(|flow| {
                    snapshot.registry.target_map().get(group) == Some(&flow.target)
                })
            })
            .map_or_else(
                || self.groups_for(group),
                |snapshot| Ok(snapshot.groups.clone()),
            )?;
        let (SocketAddr::V4(client_v4), SocketAddr::V4(destination_v4)) = (client, destination)
        else {
            bail!("only IPv4 proxy connections are supported")
        };
        let domain = self
            .dns
            .lock()
            .map_err(|_| anyhow!("DNS selector lock poisoned"))?
            .upgrade()
            .map(|dns| dns.domain_for_ip(*destination_v4.ip()))
            .transpose()?
            .flatten();
        let node = groups.select_node(
            group,
            *client_v4.ip(),
            *destination_v4.ip(),
            domain.as_deref(),
        )?;
        let attribution = crate::proxy::SessionAttribution {
            expected_flow_cookie: evidence.map(|flow| flow.cookie),
            config_generation: evidence
                .filter(|flow| flow.generation != 0)
                .map(|flow| flow.generation),
            rule_index: evidence
                .filter(|flow| flow.rule_id != u16::MAX)
                .map(|flow| u32::from(flow.rule_id)),
            rule_text: historical.as_ref().and_then(|snapshot| {
                evidence.and_then(|flow| {
                    snapshot
                        .rules
                        .rule_labels()
                        .get(flow.rule_id as usize)
                        .cloned()
                })
            }),
            domain_source: domain
                .as_ref()
                .map(|_| "dns_mapping_observed_at_accept".into()),
            domain,
            node_definition_id: crate::proxy::node_definition_id(&node),
        };
        Ok(SelectedNode {
            node,
            groups,
            attribution,
        })
    }
    fn select_preview(
        &self,
        group: &str,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> Result<SelectedNode> {
        // Independent scheduler state prevents diagnostic DNS/provider requests
        // from advancing live round robin or reporting passive node failures.
        let groups = Arc::new(self.groups_for(group)?.diagnostic_clone());
        let (SocketAddr::V4(client), SocketAddr::V4(destination)) = (client, destination) else {
            bail!("only IPv4 proxy connections are supported")
        };
        let domain = self
            .dns
            .lock()
            .map_err(|_| anyhow!("DNS selector lock poisoned"))?
            .upgrade()
            .map(|dns| dns.domain_for_ip(*destination.ip()))
            .transpose()?
            .flatten();
        let node = groups.select_node(group, *client.ip(), *destination.ip(), domain.as_deref())?;
        Ok(SelectedNode {
            attribution: crate::proxy::SessionAttribution {
                node_definition_id: crate::proxy::node_definition_id(&node),
                ..Default::default()
            },
            node,
            groups,
        })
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
        let attribution = crate::proxy::SessionAttribution {
            node_definition_id: crate::proxy::node_definition_id(&node),
            ..Default::default()
        };
        Ok(SelectedNode {
            node,
            groups,
            attribution,
        })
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
                xgateway_common::DnsEntry::new_at_generation(
                    record.target,
                    record.rule_id,
                    expiry,
                    record.generation,
                ),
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
fn cidrs(
    rules: &Rules,
    generation: u32,
) -> Vec<(xgateway_common::CidrPrefix, xgateway_common::CidrEntry)> {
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
                    generation,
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
    let root = FileInput::read(path)?;
    let config = Config::parse(std::str::from_utf8(&root.bytes)?)?;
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
        sessions: crate::proxy::SessionRegistry::new(crate::api::candidates::opaque_id("inst")),
        flow_control: Arc::new(KernelFlowControl::default()),
        history: Mutex::new(BTreeMap::new()),
    });
    let inputs = candidates::prepare(
        Source::Frozen {
            config: Box::new(config.clone()),
            root,
            verify_root: true,
        },
        path,
        &state_dir(&config).join("providers"),
        Arc::new(ProxyDownloader::new(selector)),
        Fetch::Validate,
        &rand::random(),
    )
    .await?;
    let _tokens = candidates::token_set(&inputs)?;
    let providers = inputs.providers;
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
        selector.sessions.unblock_target(entry.target);
        result.push((
            entry.target,
            ProxyServer::bind_managed(
                entry.name.clone(),
                entry.target,
                address,
                selector.clone(),
                next.config.flow.udp_idle,
                selector.sessions.clone(),
                selector.flow_control.clone(),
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

fn local_management_endpoints(
    config: &Config,
    metrics: Option<std::net::SocketAddrV4>,
) -> Result<Vec<(Ipv4Addr, u16)>> {
    let mut listeners = config
        .api
        .as_ref()
        .and_then(|api| api.listen)
        .into_iter()
        .chain(metrics)
        .collect::<Vec<_>>();
    listeners.sort();
    listeners.dedup();
    if !listeners
        .iter()
        .any(|listener| listener.ip().is_unspecified())
    {
        return Ok(listeners
            .into_iter()
            .map(|listener| (*listener.ip(), listener.port()))
            .collect());
    }
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    struct Addresses(*mut libc::ifaddrs);
    impl Drop for Addresses {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _addresses = Addresses(head);
    let mut locals = BTreeSet::new();
    let mut next = head;
    while !next.is_null() {
        // getifaddrs owns each sockaddr until freeifaddrs; family guards casts.
        let entry = unsafe { &*next };
        if !entry.ifa_addr.is_null()
            && unsafe { (*entry.ifa_addr).sa_family } == libc::AF_INET as u16
        {
            let address = unsafe { &*(entry.ifa_addr.cast::<libc::sockaddr_in>()) };
            locals.insert(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()));
        }
        next = entry.ifa_next;
    }
    let mut endpoints = BTreeSet::new();
    for listener in listeners {
        if listener.ip().is_unspecified() {
            for address in &locals {
                endpoints.insert((*address, listener.port()));
            }
        } else {
            endpoints.insert((*listener.ip(), listener.port()));
        }
    }
    Ok(endpoints.into_iter().collect())
}

fn refresh_local_management(api: &GatewayApi) -> Result<()> {
    let endpoints =
        local_management_endpoints(&api.selector.snapshot.load_full().config, api.metrics_addr)?;
    api.bpf
        .lock()
        .map_err(|_| anyhow!("BPF map lock poisoned"))?
        .set_local_tcp_endpoints(&endpoints)
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct EffectiveRecord {
    fingerprint: String,
    staging_path: PathBuf,
    manifest_sha256: String,
    generation: u32,
    #[serde(default)]
    group_targets: BTreeMap<String, u16>,
}

struct Bootstrap {
    inputs: Inputs,
    previous: Option<EffectiveRecord>,
    recovering: Option<CommitIntent>,
    recovered: bool,
    generation: u32,
    group_targets: BTreeMap<String, u16>,
}

fn input_fingerprint(inputs: &Inputs) -> Result<String> {
    // Only stored privately. Public candidate digests stay process-keyed HMACs.
    let files: Vec<_> = inputs
        .local
        .iter()
        .map(|f| (f.path.to_string_lossy().into_owned(), f.sha256.clone()))
        .collect();
    let providers: BTreeMap<_, _> = inputs
        .provider_bytes
        .iter()
        .map(|(name, bytes)| (name.clone(), candidates::sha256(bytes)))
        .collect();
    Ok(candidates::sha256(&serde_json::to_vec(&(
        inputs.root.sha256.clone(),
        files,
        providers,
    ))?))
}

async fn effective_record(store: &Store) -> Result<Option<EffectiveRecord>> {
    use rusqlite::OptionalExtension;
    store.with_connection(|connection| {
        connection.execute_batch("CREATE TABLE IF NOT EXISTS runtime_effective (singleton INTEGER PRIMARY KEY CHECK(singleton=1), document TEXT NOT NULL)")?;
        let document: Option<String> = connection.query_row("SELECT document FROM runtime_effective WHERE singleton=1", [], |row| row.get(0)).optional()?;
        document.map(|document| Ok(serde_json::from_str(&document)?)).transpose()
    }).await
}

fn invalid_overrides(config: &Config, selections: HashMap<String, String>) -> Vec<String> {
    selections.into_iter().filter_map(|(name,member)| {
        let valid=config.groups.iter().find(|group|group.name==name).is_some_and(|group|matches!(&group.kind,crate::config::GroupKind::Select{members,..} if members.contains(&member)));
        (!valid).then_some(name)
    }).collect()
}
fn remove_invalid_overrides(tx: &rusqlite::Transaction<'_>, groups: &[String]) -> Result<()> {
    let revision: String = tx.query_row(
        "SELECT control_revision FROM control_metadata WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    for group in groups {
        tx.execute("DELETE FROM group_selection WHERE group_name=?1", [group])?;
        tx.execute("INSERT INTO control_selection_revision(group_name,revision) VALUES(?1,?2) ON CONFLICT(group_name) DO UPDATE SET revision=excluded.revision",rusqlite::params![group,revision])?;
    }
    Ok(())
}

fn write_effective_record(tx: &rusqlite::Transaction<'_>, record: &EffectiveRecord) -> Result<()> {
    tx.execute("INSERT INTO runtime_effective(singleton,document) VALUES(1,?1) ON CONFLICT(singleton) DO UPDATE SET document=excluded.document", [serde_json::to_string(record)?])?;
    Ok(())
}

fn staged_record(
    inputs: &Inputs,
    path: PathBuf,
    generation: u32,
    group_targets: BTreeMap<String, u16>,
) -> Result<EffectiveRecord> {
    Ok(EffectiveRecord {
        group_targets,
        fingerprint: input_fingerprint(inputs)?,
        manifest_sha256: candidates::sha256(&std::fs::read(path.join("manifest.json"))?),
        staging_path: path,
        generation,
    })
}

/// Recovery reads only the fsynced, privately owned snapshot named by an intent.
/// It never refetches providers or substitutes current token/config bytes.
fn restore_staged(intent: &CommitIntent, config_path: &Path, data_dir: &Path) -> Result<Inputs> {
    use std::os::unix::fs::MetadataExt;
    let directory = PathBuf::from(
        intent.after["staging_path"]
            .as_str()
            .context("missing recovery staging path")?,
    );
    let expected_manifest = intent.after["manifest_sha256"]
        .as_str()
        .context("missing recovery manifest hash")?;
    let root = data_dir
        .join("control-staging")
        .canonicalize()
        .context("recovery staging directory missing")?;
    let canonical = directory.canonicalize()?;
    anyhow::ensure!(
        canonical.parent() == Some(root.as_path()),
        "recovery staging path escapes state directory"
    );
    let metadata = std::fs::symlink_metadata(&directory)?;
    anyhow::ensure!(
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "recovery directory is not private"
    );
    let manifest_path = directory.join("manifest.json");
    let metadata = std::fs::symlink_metadata(&manifest_path)?;
    anyhow::ensure!(
        metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.len() <= 1024 * 1024
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "recovery manifest is not private"
    );
    let manifest_bytes = std::fs::read(&manifest_path)?;
    anyhow::ensure!(
        candidates::sha256(&manifest_bytes) == expected_manifest,
        "recovery manifest checksum mismatch"
    );
    let manifest: Vec<Value> = serde_json::from_slice(&manifest_bytes)?;
    anyhow::ensure!(
        !manifest.is_empty() && manifest.len() <= 8192,
        "invalid recovery manifest length"
    );
    let mut names = BTreeSet::new();
    let mut restored = BTreeMap::new();
    let mut bytes_total = 0usize;
    for (index, row) in manifest.iter().enumerate() {
        let name = row["name"]
            .as_str()
            .context("invalid recovery input name")?;
        anyhow::ensure!(names.insert(name.to_owned()), "duplicate recovery input");
        let filename = row["file"]
            .as_str()
            .context("invalid recovery input filename")?;
        anyhow::ensure!(
            filename == format!("input-{index}"),
            "invalid recovery input path"
        );
        let path = directory.join(filename);
        let metadata = std::fs::symlink_metadata(&path)?;
        anyhow::ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() <= 64 * 1024 * 1024
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o077 == 0,
            "recovery input is not private"
        );
        let bytes = Arc::new(std::fs::read(&path)?);
        let sha256 = candidates::sha256(&bytes);
        anyhow::ensure!(
            row["sha256"].as_str() == Some(sha256.as_str()),
            "recovery input checksum mismatch"
        );
        bytes_total = bytes_total
            .checked_add(bytes.len())
            .context("recovery size overflow")?;
        anyhow::ensure!(
            bytes_total <= 256 * 1024 * 1024,
            "recovery input size exceeds limit"
        );
        restored.insert(name.to_owned(), (bytes, sha256));
    }
    let (root_bytes, root_sha256) = restored
        .remove("config")
        .context("recovery config input missing")?;
    let config = Config::parse(std::str::from_utf8(&root_bytes)?)?;
    let root_input = FileInput {
        path: config_path.to_owned(),
        bytes: root_bytes,
        sha256: root_sha256,
    };
    let base = config_path.parent().unwrap_or(Path::new("."));
    let mut local = Vec::new();
    let mut provider_bytes = BTreeMap::new();
    let mut providers = BTreeMap::new();
    for (name, spec) in &config.rule_providers {
        let key = format!("provider:{name}");
        let (bytes, _) = restored
            .remove(&key)
            .context("recovery provider input missing")?;
        providers.insert(
            name.clone(),
            crate::providers::parse_provider(spec, &bytes)?,
        );
        provider_bytes.insert(name.clone(), bytes);
        if let Some(path) = &spec.path {
            let path = base.join(path);
            if local.iter().any(|input: &FileInput| input.path == path) {
                continue;
            }
            let (bytes, sha256) = restored
                .remove(&path.to_string_lossy().into_owned())
                .context("recovery local provider input missing")?;
            local.push(FileInput {
                path,
                bytes,
                sha256,
            });
        }
    }
    if let Some(api) = &config.api {
        for token in &api.tokens {
            let path = if token.token_file.is_absolute() {
                token.token_file.clone()
            } else {
                base.join(&token.token_file)
            };
            if !local.iter().any(|input| input.path == path) {
                let (bytes, sha256) = restored
                    .remove(&path.to_string_lossy().into_owned())
                    .context("recovery token input missing")?;
                local.push(FileInput {
                    path,
                    bytes,
                    sha256,
                });
            }
        }
    }
    anyhow::ensure!(restored.is_empty(), "unexpected recovery inputs");
    local.sort_by(|a, b| a.path.cmp(&b.path));
    let inputs = Inputs {
        config,
        root: root_input,
        local,
        providers: Arc::new(providers),
        provider_bytes,
        provider_errors: BTreeMap::new(),
        verify_root: false,
        digest: intent.after["candidate_digest"]
            .as_str()
            .unwrap_or("recovered")
            .to_owned(),
        bytes: bytes_total,
    };
    candidates::token_set(&inputs)?;
    Ok(inputs)
}

async fn bootstrap_inputs(
    config_path: &Path,
    selector: &Arc<Selector>,
    control: &ControlStore,
    digest_key: &[u8; 32],
) -> Result<Bootstrap> {
    let previous = effective_record(control.store()).await?;
    let current = selector.snapshot.load_full();
    let pending = control.pending_intents().await?;
    if let Some(intent) = pending.into_iter().find(|intent| intent.domain == "config") {
        match restore_staged(&intent, config_path, state_dir(&current.config)) {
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
    let root = FileInput::read(config_path)?;
    let config = Config::parse(std::str::from_utf8(&root.bytes)?)?;
    anyhow::ensure!(
        config.storage.path == current.config.storage.path,
        "source_changed: storage path changed during startup"
    );
    let private = private_selector(&config, selector)?;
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
    let fingerprint = input_fingerprint(&inputs)?;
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

async fn prepare_bootstrap_publication(
    api: &Arc<GatewayApi>,
    bootstrap: &mut Bootstrap,
) -> Result<()> {
    if bootstrap.recovering.is_some() {
        return Ok(());
    }
    bootstrap.inputs.verify_sources()?;
    let generation = bootstrap.generation;
    let current = api.control.metadata().await?.config_generation;
    if bootstrap.previous.as_ref().is_some_and(|record| {
        record.fingerprint == input_fingerprint(&bootstrap.inputs).unwrap_or_default()
            && current == generation
    }) {
        return Ok(());
    }
    let staging = bootstrap.inputs.stage(
        &state_dir(&bootstrap.inputs.config).join("control-staging"),
        &candidates::opaque_id("startup"),
    )?;
    let record = staged_record(
        &bootstrap.inputs,
        staging.clone(),
        generation,
        bootstrap.group_targets.clone(),
    )?;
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

async fn publish_bootstrap(
    api: &Arc<GatewayApi>,
    bootstrap: &Bootstrap,
    manager: &mut ProviderManager,
) -> Result<()> {
    manager
        .publish_frozen(
            &bootstrap.inputs.config.rule_providers,
            &bootstrap.inputs.provider_bytes,
        )
        .await?;
    if let Some(intent) = &bootstrap.recovering {
        let record = staged_record(
            &bootstrap.inputs,
            PathBuf::from(
                intent.after["staging_path"]
                    .as_str()
                    .context("recovery path missing")?,
            ),
            bootstrap.generation,
            bootstrap.group_targets.clone(),
        )?;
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

async fn automatic_command(
    api: Arc<GatewayApi>,
    actor: String,
    path: &str,
    body: Value,
) -> api::ApiResult<Value> {
    let generation = api.selector.snapshot.load_full().generation;
    let request_id = candidates::opaque_id("req");
    let accepted = api
        .control
        .accept_operation(NewOperation {
            operation_type: if path.contains("providers") {
                "provider.update"
            } else if path.contains("reload") {
                "config.reload"
            } else {
                "config.validate"
            }
            .into(),
            actor: actor.clone(),
            credential_revision: None,
            request_id: request_id.clone(),
            base_generation: generation,
            idempotency_key: None,
            signature: candidates::sha256(
                &serde_json::to_vec(&(path, &body))
                    .map_err(|error| api::map_error(error.into()))?,
            ),
            now: api::now(),
        })
        .await
        .map_err(api::map_error)?;
    let operation = api
        .control
        .start_operation(&accepted.operation.id, "preparing", api::now())
        .await
        .map_err(api::map_error)?;
    let result = api
        .execute(Command {
            method: "POST".into(),
            path: path.into(),
            query: BTreeMap::new(),
            body,
            identity: Identity {
                actor,
                role: crate::config::ApiRole::Admin,
                credential_revision: "system".into(),
            },
            operation: operation.clone(),
        })
        .await;
    let _ = api
        .control
        .finish_operation(&operation.id, result.clone(), api::now())
        .await;
    result
}

async fn automatic_reload(api: Arc<GatewayApi>, actor: String, providers_only: bool) -> Result<()> {
    if providers_only {
        let generation = api.selector.snapshot.load_full().generation;
        automatic_command(
            api,
            actor,
            "/rule-providers/update",
            json!({"expected_generation":generation}),
        )
        .await?;
    } else {
        let validated =
            automatic_command(api.clone(), actor.clone(), "/config/validate", json!({})).await?;
        let id = validated["candidate_id"]
            .as_str()
            .context("automatic validation returned no candidate")?;
        let generation = validated["base_generation"]
            .as_u64()
            .context("automatic validation returned no generation")?;
        automatic_command(
            api,
            actor,
            "/config/reload",
            json!({"candidate_id":id,"expected_generation":generation}),
        )
        .await?;
    }
    Ok(())
}

async fn observe_runtime(api: Arc<GatewayApi>, mut shutdown: watch::Receiver<bool>) -> Result<()> {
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
        if Instant::now() >= next_prune {
            next_prune = Instant::now() + Duration::from_secs(60);
            api.control.prune(api::now()).await?;
            if let Err(error) = collect_runtime_history(&api).await {
                tracing::warn!(%error,"historical metadata cleanup deferred");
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

fn archive_targets(snapshot: &Snapshot) -> BTreeMap<u16, String> {
    snapshot
        .registry
        .target_map()
        .into_iter()
        .map(|(name, target)| (target, name))
        .chain([(0, "DIRECT".into()), (1, "REJECT".into())])
        .collect()
}

async fn collect_runtime_history(api: &GatewayApi) -> Result<()> {
    let snapshot = api.selector.snapshot.load_full();
    let flows = api
        .bpf
        .lock()
        .map_err(|_| anyhow!("BPF map lock poisoned"))?
        .bounded_flows(10_000)?;
    let sessions = api.selector.sessions.bounded_snapshot(false, 10_000);
    let mut referenced: BTreeSet<u32> = flows
        .items
        .iter()
        .map(|(_, flow)| flow.generation)
        .collect();
    referenced.extend(
        sessions
            .items
            .iter()
            .filter_map(|session| session.attribution.config_generation),
    );
    let complete = flows.complete
        && sessions.complete
        && sessions
            .items
            .iter()
            .all(|session| session.attribution.config_generation.is_some());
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
    api.control
        .sync_archived_references(snapshot.generation, referenced, complete, api::now())
        .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn append_observation(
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
    api.control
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
        .await?;
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StateLocator {
    config_path: PathBuf,
    database_path: PathBuf,
}
fn locator_path(config_path: &Path) -> Result<PathBuf> {
    let name = config_path
        .file_name()
        .context("configuration filename missing")?
        .to_string_lossy();
    Ok(config_path.with_file_name(format!(".{name}.xgateway-state.json")))
}
fn write_state_locator(config_path: &Path, database_path: &Path) -> Result<()> {
    use std::{
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let database_path = std::path::absolute(database_path)?;
    let path = locator_path(config_path)?;
    if let Ok(metadata) = std::fs::symlink_metadata(&path) {
        anyhow::ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == 0
                && metadata.mode() & 0o077 == 0,
            "state locator is not privately owned"
        );
    }
    let temporary = path.with_extension(candidates::opaque_id("pending"));
    let result = (|| -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        file.write_all(&serde_json::to_vec(&StateLocator {
            config_path: config_path.to_owned(),
            database_path,
        })?)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, &path)?;
        std::fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}
async fn load_startup_config(config_path: &Path) -> Result<Config> {
    match Config::load(config_path) {
        Ok(config) => Ok(config),
        Err(original) => {
            use std::{
                io::Read,
                os::unix::fs::{MetadataExt, OpenOptionsExt},
            };
            let recovered = async {
                let mut file = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(locator_path(config_path)?)?;
                let metadata = file.metadata()?;
                anyhow::ensure!(
                    metadata.is_file()
                        && metadata.uid() == 0
                        && metadata.mode() & 0o077 == 0
                        && metadata.len() <= 8192,
                    "state locator is not private"
                );
                let mut bytes = Vec::new();
                file.by_ref().take(8193).read_to_end(&mut bytes)?;
                let locator: StateLocator = serde_json::from_slice(&bytes)?;
                anyhow::ensure!(
                    locator.config_path == config_path && locator.database_path.is_absolute(),
                    "state locator mismatch"
                );
                anyhow::ensure!(locator.database_path.is_file(), "recovery database missing");
                let store = Store::open(&locator.database_path).await?;
                let control = ControlStore::open(store).await?;
                let intent = control
                    .pending_intents()
                    .await?
                    .into_iter()
                    .find(|intent| intent.domain == "config")
                    .context("no configuration intent to recover")?;
                let data_dir = locator
                    .database_path
                    .parent()
                    .context("database parent missing")?;
                let inputs = restore_staged(&intent, config_path, data_dir)?;
                anyhow::ensure!(
                    std::path::absolute(&inputs.config.storage.path)? == locator.database_path,
                    "frozen recovery database mismatch"
                );
                Ok::<_, anyhow::Error>(inputs.config)
            }
            .await;
            match recovered {
                Ok(config) => {
                    tracing::warn!(
                        "configuration source is invalid; verified frozen publication will recover startup"
                    );
                    Ok(config)
                }
                Err(error) => {
                    tracing::warn!(%error,"configuration recovery unavailable");
                    Err(original)
                }
            }
        }
    }
}

pub async fn run(
    config_path: &Path,
    object: &Path,
    metrics_addr: Option<SocketAddr>,
) -> Result<()> {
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
    let rules = Arc::new(Rules::compile(
        &config.rules,
        &registry.target_map(),
        &bootstrap.inputs.providers,
    )?);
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
        .insert(snapshot.generation, snapshot);
    let mut manager = ProviderManager::new(
        &config_path,
        state_dir(&config),
        Arc::new(ProxyDownloader::new(selector.clone())),
    );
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
async fn run_initialized(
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
    let dns_server = DnsServer::bind_transparent(SocketAddr::new(
        snapshot.config.lan.address.addr().into(),
        snapshot.config.dns.listen_port,
    ))
    .await?;
    let mut dhcp =
        DhcpService::new(&snapshot.config.dhcp, &snapshot.config.lan, store.clone()).await?;
    let dhcp_handle = dhcp.management_handle();
    let dhcp_socket = dhcp.bind()?;
    let servers = new_listeners(&snapshot, selector.clone()).await?;
    let metrics_listener = if let Some(addr) = metrics_addr {
        Some(tokio::net::TcpListener::bind(addr).await?)
    } else {
        None
    };
    let api_listener = if let Some(addr) = snapshot.config.api.as_ref().and_then(|api| api.listen) {
        Some(tokio::net::TcpListener::bind(addr).await?)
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
        dns: dns.clone(),
        dhcp: dhcp_handle,
        store: store.clone(),
        control: control.clone(),
        tokens: tokens.clone(),
        config_path: config_path.to_owned(),
        effective: Mutex::new(bootstrap.inputs.clone()),
        candidates: Default::default(),
        digest_key,
        sender: reload_tx,
        resources: resources::ResourceLimits::default(),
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
        commits: Mutex::new(Vec::new()),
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
    {
        let mut maps = bpf.lock().map_err(|_| anyhow!("BPF map lock poisoned"))?;
        maps.set_local_tcp_endpoints(&local_management_endpoints(&snapshot.config, metrics_addr)?)?;
        maps.set_config(bpf_config(&snapshot))?;
        for entry in snapshot.registry.all_entries() {
            maps.set_group_port(entry.id as u32, snapshot.config.proxy.port_base + entry.id)?;
        }
        maps.apply_cidr(&cidrs(&snapshot.rules, snapshot.generation))?;
    }
    let app = api::server::App::new(
        api.clone(),
        control.clone(),
        tokens,
        SnapshotCache::new(selector.sessions.instance_id()),
    );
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
    let mut watched_parents =
        BTreeSet::from([config_path.parent().unwrap_or(Path::new(".")).to_owned()]);
    for input in &bootstrap.inputs.local {
        if let Some(parent) = input.path.parent()
            && watched_parents.insert(parent.to_owned())
        {
            watcher.watch(parent, notify::RecursiveMode::NonRecursive)?;
        }
    }
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (dhcp_tx, dhcp_rx) = tokio::sync::mpsc::channel(4);
    let mut tasks = JoinSet::new();
    tasks.spawn(dns_server.run(dns.clone(), shutdown_rx.clone()));
    tasks.spawn(dhcp.serve_with_commands(dhcp_socket, shutdown_rx.clone(), dhcp_rx));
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
        .and_then(|mut maps| maps.attach(&snapshot.config.lan.interface));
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
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut reload_actor: Option<String> = None;
        let mut retry_at = Instant::now();
        let mut endpoint_refresh = Instant::now() + Duration::from_secs(10);
        loop {
            tokio::select! {
                _=interrupt.recv()=>{break Ok(())},
                _=term.recv()=>{break Ok(())},
                _=hup.recv()=>{reload_actor=Some("signal:SIGHUP".into())},
                result=tasks.join_next(),if !tasks.is_empty()=>{break Err(match result {Some(Ok(Err(error)))=>error,Some(Err(error))=>error.into(),_=>anyhow!("gateway service stopped unexpectedly")})},
                event=event_rx.recv()=>{
                    if let Some(Ok(event))=event && event.paths.iter().any(|path|watched_input(path,config_path,&api)){reload_actor=Some("system:inotify".into());}
                },
                request=reload_rx.recv()=>{
                    if let Some(request)=request {
                        match apply_api_reload(request,&api,ReloadContext {selector:&selector,dns:&dns,bpf:&bpf,listeners:&mut listeners,manager,store:&store,dhcp:&dhcp_tx}).await {
                            Ok(true)=>{
                                let next=selector.snapshot.load_full();
                                if let Ok(inputs)=api.effective.lock() {
                                    for input in &inputs.local {
                                        if let Some(parent)=input.path.parent() && watched_parents.insert(parent.to_owned())
                                            && let Err(error)=watcher.watch(parent,notify::RecursiveMode::NonRecursive) {tracing::warn!(%error,"cannot watch configuration dependency");}
                                    }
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
                    if let Err(error)=prepared {tracing::error!(%error,"automatic update rejected");retry_at=Instant::now()+Duration::from_secs(5);}
                },
                _=tick.tick()=>{
                    let current=selector.snapshot.load_full();
                    if automatic.is_none() && Instant::now()>=retry_at {
                        let providers=reload_actor.is_none() && manager.due(&current.config.rule_providers);
                        if reload_actor.is_some() || providers {
                            let actor=reload_actor.take().unwrap_or_else(||"scheduler:providers".into());
                            let api=api.clone();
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
    if let Some(api) = &snapshot.config.api {
        let _ = tokio::fs::remove_file(&api.unix_socket).await;
    }
    outcome
}

#[derive(Debug)]
struct FatalShutdownError;
impl std::fmt::Display for FatalShutdownError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "management shutdown acknowledgement timed out; owned host state retained for reconciliation"
        )
    }
}
impl std::error::Error for FatalShutdownError {}

async fn stop_background<T>(task: &mut JoinHandle<T>) {
    if tokio::time::timeout(Duration::from_secs(3), &mut *task)
        .await
        .is_err()
    {
        task.abort();
        let _ = task.await;
    }
}

async fn next_automatic(automatic: &mut Option<AbortTask<Result<()>>>) -> Result<()> {
    (&mut automatic
        .as_mut()
        .expect("automatic branch requires task")
        .task)
        .await
        .context("automatic update task failed")?
}

fn watched_input(path: &Path, config_path: &Path, api: &GatewayApi) -> bool {
    if path == config_path || path.file_name() == config_path.file_name() {
        return true;
    }
    api.effective
        .lock()
        .is_ok_and(|inputs| inputs.local.iter().any(|input| input.path == path))
}

#[cfg(test)]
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
    if !management::restart_fields(previous, next).is_empty()
        || previous.lan.interface != next.lan.interface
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
    inputs: Option<Inputs>,
    previous: Arc<Snapshot>,
    next: Arc<Snapshot>,
    manager: ProviderManager,
    servers: Vec<(u16, ProxyServer)>,
}
#[cfg(test)]
async fn prepare_reload(config_path: &Path, selector: Arc<Selector>) -> Result<PreparedReload> {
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

fn private_selector(config: &Config, live: &Arc<Selector>) -> Result<Arc<Selector>> {
    let previous = live.snapshot.load_full();
    let groups = Arc::new(
        previous
            .groups
            .prepare_reload(&config.groups, &config.nodes)?,
    );
    let registry = previous
        .registry
        .prepare(&group_names(config), Instant::now())?;
    Ok(Arc::new(Selector {
        snapshot: ArcSwap::from_pointee(Snapshot {
            config: config.clone(),
            rules: previous.rules.clone(),
            providers: previous.providers.clone(),
            groups,
            registry,
            retired: previous.retired.clone(),
            generation: previous.generation,
        }),
        staging: ArcSwapOption::empty(),
        dns: Mutex::new(
            live.dns
                .lock()
                .map_err(|_| anyhow!("DNS lock poisoned"))?
                .clone(),
        ),
        sessions: crate::proxy::SessionRegistry::new(candidates::opaque_id("diagnostic")),
        flow_control: Arc::new(KernelFlowControl::default()),
        history: Mutex::new(BTreeMap::new()),
    }))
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
        store: _,
        dhcp,
    } = context;
    let PreparedReload {
        inputs: frozen_inputs,
        previous,
        next,
        manager: next_manager,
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
        .insert(next.generation, next.clone());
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
        for target in blocked_before {
            selector.sessions.block_target(target);
        }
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

async fn apply_api_reload(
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
                ApiError::new("interrupted","runtime publication could not be durably confirmed",503)
                .with_details(json!({"confirmed_effects":["configuration publication attempted"],"unknown_effects":["runtime and durable publication agreement"],"recovery_required":true}))
            } else {
                api::map_error(anyhow!("{error}"))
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

async fn apply_candidate(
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
    request.candidate.inputs.verify_sources()?;
    reload_compatible(&current.config, &request.candidate.inputs.config)?;
    let inputs = request.candidate.inputs.clone();
    let previous_inputs = api
        .effective
        .lock()
        .map_err(|_| anyhow!("input lock poisoned"))?
        .clone();
    if !inputs.changed_from(&previous_inputs) {
        context
            .manager
            .publish_frozen(&inputs.config.rule_providers, &inputs.provider_bytes)
            .await?;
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
        let _ = tokio::fs::remove_dir_all(&request.staged).await;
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
        prepared = management::prepare_frozen(&inputs, api.selector.clone(), true).await?;
    }
    let host = Arc::new(HostManager::open(&prepared.next.config, api.metrics_addr).await?);
    let token_set = candidates::token_set(&inputs)?;
    let mut record = staged_record(
        &inputs,
        request.staged.clone(),
        0,
        prepared.next.registry.target_map(),
    )?;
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
        json!({"config_generation":current.generation,"source_sha256":previous_inputs.root.sha256}),
        json!({"config_generation":generation,"source_sha256":inputs.root.sha256,"candidate_digest":inputs.digest,"staging_path":request.staged,"manifest_sha256":record.manifest_sha256,"invalidated_overrides":invalidated_overrides,"group_targets":next.registry.target_map()}),Some("config.reloaded"),true);
    intent_request.target_generation = Some(generation);
    request._staged.preserve();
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
            let _ = tokio::fs::remove_dir_all(&request.staged).await;
            return Err(error);
        }
    };
    reservation.retain_generation(generation, Instant::now());
    // Candidate map entries can classify packets before CONFIG switches. Keep
    // their immutable identity even after a complete runtime rollback.
    api.selector
        .history
        .lock()
        .map_err(|_| anyhow!("history lock poisoned"))?
        .insert(generation, next.clone());
    api.updating
        .store(true, std::sync::atomic::Ordering::Release);
    api.control
        .set_phase(&request.command.operation.id, "applying")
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
            api.control
                .fail_intent(&intent.id, error.clone(), api::now())
                .await?;
            api.updating
                .store(false, std::sync::atomic::Ordering::Release);
            return Err(error.into());
        }
        Err(error) => {
            if error.is::<FatalReloadError>() {
                return Err(error);
            }
            api.control
                .fail_intent(
                    &intent.id,
                    ApiError::new(
                        "config_apply_failed",
                        "configuration apply failed and previous state was restored",
                        503,
                    )
                    .with_details(
                        json!({"confirmed_effects":["rollback completed"],"unknown_effects":[]}),
                    ),
                    api::now(),
                )
                .await?;
            api.updating
                .store(false, std::sync::atomic::Ordering::Release);
            return Err(error);
        }
    }
    *api.effective
        .lock()
        .map_err(|_| anyhow!("input lock poisoned"))? = inputs.clone();
    api.tokens.store(Arc::new(token_set));
    *api.host.lock().map_err(|_| anyhow!("host lock poisoned"))? = host;
    *api.loaded_at
        .lock()
        .map_err(|_| anyhow!("loaded timestamp lock poisoned"))? = chrono::Utc::now().to_rfc3339();
    api.selector
        .history
        .lock()
        .map_err(|_| anyhow!("history lock poisoned"))?
        .insert(generation, api.selector.snapshot.load_full());
    // Provider bytes become official only after their runtime generation did.
    // A cache/confirmation failure keeps the durable intent fenced for restart.
    // No later mutation may pretend that this ambiguous commit rolled back.
    let published = async {
        context.manager.publish_frozen(&inputs.config.rule_providers,&inputs.provider_bytes).await?;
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
    match published {
        Ok(result) => {
            api.updating
                .store(false, std::sync::atomic::Ordering::Release);
            reservation.committed(Instant::now());
            let mut commits = api
                .commits
                .lock()
                .map_err(|_| anyhow!("commit history lock poisoned"))?;
            commits.retain(|time| time.elapsed() < Duration::from_secs(60));
            commits.push(Instant::now());
            Ok(result)
        }
        Err(error) => Err(FatalReloadError(format!(
            "active generation {generation} has an unresolved durable publication: {error}"
        ))
        .into()),
    }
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

async fn safely_close_target(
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
    let mut orphaned = Vec::new();
    {
        let mut maps = bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
        let flows = maps.bounded_flows(10_000)?;
        if !flows.complete {
            tracing::warn!(target, "proxy group close delayed: incomplete FLOW scan");
            return Ok(None);
        }
        for (key, flow) in flows
            .items
            .into_iter()
            .filter(|(key, flow)| key.proto == 6 && flow.target == target)
        {
            match maps.reserve_tcp_guard_new(key, flow.cookie) {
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
    }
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

async fn maintenance(
    selector: &Arc<Selector>,
    dns: &Arc<DnsState>,
    bpf: &Arc<Mutex<Bpf>>,
    listeners: &mut HashMap<u16, Listener>,
) -> Result<()> {
    let current = selector.snapshot.load_full();
    let sample = {
        let mut maps = bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
        maps.cleanup(
            monotonic_ns()?,
            nanos(current.config.flow.tcp_idle),
            nanos(current.config.flow.udp_idle),
        )?;
        maps.bounded_flows(10_000)?
    };
    let sessions = selector.sessions.bounded_snapshot(false, 10_000);
    let mut active: BTreeSet<u16> = sample
        .items
        .into_iter()
        .map(|(_, flow)| flow.target)
        .collect();
    active.extend(sessions.items.into_iter().map(|session| session.target));
    if !sample.complete || !sessions.complete {
        active.extend(
            current
                .registry
                .all_entries()
                .into_iter()
                .map(|entry| entry.target),
        );
    }
    dns.clean_expired()?;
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
        let mut maps = bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
        for (key, cookie) in protection {
            maps.close_tcp_guard(key, cookie)?;
            maps.invalidate_flow(key, cookie)?;
        }
        maps.remove_target_flows(entry.target)?;
        maps.set_group_port(entry.id as u32, 0)?;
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
            let (stats, flows, lost) = {
                let maps = self.bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
                (
                    maps.bounded_stats(10_000)?.items,
                    maps.bounded_flows(10_000)?.items,
                    maps.stats_lost()?,
                )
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
            let history = self
                .selector
                .history
                .lock()
                .map_err(|_| anyhow!("history lock poisoned"))?
                .clone();
            for (key, stats) in stats {
                let attributed = history.get(&key.generation);
                let rule = attributed
                    .and_then(|version| {
                        version
                            .rules
                            .rule_labels()
                            .get(key.rule_id as usize)
                            .cloned()
                    })
                    .unwrap_or_else(|| "unattributed".into());
                let historical_target = if key.target < 2 {
                    target(key.target)
                } else {
                    attributed
                        .and_then(|version| {
                            version
                                .registry
                                .all_entries()
                                .into_iter()
                                .find(|entry| entry.target == key.target)
                                .map(|entry| entry.name)
                        })
                        .unwrap_or_else(|| "unknown".into())
                };
                let labels = [
                    ("generation", key.generation.to_string()),
                    ("rule_index", key.rule_id.to_string()),
                    ("rule", rule),
                    ("target", historical_target),
                ];
                sample(
                    &mut text,
                    "xgateway_rule_packets_total",
                    &labels,
                    stats.packets,
                );
                sample(
                    &mut text,
                    "xgateway_rule_hits_total",
                    &labels,
                    stats.packets,
                );
                sample(&mut text, "xgateway_rule_bytes_total", &labels, stats.bytes);
                sample(
                    &mut text,
                    "xgateway_flow_observations_created_total",
                    &labels,
                    stats.flows_created,
                );
            }
            sample(
                &mut text,
                "xgateway_dataplane_stats_overflow_packets_total",
                &[],
                lost.packets,
            );
            sample(
                &mut text,
                "xgateway_dataplane_stats_overflow_bytes_total",
                &[],
                lost.bytes,
            );
            sample(
                &mut text,
                "xgateway_dataplane_stats_overflow_flows_created_total",
                &[],
                lost.flows_created,
            );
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
        let entry = cidrs(&rules, 1)[0];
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
            sessions: crate::proxy::SessionRegistry::new(crate::api::candidates::opaque_id("inst")),
            flow_control: Arc::new(KernelFlowControl::default()),
            history: Mutex::new(BTreeMap::new()),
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

#[cfg(test)]
#[path = "runtime_wiring_tests.rs"]
mod wiring_tests;
