//! Live host inspection and explicitly owned resource repair.
use crate::{
    config::Config,
    network::{management_input_rules, nft_rules_with_metrics},
};
use anyhow::{Context, Result, bail};
use futures::{FutureExt, future::BoxFuture};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddrV4,
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug)]
struct MissingTable;
impl std::fmt::Display for MissingTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("xgateway nft table is absent")
    }
}
impl std::error::Error for MissingTable {}

#[derive(Clone, Debug)]
pub struct CommandOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub success: bool,
}
pub trait HostExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        program: &'a str,
        args: &'a [String],
        stdin: Option<String>,
    ) -> BoxFuture<'a, Result<CommandOutput>>;
    fn read<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String>>;
    fn write<'a>(&'a self, path: &'a str, value: &'a str) -> BoxFuture<'a, Result<()>>;
}
async fn read_command_pipe<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    limit: usize,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > limit {
        bail!("host command output exceeds inspection budget")
    }
    Ok(bytes)
}
#[derive(Default)]
pub struct SystemExecutor;
impl HostExecutor for SystemExecutor {
    fn execute<'a>(
        &'a self,
        program: &'a str,
        args: &'a [String],
        stdin: Option<String>,
    ) -> BoxFuture<'a, Result<CommandOutput>> {
        async move {
            let mut child = tokio::process::Command::new(program)
                .args(args)
                .kill_on_drop(true)
                .stdin(if stdin.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("execute {program}"))?;
            if let Some(text) = stdin {
                child
                    .stdin
                    .take()
                    .context("command stdin")?
                    .write_all(text.as_bytes())
                    .await?;
            }
            let stdout = child.stdout.take().context("command stdout")?;
            let stderr = child.stderr.take().context("command stderr")?;
            let (stdout, stderr) = tokio::try_join!(
                read_command_pipe(stdout, 4 * 1024 * 1024),
                read_command_pipe(stderr, 64 * 1024)
            )?;
            let status = child.wait().await?;
            Ok(CommandOutput {
                stdout,
                stderr,
                success: status.success(),
            })
        }
        .boxed()
    }
    fn read<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String>> {
        async move { Ok(tokio::fs::read_to_string(path).await?.trim().to_owned()) }.boxed()
    }
    fn write<'a>(&'a self, path: &'a str, value: &'a str) -> BoxFuture<'a, Result<()>> {
        async move { Ok(tokio::fs::write(path, value).await?) }.boxed()
    }
}

/// Host-specific baseline ownership must be persisted before a sysctl is changed.
#[derive(Clone)]
pub struct HostOwnership {
    connection: Arc<Mutex<Connection>>,
    host_id: String,
}
impl HostOwnership {
    pub async fn open(path: &Path) -> Result<Self> {
        let identity = match tokio::fs::read_to_string("/etc/machine-id").await {
            Ok(machine) if !machine.trim().is_empty() => format!("machine:{}", machine.trim()),
            _ => format!(
                "boot:{}",
                tokio::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                    .await
                    .context("read fallback host boot-id")?
                    .trim()
            ),
        };
        use std::os::unix::fs::MetadataExt;
        let namespace = tokio::fs::metadata("/proc/self/ns/net")
            .await
            .context("read network namespace identity")?
            .ino();
        Self::open_with_id(path, format!("{identity}:netns:{namespace}")).await
    }
    pub async fn open_with_id(path: &Path, host_id: String) -> Result<Self> {
        if host_id.is_empty() {
            bail!("host identity cannot be empty")
        }
        let path = path.to_owned();
        let connection=tokio::task::spawn_blocking(move||->Result<Connection>{
            let connection=Connection::open(path)?;
            connection.busy_timeout(Duration::from_secs(5))?;
            connection.execute_batch("CREATE TABLE IF NOT EXISTS host_sysctl_baseline (host_id TEXT NOT NULL, key TEXT NOT NULL, original TEXT NOT NULL, applied TEXT NOT NULL, owner TEXT NOT NULL, PRIMARY KEY(host_id,key)); CREATE TABLE IF NOT EXISTS host_resource_owner (resource TEXT PRIMARY KEY, host_id TEXT NOT NULL, owner TEXT NOT NULL);")?;
            Ok(connection)
        }).await??;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            host_id,
        })
    }
    async fn db<T: Send + 'static>(
        &self,
        action: impl FnOnce(&mut Connection, String) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let connection = self.connection.clone();
        let host_id = self.host_id.clone();
        tokio::task::spawn_blocking(move || {
            let mut connection = connection
                .lock()
                .map_err(|_| anyhow::anyhow!("host baseline lock poisoned"))?;
            action(&mut connection, host_id)
        })
        .await?
    }
    pub async fn record_sysctl(&self, key: &str, original: &str, applied: &str) -> Result<()> {
        let key = key.to_owned();
        let original = original.to_owned();
        let applied = applied.to_owned();
        self.db(move|db,id|{
            db.execute("INSERT INTO host_sysctl_baseline(host_id,key,original,applied,owner) VALUES(?1,?2,?3,?4,'xgateway') ON CONFLICT(host_id,key) DO UPDATE SET applied=excluded.applied",params![id,key,original,applied])?;Ok(())
        }).await
    }
    pub async fn original(&self, key: &str) -> Result<Option<String>> {
        let key = key.to_owned();
        self.db(move|db,id|Ok(db.query_row("SELECT original FROM host_sysctl_baseline WHERE host_id=?1 AND key=?2 AND owner='xgateway'",params![id,key],|r|r.get(0)).optional()?)).await
    }
    /// A preexisting table on another host or without our ownership record is not ours.
    pub async fn claim(&self, resource: &str, already_exists: bool) -> Result<()> {
        let resource = resource.to_owned();
        self.db(move|db,id|{
            let owner:Option<(String,String)>=db.query_row("SELECT host_id,owner FROM host_resource_owner WHERE resource=?1",[&resource],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
            match owner {
                Some((host,owner)) if host==id && owner=="xgateway"=>Ok(()),
                Some((_,owner)) if owner=="xgateway" && !already_exists=>{
                    // A copied database is evidence only. An absent resource can
                    // be created afresh without inheriting the foreign baseline.
                    db.execute("UPDATE host_resource_owner SET host_id=?1 WHERE resource=?2 AND owner='xgateway'",params![id,resource])?;Ok(())
                },
                Some(_)=>bail!("resource belongs to another host or owner"),
                None if already_exists=>bail!("preexisting host resource has no xgateway ownership record"),
                None=>{db.execute("INSERT INTO host_resource_owner(resource,host_id,owner) VALUES(?1,?2,'xgateway')",params![resource,id])?;Ok(())}
            }
        }).await
    }
    pub async fn owns(&self, resource: &str) -> Result<bool> {
        let resource = resource.to_owned();
        self.db(move|db,id|Ok(db.query_row("SELECT 1 FROM host_resource_owner WHERE resource=?1 AND host_id=?2 AND owner='xgateway'",params![resource,id],|_|Ok(())).optional()?.is_some())).await
    }
}

pub fn sysctl_expectations(config: &Config) -> Vec<(String, String, String)> {
    vec![
        (
            "net.ipv4.ip_forward".into(),
            "/proc/sys/net/ipv4/ip_forward".into(),
            "1".into(),
        ),
        (
            "net.ipv4.conf.all.rp_filter".into(),
            "/proc/sys/net/ipv4/conf/all/rp_filter".into(),
            "0".into(),
        ),
        (
            format!("net.ipv4.conf.{}.rp_filter", config.lan.interface),
            format!("/proc/sys/net/ipv4/conf/{}/rp_filter", config.lan.interface),
            "0".into(),
        ),
    ]
}

/// JSON canonicalization retains rule order and semantics, excluding kernel observations.
pub fn canonical_nft_json(value: &Value) -> Value {
    fn canonical(value: &Value) -> Value {
        match value {
            Value::Object(object) => {
                let mut output = serde_json::Map::new();
                for (key, value) in object {
                    if matches!(key.as_str(), "handle" | "expires" | "last_used") {
                        continue;
                    }
                    if key == "counter"
                        && let Some(counter) = value.as_object()
                    {
                        let mut counter = counter.clone();
                        counter.remove("packets");
                        counter.remove("bytes");
                        output.insert(key.clone(), canonical(&Value::Object(counter)));
                        continue;
                    }
                    let mut value = canonical(value);
                    if key == "dev"
                        && let Some(dev) = value.as_array_mut()
                    {
                        dev.sort_by_key(Value::to_string);
                    }
                    output.insert(key.clone(), value);
                }
                Value::Object(output)
            }
            Value::Array(array) => Value::Array(array.iter().map(canonical).collect()),
            _ => value.clone(),
        }
    }
    let mut result = canonical(value);
    if let Some(items) = result.get_mut("nftables").and_then(Value::as_array_mut) {
        items.retain(|value| value.get("metainfo").is_none());
        // Declaration output order is immaterial; retain each chain's rule order.
        let mut declarations = items
            .iter()
            .filter(|v| v.get("rule").is_none())
            .cloned()
            .collect::<Vec<_>>();
        declarations.sort_by_key(Value::to_string);
        let mut rules = std::collections::BTreeMap::<String, Vec<Value>>::new();
        for item in items.iter().filter(|v| v.get("rule").is_some()) {
            let rule = &item["rule"];
            let key = format!("{}:{}:{}", rule["family"], rule["table"], rule["chain"]);
            rules.entry(key).or_default().push(item.clone());
        }
        for chain in rules.into_values() {
            declarations.extend(chain)
        }
        *items = declarations;
    }
    result
}
pub fn nft_digest(value: &Value) -> String {
    Sha256::digest(canonical_nft_json(value).to_string().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn nft_record(kind: &str, value: Value) -> Value {
    let mut map = serde_json::Map::new();
    map.insert(kind.into(), value);
    Value::Object(map)
}
fn nft_match(left: Value, right: Value, op: &str) -> Value {
    json!({"match":{"op":op,"left":left,"right":right}})
}
/// Expected declarations and expressions for our exclusive inet table.
pub fn expected_nft_json(config: &Config, metrics: Option<SocketAddrV4>) -> Result<Value> {
    let mut items = vec![
        nft_record("table", json!({"family":"inet","name":"xgateway"})),
        nft_record(
            "flowtable",
            json!({"family":"inet","table":"xgateway","name":"ft","hook":"ingress","prio":0,"dev":[config.wan.interface,config.lan.interface]}),
        ),
        nft_record(
            "chain",
            json!({"family":"inet","table":"xgateway","name":"forward","type":"filter","hook":"forward","prio":0,"policy":"accept"}),
        ),
        nft_record(
            "chain",
            json!({"family":"inet","table":"xgateway","name":"postrouting","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}),
        ),
        nft_record(
            "rule",
            json!({"family":"inet","table":"xgateway","chain":"forward","expr":[nft_match(json!({"ct":{"key":"state"}}),json!(["established","related"]),"in"),{"flow":{"op":"add","flowtable":"@ft"}}]}),
        ),
        nft_record(
            "rule",
            json!({"family":"inet","table":"xgateway","chain":"postrouting","expr":[nft_match(json!({"meta":{"key":"oifname"}}),json!(config.wan.interface),"=="),{"masquerade":null}]}),
        ),
    ];
    if !management_input_rules(config, metrics)?.is_empty() {
        items.push(nft_record("chain",json!({"family":"inet","table":"xgateway","name":"management_input","type":"filter","hook":"input","prio":-10,"policy":"accept"})));
        let mut endpoints = Vec::new();
        if let Some(listen) = config.api.as_ref().and_then(|api| api.listen) {
            endpoints.push(listen)
        }
        if let Some(listen) = metrics {
            endpoints.push(listen)
        }
        endpoints.sort();
        endpoints.dedup();
        for listen in endpoints {
            let mut expr = vec![nft_match(
                json!({"meta":{"key":"iifname"}}),
                json!(config.lan.interface),
                "==",
            )];
            expr.push(if listen.ip().is_unspecified() {
                nft_match(json!({"meta":{"key":"nfproto"}}), json!("ipv4"), "==")
            } else {
                nft_match(
                    json!({"payload":{"protocol":"ip","field":"daddr"}}),
                    json!(listen.ip().to_string()),
                    "==",
                )
            });
            expr.push(nft_match(
                json!({"fib":{"result":"type","flags":["daddr"]}}),
                json!("local"),
                "==",
            ));
            expr.push(nft_match(
                json!({"payload":{"protocol":"tcp","field":"dport"}}),
                json!(listen.port()),
                "==",
            ));
            expr.push(json!({"drop":null}));
            items.push(nft_record(
                "rule",
                json!({"family":"inet","table":"xgateway","chain":"management_input","expr":expr}),
            ));
        }
    }
    Ok(json!({"nftables":items}))
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SysctlObservation {
    pub key: String,
    pub expected: String,
    pub actual: Option<String>,
    pub original: Option<String>,
    pub in_sync: Option<bool>,
    pub error: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct HostSnapshot {
    pub checked_at: String,
    pub config_generation: u32,
    pub in_sync: Option<bool>,
    pub sysctl: Vec<SysctlObservation>,
    pub policy_routing: Value,
    pub nftables: Value,
    pub tc: Vec<Value>,
    pub termination_enforcement: Value,
    pub bpf_maps: Vec<Value>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostAction {
    Sysctl {
        key: String,
        path: String,
        before: Option<String>,
        after: String,
    },
    Nftables {
        table: String,
        before: Option<String>,
        after: String,
    },
    PolicyRule {
        table: u32,
        fwmark: u32,
        priority: u32,
    },
    LocalRoute {
        table: u32,
    },
    TcAttach {
        interface: String,
    },
}
#[derive(Clone, Debug, Serialize)]
pub struct HostPlan {
    pub dry_run: bool,
    pub config_generation: u32,
    pub in_sync: Option<bool>,
    pub planned: Vec<HostAction>,
    pub applied: Vec<Value>,
    pub failed: Vec<Value>,
    pub change_ids: Vec<String>,
}
#[derive(Clone)]
pub struct HostManager {
    config: Config,
    metrics: Option<SocketAddrV4>,
    ownership: HostOwnership,
    executor: Arc<dyn HostExecutor>,
}
impl HostManager {
    pub async fn open(config: &Config, metrics: Option<SocketAddrV4>) -> Result<Self> {
        Self::with_executor(config, metrics, Arc::new(SystemExecutor)).await
    }
    pub async fn with_executor(
        config: &Config,
        metrics: Option<SocketAddrV4>,
        executor: Arc<dyn HostExecutor>,
    ) -> Result<Self> {
        management_input_rules(config, metrics)?;
        Ok(Self {
            config: config.clone(),
            metrics,
            ownership: HostOwnership::open(&config.storage.path).await?,
            executor,
        })
    }
    pub fn ownership(&self) -> &HostOwnership {
        &self.ownership
    }
    async fn command_json(&self, program: &str, args: &[&str]) -> Result<Value> {
        let args = args.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let output = tokio::time::timeout(
            Duration::from_secs(5),
            self.executor.execute(program, &args, None),
        )
        .await
        .context("host command timed out")??;
        if !output.success {
            if program == "nft"
                && String::from_utf8_lossy(&output.stderr).contains("No such file or directory")
            {
                return Err(MissingTable.into());
            }
            bail!(
                "{program} inspection failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        }
        serde_json::from_slice(&output.stdout).context("invalid host command JSON")
    }
    pub async fn snapshot(&self, generation: u32) -> HostSnapshot {
        self.snapshot_with_budget(generation, Duration::from_secs(5))
            .await
    }
    pub async fn snapshot_with_budget(&self, generation: u32, budget: Duration) -> HostSnapshot {
        let budget = budget.min(Duration::from_secs(5));
        let checked_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let inspect = async {
            let mut sysctl = Vec::new();
            for (key, path, expected) in sysctl_expectations(&self.config) {
                let original = self.ownership.original(&key).await.ok().flatten();
                let (actual, error) = match self.executor.read(&path).await {
                    Ok(value) => (Some(value), None),
                    Err(error) => (None, Some(error.to_string())),
                };
                let in_sync = actual.as_ref().map(|value| value == &expected);
                sysctl.push(SysctlObservation {
                    key,
                    expected,
                    actual,
                    original,
                    in_sync,
                    error,
                });
            }
            let table = self.config.routing.table.to_string();
            let rule_args = ["-4", "-N", "-j", "rule", "list"];
            let route_args = ["-4", "-N", "-j", "route", "list", "table", &table];
            let nft_args = ["-j", "list", "table", "inet", "xgateway"];
            let (rules, routes, nft) = tokio::join!(
                self.command_json("ip", &rule_args),
                self.command_json("ip", &route_args),
                self.command_json("nft", &nft_args)
            );
            let expected_rule = json!({"priority":100,"fwmark":self.config.routing.fwmark,"table":self.config.routing.table});
            let rule_present = rules.as_ref().ok().and_then(Value::as_array).map(|rules| {
                rules
                    .iter()
                    .any(|rule| policy_rule_matches(rule, &self.config))
            });
            let route_present = routes
                .as_ref()
                .ok()
                .and_then(Value::as_array)
                .map(|routes| routes.iter().any(local_route_matches));
            let routing_sync = combine([rule_present, route_present]);
            let policy_routing = json!({"expected":{"rule":expected_rule,"route":{"type":"local","dst":"default","dev":"lo","table":self.config.routing.table}},"actual":{"rules":rules.as_ref().ok(),"routes":routes.as_ref().ok()},"rule_present":rule_present,"route_present":route_present,"in_sync":routing_sync,"error":rules.as_ref().err().map(ToString::to_string).or_else(||routes.as_ref().err().map(ToString::to_string))});
            let expected = expected_nft_json(&self.config, self.metrics)
                .expect("validated host configuration");
            let expected_digest = nft_digest(&expected);
            let actual_digest = nft.as_ref().ok().map(nft_digest);
            let nft_present = if nft.is_ok() {
                Some(true)
            } else if nft
                .as_ref()
                .err()
                .is_some_and(|e| e.downcast_ref::<MissingTable>().is_some())
            {
                Some(false)
            } else {
                None
            };
            let nft_sync = actual_digest
                .as_ref()
                .map(|digest| digest == &expected_digest)
                .or_else(|| (nft_present == Some(false)).then_some(false));
            let nftables = json!({"table":"inet xgateway","expected_digest":expected_digest,"actual_digest":actual_digest,"present":nft_present,"in_sync":nft_sync,"error":nft.as_ref().err().map(ToString::to_string)});
            let in_sync = combine(
                sysctl
                    .iter()
                    .map(|s| s.in_sync)
                    .chain([routing_sync, nft_sync]),
            );
            HostSnapshot {
                checked_at: checked_at.clone(),
                config_generation: generation,
                in_sync,
                sysctl,
                policy_routing,
                nftables,
                tc: vec![],
                termination_enforcement: json!({"attached":null,"map_pinned":null,"error":"dataplane attachment inspection must be supplied by runtime"}),
                bpf_maps: vec![],
            }
        };
        match tokio::time::timeout(budget, inspect).await {
            Ok(snapshot) => snapshot,
            Err(_) => HostSnapshot {
                checked_at,
                config_generation: generation,
                in_sync: None,
                sysctl: sysctl_expectations(&self.config)
                    .into_iter()
                    .map(|(key, _, expected)| SysctlObservation {
                        key,
                        expected,
                        actual: None,
                        original: None,
                        in_sync: None,
                        error: Some("host inspection exceeded 5 second budget".into()),
                    })
                    .collect(),
                policy_routing: json!({"actual":null,"in_sync":null,"error":"inspection timeout"}),
                nftables: json!({"actual_digest":null,"in_sync":null,"error":"inspection timeout"}),
                tc: vec![],
                termination_enforcement: json!({"attached":null,"error":"inspection timeout"}),
                bpf_maps: vec![],
            },
        }
    }
    pub async fn plan(&self, generation: u32, dry_run: bool) -> HostPlan {
        let snapshot = self.snapshot(generation).await;
        let mut planned = Vec::new();
        for item in &snapshot.sysctl {
            if item.in_sync == Some(false) {
                let path = sysctl_expectations(&self.config)
                    .into_iter()
                    .find(|(key, _, _)| key == &item.key)
                    .unwrap()
                    .1;
                planned.push(HostAction::Sysctl {
                    key: item.key.clone(),
                    path,
                    before: item.actual.clone(),
                    after: item.expected.clone(),
                });
            }
        }
        if snapshot.nftables["in_sync"] == false || snapshot.nftables["present"] == false {
            planned.push(HostAction::Nftables {
                table: "inet xgateway".into(),
                before: snapshot.nftables["actual_digest"]
                    .as_str()
                    .map(str::to_owned),
                after: nft_rules_with_metrics(
                    &self.config,
                    snapshot.nftables["present"] == true,
                    self.metrics,
                )
                .expect("validated nft rules"),
            });
        }
        if snapshot.policy_routing["rule_present"] == false {
            planned.push(HostAction::PolicyRule {
                table: self.config.routing.table,
                fwmark: self.config.routing.fwmark,
                priority: 100,
            })
        }
        if snapshot.policy_routing["route_present"] == false {
            planned.push(HostAction::LocalRoute {
                table: self.config.routing.table,
            })
        }
        HostPlan {
            dry_run,
            config_generation: generation,
            in_sync: snapshot.in_sync,
            planned,
            applied: Vec::new(),
            failed: Vec::new(),
            change_ids: Vec::new(),
        }
    }
    /// Caller holds the runtime resource gate and rechecks generation before each item.
    /// TC actions require the loaded-program executor supplied by the runtime.
    pub async fn apply_action(&self, action: &HostAction) -> Result<Value> {
        match action {
            HostAction::Sysctl {
                key, path, after, ..
            } => {
                if !sysctl_expectations(&self.config)
                    .iter()
                    .any(|(k, p, v)| k == key && p == path && v == after)
                {
                    bail!("sysctl action does not belong to current expected state")
                }
                let before = self.executor.read(path).await?;
                self.ownership.record_sysctl(key, &before, after).await?;
                self.executor.write(path, after).await?;
                let actual = self.executor.read(path).await?;
                if actual != *after {
                    bail!("sysctl repair verification failed")
                };
                Ok(
                    json!({"kind":"sysctl","key":key,"before":before,"after":actual,"verified":true}),
                )
            }
            HostAction::Nftables { table, .. } => {
                if table != "inet xgateway" || !self.ownership.owns(table).await? {
                    bail!("nft table is not owned by this host")
                }
                let present = self
                    .command_json("nft", &["-j", "list", "table", "inet", "xgateway"])
                    .await
                    .is_ok();
                let text = nft_rules_with_metrics(&self.config, present, self.metrics)?;
                self.success_command("nft", &["-f", "-"], Some(text))
                    .await?;
                let actual = self
                    .command_json("nft", &["-j", "list", "table", "inet", "xgateway"])
                    .await?;
                let digest = nft_digest(&actual);
                if digest != nft_digest(&expected_nft_json(&self.config, self.metrics)?) {
                    bail!("nft repair verification failed")
                };
                Ok(json!({"kind":"nftables","table":table,"after":digest,"verified":true}))
            }
            HostAction::PolicyRule {
                table,
                fwmark,
                priority,
            } => {
                if *table != self.config.routing.table
                    || *fwmark != self.config.routing.fwmark
                    || *priority != 100
                {
                    bail!("policy rule action does not belong to current expected state")
                }
                if !self
                    .ownership
                    .owns(&format!("policy-rule:{fwmark}:{table}:100"))
                    .await?
                {
                    bail!("policy rule is not owned by this host")
                }
                let rules = self
                    .command_json("ip", &["-4", "-N", "-j", "rule", "list"])
                    .await?;
                if !rules
                    .as_array()
                    .context("rule output is not an array")?
                    .iter()
                    .any(|r| policy_rule_matches(r, &self.config))
                {
                    if rules
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r["priority"] == 100 && numeric_u32(&r["fwmark"]) == Some(*fwmark))
                    {
                        bail!("conflicting policy rule is owned by another configuration")
                    }
                    self.success_command(
                        "ip",
                        &[
                            "rule",
                            "add",
                            "priority",
                            "100",
                            "fwmark",
                            &fwmark.to_string(),
                            "lookup",
                            &table.to_string(),
                        ],
                        None,
                    )
                    .await?;
                }
                let verified = self
                    .command_json("ip", &["-4", "-N", "-j", "rule", "list"])
                    .await?
                    .as_array()
                    .is_some_and(|r| r.iter().any(|r| policy_rule_matches(r, &self.config)));
                if !verified {
                    bail!("policy rule verification failed")
                };
                Ok(json!({"kind":"policy_rule","verified":true}))
            }
            HostAction::LocalRoute { table } => {
                if *table != self.config.routing.table {
                    bail!("route action does not belong to current expected state")
                }
                if !self
                    .ownership
                    .owns(&format!("local-route:{table}:0.0.0.0/0:lo"))
                    .await?
                {
                    bail!("local route is not owned by this host")
                }
                let table = table.to_string();
                let routes = self
                    .command_json("ip", &["-4", "-N", "-j", "route", "list", "table", &table])
                    .await?;
                if !routes
                    .as_array()
                    .context("route output is not an array")?
                    .iter()
                    .any(local_route_matches)
                {
                    if routes
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r["dst"] == "default")
                    {
                        bail!("conflicting route is not safe to replace")
                    }
                    self.success_command(
                        "ip",
                        &[
                            "route", "add", "local", "default", "dev", "lo", "table", &table,
                        ],
                        None,
                    )
                    .await?;
                }
                let verified = self
                    .command_json("ip", &["-4", "-N", "-j", "route", "list", "table", &table])
                    .await?
                    .as_array()
                    .is_some_and(|r| r.iter().any(local_route_matches));
                if !verified {
                    bail!("local route verification failed")
                };
                Ok(json!({"kind":"local_route","verified":true}))
            }
            HostAction::TcAttach { .. } => {
                bail!("tc repair requires runtime loaded-program executor")
            }
        }
    }
    async fn success_command(
        &self,
        program: &str,
        args: &[&str],
        stdin: Option<String>,
    ) -> Result<()> {
        let args = args.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let output = tokio::time::timeout(
            Duration::from_secs(5),
            self.executor.execute(program, &args, stdin),
        )
        .await
        .context("host command timed out")??;
        if !output.success {
            bail!(
                "host command failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        };
        Ok(())
    }
}
fn numeric_u32(value: &Value) -> Option<u32> {
    value
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .or_else(|| {
            value.as_str().and_then(|s| {
                s.strip_prefix("0x")
                    .map_or_else(|| s.parse().ok(), |s| u32::from_str_radix(s, 16).ok())
            })
        })
}
fn policy_rule_matches(rule: &Value, config: &Config) -> bool {
    numeric_u32(&rule["priority"]) == Some(100)
        && numeric_u32(&rule["fwmark"]) == Some(config.routing.fwmark)
        && numeric_u32(&rule["table"]) == Some(config.routing.table)
        && rule
            .get("fwmask")
            .is_none_or(|mask| numeric_u32(mask) == Some(u32::MAX))
}
fn local_route_matches(route: &Value) -> bool {
    route["type"] == "local" && route["dst"] == "default" && route["dev"] == "lo"
}
fn combine(values: impl IntoIterator<Item = Option<bool>>) -> Option<bool> {
    let mut unknown = false;
    for value in values {
        match value {
            Some(false) => return Some(false),
            None => unknown = true,
            Some(true) => {}
        }
    }
    if unknown { None } else { Some(true) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expected_nft_digest_matches_real_linux_6_12_observation() {
        let actual: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/nft-xgateway.json")).unwrap();
        let mut config = Config::parse(include_str!("../../../config.example.yaml")).unwrap();
        config.lan.interface = "xg-lan".into();
        config.wan.interface = "xg-wan".into();
        config.api = Some(crate::config::ApiConfig {
            listen: Some("192.168.50.5:9090".parse().unwrap()),
            ..Default::default()
        });
        let expected = expected_nft_json(&config, None).unwrap();
        assert_eq!(canonical_nft_json(&expected), canonical_nft_json(&actual));
        assert_eq!(nft_digest(&expected), nft_digest(&actual));
    }
    #[test]
    fn nft_hash_ignores_observations_but_retains_rule_order_and_priority() {
        let mut first = json!({"nftables":[{"metainfo":{"json_schema_version":1}},{"table":{"family":"inet","name":"xgateway","handle":1}},{"chain":{"name":"input","hook":"input","prio":-10}},{"rule":{"chain":"input","handle":2,"expr":[{"counter":{"packets":1,"bytes":42}},{"accept":null}]}},{"rule":{"chain":"input","handle":3,"expr":[{"drop":null}]}}]});
        let hash = nft_digest(&first);
        first["nftables"][0]["metainfo"]["json_schema_version"] = json!(2);
        first["nftables"][1]["table"]["handle"] = json!(999);
        first["nftables"][3]["rule"]["expr"][0]["counter"]["bytes"] = json!(99999);
        assert_eq!(hash, nft_digest(&first));
        first["nftables"].as_array_mut().unwrap().swap(3, 4);
        assert_ne!(hash, nft_digest(&first));
        first["nftables"].as_array_mut().unwrap().swap(3, 4);
        first["nftables"][2]["chain"]["prio"] = json!(0);
        assert_ne!(hash, nft_digest(&first));
    }
    #[tokio::test]
    async fn command_output_reader_is_bounded() {
        assert_eq!(read_command_pipe(&b"abc"[..], 3).await.unwrap(), b"abc");
        assert!(read_command_pipe(&b"abcd"[..], 3).await.is_err());
    }
    #[tokio::test]
    async fn host_baselines_survive_reopen_and_never_cross_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let owner = HostOwnership::open_with_id(&path, "host-a".into())
            .await
            .unwrap();
        owner
            .record_sysctl("net.ipv4.ip_forward", "0", "1")
            .await
            .unwrap();
        owner
            .record_sysctl("net.ipv4.ip_forward", "1", "1")
            .await
            .unwrap();
        owner.claim("inet xgateway", false).await.unwrap();
        drop(owner);
        let owner = HostOwnership::open_with_id(&path, "host-a".into())
            .await
            .unwrap();
        assert_eq!(
            owner
                .original("net.ipv4.ip_forward")
                .await
                .unwrap()
                .as_deref(),
            Some("0")
        );
        assert!(owner.owns("inet xgateway").await.unwrap());
        let other = HostOwnership::open_with_id(&path, "host-b".into())
            .await
            .unwrap();
        assert!(
            other
                .original("net.ipv4.ip_forward")
                .await
                .unwrap()
                .is_none()
        );
        assert!(!other.owns("inet xgateway").await.unwrap());
        assert!(other.claim("inet xgateway", true).await.is_err());
        assert!(other.claim("preexisting", true).await.is_err());
        other.claim("inet xgateway", false).await.unwrap();
        assert!(other.owns("inet xgateway").await.unwrap());
        assert!(
            other
                .original("net.ipv4.ip_forward")
                .await
                .unwrap()
                .is_none()
        );
    }
    struct MockExecutor {
        files: Mutex<std::collections::HashMap<String, String>>,
        nft: Value,
        rules: Value,
        routes: Value,
        writes: Mutex<usize>,
    }
    impl HostExecutor for MockExecutor {
        fn execute<'a>(
            &'a self,
            program: &'a str,
            args: &'a [String],
            _: Option<String>,
        ) -> BoxFuture<'a, Result<CommandOutput>> {
            async move {
                let value = if program == "nft" {
                    &self.nft
                } else if args.iter().any(|s| s == "rule") {
                    &self.rules
                } else {
                    &self.routes
                };
                Ok(CommandOutput {
                    stdout: serde_json::to_vec(value)?,
                    stderr: vec![],
                    success: true,
                })
            }
            .boxed()
        }
        fn read<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String>> {
            async move {
                self.files
                    .lock()
                    .unwrap()
                    .get(path)
                    .cloned()
                    .context("missing mock sysctl")
            }
            .boxed()
        }
        fn write<'a>(&'a self, path: &'a str, value: &'a str) -> BoxFuture<'a, Result<()>> {
            async move {
                *self.writes.lock().unwrap() += 1;
                self.files.lock().unwrap().insert(path.into(), value.into());
                Ok(())
            }
            .boxed()
        }
    }
    #[tokio::test]
    async fn host_plan_is_read_only_and_repairs_verify() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::parse(include_str!("../../../config.example.yaml")).unwrap();
        config.storage.path = dir.path().join("store.db");
        let files = sysctl_expectations(&config)
            .into_iter()
            .map(|(_, path, _)| (path, "1".to_owned()))
            .collect();
        let executor = Arc::new(MockExecutor {
            files: Mutex::new(files),
            nft: expected_nft_json(&config, None).unwrap(),
            rules: json!([{"priority":100,"fwmark":"0x1","table":100}]),
            routes: json!([{"type":"local","dst":"default","dev":"lo"}]),
            writes: Mutex::new(0),
        });
        let host = HostManager::with_executor(&config, None, executor.clone())
            .await
            .unwrap();
        let plan = host.plan(42, true).await;
        assert_eq!(plan.config_generation, 42);
        assert!(plan.dry_run);
        assert_eq!(plan.planned.len(), 2);
        assert_eq!(*executor.writes.lock().unwrap(), 0);
        for action in &plan.planned {
            assert_eq!(host.apply_action(action).await.unwrap()["verified"], true)
        }
        assert_eq!(*executor.writes.lock().unwrap(), 2);
        assert_eq!(host.snapshot(42).await.in_sync, Some(true));
    }
    #[tokio::test]
    async fn unknown_commands_do_not_report_synchronized() {
        struct Broken;
        impl HostExecutor for Broken {
            fn execute<'a>(
                &'a self,
                _: &'a str,
                _: &'a [String],
                _: Option<String>,
            ) -> BoxFuture<'a, Result<CommandOutput>> {
                async { bail!("unavailable") }.boxed()
            }
            fn read<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<String>> {
                async { bail!("unavailable") }.boxed()
            }
            fn write<'a>(&'a self, _: &'a str, _: &'a str) -> BoxFuture<'a, Result<()>> {
                async { bail!("unavailable") }.boxed()
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::parse(include_str!("../../../config.example.yaml")).unwrap();
        config.storage.path = dir.path().join("store.db");
        let host = HostManager::with_executor(&config, None, Arc::new(Broken))
            .await
            .unwrap();
        let snapshot = host.snapshot(1).await;
        let timed = host.snapshot_with_budget(1, Duration::ZERO).await;
        assert_eq!(timed.in_sync, None);
        assert_eq!(snapshot.in_sync, None);
        assert!(snapshot.sysctl.iter().all(|s| s.actual.is_none()));
        assert_eq!(snapshot.nftables["in_sync"], Value::Null);
    }
}
