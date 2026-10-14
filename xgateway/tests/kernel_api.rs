//! Runs the actual daemon and management backend inside a disposable namespace.
//! XGATEWAY_KERNEL_TEST=1 XGATEWAY_EBPF_OBJECT=/app/xgateway-ebpf \
//! XGATEWAY_DAEMON_BIN=/app/xgatewayd cargo test --test kernel_api -- --ignored --nocapture
use anyhow::{Context, Result, bail, ensure};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const ADMIN: &str = "kernel-api-administrator-secret-123456";
const READER: &str = "kernel-api-read-only-secret-123456";
fn ip(arguments: &[&str]) -> Result<()> {
    let output = Command::new("ip").args(arguments).output()?;
    ensure!(
        output.status.success(),
        "ip {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
struct Namespace {
    name: String,
    client: String,
    directory: PathBuf,
}
impl Drop for Namespace {
    fn drop(&mut self) {
        let _ = ip(&["netns", "del", &self.name]);
        let _ = ip(&["netns", "del", &self.client]);
        let _ = fs::remove_dir_all(&self.directory);
    }
}
#[test]
#[ignore = "requires disposable VM root and explicit XGATEWAY_KERNEL_TEST=1"]
fn kernel_management_api() -> Result<()> {
    ensure!(
        std::env::var("XGATEWAY_KERNEL_TEST").as_deref() == Ok("1"),
        "explicit VM opt in required"
    );
    ensure!(unsafe { libc::geteuid() } == 0, "root required");
    let name = format!("xg-api-{}", std::process::id());
    let directory = std::env::temp_dir().join(format!("xgateway-api-{}", std::process::id()));
    fs::create_dir_all(&directory)?;
    let client = format!("xg-api-client-{}", std::process::id());
    let fixture = Namespace {
        name,
        client,
        directory,
    };
    ip(&["netns", "add", &fixture.name])?;
    ip(&["netns", "add", &fixture.client])?;
    ip(&["-n", &fixture.client, "link", "set", "lo", "up"])?;
    ip(&["-n", &fixture.name, "link", "set", "lo", "up"])?;
    for (interface, peer, address) in [
        ("xga-lan", "xga-client", "10.88.0.1/24"),
        ("xga-wan", "xga-upstream", "10.99.0.1/24"),
    ] {
        ip(&[
            "-n",
            &fixture.name,
            "link",
            "add",
            interface,
            "type",
            "veth",
            "peer",
            "name",
            peer,
        ])?;
        ip(&[
            "-n",
            &fixture.name,
            "address",
            "add",
            address,
            "dev",
            interface,
        ])?;
        ip(&["-n", &fixture.name, "link", "set", interface, "up"])?;
        ip(&["-n", &fixture.name, "link", "set", peer, "up"])?;
    }
    ip(&[
        "-n",
        &fixture.name,
        "link",
        "set",
        "xga-client",
        "netns",
        &fixture.client,
    ])?;
    ip(&[
        "-n",
        &fixture.client,
        "address",
        "add",
        "10.88.0.2/24",
        "dev",
        "xga-client",
    ])?;
    ip(&["-n", &fixture.client, "link", "set", "xga-client", "up"])?;
    ip(&[
        "-n",
        &fixture.client,
        "route",
        "add",
        "default",
        "via",
        "10.88.0.1",
    ])?;
    let mut helper = Command::new("ip")
        .args(["netns", "exec", &fixture.name])
        .arg(std::env::current_exe()?)
        .args(["kernel_api_helper", "--exact", "--ignored", "--nocapture"])
        .env("XGATEWAY_API_TEST_DIRECTORY", &fixture.directory)
        .env("XGATEWAY_API_CLIENT_NAMESPACE", &fixture.client)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        if let Some(status) = helper.try_wait()? {
            ensure!(status.success(), "management helper failed: {status}");
            break;
        }
        if Instant::now() >= deadline {
            let _ = helper.kill();
            let _ = helper.wait();
            bail!("management helper timed out");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}
struct Daemon {
    child: Child,
    log: PathBuf,
}
impl Daemon {
    fn start(directory: &Path) -> Result<Self> {
        let executable = std::env::var_os("XGATEWAY_DAEMON_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_xgatewayd")));
        let object =
            std::env::var_os("XGATEWAY_EBPF_OBJECT").context("eBPF object path required")?;
        let log = directory.join("daemon.log");
        let output = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)?;
        let child = Command::new(executable)
            .env("XGATEWAY_GUARD_PIN_ROOT", directory.join("bpffs"))
            .args(["-c"])
            .arg(directory.join("config.yaml"))
            .arg("--bpf-object")
            .arg(object)
            .args(["--metrics-listen", "127.0.0.1:9091"])
            .stdout(Stdio::from(output.try_clone()?))
            .stderr(Stdio::from(output))
            .spawn()?;
        Ok(Self { child, log })
    }
    async fn ready(&mut self, client: &reqwest::Client) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = self.child.try_wait()? {
                bail!("daemon exited {status}: {}", fs::read_to_string(&self.log)?);
            }
            if let Ok(response) = client
                .get("http://127.0.0.1:9090/api/v1/system")
                .bearer_auth(ADMIN)
                .send()
                .await
                && response.status().is_success()
            {
                let value: Value = serde_json::from_slice(&response.bytes().await?)?;
                if value["meta"]["updating"] == false {
                    return Ok(value);
                }
            }
            if Instant::now() >= deadline {
                bail!(
                    "daemon readiness timed out: {}",
                    fs::read_to_string(&self.log)?
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    async fn stop(&mut self) -> Result<()> {
        ensure!(
            unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) } == 0,
            "send SIGTERM"
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait()? {
                ensure!(
                    status.success(),
                    "daemon shutdown failed: {}",
                    fs::read_to_string(&self.log)?
                );
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("bounded daemon shutdown exceeded 10 seconds");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
async fn request(
    client: &reqwest::Client,
    method: reqwest::Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
    idempotency: Option<&str>,
) -> Result<(u16, Value)> {
    let mut request = client.request(method, format!("http://127.0.0.1:9090/api/v1{path}"));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(body) = body {
        request = request
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&body)?);
    }
    if let Some(key) = idempotency {
        request = request.header("idempotency-key", key);
    }
    let response = request.send().await?;
    let status = response.status().as_u16();
    let bytes = response.bytes().await?;
    let value = serde_json::from_slice(&bytes)
        .with_context(|| format!("{path}: {}", String::from_utf8_lossy(&bytes)))?;
    Ok((status, value))
}
async fn get(client: &reqwest::Client, path: &str) -> Result<Value> {
    let (status, value) =
        request(client, reqwest::Method::GET, path, Some(ADMIN), None, None).await?;
    ensure!(status == 200, "GET {path}: {status} {value}");
    Ok(value)
}
async fn operation(
    client: &reqwest::Client,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
    key: Option<&str>,
) -> Result<Value> {
    let separator = if path.contains('?') { "&" } else { "?" };
    let (status, mut value) = request(
        client,
        method,
        &format!("{path}{separator}wait=30"),
        Some(ADMIN),
        body,
        key,
    )
    .await?;
    ensure!(
        status == 200 || status == 202,
        "operation {path}: {status} {value}"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while value["status"] == "pending" || value["status"] == "running" {
        ensure!(Instant::now() < deadline, "operation timed out: {value}");
        tokio::time::sleep(Duration::from_millis(10)).await;
        value = get(
            client,
            &format!(
                "/operations/{}",
                value["id"].as_str().context("operation ID missing")?
            ),
        )
        .await?;
    }
    Ok(value)
}
fn success(operation: &Value) -> Result<&Value> {
    ensure!(
        operation["status"] == "succeeded",
        "operation failed: {operation}"
    );
    Ok(&operation["result"])
}
async fn unix_system(socket_path: &Path) -> Result<Value> {
    let socket = tokio::net::UnixStream::connect(socket_path).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(socket)).await?;
    let connection = tokio::spawn(connection);
    let request = hyper::Request::builder()
        .uri("/api/v1/system")
        .header("host", "localhost")
        .body(http_body_util::Empty::<bytes::Bytes>::new())?;
    let response = sender.send_request(request).await?;
    ensure!(response.status() == 200, "root UDS auth");
    let bytes = response.into_body().collect().await?.to_bytes();
    drop(sender);
    connection.abort();
    Ok(serde_json::from_slice(&bytes)?)
}
fn publish(path: &Path, bytes: impl AsRef<[u8]>) -> Result<()> {
    let temporary = path.with_extension("pending");
    fs::write(&temporary, bytes)?;
    fs::rename(temporary, path)?;
    Ok(())
}

struct Helper(Child);
impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
async fn wait_marker(directory: &Path, name: &str) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(value) = fs::read_to_string(directory.join(name)) {
            return Ok(value);
        }
        ensure!(Instant::now() < deadline, "timed out waiting for {name}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
async fn client_command(directory: &Path, command: &str) -> Result<()> {
    let reply = directory.join("client.reply");
    let _ = fs::remove_file(&reply);
    publish(&directory.join("client.command"), command)?;
    let value = wait_marker(directory, "client.reply").await?;
    ensure!(value == command, "client command {command}: {value}");
    Ok(())
}
async fn wait_session(
    client: &reqwest::Client,
    port: u16,
    different: Option<&str>,
) -> Result<Value> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let view = get(client, "/flows?kind=proxy_session").await?;
        if let Some(row) = view["items"]
            .as_array()
            .context("flow rows missing")?
            .iter()
            .find(|row| row["client"]["port"] == port && row["id"].as_str() != different)
            && row["can_terminate"] == true
            && row["state"] == "active"
        {
            return Ok(row.clone());
        }
        ensure!(
            Instant::now() < deadline,
            "session {port} unavailable: {view}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
async fn live_termination(client: &reqwest::Client, directory: &Path, yaml: &str) -> Result<()> {
    use tokio::io::AsyncReadExt;
    let mut actors = tokio::task::JoinSet::<Result<()>>::new();
    for port in [8388, 8389] {
        let tcp = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        actors.spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await?;
                tokio::spawn(async move {
                    // Real SS2022 client sends encrypted destination/data;
                    // holding the stream open is enough to test cancellation.
                    let mut buffer = [0u8; 4096];
                    while stream
                        .read(&mut buffer)
                        .await
                        .is_ok_and(|length| length > 0)
                    {}
                });
            }
        });
        let udp = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        actors.spawn(async move {
            let mut buffer = [0u8; 4096];
            loop {
                let _ = udp.recv_from(&mut buffer).await?;
            }
        });
    }
    let proxy_yaml = yaml.replace("'MATCH,DIRECT'", "'MATCH,pick'");
    publish(&directory.join("config.yaml"), proxy_yaml)?;
    for _ in 0..3 {
        let validated = operation(
            client,
            reqwest::Method::POST,
            "/config/validate",
            Some(json!({})),
            None,
        )
        .await?;
        let candidate = success(&validated)?;
        let applied=operation(client,reqwest::Method::POST,"/config/reload",Some(json!({"candidate_id":candidate["candidate_id"],"expected_generation":candidate["base_generation"]})),None).await?;
        if applied["status"] == "succeeded" {
            break;
        }
        ensure!(
            applied["error"]["code"] == "generation_conflict",
            "proxy config: {applied}"
        );
    }
    let namespace =
        std::env::var("XGATEWAY_API_CLIENT_NAMESPACE").context("client namespace absent")?;
    let mut helper = Helper(
        Command::new("ip")
            .args(["netns", "exec", &namespace])
            .arg(std::env::current_exe()?)
            .args(["kernel_api_client", "--exact", "--ignored", "--nocapture"])
            .env("XGATEWAY_API_TEST_DIRECTORY", directory)
            .spawn()?,
    );
    wait_marker(directory, "client.ready").await?;
    let tcp = wait_session(client, 55000, None).await?;
    let first = wait_session(client, 55001, None).await?;
    let second = wait_session(client, 55002, None).await?;
    ensure!(
        tcp["protocol"] == "tcp" && first["protocol"] == "udp" && second["protocol"] == "udp",
        "real protocol sessions"
    );
    let current = get(client, "/system").await?;
    for session in [&tcp, &first, &second] {
        ensure!(
            session["node"] == "node2"
                && session["config_generation"] == current["config"]["generation"]
                && session["attribution"] == "known",
            "live session preserves exact selected node/generation/rule attribution: {session}"
        );
    }
    let closed = operation(
        client,
        reqwest::Method::DELETE,
        &format!("/flows/{}", tcp["id"].as_str().unwrap()),
        None,
        None,
    )
    .await?;
    ensure!(
        success(&closed)?["state"] == "closed" && success(&closed)?["guard_installed"] == true,
        "TCP API termination: {closed}"
    );
    client_command(directory, "tcp-closed").await?;
    let closed = operation(
        client,
        reqwest::Method::DELETE,
        &format!("/flows/{}", first["id"].as_str().unwrap()),
        None,
        None,
    )
    .await?;
    ensure!(
        success(&closed)?["state"] == "closed",
        "UDP API termination: {closed}"
    );
    client_command(directory, "udp-again").await?;
    let next = wait_session(client, 55001, first["id"].as_str()).await?;
    let still_second = wait_session(client, 55002, None).await?;
    ensure!(
        next["id"] != first["id"],
        "same UDP tuple receives a new registry ID"
    );
    ensure!(
        still_second["id"] == second["id"],
        "terminating one UDP association keeps another alive"
    );
    let initial_bytes = second["payload_from_client_total"]
        .as_str()
        .context("payload counter absent")?
        .parse::<u64>()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let second_after = wait_session(client, 55002, None).await?;
        if second_after["payload_from_client_total"]
            .as_str()
            .unwrap()
            .parse::<u64>()?
            > initial_bytes
        {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "shared UDP listener stopped forwarding second association"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let repeated = operation(
        client,
        reqwest::Method::DELETE,
        &format!("/flows/{}", first["id"].as_str().unwrap()),
        None,
        None,
    )
    .await?;
    ensure!(
        success(&repeated)?["already_closed"] == true,
        "stale registry ID remains closed"
    );
    ensure!(
        wait_session(client, 55001, None).await?["id"] == next["id"],
        "old DELETE cannot terminate a reused UDP tuple"
    );
    client_command(directory, "finish").await?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = helper.0.try_wait()? {
            ensure!(status.success(), "client helper failed: {status}");
            break;
        }
        ensure!(Instant::now() < deadline, "client helper did not finish");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    println!(
        "Actual HTTP termination passed: TCP socket reset/EOF after persistent guard, UDP association reuse gets new session ID, other UDP association continues forwarding, stale DELETE cannot close new owner"
    );
    actors.abort_all();
    while actors.join_next().await.is_some() {}
    Ok(())
}

#[tokio::test]
#[ignore = "internal real LAN client namespace helper"]
async fn kernel_api_client() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    ensure!(
        std::env::var("XGATEWAY_KERNEL_TEST").as_deref() == Ok("1"),
        "explicit VM opt in required"
    );
    let directory = PathBuf::from(
        std::env::var_os("XGATEWAY_API_TEST_DIRECTORY").context("client test directory missing")?,
    );
    let tcp = tokio::net::TcpSocket::new_v4()?;
    tcp.bind("10.88.0.2:55000".parse()?)?;
    let mut tcp = tokio::time::timeout(
        Duration::from_secs(5),
        tcp.connect("10.99.0.2:4433".parse()?),
    )
    .await??;
    tcp.write_all(b"actual-api-tcp").await?;
    let first = tokio::net::UdpSocket::bind("10.88.0.2:55001").await?;
    let second = tokio::net::UdpSocket::bind("10.88.0.2:55002").await?;
    first.send_to(b"alpha", "10.99.0.2:4433").await?;
    second.send_to(b"beta", "10.99.0.2:4433").await?;
    publish(&directory.join("client.ready"), "ready")?;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        ensure!(
            Instant::now() < deadline,
            "LAN client helper command timeout"
        );
        let command = directory.join("client.command");
        if let Ok(value) = fs::read_to_string(&command) {
            fs::remove_file(command)?;
            match value.as_str() {
                "tcp-closed" => {
                    let mut buffer = [0u8; 16];
                    let result =
                        tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buffer)).await?;
                    ensure!(
                        result.as_ref().is_ok_and(|length| *length == 0)
                            || result.as_ref().is_err_and(|error| matches!(
                                error.kind(),
                                std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::BrokenPipe
                                    | std::io::ErrorKind::NotConnected
                            )),
                        "TCP client must observe reset/EOF: {result:?}"
                    );
                }
                "udp-again" => {
                    first.send_to(b"alpha-reused", "10.99.0.2:4433").await?;
                    second.send_to(b"beta-still-open", "10.99.0.2:4433").await?;
                }
                "finish" => {
                    publish(&directory.join("client.reply"), value)?;
                    return Ok(());
                }
                other => bail!("unknown client command {other}"),
            }
            publish(&directory.join("client.reply"), value)?;
        } else {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn configuration_yaml(directory: &Path) -> String {
    format!(
        r#"lan:
  interface: xga-lan
  address: 10.88.0.1/24
wan:
  interface: xga-wan
storage:
  path: {directory}/state.db
dhcp:
  range: [10.88.0.100, 10.88.0.150]
  lease: 1h
dns:
  listen-port: 53
  grace: 60s
  upstreams:
    - name: local
      servers: [127.0.0.53]
      via: DIRECT
  default-upstream: local
nodes:
  - name: node1
    type: ss2022
    address: 127.0.0.1:8388
    method: 2022-blake3-aes-256-gcm
    password: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
  - name: node2
    type: ss2022
    address: 127.0.0.1:8389
    method: 2022-blake3-aes-256-gcm
    password: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
groups:
  - name: pick
    type: select
    members: [node1, node2]
    default: node1
rule-providers:
  local:
    type: clash
    behavior: domain
    path: local.rules
rules: [MATCH,DIRECT]
api:
  listen: 127.0.0.1:9090
  unix-socket: {directory}/api.sock
  tokens:
    - name: admin
      role: admin
      token-file: {directory}/admin.token
    - name: reader
      role: read
      token-file: {directory}/read.token
"#,
        directory = directory.display()
    )
    .replace("rules: [MATCH,DIRECT]", "rules: ['MATCH,DIRECT']")
}

#[test]
fn kernel_api_fixture_matches_runtime_schema() {
    xgateway::config::Config::parse(&configuration_yaml(Path::new("/tmp/xgateway-api-schema")))
        .unwrap();
}

#[tokio::test]
#[ignore = "internal namespace helper, only invoked by kernel_management_api"]
async fn kernel_api_helper() -> Result<()> {
    ensure!(
        std::env::var("XGATEWAY_KERNEL_TEST").as_deref() == Ok("1"),
        "explicit VM opt in required"
    );
    let directory = PathBuf::from(
        std::env::var_os("XGATEWAY_API_TEST_DIRECTORY").context("test directory required")?,
    );
    // ip netns exec creates a mount namespace and refreshes /sys; provide an
    // explicit bpffs visible to this helper and both daemon incarnations.
    let bpffs = directory.join("bpffs");
    fs::create_dir_all(&bpffs)?;
    let bpffs_path = std::ffi::CString::new(bpffs.as_os_str().as_encoded_bytes())?;
    ensure!(
        unsafe {
            libc::mount(
                c"bpf".as_ptr(),
                bpffs_path.as_ptr(),
                c"bpf".as_ptr(),
                0,
                std::ptr::null(),
            )
        } == 0,
        "mount isolated bpffs: {}",
        std::io::Error::last_os_error()
    );
    fs::write(directory.join("admin.token"), format!("{ADMIN}\n"))?;
    fs::write(directory.join("read.token"), format!("{READER}\n"))?;
    for file in ["admin.token", "read.token"] {
        fs::set_permissions(directory.join(file), fs::Permissions::from_mode(0o600))?;
    }
    let provider = b"payload: [first.example]\n";
    fs::write(directory.join("local.rules"), provider)?;
    let yaml = configuration_yaml(&directory);
    publish(&directory.join("config.yaml"), &yaml)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(35))
        .build()?;
    let dns_socket = tokio::net::UdpSocket::bind("127.0.0.53:53").await?;
    let dns_actor = tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        loop {
            let (length, peer) = dns_socket.recv_from(&mut buffer).await?;
            let query = hickory_proto::op::Message::from_vec(&buffer[..length])?;
            let mut response = hickory_proto::op::Message::new();
            response
                .set_id(query.id())
                .set_message_type(hickory_proto::op::MessageType::Response)
                .set_response_code(hickory_proto::op::ResponseCode::NoError);
            for question in query.queries() {
                response.add_query(question.clone());
                response.add_answer(hickory_proto::rr::Record::from_rdata(
                    question.name().clone(),
                    60,
                    hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(
                        std::net::Ipv4Addr::new(1, 2, 3, 4),
                    )),
                ));
            }
            dns_socket.send_to(&response.to_vec()?, peer).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    });
    let mut daemon = Daemon::start(&directory)?;
    let initial = daemon.ready(&client).await?;
    let initial_generation = initial["config"]["generation"]
        .as_u64()
        .context("generation absent")?;
    let initial_instance = initial["meta"]["instance_id"].clone();
    ensure!(
        unix_system(&directory.join("api.sock")).await?["meta"]["instance_id"] == initial_instance,
        "HTTP and UDS must share the backend instance"
    );
    ensure!(
        fs::metadata(directory.join("api.sock"))?
            .permissions()
            .mode()
            & 0o777
            == 0o600,
        "UDS permissions"
    );
    ensure!(
        request(&client, reqwest::Method::GET, "/system", None, None, None)
            .await?
            .0
            == 401,
        "TCP must require Bearer"
    );
    ensure!(
        request(
            &client,
            reqwest::Method::GET,
            "/system",
            Some(READER),
            None,
            None
        )
        .await?
        .0 == 200,
        "read role"
    );
    let group = get(&client, "/groups/pick").await?;
    let selection_body = json!({"member":"node2","expected_generation":initial_generation,"expected_selection_revision":group["selection_revision"]});
    ensure!(
        request(
            &client,
            reqwest::Method::PUT,
            "/groups/pick/selection",
            Some(READER),
            Some(selection_body.clone()),
            None
        )
        .await?
        .0 == 403,
        "read role cannot mutate"
    );
    let selected = operation(
        &client,
        reqwest::Method::PUT,
        "/groups/pick/selection",
        Some(selection_body.clone()),
        Some("pick-node2"),
    )
    .await?;
    ensure!(
        success(&selected)?["selected"] == "node2",
        "selection mutation"
    );
    let replayed = operation(
        &client,
        reqwest::Method::PUT,
        "/groups/pick/selection",
        Some(selection_body),
        Some("pick-node2"),
    )
    .await?;
    ensure!(
        replayed["id"] == selected["id"],
        "durable idempotency replays original operation"
    );
    let connection = rusqlite::Connection::open(directory.join("state.db"))?;
    ensure!(
        connection.query_row(
            "SELECT member FROM group_selection WHERE group_name='pick'",
            [],
            |row| row.get::<_, String>(0)
        )? == "node2",
        "selection published to SQLite"
    );
    drop(connection);
    let cache_before = get(&client, "/dns/cache").await?;
    let mapping_before = get(&client, "/dns/mappings").await?;
    ensure!(
        request(
            &client,
            reqwest::Method::GET,
            "/rules/match?domain=probe.example&resolve=true",
            Some(READER),
            None,
            None
        )
        .await?
        .0 == 403,
        "active DNS diagnostic requires admin"
    );
    let diagnostic = get(&client, "/rules/match?domain=probe.example&resolve=true").await?;
    ensure!(
        diagnostic.to_string().contains("1.2.3.4"),
        "private diagnostic resolver got actual upstream response: {diagnostic}"
    );
    ensure!(
        get(&client, "/dns/cache").await?["items"] == cache_before["items"],
        "preview must not publish cache"
    );
    ensure!(
        get(&client, "/dns/mappings").await?["items"] == mapping_before["items"],
        "preview must not publish DNS_IP"
    );
    let validated = operation(
        &client,
        reqwest::Method::POST,
        "/config/validate",
        Some(json!({})),
        None,
    )
    .await?;
    let candidate = success(&validated)?;
    let reloaded=operation(&client,reqwest::Method::POST,"/config/reload",Some(json!({"candidate_id":candidate["candidate_id"],"expected_generation":candidate["base_generation"]})),None).await?;
    ensure!(
        success(&reloaded)?["changed"] == false,
        "same input reload is a no-op"
    );
    ensure!(
        get(&client, "/system").await?["config"]["generation"] == initial_generation,
        "no-op does not allocate current generation"
    );
    let validated = operation(
        &client,
        reqwest::Method::POST,
        "/config/validate",
        Some(json!({})),
        None,
    )
    .await?;
    let candidate = success(&validated)?;
    publish(
        &directory.join("local.rules"),
        b"payload: [changed.example]\n",
    )?;
    let drifted=operation(&client,reqwest::Method::POST,"/config/reload",Some(json!({"candidate_id":candidate["candidate_id"],"expected_generation":candidate["base_generation"]})),None).await?;
    ensure!(
        drifted["status"] == "failed" && drifted["error"]["code"] == "source_changed",
        "local dependency change must invalidate candidate: {drifted}"
    );
    publish(&directory.join("local.rules"), provider)?;
    let token_candidate = operation(
        &client,
        reqwest::Method::POST,
        "/config/validate",
        Some(json!({})),
        None,
    )
    .await?;
    let token_candidate = success(&token_candidate)?;
    publish(
        &directory.join("read.token"),
        b"replacement-read-token-at-least-sixteen-bytes\n",
    )?;
    fs::set_permissions(
        directory.join("read.token"),
        fs::Permissions::from_mode(0o600),
    )?;
    let drifted=operation(&client,reqwest::Method::POST,"/config/reload",Some(json!({"candidate_id":token_candidate["candidate_id"],"expected_generation":token_candidate["base_generation"]})),None).await?;
    ensure!(
        drifted["status"] == "failed" && drifted["error"]["code"] == "source_changed",
        "token dependency change must invalidate candidate: {drifted}"
    );
    publish(&directory.join("read.token"), format!("{READER}\n"))?;
    fs::set_permissions(
        directory.join("read.token"),
        fs::Permissions::from_mode(0o600),
    )?;
    let frozen_nodes = get(&client, "/nodes?limit=1").await?;
    let changed_yaml = yaml.replace(
        "rules: ['MATCH,DIRECT']",
        "rules: ['DOMAIN-SUFFIX,reloaded.example,DIRECT', 'MATCH,DIRECT']",
    );
    publish(&directory.join("config.yaml"), &changed_yaml)?;
    let mut applied = false;
    for _ in 0..3 {
        let validated = operation(
            &client,
            reqwest::Method::POST,
            "/config/validate",
            Some(json!({})),
            None,
        )
        .await?;
        let candidate = success(&validated)?;
        let reloaded=operation(&client,reqwest::Method::POST,"/config/reload",Some(json!({"candidate_id":candidate["candidate_id"],"expected_generation":candidate["base_generation"]})),None).await?;
        if reloaded["status"] == "succeeded" {
            applied = true;
            break;
        }
        ensure!(
            reloaded["error"]["code"] == "generation_conflict",
            "actual reload: {reloaded}"
        );
    }
    ensure!(applied, "API reload must complete after any inotify race");
    ensure!(
        get(&client, "/system").await?["config"]["generation"]
            .as_u64()
            .unwrap()
            > initial_generation,
        "actual reload advances persistent generation"
    );
    ensure!(
        get(&client, "/groups/pick").await?["selected"] == "node2",
        "hot reload preserves live API override"
    );
    let cursor = frozen_nodes["next_cursor"]
        .as_str()
        .context("nodes snapshot continuation absent")?;
    let continuation = get(&client, &format!("/nodes?limit=1&cursor={cursor}")).await?;
    ensure!(
        continuation["meta"]["config_generation"] == frozen_nodes["meta"]["config_generation"],
        "continuation uses frozen metadata across reload"
    );
    let cleared = operation(
        &client,
        reqwest::Method::DELETE,
        "/dns/cache?all=true",
        None,
        None,
    )
    .await?;
    success(&cleared)?;
    for path in [
        "/system/health",
        "/dns/cache",
        "/dns/mappings",
        "/dns/upstreams",
        "/dhcp/leases",
        "/stats",
        "/flows",
        "/rules",
        "/rule-providers",
        "/changes",
    ] {
        let _ = get(&client, path).await?;
    }
    let stats = get(&client, "/stats").await?;
    let epoch = stats["counter_epoch"].clone();
    ensure!(epoch.is_string(), "counter epoch required");
    let health = get(&client, "/system/health").await?;
    ensure!(
        health["status"] != "failed",
        "healthy actual services: {health}"
    );
    let host = get(&client, "/system/host").await?;
    ensure!(
        host["termination_enforcement"]["persistent"] == true,
        "host reports pinned TCP protection"
    );
    let current = get(&client, "/system").await?;
    let generation = current["config"]["generation"].as_u64().unwrap();
    let plan = operation(
        &client,
        reqwest::Method::POST,
        "/system/host/reconcile",
        Some(json!({"dry_run":true,"expected_generation":generation})),
        None,
    )
    .await?;
    ensure!(success(&plan)?["dry_run"] == true, "host dry run result");
    ensure!(
        client
            .get("http://127.0.0.1:9091/metrics")
            .send()
            .await?
            .status()
            == 401,
        "metrics auth"
    );
    ensure!(
        client
            .get("http://127.0.0.1:9091/metrics")
            .bearer_auth(READER)
            .send()
            .await?
            .status()
            == 200,
        "read token metrics access"
    );
    let current = get(&client, "/system").await?;
    let event_epoch = current["events"]["epoch"]
        .as_str()
        .context("event epoch absent")?;
    let mut events = client
        .get("http://127.0.0.1:9090/api/v1/events")
        .bearer_auth(READER)
        .header("last-event-id", format!("{event_epoch}:0"))
        .send()
        .await?;
    ensure!(events.status() == 200, "SSE replay auth and cursor");
    let chunk = tokio::time::timeout(Duration::from_secs(5), events.chunk())
        .await??
        .context("SSE replay ended")?;
    ensure!(
        String::from_utf8_lossy(&chunk).contains("id:"),
        "SSE replays durable IDs"
    );
    drop(events);
    live_termination(&client, &directory, &changed_yaml).await?;
    daemon.stop().await?;
    ensure!(!directory.join("api.sock").exists(), "UDS cleaned on stop");
    let mut daemon = Daemon::start(&directory)?;
    let restarted = daemon.ready(&client).await?;
    ensure!(
        restarted["meta"]["instance_id"] != initial_instance,
        "new process session instance"
    );
    ensure!(
        get(&client, "/stats").await?["counter_epoch"] != epoch,
        "restart creates counter epoch"
    );
    let group = get(&client, "/groups/pick").await?;
    ensure!(
        group["selected"] == "node2" && group["selected_source"] == "api",
        "selection survives daemon restart"
    );
    let replayed = get(
        &client,
        &format!("/operations/{}", selected["id"].as_str().unwrap()),
    )
    .await?;
    ensure!(
        replayed["status"] == "succeeded",
        "operation history survives restart"
    );
    daemon.stop().await?;
    dns_actor.abort();
    println!(
        "Actual daemon API passed: TCP/UDS auth, roles, SQLite selection, immutable validate/reload, no-op generations, provider/token drift, DNS clear, DHCP/stats/host reads, metrics auth, SSE replay, bounded shutdown and restart persistence"
    );
    Ok(())
}
