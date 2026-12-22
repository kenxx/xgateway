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
    second_client: String,
    upstream: String,
    lan_switch: String,
    directory: PathBuf,
}
impl Drop for Namespace {
    fn drop(&mut self) {
        let _ = ip(&["netns", "del", &self.name]);
        let _ = ip(&["netns", "del", &self.client]);
        let _ = ip(&["netns", "del", &self.second_client]);
        let _ = ip(&["netns", "del", &self.upstream]);
        let _ = ip(&["netns", "del", &self.lan_switch]);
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
    let second_client = format!("xg-api-client2-{}", std::process::id());
    let upstream = format!("xg-api-upstream-{}", std::process::id());
    let fixture = Namespace {
        name,
        client,
        second_client,
        upstream,
        lan_switch: format!("xg-api-switch-{}", std::process::id()),
        directory,
    };
    ip(&["netns", "add", &fixture.name])?;
    ip(&["netns", "add", &fixture.client])?;
    ip(&["netns", "add", &fixture.second_client])?;
    ip(&["netns", "add", &fixture.upstream])?;
    ip(&["netns", "add", &fixture.lan_switch])?;
    ip(&["-n", &fixture.upstream, "link", "set", "lo", "up"])?;
    ip(&["-n", &fixture.client, "link", "set", "lo", "up"])?;
    ip(&["-n", &fixture.second_client, "link", "set", "lo", "up"])?;
    ip(&["-n", &fixture.name, "link", "set", "lo", "up"])?;
    for (interface, peer, address) in [
        ("xga-lan", "xga-client", "10.88.0.1/24"),
        ("xga-lan2", "xga-client2", "10.89.0.1/24"),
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
        "xga-upstream",
        "netns",
        &fixture.upstream,
    ])?;
    ip(&[
        "-n",
        &fixture.upstream,
        "address",
        "add",
        "10.99.0.2/24",
        "dev",
        "xga-upstream",
    ])?;
    ip(&["-n", &fixture.upstream, "link", "set", "xga-upstream", "up"])?;
    // Secondary VLAN is shared by xgateway, the client and the Core next hop.
    // The Core also owns 10.99.0.2 on the WAN: the route under test must pick
    // the LAN next hop even though Linux's main table has a direct WAN route.
    let switch = &fixture.lan_switch;
    ip(&["-n", switch, "link", "add", "xga-br", "type", "bridge"])?;
    ip(&["-n", switch, "link", "set", "xga-br", "up"])?;
    ip(&[
        "-n",
        &fixture.name,
        "link",
        "set",
        "xga-client2",
        "netns",
        switch,
    ])?;
    ip(&[
        "-n",
        switch,
        "link",
        "set",
        "xga-client2",
        "master",
        "xga-br",
    ])?;
    for (port, peer, namespace) in [
        ("xga-br-client", "xga-newclient", &fixture.name),
        ("xga-br-core", "xga-core", &fixture.upstream),
    ] {
        ip(&[
            "-n", switch, "link", "add", port, "type", "veth", "peer", "name", peer,
        ])?;
        ip(&["-n", switch, "link", "set", port, "master", "xga-br"])?;
        ip(&["-n", switch, "link", "set", port, "up"])?;
        ip(&["-n", switch, "link", "set", peer, "netns", namespace])?;
    }
    ip(&["-n", switch, "link", "set", "xga-client2", "up"])?;
    ip(&[
        "-n",
        &fixture.name,
        "link",
        "set",
        "xga-newclient",
        "name",
        "xga-client2",
    ])?;
    ip(&[
        "-n",
        &fixture.upstream,
        "address",
        "add",
        "10.89.0.254/24",
        "dev",
        "xga-core",
    ])?;
    ip(&["-n", &fixture.upstream, "link", "set", "xga-core", "up"])?;
    ip(&[
        "-n",
        &fixture.upstream,
        "address",
        "add",
        "172.20.0.2/32",
        "dev",
        "lo",
    ])?;
    ip(&[
        "-n",
        &fixture.name,
        "route",
        "add",
        "172.20.0.2/32",
        "via",
        "10.99.0.2",
        "dev",
        "xga-wan",
    ])?;
    for (namespace, interface, address, gateway) in [
        (&fixture.client, "xga-client", "10.88.0.2/24", "10.88.0.1"),
        (
            &fixture.second_client,
            "xga-client2",
            "10.89.0.2/24",
            "10.89.0.1",
        ),
    ] {
        ip(&[
            "-n",
            &fixture.name,
            "link",
            "set",
            interface,
            "netns",
            namespace,
        ])?;
        ip(&["-n", namespace, "address", "add", address, "dev", interface])?;
        ip(&["-n", namespace, "link", "set", interface, "up"])?;
        ip(&["-n", namespace, "route", "add", "default", "via", gateway])?;
    }
    let mut helper = Command::new("ip")
        .args(["netns", "exec", &fixture.name])
        .arg(std::env::current_exe()?)
        .args(["kernel_api_helper", "--exact", "--ignored", "--nocapture"])
        .env("XGATEWAY_API_TEST_DIRECTORY", &fixture.directory)
        .env("XGATEWAY_API_CLIENT_NAMESPACE", &fixture.client)
        .env("XGATEWAY_API_UPSTREAM_NAMESPACE", &fixture.upstream)
        .env(
            "XGATEWAY_API_SECOND_CLIENT_NAMESPACE",
            &fixture.second_client,
        )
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
async fn select_member(client: &reqwest::Client, member: &str) -> Result<()> {
    let system = get(client, "/system").await?;
    let group = get(client, "/groups/pick").await?;
    let selected = operation(
        client,
        reqwest::Method::PUT,
        "/groups/pick/selection",
        Some(json!({
            "member": member,
            "expected_generation": system["config"]["generation"],
            "expected_selection_revision": group["selection_revision"],
        })),
        None,
    )
    .await?;
    ensure!(
        success(&selected)?["selected"] == member,
        "builtin selection: {selected}"
    );
    Ok(())
}

/// Exercise builtin members through the real GROUP classifier and actual daemon,
/// rather than allowing a kernel DIRECT rule to bypass the proxy implementation.
async fn builtin_group_packet_path(client: &reqwest::Client, directory: &Path) -> Result<()> {
    let upstream_namespace = std::env::var("XGATEWAY_API_UPSTREAM_NAMESPACE")?;
    let _upstream = Helper(
        Command::new("ip")
            .args(["netns", "exec", &upstream_namespace])
            .arg(std::env::current_exe()?)
            .args([
                "kernel_api_builtin_upstream",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("XGATEWAY_API_TEST_DIRECTORY", directory)
            .spawn()?,
    );
    wait_marker(directory, "builtin.upstream.ready").await?;
    let upstream_count = |protocol: &str| -> Result<usize> {
        Ok(fs::read_to_string(directory.join(format!("builtin.{protocol}.count")))?.parse()?)
    };
    select_member(client, "DIRECT").await?;
    let namespace = std::env::var("XGATEWAY_API_CLIENT_NAMESPACE")?;
    let mut helper = Helper(
        Command::new("ip")
            .args(["netns", "exec", &namespace])
            .arg(std::env::current_exe()?)
            .args([
                "kernel_api_builtin_client",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("XGATEWAY_API_TEST_DIRECTORY", directory)
            .spawn()?,
    );
    if let Err(error) = wait_marker(directory, "builtin.ready").await {
        eprintln!(
            "builtin readiness failed: {error:#}; flows={}",
            get(client, "/flows").await?
        );
        eprintln!(
            "daemon log: {}",
            fs::read_to_string(directory.join("daemon.log"))?
        );
        return Err(error);
    }
    for port in [55100, 55101] {
        let session = wait_session(client, port, None).await?;
        ensure!(
            session["node"] == "DIRECT"
                && session["target"]["type"] == "group"
                && session["target"]["name"] == "pick"
                && session["attribution"] == "known"
                && session["node_definition_id"] == "builtin:DIRECT",
            "DIRECT member must remain an attributed GROUP userspace session: {session}"
        );
    }
    ensure!(upstream_count("tcp")? == 1, "initial DIRECT TCP upstream");
    ensure!(upstream_count("udp")? == 1, "initial DIRECT UDP upstream");
    select_member(client, "REJECT").await?;
    client_command(directory, "builtin-reject").await?;
    ensure!(
        upstream_count("tcp")? == 1,
        "REJECT must not open TCP upstream"
    );
    ensure!(
        upstream_count("udp")? == 1,
        "REJECT must not send UDP upstream"
    );
    client_command(directory, "builtin-existing").await?;
    ensure!(
        upstream_count("udp")? == 2,
        "existing DIRECT UDP stays pinned after REJECT selection"
    );
    let rejected = get(client, "/flows?kind=proxy_session").await?;
    ensure!(
        rejected["items"]
            .as_array()
            .context("session rows")?
            .iter()
            .any(|session| session["client"]["port"] == 55103
                && session["node"] == "REJECT"
                && session["target"]["name"] == "pick"
                && session["node_definition_id"] == "builtin:REJECT"),
        "REJECT UDP decision retained as builtin GROUP session: {rejected}"
    );
    select_member(client, "DIRECT").await?;
    client_command(directory, "builtin-restored").await?;
    ensure!(upstream_count("tcp")? == 2, "restored DIRECT TCP upstream");
    ensure!(
        upstream_count("udp")? == 3,
        "restored DIRECT only forwards fresh UDP; old REJECT tuple remains blocked"
    );
    // Leave a builtin override in SQLite for the daemon restart below.
    select_member(client, "REJECT").await?;
    let connection = rusqlite::Connection::open(directory.join("state.db"))?;
    ensure!(
        connection.query_row(
            "SELECT member FROM group_selection WHERE group_name='pick'",
            [],
            |row| row.get::<_, String>(0)
        )? == "REJECT",
        "builtin selection durably stored"
    );
    client_command(directory, "builtin-finish").await?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = helper.0.try_wait()? {
            ensure!(status.success(), "builtin client failed: {status}");
            break;
        }
        ensure!(Instant::now() < deadline, "builtin client did not finish");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    println!(
        "Builtin GROUP packet path passed: API-selected DIRECT TCP/UDP byte echo, attributed GROUP sessions, REJECT opens no upstream, existing DIRECT sessions remain pinned, fresh flows recover and rejected UDP stays pinned"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "internal builtin member real upstream namespace helper"]
async fn kernel_api_builtin_upstream() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    ensure!(
        std::env::var("XGATEWAY_KERNEL_TEST").as_deref() == Ok("1"),
        "explicit VM opt in required"
    );
    let directory = PathBuf::from(
        std::env::var_os("XGATEWAY_API_TEST_DIRECTORY")
            .context("builtin upstream directory missing")?,
    );
    let tcp = tokio::net::TcpListener::bind("10.99.0.2:4444").await?;
    let udp = tokio::net::UdpSocket::bind("10.99.0.2:4444").await?;
    let mut tcp_connections = 0usize;
    let mut udp_packets = 0usize;
    publish(&directory.join("builtin.tcp.count"), "0")?;
    publish(&directory.join("builtin.udp.count"), "0")?;
    publish(&directory.join("builtin.upstream.ready"), "ready")?;
    let mut connections = tokio::task::JoinSet::<Result<()>>::new();
    let mut buffer = [0u8; 4096];
    loop {
        tokio::select! {
            incoming = tcp.accept() => {
                let (mut stream, _) = incoming?;
                tcp_connections += 1;
                publish(&directory.join("builtin.tcp.count"), tcp_connections.to_string())?;
                connections.spawn(async move {
                    let mut buffer = [0u8; 4096];
                    loop {
                        let length = stream.read(&mut buffer).await?;
                        if length == 0 { return Ok(()); }
                        stream.write_all(&buffer[..length]).await?;
                    }
                });
            }
            incoming = udp.recv_from(&mut buffer) => {
                let (length, peer) = incoming?;
                udp_packets += 1;
                publish(&directory.join("builtin.udp.count"), udp_packets.to_string())?;
                udp.send_to(&buffer[..length], peer).await?;
            }
            Some(_) = connections.join_next() => {}
        }
    }
}

#[tokio::test]
#[ignore = "internal builtin member real LAN client namespace helper"]
async fn kernel_api_builtin_client() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    ensure!(
        std::env::var("XGATEWAY_KERNEL_TEST").as_deref() == Ok("1"),
        "explicit VM opt in required"
    );
    let directory = PathBuf::from(
        std::env::var_os("XGATEWAY_API_TEST_DIRECTORY").context("builtin directory missing")?,
    );
    async fn connect(port: u16) -> Result<tokio::net::TcpStream> {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind((std::net::Ipv4Addr::new(10, 88, 0, 2), port).into())?;
        Ok(tokio::time::timeout(
            Duration::from_secs(3),
            socket.connect("10.99.0.2:4444".parse()?),
        )
        .await??)
    }
    async fn tcp_echo(stream: &mut tokio::net::TcpStream, payload: &[u8]) -> Result<()> {
        stream.write_all(payload).await?;
        let mut response = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut response)).await??;
        ensure!(response == payload, "DIRECT TCP byte echo");
        Ok(())
    }
    async fn udp_echo(socket: &tokio::net::UdpSocket, payload: &[u8]) -> Result<()> {
        socket.send_to(payload, "10.99.0.2:4444").await?;
        let mut response = [0u8; 128];
        let (length, peer) =
            tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut response)).await??;
        ensure!(
            &response[..length] == payload
                && peer == "10.99.0.2:4444".parse::<std::net::SocketAddr>()?,
            "DIRECT UDP bytes and original peer"
        );
        Ok(())
    }
    async fn udp_blocked(socket: &tokio::net::UdpSocket) -> Result<()> {
        socket
            .send_to(b"must-not-reach-upstream", "10.99.0.2:4444")
            .await?;
        let mut response = [0u8; 128];
        ensure!(
            tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut response))
                .await
                .is_err(),
            "REJECT UDP must not return data"
        );
        Ok(())
    }
    let mut tcp = connect(55100)
        .await
        .context("initial builtin DIRECT TCP handshake")?;
    tcp_echo(&mut tcp, b"DIRECT initial TCP bytes")
        .await
        .context("initial builtin DIRECT TCP echo")?;
    let udp = tokio::net::UdpSocket::bind("10.88.0.2:55101").await?;
    udp_echo(&udp, b"DIRECT initial UDP bytes")
        .await
        .context("initial builtin DIRECT UDP echo")?;
    let rejected_udp = tokio::net::UdpSocket::bind("10.88.0.2:55103").await?;
    publish(&directory.join("builtin.ready"), "ready")?;
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        ensure!(Instant::now() < deadline, "builtin client command timeout");
        let command = directory.join("client.command");
        if let Ok(value) = fs::read_to_string(&command) {
            fs::remove_file(command)?;
            match value.as_str() {
                "builtin-reject" => {
                    if let Ok(mut rejected_tcp) = connect(55102).await {
                        let _ = rejected_tcp.write_all(b"must-not-reach-upstream").await;
                        let mut response = [0u8; 64];
                        let result = tokio::time::timeout(
                            Duration::from_secs(3),
                            rejected_tcp.read(&mut response),
                        )
                        .await?;
                        ensure!(
                            result.is_err() || result.is_ok_and(|length| length == 0),
                            "REJECT TCP returned upstream bytes"
                        );
                    }
                    udp_blocked(&rejected_udp).await?;
                }
                "builtin-existing" => {
                    tcp_echo(&mut tcp, b"existing DIRECT TCP survives REJECT").await?;
                    udp_echo(&udp, b"existing DIRECT UDP survives REJECT").await?;
                }
                "builtin-restored" => {
                    let mut fresh = connect(55104).await?;
                    tcp_echo(&mut fresh, b"new DIRECT TCP recovers").await?;
                    let fresh = tokio::net::UdpSocket::bind("10.88.0.2:55105").await?;
                    udp_echo(&fresh, b"new DIRECT UDP recovers").await?;
                    udp_blocked(&rejected_udp).await?;
                }
                "builtin-finish" => {
                    publish(&directory.join("client.reply"), value)?;
                    return Ok(());
                }
                other => bail!("unknown builtin client command {other}"),
            }
            publish(&directory.join("client.reply"), value)?;
        } else {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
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

async fn dhcp_exchange(
    socket: &tokio::net::UdpSocket,
    request: &dhcproto::v4::Message,
    expected: dhcproto::v4::MessageType,
) -> Result<dhcproto::v4::Message> {
    use dhcproto::v4::{DhcpOption, OptionCode};
    let packet = xgateway::dhcp::encode_packet(request)?;
    for _ in 0..3 {
        socket.send_to(&packet, "255.255.255.255:67").await?;
        let received = tokio::time::timeout(Duration::from_secs(2), async {
            let mut buffer = [0u8; 4096];
            loop {
                let (length, peer) = socket.recv_from(&mut buffer).await?;
                let response = xgateway::dhcp::decode_packet(&buffer[..length])?;
                if peer.port() == 67
                    && response.xid() == request.xid()
                    && response.chaddr() == request.chaddr()
                {
                    ensure!(
                        !matches!(response.opts().get(OptionCode::MessageType), Some(DhcpOption::MessageType(dhcproto::v4::MessageType::Nak))),
                        "DHCP server rejected {expected:?}: {response:?}"
                    );
                    if matches!(response.opts().get(OptionCode::MessageType), Some(DhcpOption::MessageType(kind)) if *kind == expected) {
                        return Ok::<_, anyhow::Error>(response);
                    }
                }
            }
        })
        .await;
        if let Ok(response) = received {
            return response;
        }
    }
    bail!("no DHCP {expected:?} after three broadcasts")
}

#[tokio::test]
#[ignore = "internal independent LAN DHCP/DNS namespace helper"]
async fn kernel_api_lan_client() -> Result<()> {
    use dhcproto::v4::{DhcpOption, Flags, Message, MessageType, OptionCode};
    use std::net::Ipv4Addr;
    ensure!(
        std::env::var("XGATEWAY_KERNEL_TEST").as_deref() == Ok("1"),
        "explicit VM opt in required"
    );
    let directory = PathBuf::from(
        std::env::var_os("XGATEWAY_API_TEST_DIRECTORY").context("LAN directory missing")?,
    );
    let lan = std::env::var("XGATEWAY_API_LAN_ID").context("LAN ID missing")?;
    let interface = std::env::var("XGATEWAY_API_LAN_INTERFACE").context("LAN interface missing")?;
    let gateway: Ipv4Addr = std::env::var("XGATEWAY_API_LAN_GATEWAY")?.parse()?;
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:68").await?;
    socket.set_broadcast(true)?;
    // The same client identity deliberately obtains a distinct lease on each
    // broadcast domain, exercising both socket and persistent lease scoping.
    let mut discover = Message::new_with_id(
        0x5847_0042,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        &[2, 0, 0, 0, 0, 42],
    );
    discover.set_flags(Flags::default().set_broadcast());
    discover
        .opts_mut()
        .insert(DhcpOption::MessageType(MessageType::Discover));
    let disabled = std::env::var("XGATEWAY_API_LAN_DHCP_DISABLED").as_deref() == Ok("1");
    let offered = if disabled {
        let packet = xgateway::dhcp::encode_packet(&discover)?;
        let mut response = [0u8; 4096];
        socket.send_to(&packet, "255.255.255.255:67").await?;
        ensure!(
            tokio::time::timeout(Duration::from_secs(1), socket.recv_from(&mut response))
                .await
                .is_err(),
            "{lan} replied to DHCP despite being disabled"
        );
        let [a, b, c, _] = gateway.octets();
        Ipv4Addr::new(a, b, c, 99)
    } else {
        let offer = dhcp_exchange(&socket, &discover, MessageType::Offer).await?;
        let mut selecting = discover;
        selecting
            .opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Request));
        selecting
            .opts_mut()
            .insert(DhcpOption::RequestedIpAddress(offer.yiaddr()));
        selecting
            .opts_mut()
            .insert(DhcpOption::ServerIdentifier(gateway));
        let ack = dhcp_exchange(&socket, &selecting, MessageType::Ack).await?;
        ensure!(
            ack.yiaddr() == offer.yiaddr(),
            "ACK must retain offered lease"
        );
        let offered = ack.yiaddr();
        ensure!(
            offered.octets()[..3] == gateway.octets()[..3]
                && (100..=150).contains(&offered.octets()[3]),
            "{lan} received a lease outside its own LAN pool: {offered}"
        );
        for response in [&offer, &ack] {
            ensure!(
                matches!(response.opts().get(OptionCode::ServerIdentifier), Some(DhcpOption::ServerIdentifier(ip)) if *ip == gateway)
                    && matches!(response.opts().get(OptionCode::Router), Some(DhcpOption::Router(ips)) if ips == &[gateway])
                    && matches!(response.opts().get(OptionCode::DomainNameServer), Some(DhcpOption::DomainNameServer(ips)) if ips == &[gateway]),
                "{lan} DHCP server/router/DNS must name its own gateway: {response:?}"
            );
        }
        offered
    };
    drop(socket);
    ip(&[
        "address",
        "replace",
        &format!("{offered}/24"),
        "dev",
        &interface,
    ])?;
    let dns = tokio::net::UdpSocket::bind((offered, 0)).await?;
    let mut query = hickory_proto::op::Message::query();
    query.metadata.id = 0x5847;
    query.metadata.recursion_desired = true;
    query.add_query(hickory_proto::op::Query::query(
        hickory_proto::rr::Name::from_ascii(format!("{lan}.multi-lan.example."))?,
        hickory_proto::rr::RecordType::A,
    ));
    // The daemon listens on 5353. Sending to the advertised gateway's port 53
    // therefore requires the ingress CONFIG entry for this specific LAN.
    dns.send_to(&query.to_vec()?, (gateway, 53)).await?;
    let mut buffer = [0u8; 4096];
    let (length, peer) = tokio::time::timeout(Duration::from_secs(5), dns.recv_from(&mut buffer))
        .await
        .context("advertised gateway DNS:53 did not reach the non-53 listener")??;
    let response = hickory_proto::op::Message::from_vec(&buffer[..length])?;
    ensure!(
        peer == std::net::SocketAddr::from((gateway, 53))
            && response.metadata.id == query.metadata.id
            && response.metadata.response_code == hickory_proto::op::ResponseCode::NoError
            && response.answers.iter().any(|answer| matches!(
                &answer.data,
                hickory_proto::rr::RData::A(address) if address.0 == Ipv4Addr::new(1, 2, 3, 4)
            )),
        "{lan} gateway DNS returned the wrong source or answer: {peer} {response:?}"
    );
    publish(
        &directory.join(format!("{lan}.network-result")),
        serde_json::to_vec(&json!({
            "lan_id":lan,"lease":if disabled { None } else { Some(offered) },"gateway":gateway
        }))?,
    )?;
    Ok(())
}

async fn independent_lan_services(
    client: &reqwest::Client,
    directory: &Path,
    secondary_disabled: bool,
) -> Result<()> {
    let mut helpers = Vec::new();
    for (lan, namespace_variable, interface, gateway) in [
        (
            "primary",
            "XGATEWAY_API_CLIENT_NAMESPACE",
            "xga-client",
            "10.88.0.1",
        ),
        (
            "secondary",
            "XGATEWAY_API_SECOND_CLIENT_NAMESPACE",
            "xga-client2",
            "10.89.0.1",
        ),
    ] {
        let namespace = std::env::var(namespace_variable)?;
        helpers.push((
            lan,
            Helper(
                Command::new("ip")
                    .args(["netns", "exec", &namespace])
                    .arg(std::env::current_exe()?)
                    .args([
                        "kernel_api_lan_client",
                        "--exact",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env("XGATEWAY_API_TEST_DIRECTORY", directory)
                    .env("XGATEWAY_API_LAN_ID", lan)
                    .env("XGATEWAY_API_LAN_INTERFACE", interface)
                    .env("XGATEWAY_API_LAN_GATEWAY", gateway)
                    .env(
                        "XGATEWAY_API_LAN_DHCP_DISABLED",
                        if secondary_disabled && lan == "secondary" {
                            "1"
                        } else {
                            "0"
                        },
                    )
                    .spawn()?,
            ),
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(25);
    for (lan, helper) in &mut helpers {
        loop {
            if let Some(status) = helper.0.try_wait()? {
                ensure!(
                    status.success(),
                    "{lan} DHCP/DNS client helper failed: {status}"
                );
                break;
            }
            ensure!(Instant::now() < deadline, "{lan} DHCP/DNS helper timed out");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    let leases = get(client, "/dhcp/leases").await?;
    let pools = leases["pools"]
        .as_array()
        .context("LAN DHCP pools missing")?;
    ensure!(
        if secondary_disabled {
            pools.len() == 1 && pools[0]["lan_id"] == "primary"
        } else {
            pools.len() == 2 && leases["pool"].is_null()
        },
        "multi-LAN DHCP pools: {leases}"
    );
    for (lan, gateway, pool_start) in [
        ("primary", "10.88.0.1", "10.88.0.100"),
        ("secondary", "10.89.0.1", "10.89.0.100"),
    ] {
        let result: Value =
            serde_json::from_slice(&fs::read(directory.join(format!("{lan}.network-result")))?)?;
        ensure!(result["gateway"] == gateway, "LAN helper result: {result}");
        if secondary_disabled && lan == "secondary" {
            let scoped = get(client, "/dhcp/leases?lan=secondary").await?;
            ensure!(
                result["lease"].is_null() && scoped["total"] == 0 && scoped["pool"].is_null(),
                "disabled LAN must have no active DHCP pool or rows: {scoped}"
            );
            continue;
        }
        ensure!(
            pools.iter().any(|pool| pool["lan_id"] == lan
                && pool["start"] == pool_start
                && pool["active_dynamic"] == 1),
            "each LAN owns one independent dynamic lease: {leases}"
        );
        let scoped = get(
            client,
            &format!("/dhcp/leases?lan={lan}&mac=02:00:00:00:00:2a"),
        )
        .await?;
        let rows = scoped["items"]
            .as_array()
            .context("scoped DHCP rows missing")?;
        ensure!(
            rows.len() == 1
                && rows[0]["lan_id"] == lan
                && rows[0]["kind"] == "lease"
                && rows[0]["ip"] == result["lease"]
                && scoped["pool"]["lan_id"] == lan,
            "same MAC must have an independent lease in {lan}: {scoped}"
        );
    }
    let system = get(client, "/system").await?;
    ensure!(
        system["interfaces"]["lans"]
            .as_array()
            .is_some_and(|lans| lans.len() == 2)
            && system["interfaces"]["lan"].is_null()
            && system["capabilities"]["terminate_tcp"] == true,
        "system must observe both LANs and their termination capability: {system}"
    );
    let host = get(client, "/system/host").await?;
    let tc = host["tc"]
        .as_array()
        .context("TC attachment rows missing")?;
    let guardians = host["termination_enforcement"]["interfaces"]
        .as_array()
        .context("guardian attachment rows missing")?;
    ensure!(
        tc.len() == 2 && guardians.len() == 2,
        "both LAN hooks must be observable: {host}"
    );
    for (lan, interface) in [("primary", "xga-lan"), ("secondary", "xga-lan2")] {
        ensure!(
            tc.iter().any(|row| row["lan_id"] == lan
                && row["interface"] == interface
                && row["attached"] == true
                && row["program"] == "xgateway_ingress"
                && row["link_id"].is_number())
                && guardians.iter().any(|row| row["interface"] == interface
                    && row["attached"] == true
                    && row["persistent"] == true),
            "{lan} must have its own live classifier and pinned guardian: {host}"
        );
    }
    ensure!(
        tc[0]["link_id"] != tc[1]["link_id"],
        "LANs require distinct TCX links"
    );
    let first = std::ffi::CString::new("xga-lan")?;
    let second = std::ffi::CString::new("xga-lan2")?;
    let (first, second) = unsafe {
        (
            libc::if_nametoindex(first.as_ptr()),
            libc::if_nametoindex(second.as_ptr()),
        )
    };
    ensure!(
        first != 0 && second != 0 && first != second,
        "LAN ingress ifindices must be independent"
    );
    println!(
        "Two actual LANs passed: independent DHCP DORA for the same MAC, advertised gateway DNS:53 assigned to listener5353, scoped lease/pool API and separate classifier/pinned guardian hooks"
    );
    Ok(())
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
    members: [node1, node2, DIRECT, REJECT]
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

fn multi_lan_configuration_yaml(directory: &Path) -> String {
    configuration_yaml(directory)
        .replace(
            "lan:\n  interface: xga-lan\n  address: 10.88.0.1/24\n",
            "lans:\n  - name: primary\n    interface: xga-lan\n    address: 10.88.0.1/24\n    dhcp:\n      range: [10.88.0.100, 10.88.0.150]\n      lease: 1h\n  - name: secondary\n    interface: xga-lan2\n    address: 10.89.0.1/24\n    dhcp:\n      range: [10.89.0.100, 10.89.0.150]\n      lease: 1h\n",
        )
        .replace("dhcp:\n  range: [10.88.0.100, 10.88.0.150]\n  lease: 1h\n", "")
        .replace("  listen-port: 53\n", "  listen-port: 5353\n")
}

#[test]
fn kernel_api_fixture_matches_runtime_schema() {
    xgateway::config::Config::parse(&configuration_yaml(Path::new("/tmp/xgateway-api-schema")))
        .unwrap();
    let multi = xgateway::config::Config::parse(&multi_lan_configuration_yaml(Path::new(
        "/tmp/xgateway-api-schema",
    )))
    .unwrap();
    assert_eq!(multi.lans.len(), 2);
    assert_eq!(multi.dns.listen_port, 5353);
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
    let yaml = multi_lan_configuration_yaml(&directory);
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
            let mut response = hickory_proto::op::Message::response(
                query.metadata.id,
                hickory_proto::op::OpCode::Query,
            );
            response.metadata.response_code = hickory_proto::op::ResponseCode::NoError;
            for question in &query.queries {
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
    independent_lan_services(&client, &directory, false).await?;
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
        "/traffic",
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
    ensure!(
        health["components"]["statistics"]["traffic_attachments_complete"] == true,
        "healthy LAN traffic attachments: {health}"
    );
    let host = get(&client, "/system/host").await?;
    ensure!(
        host["termination_enforcement"]["persistent"] == true,
        "host reports pinned TCP protection"
    );
    let current = get(&client, "/system").await?;
    let generation = current["config"]["generation"].as_u64().unwrap();
    let egress_link = host["tc"][0]["traffic_egress"]["link_id"]
        .as_u64()
        .context("traffic egress link ID absent")? as u32;
    detach_test_link(egress_link)?;
    let missing = get(&client, "/system/health").await?;
    ensure!(
        missing["components"]["ebpf"]["status"] == "ok"
            && missing["components"]["statistics"]["status"] == "degraded"
            && missing["components"]["statistics"]["traffic_attachments_complete"] == false
            && missing["status"] == "degraded",
        "egress loss must degrade health while ingress remains attached: {missing}"
    );
    ensure!(
        get(&client, "/system/host").await?["in_sync"] == false,
        "host and health agree on missing traffic egress"
    );
    let repaired = operation(
        &client,
        reqwest::Method::POST,
        "/system/host/reconcile",
        Some(json!({"dry_run":false,"expected_generation":generation})),
        None,
    )
    .await?;
    success(&repaired)?;
    ensure!(
        get(&client, "/system/health").await?["components"]["statistics"]["traffic_attachments_complete"]
            == true,
        "host reconcile repairs traffic egress health"
    );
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
    builtin_group_packet_path(&client, &directory).await?;
    let deadline = Instant::now() + Duration::from_secs(15);
    let traffic_before_restart = loop {
        let traffic = get(&client, "/traffic").await?;
        let upload: u128 = traffic["lifetime"]["upload_bytes"]
            .as_str()
            .context("traffic upload")?
            .parse()?;
        let download: u128 = traffic["lifetime"]["download_bytes"]
            .as_str()
            .context("traffic download")?
            .parse()?;
        if upload > 0 && download > 0 {
            ensure!(traffic["retention_days"] == 31, "traffic retention");
            ensure!(
                traffic["clients"]
                    .as_array()
                    .context("traffic clients")?
                    .iter()
                    .any(|row| row["ip"] == "10.88.0.2"),
                "client IP traffic attribution"
            );
            break upload + download;
        }
        ensure!(
            Instant::now() < deadline,
            "traffic collector must observe actual client I/O: {traffic}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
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
    let traffic = get(&client, "/traffic").await?;
    let persisted: u128 = traffic["lifetime"]["total_bytes"]
        .as_str()
        .context("persisted client traffic")?
        .parse()?;
    ensure!(
        persisted >= traffic_before_restart,
        "client lifetime survives actual daemon restart"
    );
    let group = get(&client, "/groups/pick").await?;
    ensure!(
        group["selected"] == "REJECT" && group["selected_source"] == "api",
        "builtin selection survives actual daemon restart: {group}"
    );
    select_member(&client, "DIRECT").await?;
    ensure!(
        get(&client, "/groups/pick").await?["selected"] == "DIRECT",
        "persisted builtin group can switch after restart"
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
    let mixed = yaml.replace(
        "    dhcp:\n      range: [10.89.0.100, 10.89.0.150]\n      lease: 1h",
        "    dhcp: null",
    );
    ensure!(mixed != yaml, "secondary fixture DHCP mapping missing");
    let mixed = mixed.replace(
        "    address: 10.89.0.1/24",
        "    address: 10.89.0.1/24\n    internal-routes:\n      - destination: 10.0.0.0/8\n        via: 10.89.0.254",
    );
    publish(&directory.join("config.yaml"), &mixed)?;
    let mut daemon = Daemon::start(&directory)?;
    let system = daemon.ready(&client).await?;
    ensure!(
        system["interfaces"]["lans"][0]["dhcp_enabled"] == true
            && system["interfaces"]["lans"][1]["dhcp_enabled"] == false,
        "runtime must expose DHCP mode per LAN: {system}"
    );
    independent_lan_services(&client, &directory, true).await?;
    let host = get(&client, "/system/host").await?;
    ensure!(
        host["policy_routing"]["internal_routes"][0]["lan_id"] == "secondary"
            && host["policy_routing"]["internal_routes"][0]["in_sync"] == true
            && host["nftables"]["in_sync"] == true,
        "internal routing and owned firewall must report healthy: {host}"
    );
    probe_internal_routes(&directory).await?;
    daemon.stop().await?;
    // Lookup rule/table must not survive a graceful stop.
    let rules = Command::new("ip")
        .args(["-4", "-N", "rule", "list"])
        .output()?;
    ensure!(
        rules.status.success() && !String::from_utf8_lossy(&rules.stdout).contains("20001"),
        "internal route policy rule leaked after shutdown"
    );
    let mut daemon = Daemon::start(&directory)?;
    daemon.ready(&client).await?;
    daemon.stop().await?;
    dns_actor.abort();
    println!(
        "Actual daemon API passed: TCP/UDS auth, roles, SQLite selection, immutable validate/reload, no-op generations, provider/token drift, DNS clear, DHCP/stats/host reads, metrics auth, SSE replay, bounded shutdown and builtin selection restart persistence"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "internal LAN-route client/server namespace helper"]
async fn kernel_api_internal_route_probe() -> Result<()> {
    use std::net::{Ipv4Addr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    ensure!(
        std::env::var("XGATEWAY_KERNEL_TEST").as_deref() == Ok("1"),
        "explicit VM opt in required"
    );
    let mode = std::env::var("XGW_ROUTE_PROBE_MODE")?;
    let address: SocketAddr = std::env::var("XGW_ROUTE_PROBE_ADDRESS")?.parse()?;
    let expected: Ipv4Addr = std::env::var("XGW_ROUTE_PROBE_EXPECTED_PEER")?.parse()?;
    let ready = PathBuf::from(std::env::var_os("XGW_ROUTE_PROBE_READY").context("ready marker")?);
    if mode == "server" {
        let listener = tokio::net::TcpListener::bind(address).await?;
        publish(&ready, "ready")?;
        let (mut stream, peer) =
            tokio::time::timeout(Duration::from_secs(5), listener.accept()).await??;
        ensure!(
            peer.ip() == std::net::IpAddr::V4(expected),
            "wrong TCP source at destination: {peer}, expected {expected}"
        );
        stream.write_all(b"route-ok").await?;
    } else {
        let socket = tokio::net::TcpSocket::new_v4()?;
        let source: Ipv4Addr = std::env::var("XGW_ROUTE_PROBE_SOURCE")?.parse()?;
        socket.bind((source, 0).into())?;
        let mut stream =
            tokio::time::timeout(Duration::from_secs(5), socket.connect(address)).await??;
        ensure!(
            stream.peer_addr()?.ip() == std::net::IpAddr::V4(expected),
            "wrong TCP destination"
        );
        let mut payload = [0; 8];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut payload)).await??;
        ensure!(&payload == b"route-ok", "unexpected payload");
    }
    Ok(())
}

async fn probe_internal_routes(directory: &Path) -> Result<()> {
    let primary = std::env::var("XGATEWAY_API_CLIENT_NAMESPACE")?;
    let secondary = std::env::var("XGATEWAY_API_SECOND_CLIENT_NAMESPACE")?;
    let core = std::env::var("XGATEWAY_API_UPSTREAM_NAMESPACE")?;
    // Both client-originated and Core-originated TCP, explicitly bound sources.
    // LAN2 has no DHCP. Its unmatched destination and LAN1 still use WAN NAT.
    for (label, from, source, to, address, expected) in [
        (
            "secondary-internal",
            &secondary,
            "10.89.0.99",
            &core,
            "10.99.0.2:4455",
            "10.89.0.99",
        ),
        (
            "secondary-wan",
            &secondary,
            "10.89.0.99",
            &core,
            "172.20.0.2:4455",
            "10.99.0.1",
        ),
        (
            "primary-wan",
            &primary,
            "10.88.0.2",
            &core,
            "10.99.0.2:4456",
            "10.99.0.1",
        ),
        (
            "core-inbound",
            &core,
            "10.99.0.2",
            &secondary,
            "10.89.0.99:4457",
            "10.99.0.2",
        ),
        (
            "direct-lan",
            &secondary,
            "10.89.0.99",
            &primary,
            "10.88.0.2:4458",
            "10.89.0.99",
        ),
    ] {
        let marker = directory.join(format!("route-{label}.ready"));
        let spawn = |namespace: &str, mode: &str, peer: &str| -> Result<Helper> {
            Ok(Helper(
                Command::new("ip")
                    .args(["netns", "exec", namespace])
                    .arg(std::env::current_exe()?)
                    .args([
                        "kernel_api_internal_route_probe",
                        "--exact",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env("XGW_ROUTE_PROBE_MODE", mode)
                    .env("XGW_ROUTE_PROBE_ADDRESS", address)
                    .env("XGW_ROUTE_PROBE_EXPECTED_PEER", peer)
                    .env("XGW_ROUTE_PROBE_SOURCE", source)
                    .env("XGW_ROUTE_PROBE_READY", &marker)
                    .spawn()?,
            ))
        };
        let mut server = spawn(to, "server", expected)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        while !marker.exists() {
            ensure!(
                server.0.try_wait()?.is_none() && Instant::now() < deadline,
                "{label}: probe server did not start"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut client = spawn(from, "client", address.split(':').next().unwrap())?;
        let deadline = Instant::now() + Duration::from_secs(10);
        for helper in [&mut client, &mut server] {
            loop {
                if let Some(status) = helper.0.try_wait()? {
                    ensure!(status.success(), "{label}: probe failed: {status}");
                    break;
                }
                ensure!(Instant::now() < deadline, "{label}: probe timed out");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        println!("Internal route probe passed: {label}");
    }
    Ok(())
}

/// Fault injection stays inside the explicitly isolated kernel test VM.
fn detach_test_link(id: u32) -> Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    #[repr(C, align(8))]
    struct Attr([u32; 4]);
    let attr = Attr([id, 0, 0, 0]);
    let fd = unsafe { libc::syscall(libc::SYS_bpf, 30, &attr, size_of::<Attr>()) };
    ensure!(
        fd >= 0,
        "open test BPF link: {}",
        std::io::Error::last_os_error()
    );
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let attr = Attr([fd.as_raw_fd() as u32, 0, 0, 0]);
    let result = unsafe { libc::syscall(libc::SYS_bpf, 34, &attr, size_of::<Attr>()) };
    ensure!(
        result == 0,
        "detach test BPF link: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}
