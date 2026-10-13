//! Explicit, privileged packet integration. Run only inside a disposable VM:
//! XGATEWAY_KERNEL_TEST=1 XGATEWAY_EBPF_OBJECT=/path/xgateway-ebpf \
//! cargo test -p xgateway --test kernel_flow kernel_packet_path -- --ignored --nocapture
use anyhow::{Context, Result, bail, ensure};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use std::{
    fs,
    io::{Read, Write},
    mem::MaybeUninit,
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xgateway::bpf::Bpf;
use xgateway_common::{
    BLOCK_QUIC, Config, DIRECT, DnsEntry, FIN_TIMEOUT_NS, RECOVERED_RULE, REJECT, ipv4_key,
};
// Exercise the production socket plumbing without making it a public API.
#[path = "../src/proxy/transparent.rs"]
mod transparent;

const DEST: &str = "10.99.0.2:4433";
const RAW_SEQUENCE: u32 = 0x5555_aaaa;
fn ip(args: &[&str]) -> Result<()> {
    let output = Command::new("ip")
        .args(args)
        .output()
        .context("run iproute2")?;
    ensure!(
        output.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
struct Fixture {
    names: [String; 3],
    children: Vec<Child>,
    directory: PathBuf,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        for name in &self.names {
            let _ = ip(&["netns", "del", name]);
        }
        let _ = fs::remove_dir_all(&self.directory);
    }
}
fn wait_file(path: &Path, timeout: Duration) -> Result<String> {
    let until = Instant::now() + timeout;
    loop {
        if let Ok(contents) = fs::read_to_string(path) {
            return Ok(contents);
        }
        if Instant::now() >= until {
            bail!("timed out waiting for {}", path.display());
        }
        thread::sleep(Duration::from_millis(20));
    }
}
fn publish(path: &Path, data: impl AsRef<[u8]>) -> Result<()> {
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, data)?;
    fs::rename(temporary, path)?;
    Ok(())
}
fn control(directory: &Path, operation: &str) -> Result<String> {
    let response = directory.join("response");
    let _ = fs::remove_file(&response);
    publish(&directory.join("command"), operation)?;
    let reply = wait_file(&response, Duration::from_secs(20))?;
    ensure!(
        !reply.starts_with("ERROR"),
        "gateway operation {operation}: {reply}"
    );
    Ok(reply)
}
fn spawn_role(name: &str, role: &str, directory: &Path) -> Result<Child> {
    Ok(Command::new("ip")
        .args(["netns", "exec", name])
        .arg(std::env::current_exe()?)
        .args([
            "kernel_namespace_helper",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("XGATEWAY_KERNEL_ROLE", role)
        .env("XGATEWAY_KERNEL_DIRECTORY", directory)
        .spawn()?)
}
fn wait_child(child: &mut Child) -> Result<()> {
    let until = Instant::now() + Duration::from_secs(100);
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(status.success(), "namespace test helper failed: {status}");
            return Ok(());
        }
        if Instant::now() > until {
            bail!("namespace helper exceeded 100 seconds");
        }
        thread::sleep(Duration::from_millis(50));
    }
}
#[test]
#[ignore = "requires disposable Linux VM root and XGATEWAY_KERNEL_TEST=1"]
fn kernel_packet_path() -> Result<()> {
    ensure!(
        std::env::var("XGATEWAY_KERNEL_TEST").as_deref() == Ok("1"),
        "explicit VM test opt in required"
    );
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "root required inside the disposable VM"
    );
    let suffix = std::process::id().to_string();
    let names = [
        format!("xg-g-{suffix}"),
        format!("xg-c-{suffix}"),
        format!("xg-u-{suffix}"),
    ];
    let directory = std::env::temp_dir().join(format!("xgateway-kernel-{suffix}"));
    fs::create_dir_all(&directory)?;
    let mut fixture = Fixture {
        names,
        children: Vec::new(),
        directory,
    };
    for name in &fixture.names {
        ip(&["netns", "add", name])?;
        ip(&["-n", name, "link", "set", "lo", "up"])?;
    }
    let [gateway, client, upstream] = &fixture.names;
    ip(&[
        "link",
        "add",
        "xg-lan",
        "type",
        "veth",
        "peer",
        "name",
        "xg-client",
    ])?;
    ip(&["link", "set", "xg-lan", "netns", gateway])?;
    ip(&["link", "set", "xg-client", "netns", client])?;
    ip(&[
        "link",
        "add",
        "xg-wan",
        "type",
        "veth",
        "peer",
        "name",
        "xg-upstream",
    ])?;
    ip(&["link", "set", "xg-wan", "netns", gateway])?;
    ip(&["link", "set", "xg-upstream", "netns", upstream])?;
    for (name, interface, address) in [
        (gateway, "xg-lan", "10.88.0.1/24"),
        (client, "xg-client", "10.88.0.2/24"),
        (gateway, "xg-wan", "10.99.0.1/24"),
        (upstream, "xg-upstream", "10.99.0.2/24"),
    ] {
        ip(&["-n", name, "address", "add", address, "dev", interface])?;
        ip(&["-n", name, "link", "set", interface, "up"])?;
    }
    ip(&["-n", client, "route", "add", "default", "via", "10.88.0.1"])?;
    ip(&[
        "-n",
        upstream,
        "route",
        "add",
        "default",
        "via",
        "10.99.0.1",
    ])?;
    ip(&[
        "-n", gateway, "rule", "add", "fwmark", "1", "table", "100", "priority", "100",
    ])?;
    ip(&[
        "-n",
        gateway,
        "route",
        "add",
        "local",
        "0.0.0.0/0",
        "dev",
        "lo",
        "table",
        "100",
    ])?;
    fixture
        .children
        .push(spawn_role(upstream, "upstream", &fixture.directory)?);
    wait_file(
        &fixture.directory.join("upstream.ready"),
        Duration::from_secs(20),
    )?;
    fixture
        .children
        .push(spawn_role(gateway, "gateway", &fixture.directory)?);
    wait_file(
        &fixture.directory.join("gateway.ready"),
        Duration::from_secs(20),
    )?;
    fixture
        .children
        .push(spawn_role(client, "client", &fixture.directory)?);
    wait_child(fixture.children.last_mut().unwrap())?;
    control(&fixture.directory, "stop")?;
    wait_child(&mut fixture.children[1])?;
    Ok(())
}
#[test]
#[ignore = "subprocess helper for explicitly opted-in kernel_packet_path"]
fn kernel_namespace_helper() -> Result<()> {
    ensure!(
        std::env::var("XGATEWAY_KERNEL_TEST").as_deref() == Ok("1"),
        "VM fixture opt in required"
    );
    let directory = PathBuf::from(std::env::var("XGATEWAY_KERNEL_DIRECTORY")?);
    match std::env::var("XGATEWAY_KERNEL_ROLE")?.as_str() {
        "client" => run_client(&directory),
        "gateway" => tokio::runtime::Runtime::new()?.block_on(run_gateway(&directory)),
        "upstream" => tokio::runtime::Runtime::new()?.block_on(run_upstream(&directory)),
        role => bail!("unknown namespace role {role}"),
    }
}
async fn echo_stream(mut stream: tokio::net::TcpStream, prefix: &[u8]) -> Result<()> {
    let mut buffer = [0u8; 128];
    loop {
        let length = stream.read(&mut buffer).await?;
        if length == 0 {
            return Ok(());
        }
        stream.write_all(prefix).await?;
        stream.write_all(&buffer[..length]).await?;
    }
}
async fn run_upstream(directory: &Path) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(DEST).await?;
    let raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP))?;
    raw.set_read_timeout(Some(Duration::from_millis(100)))?;
    let counter_path = directory.join("raw.count");
    publish(&counter_path, "0")?;
    thread::spawn(move || {
        let mut counter = 0;
        let mut buffer = [MaybeUninit::<u8>::uninit(); 2048];
        loop {
            if let Ok(length) = raw.recv(&mut buffer) {
                let bytes =
                    unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), length) };
                if bytes.len() >= 40 {
                    let offset = (bytes[0] & 15) as usize * 4;
                    if offset + 8 <= bytes.len()
                        && u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) == 55000
                        && u32::from_be_bytes(bytes[offset + 4..offset + 8].try_into().unwrap())
                            == RAW_SEQUENCE
                    {
                        counter += 1;
                        let _ = publish(&counter_path, counter.to_string());
                    }
                }
            }
        }
    });
    publish(&directory.join("upstream.ready"), "ready")?;
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(async move {
            let _ = echo_stream(stream, b"direct:").await;
        });
    }
}
async fn run_gateway(directory: &Path) -> Result<()> {
    for path in [
        "/proc/sys/net/ipv4/ip_forward",
        "/proc/sys/net/ipv4/conf/all/rp_filter",
        "/proc/sys/net/ipv4/conf/xg-lan/rp_filter",
        "/proc/sys/net/ipv4/conf/xg-wan/rp_filter",
    ] {
        fs::write(
            path,
            if path.ends_with("ip_forward") {
                "1"
            } else {
                "0"
            },
        )?;
    }
    let tcp = transparent::tcp_listener("10.88.0.1:7890".parse()?, 2)?;
    let udp = transparent::TransparentUdp::bind("10.88.0.1:7890".parse()?, 2)?;
    let dhcp = tokio::net::UdpSocket::bind("0.0.0.0:67").await?;
    let original_destinations = Arc::new(AtomicUsize::new(0));
    let udp_destinations = original_destinations.clone();
    let udp_task = tokio::spawn(async move {
        let replies = transparent::ReplySockets::new(Duration::from_secs(30));
        loop {
            replies.prune();
            let datagram = udp.recv().await.unwrap();
            assert_eq!(
                datagram.destination.ip(),
                "10.99.0.2".parse::<Ipv4Addr>().unwrap()
            );
            udp_destinations.fetch_add(1, Ordering::SeqCst);
            let mut reply = b"proxy:".to_vec();
            reply.extend_from_slice(&datagram.packet);
            replies
                .send(datagram.destination, datagram.client, &reply)
                .await
                .unwrap();
        }
    });
    let dhcp_path = directory.join("dhcp.received");
    let dhcp_task = tokio::spawn(async move {
        let mut buffer = [0; 512];
        let (length, _) = dhcp.recv_from(&mut buffer).await.unwrap();
        publish(&dhcp_path, &buffer[..length]).unwrap();
    });
    let mut config = Config {
        lan_addr: ipv4_key([10, 88, 0, 1]),
        dns_port: 53,
        default_target: 2,
        generation: 1,
        fwmark: 1,
        flags: BLOCK_QUIC,
        default_rule_id: 20,
        _pad: 0,
    };
    let mut bpf = Bpf::load(std::env::var("XGATEWAY_EBPF_OBJECT")?)?;
    bpf.set_config(config)?;
    bpf.set_group_port(0, 7890)?;
    bpf.attach("xg-lan")?;
    publish(&directory.join("gateway.ready"), "ready")?;
    let mut accepted = Vec::new();
    loop {
        tokio::select! {
            result = tcp.accept() => {
                let (stream, _) = result?;
                ensure!(transparent::original_tcp_destination(&stream, 2)? == DEST.parse::<SocketAddr>()?, "TCP original destination");
                SockRef::from(&stream).set_linger(Some(Duration::ZERO))?;
                accepted.push(tokio::spawn(async move { let _ = echo_stream(stream, b"proxy:").await; }));
            }
            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                if let Ok(operation) = fs::read_to_string(directory.join("command")) {
                    let _ = fs::remove_file(directory.join("command"));
                    let mut response = "OK".to_string();
                    match operation.as_str() {
                        "direct" => { config.default_target = DIRECT; config.generation += 1; bpf.set_config(config)?; }
                        "group" => { config.default_target = 2; config.flags = BLOCK_QUIC; config.generation += 1; bpf.set_config(config)?; }
                        "quic_allowed" => { config.default_target = 2; config.flags = 0; config.generation += 1; bpf.set_config(config)?; }
                        "reject" => { config.default_target = REJECT; config.generation += 1; bpf.set_config(config)?; }
                        "evict_group_flows" => { bpf.remove_target_flows(2)?; }
                        "check_recovered" => {
                            ensure!(bpf.flows()?.iter().any(|(key, value)| key.sport == 55000 && value.target == 2 && value.rule_id == RECOVERED_RULE), "LRU recovery must restore originating group");
                        }
                        "check_rst_cleanup" => {
                            ensure!(!bpf.flows()?.iter().any(|(key,_)| key.sport == 55000), "client RST must remove FLOW");
                        }
                        "check_fin_cleanup" => {
                            let flows = bpf.flows()?;
                            let closed = flows.iter().filter(|(_,value)| value.target == DIRECT && value.closing()).map(|(_,value)|value.timestamp()).max().context("client FIN must mark DIRECT flow closing")?;
                            bpf.cleanup(closed + FIN_TIMEOUT_NS, 7_200_000_000_000, 180_000_000_000)?;
                            ensure!(!bpf.flows()?.iter().any(|(_,value)| value.target == DIRECT && value.closing()), "FIN flow must expire after 60 seconds");
                        }
                        "close_accepted" => { for task in accepted.drain(..) { task.abort(); let _ = task.await; } }
                        "dns_reject" => { bpf.upsert_dns(ipv4_key([10,99,0,2]), DnsEntry::new(REJECT, 30, u64::MAX))?; }
                        "dns_expired" => { bpf.upsert_dns(ipv4_key([10,99,0,2]), DnsEntry::new(REJECT, 30, 0))?; }
                        "check_stats" => {
                            let stats = bpf.stats()?;
                            for target in [DIRECT, REJECT, 2] { ensure!(stats.iter().any(|(key,value)| key.target == target && value.packets > 0 && value.bytes > 0), "missing packet/byte stats for target {target}"); }
                            ensure!(original_destinations.load(Ordering::SeqCst) >= 2, "UDP source-preserving replies missing");
                            response = format!("OK {} counters", stats.len());
                        }
                        "stop" => {
                            bpf.detach();
                            for task in accepted { task.abort(); }
                            udp_task.abort(); dhcp_task.abort();
                            publish(&directory.join("response"), "OK stopped")?;
                            return Ok(());
                        }
                        other => bail!("unknown gateway command {other}"),
                    }
                    publish(&directory.join("response"), response)?;
                }
            }
        }
    }
}
fn tcp_exchange(stream: &mut TcpStream, message: &[u8], prefix: &[u8]) -> Result<()> {
    stream.write_all(message)?;
    let mut reply = vec![0; prefix.len() + message.len()];
    stream.read_exact(&mut reply)?;
    let mut expected = prefix.to_vec();
    expected.extend_from_slice(message);
    ensure!(reply == expected, "unexpected TCP reply {reply:?}");
    Ok(())
}
fn udp_exchange(destination: &str, message: &[u8], should_reply: bool) -> Result<()> {
    let socket = UdpSocket::bind("10.88.0.2:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(700)))?;
    socket.send_to(message, destination)?;
    let mut reply = [0u8; 128];
    if should_reply {
        let (length, source) = socket.recv_from(&mut reply)?;
        ensure!(
            source == destination.parse::<SocketAddr>()?,
            "UDP response must preserve original source {source}"
        );
        let mut expected = b"proxy:".to_vec();
        expected.extend_from_slice(message);
        ensure!(reply[..length] == expected, "wrong UDP proxy reply");
    } else {
        ensure!(
            socket.recv_from(&mut reply).is_err(),
            "blocked UDP traffic received response"
        );
    }
    Ok(())
}
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        sum += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn inject_closed_flow_packet(flags: u8) -> Result<()> {
    let raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP))?;
    raw.set_header_included_v4(true)?;
    let mut packet = [0u8; 40];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&40u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[10, 88, 0, 2]);
    packet[16..20].copy_from_slice(&[10, 99, 0, 2]);
    packet[20..22].copy_from_slice(&55000u16.to_be_bytes());
    packet[22..24].copy_from_slice(&4433u16.to_be_bytes());
    packet[24..28].copy_from_slice(&RAW_SEQUENCE.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = flags;
    let mut pseudo = Vec::from(&packet[12..20]);
    pseudo.extend_from_slice(&[0, 6, 0, 20]);
    pseudo.extend_from_slice(&packet[20..]);
    packet[36..38].copy_from_slice(&checksum(&pseudo).to_be_bytes());
    let ip_checksum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    raw.send_to(&packet, &SockAddr::from(DEST.parse::<SocketAddr>()?))?;
    Ok(())
}
fn run_client(directory: &Path) -> Result<()> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.bind(&SockAddr::from("10.88.0.2:55000".parse::<SocketAddr>()?))?;
    socket
        .connect_timeout(
            &SockAddr::from(DEST.parse::<SocketAddr>()?),
            Duration::from_secs(3),
        )
        .context("initial proxy TCP handshake")?;
    let mut fixed: TcpStream = socket.into();
    fixed.set_read_timeout(Some(Duration::from_secs(3)))?;
    fixed.set_write_timeout(Some(Duration::from_secs(3)))?;
    tcp_exchange(&mut fixed, b"initial", b"proxy:").context("initial proxy TCP echo")?;
    println!("initial proxy TCP handshake/echo passed");
    udp_exchange(DEST, b"udp-original-destination", true)
        .context("transparent UDP original destination/source")?;
    control(directory, "dns_reject")?;
    ensure!(
        TcpStream::connect_timeout(&DEST.parse()?, Duration::from_millis(700)).is_err(),
        "live DNS REJECT must win default GROUP"
    );
    control(directory, "dns_expired")?;
    let mut fresh = TcpStream::connect_timeout(&DEST.parse()?, Duration::from_secs(3))?;
    fresh.set_read_timeout(Some(Duration::from_secs(3)))?;
    tcp_exchange(&mut fresh, b"expired-dns", b"proxy:").context("expired DNS fallback TCP")?;
    drop(fresh);
    control(directory, "direct")?;
    tcp_exchange(&mut fixed, b"fixed-after-rule-flip", b"proxy:")
        .context("existing TCP after GROUP to DIRECT rule flip")?;
    let mut direct = TcpStream::connect_timeout(&DEST.parse()?, Duration::from_secs(3))?;
    direct.set_read_timeout(Some(Duration::from_secs(3)))?;
    tcp_exchange(&mut direct, b"new-direct", b"direct:").context("new DIRECT TCP connection")?;
    drop(direct);
    thread::sleep(Duration::from_millis(100));
    control(directory, "check_fin_cleanup")?;
    control(directory, "evict_group_flows")?;
    tcp_exchange(&mut fixed, b"recover-originating-group", b"proxy:")
        .context("TCP group recovery after FLOW eviction")?;
    control(directory, "check_recovered")?;
    control(directory, "close_accepted")?;
    thread::sleep(Duration::from_millis(100));
    inject_closed_flow_packet(0x10)?;
    thread::sleep(Duration::from_millis(400));
    ensure!(
        fs::read_to_string(directory.join("raw.count"))?.trim() == "0",
        "closed proxy TCP ACK leaked to DIRECT upstream"
    );
    inject_closed_flow_packet(0x04)?;
    thread::sleep(Duration::from_millis(100));
    control(directory, "check_rst_cleanup")?;
    control(directory, "group")?;
    udp_exchange("10.99.0.2:443", b"blocked-quic", false)?;
    control(directory, "quic_allowed")?;
    udp_exchange("10.99.0.2:443", b"allowed-quic", true)?;
    control(directory, "reject")?;
    udp_exchange(DEST, b"rejected-udp", false)?;
    ensure!(
        TcpStream::connect_timeout(&DEST.parse()?, Duration::from_millis(700)).is_err(),
        "REJECT TCP must be dropped"
    );
    let dhcp = UdpSocket::bind("10.88.0.2:68")?;
    dhcp.set_broadcast(true)?;
    dhcp.send_to(b"dhcp-broadcast-must-bypass-reject", "255.255.255.255:67")?;
    ensure!(
        wait_file(&directory.join("dhcp.received"), Duration::from_secs(5))?
            == "dhcp-broadcast-must-bypass-reject",
        "DHCP broadcast interception"
    );
    control(directory, "check_stats")?;
    println!(
        "Real TCX packet path passed: GROUP TCP/UDP, original destinations, DNS TTL, live rule flip, DIRECT, LRU recovery, closed GROUP drop, REJECT, QUIC and DHCP broadcast"
    );
    Ok(())
}
