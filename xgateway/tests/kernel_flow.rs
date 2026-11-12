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
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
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
use xgateway::{bpf::Bpf, resources};
use xgateway_common::{
    BLOCK_QUIC, CidrEntry, CidrPrefix, Config, DIRECT, DnsEntry, FIN_TIMEOUT_NS, FlowKey,
    GUARD_CLOSED, REJECT, ipv4_key,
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
    names: Vec<String>,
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
        names: names.to_vec(),
        children: Vec::new(),
        directory,
    };
    for name in &fixture.names {
        ip(&["netns", "add", name])?;
        ip(&["-n", name, "link", "set", "lo", "up"])?;
    }
    let [gateway, client, upstream] = fixture.names.as_slice() else {
        bail!("single-LAN fixture namespaces");
    };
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
    ip(&[
        "-n",
        gateway,
        "address",
        "add",
        "192.168.50.5/32",
        "dev",
        "lo",
    ])?;
    ip(&[
        "-n",
        upstream,
        "address",
        "add",
        "192.168.50.5/32",
        "dev",
        "lo",
    ])?;
    ip(&[
        "-n",
        gateway,
        "route",
        "add",
        "192.168.50.5/32",
        "via",
        "10.99.0.2",
        "dev",
        "xg-wan",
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
#[ignore = "requires disposable Linux VM root and XGATEWAY_KERNEL_TEST=1"]
fn kernel_multi_lan_packet_path() -> Result<()> {
    ensure!(
        std::env::var("XGATEWAY_KERNEL_TEST").as_deref() == Ok("1"),
        "explicit VM opt in required"
    );
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "root required inside disposable VM"
    );
    let suffix = std::process::id();
    let mut fixture = Fixture {
        names: ["gateway", "client1", "client2", "upstream"]
            .iter()
            .map(|role| format!("xgm-{role}-{suffix}"))
            .collect(),
        children: Vec::new(),
        directory: std::env::temp_dir().join(format!("xgateway-multi-kernel-{suffix}")),
    };
    fs::create_dir_all(&fixture.directory)?;
    for name in &fixture.names {
        ip(&["netns", "add", name])?;
        ip(&["-n", name, "link", "set", "lo", "up"])?;
    }
    let [gateway, client1, client2, upstream] = fixture.names.as_slice() else {
        unreachable!()
    };
    for (namespace, interface, peer, gateway_ip, client_ip) in [
        (
            client1,
            "xgm-lan1",
            "xgm-client1",
            "10.88.0.1/24",
            "10.88.0.2/24",
        ),
        (
            client2,
            "xgm-lan2",
            "xgm-client2",
            "10.89.0.1/24",
            "10.89.0.2/24",
        ),
        (
            upstream,
            "xgm-wan",
            "xgm-upstream",
            "10.99.0.1/24",
            "10.99.0.2/24",
        ),
    ] {
        ip(&[
            "link", "add", interface, "type", "veth", "peer", "name", peer,
        ])?;
        ip(&["link", "set", interface, "netns", gateway])?;
        ip(&["link", "set", peer, "netns", namespace])?;
        for (name, device, address) in [
            (gateway, interface, gateway_ip),
            (namespace, peer, client_ip),
        ] {
            ip(&["-n", name, "address", "add", address, "dev", device])?;
            ip(&["-n", name, "link", "set", device, "up"])?;
        }
        let via = gateway_ip.split('/').next().unwrap();
        ip(&["-n", namespace, "route", "add", "default", "via", via])?;
    }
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
        .push(spawn_role(gateway, "multi-gateway", &fixture.directory)?);
    wait_file(
        &fixture.directory.join("gateway.ready"),
        Duration::from_secs(20),
    )?;
    fixture
        .children
        .push(spawn_role(client1, "multi-client1", &fixture.directory)?);
    fixture
        .children
        .push(spawn_role(client2, "multi-client2", &fixture.directory)?);
    wait_file(
        &fixture.directory.join("multi-client2.done"),
        Duration::from_secs(60),
    )?;
    publish(&fixture.directory.join("multi.stop"), "stop")?;
    for child in fixture.children.iter_mut().skip(1) {
        wait_child(child)?;
    }
    println!(
        "Real multi-LAN TCX packet path passed: independent ifindexes, gateway DNS:53 to :5353, shared proxy group listeners, bidirectional LAN direct, second-LAN classifier/guardian repair and persistent termination"
    );
    Ok(())
}

fn multi_interfaces() -> Vec<String> {
    vec!["xgm-lan1".into(), "xgm-lan2".into()]
}

fn multi_configs(config: Config) -> Vec<(String, Config)> {
    multi_interfaces()
        .into_iter()
        .enumerate()
        .map(|(index, interface)| {
            (
                interface,
                Config {
                    lan_addr: ipv4_key([10, 88 + index as u8, 0, 1]),
                    ..config
                },
            )
        })
        .collect()
}

fn load_multi_bpf(config: Config) -> Result<Bpf> {
    let mut bpf = Bpf::load(std::env::var("XGATEWAY_EBPF_OBJECT")?)?;
    bpf.set_lan_prefixes(&[
        CidrPrefix {
            prefix_len: 24,
            address: ipv4_key([10, 88, 0, 0]),
        },
        CidrPrefix {
            prefix_len: 24,
            address: ipv4_key([10, 89, 0, 0]),
        },
    ])?;
    bpf.set_lan_configs(&multi_configs(config))?;
    bpf.set_group_port(0, 7890)?;
    bpf.attach_interfaces(&multi_interfaces())?;
    Ok(bpf)
}

fn detach_kernel_link(id: u32) -> Result<()> {
    #[repr(C)]
    struct IdAttr {
        id: u32,
        next_id: u32,
        open_flags: u32,
    }
    let mut id_attr = IdAttr {
        id,
        next_id: 0,
        open_flags: 0,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            30u32,
            &mut id_attr as *mut IdAttr,
            std::mem::size_of::<IdAttr>(),
        )
    };
    ensure!(
        fd >= 0,
        "open TCX link {id}: {}",
        std::io::Error::last_os_error()
    );
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    #[repr(C)]
    struct DetachAttr {
        link_fd: u32,
    }
    let mut detach = DetachAttr {
        link_fd: fd.as_raw_fd() as u32,
    };
    ensure!(
        unsafe {
            libc::syscall(
                libc::SYS_bpf,
                34u32,
                &mut detach as *mut DetachAttr,
                std::mem::size_of::<DetachAttr>(),
            )
        } == 0,
        "detach TCX link {id}: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}

fn serve_multi_udp(
    socket: transparent::TransparentUdp,
    subnet: u8,
    prefix: &'static [u8],
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let replies = transparent::ReplySockets::new(Duration::from_secs(30));
        loop {
            let datagram = socket.recv().await.unwrap();
            assert_eq!(datagram.client.ip(), Ipv4Addr::new(10, subnet, 0, 2));
            let mut reply = prefix.to_vec();
            reply.extend_from_slice(&datagram.packet);
            replies
                .send(datagram.destination, datagram.client, &reply)
                .await
                .unwrap();
        }
    })
}

async fn accept_multi_proxy(
    stream: tokio::net::TcpStream,
    subnet: u8,
    prefix: &'static [u8],
    bpf: &mut Bpf,
) -> Result<tokio::task::JoinHandle<()>> {
    ensure!(
        stream.peer_addr()?.ip() == Ipv4Addr::new(10, subnet, 0, 2),
        "proxy listener belongs to ingress LAN"
    );
    let destination = transparent::original_tcp_destination(&stream, 2)?;
    ensure!(
        destination == DEST.parse::<SocketAddr>()?,
        "original proxy destination"
    );
    let (SocketAddr::V4(client), SocketAddr::V4(destination)) = (stream.peer_addr()?, destination)
    else {
        bail!("IPv4 fixture")
    };
    let key = FlowKey {
        saddr: ipv4_key(client.ip().octets()),
        daddr: ipv4_key(destination.ip().octets()),
        sport: client.port(),
        dport: destination.port(),
        proto: 6,
        _pad: [0; 3],
    };
    let flow = bpf
        .flow_identity(key)?
        .context("multi-LAN proxy FLOW identity")?;
    bpf.register_session(key, flow.cookie)?;
    SockRef::from(&stream).set_linger(Some(Duration::ZERO))?;
    Ok(tokio::spawn(async move {
        let _ = echo_stream(stream, prefix).await;
    }))
}

async fn run_multi_gateway(directory: &Path) -> Result<()> {
    let pin_root = directory.join("bpffs");
    fs::create_dir_all(&pin_root)?;
    let filesystem = std::ffi::CString::new("bpf")?;
    let target = std::ffi::CString::new(pin_root.as_os_str().as_encoded_bytes())?;
    ensure!(
        unsafe {
            libc::mount(
                filesystem.as_ptr(),
                target.as_ptr(),
                filesystem.as_ptr(),
                0,
                std::ptr::null(),
            )
        } == 0,
        "mount multi-LAN fixture bpffs: {}",
        std::io::Error::last_os_error()
    );
    unsafe {
        std::env::set_var("XGATEWAY_GUARD_PIN_ROOT", &pin_root);
    }
    fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
    for interface in ["all", "xgm-lan1", "xgm-lan2", "xgm-wan"] {
        fs::write(
            format!("/proc/sys/net/ipv4/conf/{interface}/rp_filter"),
            "0",
        )?;
    }
    let tcp1 = transparent::tcp_listener("10.88.0.1:7890".parse()?, 2)?;
    let tcp2 = transparent::tcp_listener("10.89.0.1:7890".parse()?, 2)?;
    let dns1 = transparent::tcp_listener("10.88.0.1:5353".parse()?, 2)?;
    let dns2 = transparent::tcp_listener("10.89.0.1:5353".parse()?, 2)?;
    let tasks = [
        serve_multi_udp(
            transparent::TransparentUdp::bind("10.88.0.1:7890".parse()?, 2)?,
            88,
            b"proxy1:",
        ),
        serve_multi_udp(
            transparent::TransparentUdp::bind("10.89.0.1:7890".parse()?, 2)?,
            89,
            b"proxy2:",
        ),
        serve_multi_udp(
            transparent::TransparentUdp::bind("10.88.0.1:5353".parse()?, 2)?,
            88,
            b"dns1:",
        ),
        serve_multi_udp(
            transparent::TransparentUdp::bind("10.89.0.1:5353".parse()?, 2)?,
            89,
            b"dns2:",
        ),
    ];
    let mut config = Config {
        dns_port: 5353,
        default_target: 2,
        generation: 1,
        fwmark: 1,
        default_rule_id: 20,
        ..Config::default()
    };
    let mut bpf = load_multi_bpf(config)?;
    let initial = bpf.host_metadata()?;
    ensure!(
        initial.interfaces.len() == 2 && bpf.tcp_termination_supported(),
        "all LAN hooks attached"
    );
    let protection_ids: std::collections::BTreeMap<_, _> = initial
        .maps
        .iter()
        .filter(|map| map.pinned)
        .map(|map| (map.name.clone(), map.id))
        .collect();
    let mut accepted = Vec::new();
    let mut termination = None;
    publish(&directory.join("gateway.ready"), "ready")?;
    loop {
        tokio::select! {
            result = tcp1.accept() => { accepted.push(accept_multi_proxy(result?.0, 88, b"proxy1:", &mut bpf).await?); }
            result = tcp2.accept() => { accepted.push(accept_multi_proxy(result?.0, 89, b"proxy2:", &mut bpf).await?); }
            result = dns1.accept() => {
                let (stream, peer) = result?;
                ensure!(peer.ip() == Ipv4Addr::new(10,88,0,2), "LAN1 DNS listener selected");
                tokio::spawn(async move { let _ = echo_stream(stream, b"dns1:").await; });
            }
            result = dns2.accept() => {
                let (stream, peer) = result?;
                ensure!(peer.ip() == Ipv4Addr::new(10,89,0,2), "LAN2 DNS listener selected");
                tokio::spawn(async move { let _ = echo_stream(stream, b"dns2:").await; });
            }
            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                if directory.join("multi.stop").exists() { break; }
                if let Ok(operation) = fs::read_to_string(directory.join("command")) {
                    fs::remove_file(directory.join("command"))?;
                    match operation.as_str() {
                        "multi_reject" | "multi_group" | "multi_direct" => {
                            config.default_target = match operation.as_str() { "multi_reject" => REJECT, "multi_direct" => DIRECT, _ => 2 };
                            config.generation += 1;
                            bpf.set_lan_configs(&multi_configs(config))?;
                        }
                        "multi_terminate" => {
                            let (key, flow) = bpf.flows()?.into_iter().find(|(key, _)| key.saddr == ipv4_key([10,89,0,2]) && key.sport == 55000).context("second LAN proxy session")?;
                            bpf.reserve_tcp_guard(key, flow.cookie)?;
                            for task in accepted.drain(..) { task.abort(); let _ = task.await; }
                            bpf.invalidate_flow(key, flow.cookie)?;
                            bpf.close_tcp_guard(key, flow.cookie)?;
                            termination = Some((key, flow.cookie));
                        }
                        "multi_detach_classifier" | "multi_detach_guardian" => {
                            let before = bpf.host_metadata()?;
                            let lan2 = before.interfaces.iter().find(|item| item.interface == "xgm-lan2").context("second LAN attachment")?;
                            let id = if operation == "multi_detach_classifier" { lan2.classifier_link_id } else { lan2.protection_link_id }.context("TCX link id")?;
                            detach_kernel_link(id)?;
                            let after = bpf.host_metadata()?;
                            ensure!(!bpf.tcp_termination_supported(), "partial attachment must disable global termination capability");
                            let lan1 = after.interfaces.iter().find(|item| item.interface == "xgm-lan1").unwrap();
                            ensure!(lan1.classifier_attached && lan1.protection_attached, "repair isolation preserves first LAN");
                        }
                        "multi_repair" => { bpf.reconcile_attachments(&multi_interfaces())?; }
                        "multi_restart" => {
                            bpf.detach();
                            drop(bpf);
                            config.default_target = REJECT;
                            config.generation += 1;
                            bpf = load_multi_bpf(config)?;
                        }
                        "multi_check" => {
                            let metadata = bpf.host_metadata()?;
                            ensure!(metadata.classifier_attached && metadata.protection_attached && bpf.tcp_termination_supported(), "both LAN hooks healthy");
                            ensure!(metadata.interfaces.iter().all(|item| item.protection_pin.as_ref().is_some_and(|pin| pin.exists())), "both guardians pinned");
                            ensure!(metadata.maps.iter().filter(|map| map.pinned).map(|map| (map.name.clone(), map.id)).collect::<std::collections::BTreeMap<_,_>>() == protection_ids, "repair/restart retain pinned maps");
                            if let Some((key, cookie)) = termination {
                                ensure!(bpf.tcp_guards()?.iter().any(|(current, guard)| *current == key && guard.cookie() == cookie && guard.state() == GUARD_CLOSED), "second LAN CLOSED guard survives repair/restart");
                            }
                        }
                        "multi_check_direct" => {
                            ensure!(!bpf.flows()?.iter().any(|(key, _)| [ipv4_key([10,88,0,2]), ipv4_key([10,89,0,2])].contains(&key.daddr)), "LAN traffic must bypass shared proxy FLOW policy");
                        }
                        other => bail!("unknown multi-LAN gateway command {other}"),
                    }
                    publish(&directory.join("response"), "OK")?;
                }
            }
        }
    }
    bpf.detach();
    for task in tasks {
        task.abort();
    }
    for task in accepted {
        task.abort();
    }
    Ok(())
}

fn multi_tcp(destination: &str, source: Ipv4Addr, port: u16) -> Result<TcpStream> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.bind(&SockAddr::from(SocketAddr::from((source, port))))?;
    socket.connect_timeout(
        &SockAddr::from(destination.parse::<SocketAddr>()?),
        Duration::from_secs(3),
    )?;
    let stream: TcpStream = socket.into();
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    Ok(stream)
}

fn multi_udp(source: Ipv4Addr, destination: &str, prefix: &[u8]) -> Result<()> {
    let socket = UdpSocket::bind((source, 0))?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.send_to(b"multi-lan", destination)?;
    let mut buffer = [0u8; 128];
    let (length, peer) = socket.recv_from(&mut buffer)?;
    let mut expected = prefix.to_vec();
    expected.extend_from_slice(b"multi-lan");
    ensure!(
        peer == destination.parse::<SocketAddr>()? && buffer[..length] == expected,
        "correct LAN socket and original reply source for {destination}: {peer} {:?}",
        &buffer[..length]
    );
    Ok(())
}

fn start_multi_client_services(address: Ipv4Addr) -> Result<()> {
    let listener = std::net::TcpListener::bind((address, 6000))?;
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            thread::spawn(move || {
                let mut buffer = [0u8; 128];
                while let Ok(length) = stream.read(&mut buffer) {
                    if length == 0 {
                        break;
                    }
                    if stream
                        .write_all(b"lan:")
                        .and_then(|_| stream.write_all(&buffer[..length]))
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    for port in [53, 6000] {
        let socket = UdpSocket::bind((address, port))?;
        thread::spawn(move || {
            let mut buffer = [0u8; 128];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer) {
                let mut reply = b"lan:".to_vec();
                reply.extend_from_slice(&buffer[..length]);
                let _ = socket.send_to(&reply, peer);
            }
        });
    }
    Ok(())
}

fn multi_client_dns(address: Ipv4Addr, gateway: &str, prefix: &[u8]) -> Result<()> {
    multi_udp(address, gateway, prefix).context("per-LAN gateway UDP:53 to non-53 listener")?;
    let mut tcp = multi_tcp(gateway, address, 0)?;
    tcp_exchange(&mut tcp, b"dns-over-tcp", prefix)
        .context("per-LAN gateway TCP:53 to non-53 listener")?;
    Ok(())
}

fn multi_cross_lan(address: Ipv4Addr, other: Ipv4Addr) -> Result<()> {
    let mut tcp = multi_tcp(&format!("{other}:6000"), address, 0)?;
    tcp_exchange(&mut tcp, b"ordinary-lan", b"lan:").context("ordinary cross-LAN TCP")?;
    multi_udp(address, &format!("{other}:6000"), b"lan:").context("ordinary cross-LAN UDP")?;
    multi_udp(address, &format!("{other}:53"), b"lan:")
        .context("cross-LAN DNS service stays direct")?;
    Ok(())
}

fn assert_multi_guard_blocks(directory: &Path, address: Ipv4Addr, include_syn: bool) -> Result<()> {
    inject_tuple_packet_from(address.octets(), 0x10, 55000)?;
    if include_syn {
        inject_tuple_packet_from(address.octets(), 0x02, 55000)?;
    }
    thread::sleep(Duration::from_millis(150));
    ensure!(
        fs::read_to_string(directory.join("raw.count"))?.trim() == "0",
        "second LAN terminated proxy packets leaked to upstream"
    );
    Ok(())
}

fn run_multi_client(directory: &Path, index: u8) -> Result<()> {
    let address = Ipv4Addr::new(10, 87 + index, 0, 2);
    let other = Ipv4Addr::new(10, if index == 1 { 89 } else { 88 }, 0, 2);
    start_multi_client_services(address)?;
    publish(
        &directory.join(format!("multi-client{index}.ready")),
        "ready",
    )?;
    for client in [1, 2] {
        wait_file(
            &directory.join(format!("multi-client{client}.ready")),
            Duration::from_secs(20),
        )?;
    }
    if index == 2 {
        wait_file(
            &directory.join("multi-client1.done"),
            Duration::from_secs(20),
        )?;
    }
    let dns_prefix: &[u8] = if index == 1 { b"dns1:" } else { b"dns2:" };
    let proxy_prefix: &[u8] = if index == 1 { b"proxy1:" } else { b"proxy2:" };
    multi_client_dns(address, &format!("10.{}.0.1:53", 87 + index), dns_prefix)?;
    multi_udp(address, DEST, proxy_prefix).context("per-LAN shared-group UDP listener")?;
    let mut proxy = multi_tcp(DEST, address, if index == 2 { 55000 } else { 0 })?;
    tcp_exchange(&mut proxy, b"shared-group", proxy_prefix)
        .context("per-LAN shared-group TCP listener")?;
    if index == 1 {
        multi_cross_lan(address, other)?;
        control(directory, "multi_check_direct")?;
    } else {
        control(directory, "multi_reject")?;
        multi_cross_lan(address, other).context("LAN direct overrides shared REJECT rule")?;
        control(directory, "multi_check_direct")?;
        tcp_exchange(&mut proxy, b"fixed-group-under-reject", proxy_prefix)?;
        control(directory, "multi_terminate")?;
        assert_multi_guard_blocks(directory, address, false)?;
        control(directory, "multi_detach_classifier")?;
        assert_multi_guard_blocks(directory, address, true)?;
        control(directory, "multi_repair")?;
        control(directory, "multi_check")?;
        assert_multi_guard_blocks(directory, address, false)?;
        control(directory, "multi_detach_guardian")?;
        control(directory, "multi_repair")?;
        control(directory, "multi_check")?;
        assert_multi_guard_blocks(directory, address, false)?;
        control(directory, "multi_restart")?;
        control(directory, "multi_check")?;
        assert_multi_guard_blocks(directory, address, false)?;
        multi_client_dns(address, "10.89.0.1:53", dns_prefix)?;
        control(directory, "multi_direct")?;
        inject_tuple_packet_from(address.octets(), 0x02, 55000)?;
        thread::sleep(Duration::from_millis(150));
        ensure!(
            fs::read_to_string(directory.join("raw.count"))?.trim() != "0",
            "second LAN fresh SYN hands off to current DIRECT decision after restart"
        );
    }
    publish(&directory.join(format!("multi-client{index}.done")), "done")?;
    wait_file(&directory.join("multi.stop"), Duration::from_secs(60))?;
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
        "multi-gateway" => tokio::runtime::Runtime::new()?.block_on(run_multi_gateway(&directory)),
        "multi-client1" => run_multi_client(&directory, 1),
        "multi-client2" => run_multi_client(&directory, 2),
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
    let same_port = tokio::net::TcpListener::bind("0.0.0.0:9090").await?;
    tokio::spawn(async move {
        loop {
            let (stream, _) = same_port.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = echo_stream(stream, b"direct:").await;
            });
        }
    });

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
    // ip netns exec installs a new sysfs view, hiding the caller's /sys/fs/bpf
    // mount. Use a real bpffs in this fixture's private mount namespace.
    let pin_root = "/run/xgateway-test-bpf";
    fs::create_dir_all(pin_root)?;
    let source = std::ffi::CString::new("bpf")?;
    let target = std::ffi::CString::new(pin_root)?;
    ensure!(
        unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                source.as_ptr(),
                0,
                std::ptr::null(),
            )
        } == 0,
        "mount fixture bpffs: {}",
        std::io::Error::last_os_error()
    );
    unsafe {
        std::env::set_var("XGATEWAY_GUARD_PIN_ROOT", pin_root);
    }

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
    let management = tokio::net::TcpListener::bind("192.168.50.5:9090").await?;
    let management_task = tokio::spawn(async move {
        loop {
            let (stream, _) = management.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = echo_stream(stream, b"api-local:").await;
            });
        }
    });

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
    bpf.set_lan_prefixes(&[CidrPrefix {
        prefix_len: 24,
        address: ipv4_key([10, 88, 0, 0]),
    }])?;
    bpf.set_local_tcp_endpoints(&[("192.168.50.5".parse()?, 9090)])?;
    bpf.attach("xg-lan")?;
    publish(&directory.join("gateway.ready"), "ready")?;
    let mut accepted = Vec::new();
    let mut termination: Option<(FlowKey, u64)> = None;
    let mut retransmit_cookie: Option<u64> = None;
    loop {
        tokio::select! {
            result = tcp.accept() => {
                let (stream, _) = result?;
                ensure!(transparent::original_tcp_destination(&stream, 2)? == DEST.parse::<SocketAddr>()?, "TCP original destination");
                let client = stream.peer_addr()?;
                let destination = transparent::original_tcp_destination(&stream, 2)?;
                let (SocketAddr::V4(client), SocketAddr::V4(destination)) = (client, destination) else { bail!("IPv4 fixture"); };
                let key = FlowKey { saddr:ipv4_key(client.ip().octets()), daddr:ipv4_key(destination.ip().octets()), sport:client.port(), dport:destination.port(), proto:6, _pad:[0;3] };
                let entry = bpf.flow_identity(key)?.context("accepted socket FLOW identity")?;
                bpf.register_session(key, entry.cookie)?;
                SockRef::from(&stream).set_linger(Some(Duration::ZERO))?;
                accepted.push(tokio::spawn(async move { let _ = echo_stream(stream, b"proxy:").await; }));
            }
            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                if let Ok(operation) = fs::read_to_string(directory.join("command")) {
                    let _ = fs::remove_file(directory.join("command"));
                    let mut response = "OK".to_string();
                    match operation.as_str() {
                        "direct" => { config.default_target = DIRECT; config.default_rule_id = 21; config.generation += 1; bpf.set_config(config)?; }
                        "group" => { config.default_target = 2; config.flags = BLOCK_QUIC; config.generation += 1; bpf.set_config(config)?; }
                        "quic_allowed" => { config.default_target = 2; config.flags = 0; config.generation += 1; bpf.set_config(config)?; }
                        "reject" => { config.default_target = REJECT; config.generation += 1; bpf.set_config(config)?; }
                        "evict_group_flows" => { for (key,entry) in bpf.flows()?.into_iter().filter(|(_,entry)|entry.target == 2) { bpf.evict_flow_cache(key,entry.cookie)?; } }
                        "check_recovered" => {
                            ensure!(bpf.flows()?.iter().any(|(key, value)| key.sport == 55000 && value.target == 2 && value.rule_id == 20 && value.generation == 1), "LRU recovery must restore originating group and immutable generation/rule");
                        }
                        "check_rst_cleanup" => {
                            ensure!(!bpf.flows()?.iter().any(|(key,_)| key.sport == 55000), "client RST must remove FLOW");
                        }
                        "check_guard_closed" => {
                            let (key,cookie)=termination.context("terminated identity")?;
                            ensure!(bpf.tcp_guards()?.iter().any(|(current,guard)|*current==key && guard.cookie()==cookie && guard.state()==GUARD_CLOSED),"invalid SYN flags must retain CLOSED protection");
                        }
                        "capture_retransmit_cookie" => {
                            retransmit_cookie=Some(bpf.flows()?.into_iter().find(|(key,_)|key.sport==55000).context("live GROUP for SYN retransmit")?.1.cookie);
                        }
                        "check_retransmit_cookie" => {
                            let current=bpf.flows()?.into_iter().find(|(key,_)|key.sport==55000).context("GROUP after SYN retransmit")?.1;
                            ensure!(Some(current.cookie)==retransmit_cookie && current.target==2,"same live GROUP SYN retransmit must retain incarnation");
                        }
                        "check_fin_cleanup" => {
                            let flows = bpf.flows()?;
                            let closed = flows.iter().filter(|(_,value)| value.target == DIRECT && value.closing()).map(|(_,value)|value.timestamp()).max().context("client FIN must mark DIRECT flow closing")?;
                            bpf.cleanup(closed + FIN_TIMEOUT_NS, 7_200_000_000_000, 180_000_000_000)?;
                            ensure!(!bpf.flows()?.iter().any(|(_,value)| value.target == DIRECT && value.closing()), "FIN flow must expire after 60 seconds");
                        }
                        "guard_rollback" => {
                            let (key,entry)=bpf.flows()?.into_iter().find(|(key,_)|key.sport==55000).context("live session")?;
                            ensure!(bpf.reserve_tcp_guard_new(key,entry.cookie)?,"first reserve owns new guard");
                            ensure!(!bpf.reserve_tcp_guard_new(key,entry.cookie)?,"duplicate prepare does not own reservation");
                            ensure!(bpf.cancel_tcp_guard(key,entry.cookie)?,"unstarted reservation cancels");
                            ensure!(bpf.flow_identity(key)?.is_some_and(|restored|restored.cookie==entry.cookie && restored.generation==entry.generation && restored.rule_id==entry.rule_id),"rollback restores fixed GROUP before releasing guard");
                        }
                        "api_guard_on" => {
                            let output=Command::new("nft").args(["add","table","inet","xgateway"]).output()?;ensure!(output.status.success(),"nft input table");
                            let output=Command::new("nft").args(["add","chain","inet","xgateway","management_input","{ type filter hook input priority -10; policy accept; }"]).output()?;ensure!(output.status.success(),"nft input chain");
                            let output=Command::new("nft").args(["add","rule","inet","xgateway","management_input","iifname","xg-lan","ip","daddr","192.168.50.5","fib","daddr","type","local","tcp","dport","9090","drop"]).output()?;ensure!(output.status.success(),"nft local TCP drop");
                        }
                        "api_guard_off" => {ensure!(Command::new("nft").args(["delete","table","inet","xgateway"]).status()?.success(),"remove api nft guard");}
                        "remove_api_alias" => {ip(&["address","del","192.168.50.5/32","dev","lo"])?;}
                        "stats_l3_probe" => { config.default_target=REJECT;config.default_rule_id=39;config.generation=100;bpf.set_config(config)?; }
                        "check_l3_stats" | "check_l3_cached_stats" => {
                            let stats=bpf.stats()?;
                            let value=stats.iter().find(|(key,_)|key.generation==100 && key.rule_id==39).context("L3 probe stats")?.1;
                            let packets=if operation=="check_l3_stats" {1} else {2};
                            ensure!(value.packets==packets && value.bytes==40*packets && value.flows_created==1,"counters must use 40 byte IPv4 total_len and one observation: {value:?}");
                        }
                        "guard_terminate" => {
                            let (key,entry) = bpf.flows()?.into_iter().find(|(key,_)| key.sport == 55000).context("proxy to terminate")?;
                            ensure!(bpf.reserve_tcp_guard(key, entry.cookie + 1).is_err(), "stale cookie must not reserve guard");
                            bpf.reserve_tcp_guard(key, entry.cookie)?;
                            // Protect before closing sockets, then stop queues and invalidate only this incarnation.
                            for task in accepted.drain(..) { task.abort(); let _ = task.await; }
                            bpf.invalidate_flow(key, entry.cookie)?;
                            bpf.close_tcp_guard(key, entry.cookie)?;
                            ensure!(!bpf.cancel_tcp_guard(key,entry.cookie)?,"rollback never releases CLOSED protection");
                            ensure!(bpf.tcp_guards()?.iter().any(|(k,v)| *k == key && v.state() == GUARD_CLOSED), "closed persistent guard");
                            termination = Some((key,entry.cookie));
                        }
                        "detach_classifier" => { bpf.detach(); }
                        "restart_classifier" => {
                            config.default_target = REJECT; config.generation += 1;
                            bpf.detach(); drop(bpf);
                            bpf = Bpf::load(std::env::var("XGATEWAY_EBPF_OBJECT")?)?;
                            bpf.set_lan_prefixes(&[CidrPrefix{prefix_len:24,address:ipv4_key([10,88,0,0])}])?;
                            bpf.set_config(config)?; bpf.set_group_port(0,7890)?; bpf.set_local_tcp_endpoints(&[("192.168.50.5".parse()?,9090)])?; bpf.attach("xg-lan")?;
                        }
                        "check_new_cookie" => {
                            let (key,old) = termination.context("terminated identity")?;
                            let current = bpf.flow_identity(key)?.context("fresh SYN identity")?;
                            ensure!(current.cookie != old && current.target == DIRECT, "fresh SYN must create new incarnation under current rules");
                            ensure!(!bpf.invalidate_flow(key,old)?, "old incarnation must not invalidate fresh FLOW");
                            ensure!(bpf.flow_identity(key)?.is_some_and(|entry|entry.cookie == current.cookie), "new FLOW survives old cleanup");
                        }
                        "close_accepted" => { for task in accepted.drain(..) { task.abort(); let _ = task.await; } }
                        "dns_reject" => { bpf.upsert_dns(ipv4_key([10,99,0,2]), DnsEntry::new_at_generation(REJECT, 30, u64::MAX,config.generation))?; }
                        "dns_expired" => { bpf.upsert_dns(ipv4_key([10,99,0,2]), DnsEntry::new_at_generation(REJECT, 30, 0,config.generation))?; }
                        "dns_future_generation" => { bpf.upsert_dns(ipv4_key([10,99,0,2]), DnsEntry::new_at_generation(REJECT,31,u64::MAX,99))?; }
                        "cidr_future_generation" => { bpf.apply_cidr(&[(CidrPrefix{prefix_len:24,address:ipv4_key([10,99,0,0])},CidrEntry{target:REJECT,rule_id:32,generation:98})])?; }
                        "clear_cidr" => { bpf.apply_cidr(&[])?; }
                        "check_entry_generation" => {
                            let stats=bpf.stats()?;
                            ensure!(stats.iter().any(|(key,value)|key.generation==99 && key.rule_id==31 && value.packets>0), "new DNS entry generation independent of current CONFIG");
                            ensure!(stats.iter().any(|(key,value)|key.generation==98 && key.rule_id==32 && value.packets>0), "new CIDR entry generation independent of current CONFIG");
                        }

                        "check_generation_stats" => {
                            let stats = bpf.stats()?;
                            ensure!(stats.iter().any(|(key,value)| key.generation == 1 && key.rule_id == 20 && key.target == 2 && value.packets > 0), "pinned old sessions retain original rule generation counters");
                            ensure!(stats.iter().any(|(key,value)| key.generation == 2 && key.rule_id == 21 && key.target == DIRECT && value.packets > 0), "newly indexed rules have independent generation counters");
                        }
                        "traffic_flowtable_on" => {
                            config.default_target=DIRECT;config.generation=101;config.default_rule_id=40;bpf.set_config(config)?;
                            let mut nft=Command::new("nft").args(["-f","-"]).stdin(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn()?;
                            nft.stdin.take().unwrap().write_all(br#"table inet xgateway {
 flowtable ft { hook ingress priority 0; devices = { "xg-wan", "xg-lan" }; }
 chain forward { type filter hook forward priority 0; policy accept; counter; ct state established,related flow add @ft; }
 chain postrouting { type nat hook postrouting priority 100; oifname "xg-wan" masquerade; }
}
"#)?;
                            let output=nft.wait_with_output()?;
                            ensure!(output.status.success(),"traffic flowtable: {}",String::from_utf8_lossy(&output.stderr));
                            let (upload,download)=client_wire_counters(&bpf)?;
                            response=format!("OK {upload} {download}");
                        }
                        "traffic_flowtable_off" => {
                            let output=Command::new("nft").args(["-j","list","table","inet","xgateway"]).output()?;
                            ensure!(output.status.success(),"read flowtable counters");
                            let json:serde_json::Value=serde_json::from_slice(&output.stdout)?;
                            let packets=json["nftables"].as_array().context("flowtable rules")?.iter()
                                .filter_map(|record|record.get("rule"))
                                .flat_map(|rule|rule["expr"].as_array().into_iter().flatten())
                                .filter_map(|expr|expr["counter"]["packets"].as_u64()).sum::<u64>();
                            ensure!(Command::new("nft").args(["delete","table","inet","xgateway"]).status()?.success(),"remove traffic flowtable");
                            let (upload,download)=client_wire_counters(&bpf)?;
                            response=format!("OK {upload} {download} {packets}");
                        }
                        "check_stats" => {
                            if std::env::var("XGATEWAY_KERNEL_SKIP_FLOWTABLE").as_deref() != Ok("1")
                                && std::env::var("XGATEWAY_KERNEL_SKIP_NFT_FIB").as_deref() != Ok("1") {
                            let mut nft=Command::new("nft").args(["-f","-"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn()?;
                            nft.stdin.take().unwrap().write_all(br#"table inet xgateway {
 flowtable ft { hook ingress priority 0; devices = { "xg-wan", "xg-lan" }; }
 chain management_input { type filter hook input priority -10; policy accept;
 iifname "xg-lan" ip daddr 192.168.50.5 fib daddr type local tcp dport 9090 drop; }
 chain forward { type filter hook forward priority 0; policy accept; ct state established,related flow add @ft; }
 chain postrouting { type nat hook postrouting priority 100; oifname "xg-wan" masquerade; }
}
"#)?;
                            let output=nft.wait_with_output()?;
                            ensure!(output.status.success(), "nft API input guard fixture: {}",String::from_utf8_lossy(&output.stderr));
                            let output=Command::new("nft").args(["-j","list","table","inet","xgateway"]).output()?;
                            ensure!(output.status.success(),"nft JSON inspection");
                            println!("XGATEWAY_NFT_JSON={}",String::from_utf8_lossy(&output.stdout).trim());
                            ensure!(Command::new("nft").args(["delete","table","inet","xgateway"]).status()?.success(),"remove fixture nft");
                            } else {
                                eprintln!("SKIP: nft JSON fixture with flowtable/FIB (explicit kernel capability exception)");
                            }
                            let stats = bpf.stats()?;
                            for target in [DIRECT, REJECT, 2] { ensure!(stats.iter().any(|(key,value)| key.target == target && value.packets > 0 && value.bytes > 0), "missing packet/byte stats for target {target}"); }
                            ensure!(original_destinations.load(Ordering::SeqCst) >= 2, "UDP source-preserving replies missing");
                            response = format!("OK {} counters", stats.len());
                        }
                        "stop" => {
                            bpf.detach();
                            for task in accepted { task.abort(); }
                            udp_task.abort(); dhcp_task.abort(); management_task.abort();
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
    inject_tuple_packet(flags, 55000)
}
fn inject_tuple_packet(flags: u8, sport: u16) -> Result<()> {
    inject_tuple_packet_from([10, 88, 0, 2], flags, sport)
}
fn inject_tuple_packet_from(source: [u8; 4], flags: u8, sport: u16) -> Result<()> {
    let raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP))?;
    raw.set_header_included_v4(true)?;
    let mut packet = [0u8; 40];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&40u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&[10, 99, 0, 2]);
    packet[20..22].copy_from_slice(&sport.to_be_bytes());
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
fn client_wire_counters(bpf: &Bpf) -> Result<(u64, u64)> {
    Ok(bpf
        .client_traffic()?
        .into_iter()
        .filter(|(key, _)| key.ip == ipv4_key([10, 88, 0, 2]))
        .fold((0, 0), |(up, down), (_, value)| {
            (up + value.upload, down + value.download)
        }))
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
    control(directory, "capture_retransmit_cookie")?;
    inject_closed_flow_packet(0x02)?;
    thread::sleep(Duration::from_millis(100));
    control(directory, "check_retransmit_cookie")?;
    tcp_exchange(&mut fixed, b"after-syn-retransmit", b"proxy:")?;
    println!("initial proxy TCP handshake/echo passed");
    let mut api =
        TcpStream::connect_timeout(&"192.168.50.5:9090".parse()?, Duration::from_secs(3))?;
    api.set_read_timeout(Some(Duration::from_secs(3)))?;
    tcp_exchange(&mut api, b"management-alias", b"api-local:")?;
    drop(api);

    udp_exchange(DEST, b"udp-original-destination", true)
        .context("transparent UDP original destination/source")?;
    control(directory, "dns_reject")?;
    ensure!(
        TcpStream::connect_timeout(&DEST.parse()?, Duration::from_millis(700)).is_err(),
        "live DNS REJECT must win default GROUP"
    );
    control(directory, "dns_future_generation")?;
    udp_exchange(DEST, b"dns-new-generation", false)?;
    control(directory, "dns_expired")?;
    control(directory, "cidr_future_generation")?;
    udp_exchange(DEST, b"cidr-new-generation", false)?;
    control(directory, "check_entry_generation")?;
    control(directory, "clear_cidr")?;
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
    let mut preexisting = TcpStream::connect_timeout(&DEST.parse()?, Duration::from_secs(3))?;
    preexisting.set_read_timeout(Some(Duration::from_secs(3)))?;
    tcp_exchange(&mut preexisting, b"before-restart", b"direct:")?;
    drop(direct);
    thread::sleep(Duration::from_millis(100));
    control(directory, "check_fin_cleanup")?;
    control(directory, "evict_group_flows")?;
    tcp_exchange(&mut fixed, b"recover-originating-group", b"proxy:")
        .context("TCP group recovery after FLOW eviction")?;
    control(directory, "check_recovered")?;
    control(directory, "guard_rollback")?;
    tcp_exchange(&mut fixed, b"after-batch-reservation-rollback", b"proxy:")?;
    control(directory, "check_generation_stats")?;
    control(directory, "guard_terminate")?;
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
    for flags in [0x03, 0x06] {
        // SYN|FIN and SYN|RST are not connection attempts.
        inject_closed_flow_packet(flags)?;
        inject_closed_flow_packet(0x10)?;
        thread::sleep(Duration::from_millis(100));
        control(directory, "check_guard_closed")?;
        ensure!(
            fs::read_to_string(directory.join("raw.count"))?.trim() == "0",
            "closing SYN flags {flags:#x} must not release old non-SYN protection"
        );
    }
    control(directory, "detach_classifier")?;
    inject_closed_flow_packet(0x10)?;
    inject_closed_flow_packet(0x02)?;
    thread::sleep(Duration::from_millis(200));
    ensure!(
        fs::read_to_string(directory.join("raw.count"))?.trim() == "0",
        "pinned protection must drop old ACK and fresh SYN with classifier absent"
    );
    control(directory, "restart_classifier")?;
    tcp_exchange(
        &mut preexisting,
        b"old-direct-survives-reject-restart",
        b"direct:",
    )?;
    inject_closed_flow_packet(0x10)?;
    thread::sleep(Duration::from_millis(150));
    ensure!(
        fs::read_to_string(directory.join("raw.count"))?.trim() == "0",
        "old ACK must remain blocked after restart"
    );
    control(directory, "direct")?;
    inject_closed_flow_packet(0x02)?;
    thread::sleep(Duration::from_millis(150));
    ensure!(
        fs::read_to_string(directory.join("raw.count"))?.trim() != "0",
        "active classifier fresh SYN must hand off to current DIRECT decision"
    );
    drop(fixed);
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.bind(&SockAddr::from("10.88.0.2:55000".parse::<SocketAddr>()?))?;
    socket.connect_timeout(
        &SockAddr::from(DEST.parse::<SocketAddr>()?),
        Duration::from_secs(3),
    )?;
    let mut reused: TcpStream = socket.into();
    reused.set_read_timeout(Some(Duration::from_secs(3)))?;
    tcp_exchange(&mut reused, b"fresh-incarnation", b"direct:")?;
    control(directory, "check_new_cookie")?;
    drop(reused);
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
    let mut api =
        TcpStream::connect_timeout(&"192.168.50.5:9090".parse()?, Duration::from_secs(3))?;
    api.set_read_timeout(Some(Duration::from_secs(3)))?;
    tcp_exchange(&mut api, b"allowed-local-api-under-reject", b"api-local:")?;
    drop(api);
    if std::env::var("XGATEWAY_KERNEL_SKIP_NFT_FIB").as_deref() == Ok("1") {
        eprintln!("SKIP: nft FIB management INPUT guard (explicit kernel capability exception)");
    } else {
        control(directory, "api_guard_on")?;
        ensure!(
            TcpStream::connect_timeout(&"192.168.50.5:9090".parse()?, Duration::from_millis(700))
                .is_err(),
            "LAN-disabled management must hit nft INPUT drop"
        );
        control(directory, "api_guard_off")?;
    }
    ensure!(
        TcpStream::connect_timeout(&"10.99.0.2:9090".parse()?, Duration::from_millis(700)).is_err(),
        "remote same TCP port must retain REJECT policy"
    );
    control(directory, "remove_api_alias")?;
    ensure!(
        TcpStream::connect_timeout(&"192.168.50.5:9090".parse()?, Duration::from_millis(700))
            .is_err(),
        "stale local endpoint entry must not exempt new forwarded route"
    );
    let dhcp = UdpSocket::bind("10.88.0.2:68")?;
    dhcp.set_broadcast(true)?;
    dhcp.send_to(b"dhcp-broadcast-must-bypass-reject", "255.255.255.255:67")?;
    ensure!(
        wait_file(&directory.join("dhcp.received"), Duration::from_secs(5))?
            == "dhcp-broadcast-must-bypass-reject",
        "DHCP broadcast interception"
    );
    control(directory, "stats_l3_probe")?;
    inject_tuple_packet(0x02, 55111)?;
    thread::sleep(Duration::from_millis(150));
    control(directory, "check_l3_stats")?;
    inject_tuple_packet(0x10, 55111)?;
    thread::sleep(Duration::from_millis(150));
    control(directory, "check_l3_cached_stats")?;
    control(directory, "check_stats")?;
    // Native container kernels may provide TCX/BPF but omit NF_FLOW_TABLE.
    // Opt out explicitly; normal VM/CI runs retain the acceleration assertion.
    if std::env::var("XGATEWAY_KERNEL_SKIP_FLOWTABLE").as_deref() == Ok("1") {
        eprintln!("SKIP: software-flowtable accounting (explicit kernel capability exception)");
    } else {
        let before = control(directory, "traffic_flowtable_on")?
            .split_whitespace()
            .skip(1)
            .map(str::parse::<u64>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut forwarded = TcpStream::connect_timeout(&DEST.parse()?, Duration::from_secs(3))?;
        forwarded.set_read_timeout(Some(Duration::from_secs(3)))?;
        let payload = b"count software flowtable traffic";
        for _ in 0..64 {
            tcp_exchange(&mut forwarded, payload, b"direct:")?;
        }
        let after = control(directory, "traffic_flowtable_off")?
            .split_whitespace()
            .skip(1)
            .map(str::parse::<u64>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        ensure!(
            after[0] - before[0] >= 64 * payload.len() as u64,
            "LAN upload accounting covers accelerated forwarding: before={before:?}, after={after:?}"
        );
        ensure!(
            after[1] - before[1] >= 64 * (payload.len() + 7) as u64,
            "LAN download accounting covers accelerated forwarding: before={before:?}, after={after:?}"
        );
        ensure!(
            after[2] > 0 && after[2] < 64,
            "nft FORWARD sees only setup packets while TC accounts for every exchange: {after:?}"
        );
        println!("Flowtable accounting passed: before={before:?}, after={after:?}");
    }
    println!(
        "Real TCX packet path passed: GROUP TCP/UDP, original destinations, DNS TTL, live rule flip, DIRECT, LRU recovery, closed GROUP drop, REJECT, QUIC and DHCP broadcast"
    );
    Ok(())
}
