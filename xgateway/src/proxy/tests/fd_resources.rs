//! Resource ownership uses an isolated budget so parallel socket tests cannot
//! affect counts, and actual loopback transports exercise the wrapped streams.
use super::*;
use crate::resources::{FdBudget, FdClass, is_local_resource_error};
use shadowsocks::relay::socks5::Address;

#[tokio::test]
async fn tcp_tickets_follow_direct_and_ss_stream_ownership() {
    let node = ss_server("fd-tcp", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = tcp_echo().await;
    let budget = FdBudget::with_capacity(8, 0, 0);
    let client = SsClient::default().with_fd_budget(budget.clone());
    for target in [
        ResolvedTarget::Direct,
        ResolvedTarget::Proxy(Arc::new(node.config.clone())),
    ] {
        let mut stream = client
            .connect_target(&target, Address::SocketAddress(destination))
            .await
            .unwrap();
        assert_eq!(budget.snapshot().used_proxy, 1);
        stream.write_all(b"fd-owned").await.unwrap();
        let mut response = [0; 8];
        timeout(Duration::from_secs(3), stream.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&response, b"fd-owned");
        assert_eq!(budget.snapshot().used_total, 1);
        let task = tokio::spawn(async move {
            let _owned_stream = stream;
            std::future::pending::<()>().await;
        });
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(budget.snapshot().used_total, 0);
    }
}

#[tokio::test]
async fn udp_ticket_outlives_session_until_last_receiver_is_dropped() {
    let node = ss_server("fd-udp", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = udp_echo().await;
    let budget = FdBudget::with_capacity(8, 0, 0);
    let client = SsClient::default().with_fd_budget(budget.clone());
    for target in [
        ResolvedTarget::Direct,
        ResolvedTarget::Proxy(Arc::new(node.config.clone())),
    ] {
        let mut session = client
            .udp_target(&target, Address::SocketAddress(destination))
            .await
            .unwrap();
        let receiver = session.receiver();
        let other_receiver = session.receiver();
        session.send(b"udp-owned").await.unwrap();
        // SS decrypts in-place, so the buffer must fit its encrypted envelope,
        // not only the nine plaintext payload bytes.
        let mut response = [0; 65_536];
        let (length, _) = timeout(Duration::from_secs(3), receiver.recv(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&response[..length], b"udp-owned");
        assert_eq!(budget.snapshot().used_proxy, 1);
        drop(session);
        assert_eq!(budget.snapshot().used_total, 1);
        drop(receiver);
        assert_eq!(budget.snapshot().used_total, 1);
        drop(other_receiver);
        assert_eq!(budget.snapshot().used_total, 0);
    }
}

#[tokio::test]
async fn dns_class_and_failed_dials_return_their_tickets() {
    let (destination, _echo) = tcp_echo().await;
    let budget = FdBudget::with_capacity(3, 1, 1);
    let proxy = budget.try_acquire(FdClass::Proxy, 1).unwrap();
    let client = SsClient::default()
        .with_fd_budget(budget.clone())
        .with_fd_class(FdClass::Dns);
    let stream = client
        .connect_target(&ResolvedTarget::Direct, Address::SocketAddress(destination))
        .await
        .unwrap();
    assert_eq!(budget.snapshot().used_dns, 1);
    assert_eq!(budget.snapshot().used_proxy, 1);
    drop(stream);
    assert_eq!(budget.snapshot().used_dns, 0);
    drop(proxy);

    let node = ss_server("fd-domain", "2022-blake3-aes-128-gcm").await;
    let mut domain = node.config.clone();
    let port = domain.address.parse::<SocketAddr>().unwrap().port();
    domain.address = format!("localhost:{port}");
    let budget = FdBudget::with_capacity(1, 0, 0);
    let client = SsClient::default().with_fd_budget(budget.clone());
    let error = client
        .connect(&domain, Address::SocketAddress(destination))
        .await
        .err()
        .unwrap();
    assert!(is_local_resource_error(&error));
    assert_eq!(budget.snapshot().used_total, 0);
    assert_eq!(node.tcp_count.load(Ordering::SeqCst), 0);

    let mut invalid = node.config.clone();
    invalid.method = "not-a-cipher".into();
    assert!(
        client
            .connect(&invalid, Address::SocketAddress(destination))
            .await
            .is_err()
    );
    assert_eq!(budget.snapshot().used_total, 0);
}

#[tokio::test]
async fn local_resource_errors_never_penalize_selected_node_health() {
    let node = ss_server("fd-health", "2022-blake3-aes-128-gcm").await;
    let nodes = std::slice::from_ref(&node.config);
    let manager =
        Arc::new(GroupManager::new(&groups(nodes, LbStrategy::RoundRobin), nodes).unwrap());
    let selected = SelectedNode {
        upstream_destination: None,
        node: ResolvedTarget::Proxy(Arc::new(node.config.clone())),
        groups: manager.clone(),
        attribution: SessionAttribution::default(),
    };
    let budget = FdBudget::with_capacity(0, 0, 0);
    let exhausted = budget.try_acquire(FdClass::Proxy, 1).unwrap_err();
    for error in [
        anyhow::Error::from(exhausted).context("connect Shadowsocks TCP node"),
        anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EMFILE))
            .context("connect Shadowsocks UDP node"),
        anyhow::Error::from(std::io::Error::from_raw_os_error(libc::ENFILE)),
    ] {
        selected.passive_failure(&error);
    }
    let health = manager.health(&node.config.name).unwrap();
    assert_eq!(health.consecutive_failures, 0);
    assert!(health.available);
    selected.passive_failure(&std::io::Error::from_raw_os_error(libc::ECONNREFUSED).into());
    assert_eq!(
        manager
            .health(&node.config.name)
            .unwrap()
            .consecutive_failures,
        1
    );
}
