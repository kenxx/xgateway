use super::*;
use crate::{
    config::{GroupConfig, GroupKind, LbStrategy},
    group::{GroupManager, ResolvedTarget},
    proxy::{ProxyDnsTransport, StaticSelector, is_rejected_target},
};

fn round_robin() -> GroupConfig {
    GroupConfig {
        name: "exit".into(),
        kind: GroupKind::Lb {
            members: vec!["REJECT".into(), "DIRECT".into()],
            strategy: LbStrategy::RoundRobin,
            url: "http://127.0.0.1/health".into(),
            interval: Duration::from_secs(60),
        },
    }
}

fn upstream_snapshot(first: SocketAddr, second: SocketAddr) -> DnsSnapshot {
    let mut value = snapshot(&["MATCH,DIRECT"]);
    value.config.upstreams[0].servers = vec![first.to_string(), second.to_string()];
    value.config.upstreams[0].via = "exit".into();
    value
}

async fn assert_no_udp(socket: &UdpSocket) {
    let mut packet = [0; 1024];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut packet))
            .await
            .is_err(),
        "a rejected query must never reach an upstream"
    );
}

#[tokio::test]
async fn builtin_dns_reject_is_terminal_across_business_server_fallback() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let manager = Arc::new(GroupManager::new(&[round_robin()], &[]).unwrap());
    let transport = Arc::new(ProxyDnsTransport::new(Arc::new(StaticSelector(
        manager.clone(),
    ))));
    let sink = Arc::new(Sink::default());
    let state = DnsState::new(
        upstream_snapshot(first.local_addr().unwrap(), second.local_addr().unwrap()),
        sink.clone(),
        transport,
    )
    .unwrap();
    let request = query("rejected.example.", RecordType::A, 70);
    let error = state
        .resolve(&request, false, tokio::time::Instant::now() + QUERY_BUDGET)
        .await
        .unwrap_err();
    assert!(is_rejected_target(&error), "{error:#}");
    assert_eq!(manager.selected_member("exit").as_deref(), Some("REJECT"));
    assert!(matches!(
        manager
            .select_target("exit", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap(),
        ResolvedTarget::Direct
    ));
    assert!(state.cache_view(10).unwrap().is_empty());
    assert!(state.reverse_records().unwrap().is_empty());
    assert_eq!(sink.writes.load(Ordering::Relaxed), 0);
    {
        let observed = state.upstream_observations.lock().unwrap();
        assert_eq!(observed.len(), 1);
        assert_eq!(observed.values().next().unwrap().queries, 1);
    }
    assert_no_udp(&first).await;
    assert_no_udp(&second).await;
}

#[tokio::test]
async fn builtin_dns_preview_reject_is_terminal_and_does_not_mutate_live_state() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let manager = Arc::new(GroupManager::new(&[round_robin()], &[]).unwrap());
    let transport = Arc::new(ProxyDnsTransport::new_recording(Arc::new(StaticSelector(
        manager.clone(),
    ))));
    let snapshot = Arc::new(upstream_snapshot(
        first.local_addr().unwrap(),
        second.local_addr().unwrap(),
    ));
    let error = DnsState::resolve_preview_using("rejected.example", snapshot, transport.clone())
        .await
        .unwrap_err();
    assert!(is_rejected_target(&error), "{error:#}");
    let (trace, truncated) = transport.preview_trace();
    assert!(!truncated);
    assert_eq!(trace.len(), 1, "REJECT must not retry the second server");
    assert_eq!(trace[0].error_code, Some("target_rejected"));
    assert_eq!(trace[0].status, "failed");
    assert!(trace[0].node.is_none());
    assert!(trace[0].node_definition_id.is_none());
    assert!(manager.selected_member("exit").is_none());
    assert!(manager.health("REJECT").is_none());
    assert!(matches!(
        manager
            .select_target("exit", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap(),
        ResolvedTarget::Reject
    ));
    assert_no_udp(&first).await;
    assert_no_udp(&second).await;
}

#[tokio::test]
async fn builtin_dns_tcp_retry_reject_does_not_continue_to_another_server() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(address).await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = tokio::spawn(async move {
        let mut packet = [0; 4096];
        let (length, peer) = udp.recv_from(&mut packet).await.unwrap();
        let request = Message::from_vec(&packet[..length]).unwrap();
        let mut response = answer(&request, &[], 0);
        response.metadata.truncation = true;
        udp.send_to(&response.to_vec().unwrap(), peer)
            .await
            .unwrap();
    });
    let mut group = round_robin();
    if let GroupKind::Lb { members, .. } = &mut group.kind {
        members.reverse(); // UDP succeeds via DIRECT; the TCP retry selects REJECT.
    }
    let manager = Arc::new(GroupManager::new(&[group], &[]).unwrap());
    let state = DnsState::new(
        upstream_snapshot(address, second.local_addr().unwrap()),
        Arc::new(Sink::default()),
        Arc::new(ProxyDnsTransport::new(Arc::new(StaticSelector(
            manager.clone(),
        )))),
    )
    .unwrap();
    let error = state
        .resolve(
            &query("truncated.example.", RecordType::A, 71),
            false,
            tokio::time::Instant::now() + QUERY_BUDGET,
        )
        .await
        .unwrap_err();
    assert!(is_rejected_target(&error), "{error:#}");
    assert_eq!(manager.selected_member("exit").as_deref(), Some("REJECT"));
    upstream.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), tcp.accept())
            .await
            .is_err()
    );
    assert_no_udp(&second).await;
    let observed = state.upstream_observations.lock().unwrap();
    assert_eq!(observed.len(), 1);
    assert_eq!(observed.values().next().unwrap().queries, 2);
}

#[tokio::test]
async fn builtin_dns_ordinary_decode_failure_still_tries_next_direct_server() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addresses = (first.local_addr().unwrap(), second.local_addr().unwrap());
    // The transport discards responses shorter than a DNS header. Return a
    // valid-length but wrong-question answer instead, so decoding can fail.
    let bad = tokio::spawn(async move {
        let mut packet = [0; 4096];
        let (length, peer) = first.recv_from(&mut packet).await.unwrap();
        let mut request = Message::from_vec(&packet[..length]).unwrap();
        request.queries.clear();
        request.add_query(Query::query(
            Name::from_ascii("other.example").unwrap(),
            RecordType::A,
        ));
        first
            .send_to(&answer(&request, &[], 0).to_vec().unwrap(), peer)
            .await
            .unwrap();
    });
    let good = tokio::spawn(async move {
        let mut packet = [0; 4096];
        let (length, peer) = second.recv_from(&mut packet).await.unwrap();
        let request = Message::from_vec(&packet[..length]).unwrap();
        second
            .send_to(
                &answer(&request, &[Ipv4Addr::new(203, 0, 113, 15)], 60)
                    .to_vec()
                    .unwrap(),
                peer,
            )
            .await
            .unwrap();
    });
    let group = GroupConfig {
        name: "exit".into(),
        kind: GroupKind::Select {
            members: vec!["DIRECT".into()],
            default: "DIRECT".into(),
        },
    };
    let manager = Arc::new(GroupManager::new(&[group], &[]).unwrap());
    let sink = Arc::new(Sink::default());
    let state = DnsState::new(
        upstream_snapshot(addresses.0, addresses.1),
        sink.clone(),
        Arc::new(ProxyDnsTransport::new(Arc::new(StaticSelector(manager)))),
    )
    .unwrap();
    let answer = tokio::time::timeout(
        Duration::from_secs(3),
        state.resolve(
            &query("ordinary.example.", RecordType::A, 72),
            false,
            tokio::time::Instant::now() + QUERY_BUDGET,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(answer.0.answers.len(), 1);
    assert_eq!(state.upstream_observations.lock().unwrap().len(), 2);
    assert_eq!(sink.writes.load(Ordering::Relaxed), 1);
    bad.await.unwrap();
    good.await.unwrap();
}
