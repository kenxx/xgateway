use super::*;

#[tokio::test]
async fn group_dns_preview_uses_real_ss_without_advancing_live_round_robin_or_health() {
    let first = ss_server("preview-first", "2022-blake3-aes-128-gcm").await;
    let second = ss_server("preview-second", "2022-blake3-aes-128-gcm").await;
    let nodes = [first.config.clone(), second.config.clone()];
    let manager =
        Arc::new(GroupManager::new(&groups(&nodes, LbStrategy::RoundRobin), &nodes).unwrap());
    let (tcp_destination, _tcp) = dns_tcp_echo().await;
    let (udp_destination, _udp) = dns_udp_echo().await;
    // Advance the live scheduler once. A diagnostic copy should start at the
    // captured second candidate and leave this next live choice untouched.
    assert_eq!(
        manager
            .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap()
            .name,
        "preview-first"
    );
    manager.passive_failure("preview-second");
    manager.passive_failure("preview-second");
    let before = manager.health("preview-second").unwrap();
    let dns = ProxyDnsTransport::new_recording(Arc::new(StaticSelector(manager.clone())));
    let query = vec![1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for (server, tcp) in [(tcp_destination, true), (udp_destination, false)] {
        assert_eq!(
            dns.exchange_preview(server, "proxy", query.clone(), tcp)
                .await
                .unwrap(),
            dns_response(&query)
        );
    }
    let (attempts, truncated) = dns.preview_trace();
    assert!(!truncated);
    assert_eq!(attempts.len(), 2);
    for attempt in &attempts {
        assert_eq!(attempt.node.as_deref(), Some("preview-second"));
        assert_eq!(attempt.via, "proxy");
        assert_eq!(attempt.status, "succeeded");
        assert_eq!(attempt.error_code, None);
        assert_eq!(
            attempt.node_definition_id.as_deref(),
            Some(node_definition_id(&second.config).as_str())
        );
    }
    assert_eq!(
        (attempts[0].server.as_str(), attempts[0].protocol),
        (tcp_destination.to_string().as_str(), "tcp")
    );
    assert_eq!(
        (attempts[1].server.as_str(), attempts[1].protocol),
        (udp_destination.to_string().as_str(), "udp")
    );
    let serialized = serde_json::to_string(&attempts).unwrap();
    assert!(!serialized.contains(&second.config.password));
    let after = manager.health("preview-second").unwrap();
    assert_eq!(
        (after.available, after.consecutive_failures, after.latency),
        (
            before.available,
            before.consecutive_failures,
            before.latency
        )
    );
    assert_eq!(
        manager
            .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap()
            .name,
        "preview-second"
    );
    assert_eq!(first.tcp_count.load(Ordering::SeqCst), 0);
    assert_eq!(first.udp_count.load(Ordering::SeqCst), 0);
    assert_eq!(second.tcp_count.load(Ordering::SeqCst), 1);
    assert_eq!(second.udp_count.load(Ordering::SeqCst), 1);
    assert!(
        !traffic_snapshot()
            .items
            .iter()
            .any(|row| row.node == "preview-first" || row.node == "preview-second")
    );
}

#[tokio::test]
async fn group_dns_preview_connection_failure_does_not_publish_passive_health() {
    let node = ss_server("preview-failed", "2022-blake3-aes-128-gcm").await;
    let mut config = node.config.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    config.address = listener.local_addr().unwrap().to_string();
    drop(listener);
    let manager = Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&config), LbStrategy::RoundRobin),
            std::slice::from_ref(&config),
        )
        .unwrap(),
    );
    let dns = ProxyDnsTransport::new_recording(Arc::new(StaticSelector(manager.clone())));
    assert!(
        dns.exchange_preview("127.0.0.1:53".parse().unwrap(), "proxy", vec![0; 12], true)
            .await
            .is_err()
    );
    let health = manager.health("preview-failed").unwrap();
    assert!(health.available);
    assert_eq!(health.consecutive_failures, 0);
    let (attempts, truncated) = dns.preview_trace();
    assert!(!truncated);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].node.as_deref(), Some("preview-failed"));
    assert_eq!(attempts[0].status, "failed");
    assert_eq!(attempts[0].error_code, Some("transport_failed"));
}

#[tokio::test]
async fn recording_dns_transport_records_direct_diagnostics_and_excludes_business_exchanges() {
    let nodes = [
        crate::config::Config::parse(include_str!("../../../../config.example.yaml"))
            .unwrap()
            .nodes
            .remove(0),
    ];
    let manager =
        Arc::new(GroupManager::new(&groups(&nodes, LbStrategy::RoundRobin), &nodes).unwrap());
    let dns = ProxyDnsTransport::new_recording(Arc::new(StaticSelector(manager)));
    let (server, _echo) = dns_tcp_echo().await;
    let query = vec![1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        dns.exchange(server, "DIRECT", query.clone(), true)
            .await
            .unwrap(),
        dns_response(&query)
    );
    assert!(dns.preview_trace().0.is_empty());
    assert_eq!(
        dns.exchange_preview(server, "DIRECT", query.clone(), true)
            .await
            .unwrap(),
        dns_response(&query)
    );
    let (attempts, truncated) = dns.preview_trace();
    assert!(!truncated);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].via, "DIRECT");
    assert_eq!(attempts[0].protocol, "tcp");
    assert_eq!(attempts[0].status, "succeeded");
    assert!(attempts[0].node.is_none());
    assert!(attempts[0].node_definition_id.is_none());
}

#[tokio::test]
async fn cancelled_dns_preview_keeps_actual_node_without_changing_live_health_or_rr() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut nodes = crate::config::Config::parse(include_str!("../../../../config.example.yaml"))
        .unwrap()
        .nodes;
    nodes[0].address = listener.local_addr().unwrap().to_string();
    let manager =
        Arc::new(GroupManager::new(&groups(&nodes, LbStrategy::RoundRobin), &nodes).unwrap());
    let dns = Arc::new(ProxyDnsTransport::new_recording(Arc::new(StaticSelector(
        manager.clone(),
    ))));
    let (ready, accepted) = tokio::sync::oneshot::channel();
    let upstream = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = ready.send(());
        let mut buffer = [0u8; 4096];
        while socket.read(&mut buffer).await.unwrap_or(0) > 0 {}
    });
    let diagnostic = dns.clone();
    let task = tokio::spawn(async move {
        diagnostic
            .exchange_preview("1.1.1.1:53".parse().unwrap(), "proxy", vec![0; 12], true)
            .await
    });
    timeout(Duration::from_secs(3), accepted)
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let (attempts, truncated) = dns.preview_trace();
    assert!(!truncated);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].node.as_deref(), Some(nodes[0].name.as_str()));
    assert_eq!(attempts[0].status, "failed");
    assert_eq!(attempts[0].error_code, Some("diagnostic_cancelled"));
    assert_eq!(
        manager
            .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap()
            .name,
        nodes[0].name
    );
    assert_eq!(
        manager.health(&nodes[0].name).unwrap().consecutive_failures,
        0
    );
    upstream.abort();
    let _ = upstream.await;
}

#[tokio::test]
async fn diagnostic_requires_explicit_selector_and_never_uses_mutating_select_as_fallback() {
    let node = ss_server("preview-selector", "2022-blake3-aes-128-gcm").await;
    let manager = Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&node.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&node.config),
        )
        .unwrap(),
    );
    let selector = Arc::new(ReloadableSelector(
        arc_swap::ArcSwap::from(manager),
        AtomicUsize::new(0),
    ));
    let dns = ProxyDnsTransport::new_recording(selector.clone());
    let error = dns
        .exchange_preview("127.0.0.1:53".parse().unwrap(), "proxy", vec![0; 12], false)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("diagnostic_transport_unavailable")
    );
    assert_eq!(selector.1.load(Ordering::SeqCst), 0);
    let (attempts, truncated) = dns.preview_trace();
    assert!(!truncated);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].node, None);
    assert_eq!(attempts[0].error_code, Some("node_selection_failed"));
}
