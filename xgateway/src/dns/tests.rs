use super::*;
use crate::{config::DnsUpstream, rules::Rules};
use hickory_proto::{
    op::Query,
    rr::{
        Name, Record,
        rdata::{A, SOA},
    },
};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::watch,
};

mod builtin_rejection;
mod deadlines;
mod resource_limits;

#[derive(Default)]
struct Sink {
    records: Mutex<BTreeMap<Ipv4Addr, DnsIpRecord>>,
    fail: AtomicBool,
    writes: AtomicUsize,
}
impl DnsMapSink for Sink {
    fn upsert(&self, ip: Ipv4Addr, record: &DnsIpRecord) -> Result<()> {
        if self.fail.load(Ordering::Relaxed) {
            bail!("simulated map write failure");
        }
        self.records.lock().unwrap().insert(ip, record.clone());
        self.writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}
struct MockTransport {
    calls: AtomicUsize,
    paths: Mutex<Vec<(String, bool)>>,
    ips: Vec<Ipv4Addr>,
    ttl: u32,
    wrong_id: bool,
    truncated_udp: bool,
}
impl MockTransport {
    fn new(ips: Vec<Ipv4Addr>, ttl: u32) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            paths: Mutex::new(vec![]),
            ips,
            ttl,
            wrong_id: false,
            truncated_udp: false,
        }
    }
}
impl DnsTransport for MockTransport {
    fn exchange<'a>(
        &'a self,
        _server: SocketAddr,
        via: &'a str,
        request: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.paths.lock().unwrap().push((via.into(), tcp));
            let request = Message::from_vec(&request)?;
            let mut answer = answer(&request, &self.ips, self.ttl);
            if self.wrong_id {
                answer.metadata.id = request.metadata.id.wrapping_add(1);
            }
            if self.truncated_udp && !tcp {
                answer.metadata.truncation = true;
                answer.answers.clear();
            }
            Ok(answer.to_vec()?)
        })
    }
}
fn config() -> DnsConfig {
    DnsConfig {
        listen_port: 53,
        grace: Duration::from_secs(60),
        upstreams: vec![DnsUpstream {
            name: "default".into(),
            servers: vec!["127.0.0.1:5353".into()],
            via: "DIRECT".into(),
            bootstrap: BTreeMap::new(),
        }],
        policy: BTreeMap::new(),
        default_upstream: "default".into(),
    }
}
fn snapshot(lines: &[&str]) -> DnsSnapshot {
    DnsSnapshot {
        config: config(),
        resolver: Arc::new(RulesResolver::new(
            Arc::new(
                Rules::compile(
                    &lines
                        .iter()
                        .map(|line| line.to_string())
                        .collect::<Vec<_>>(),
                    &BTreeMap::from([("proxy".into(), 2)]),
                    &BTreeMap::new(),
                )
                .unwrap(),
            ),
            Arc::new(BTreeMap::new()),
        )),
    }
}
fn query(name: &str, kind: RecordType, id: u16) -> Message {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    message
}
fn answer(request: &Message, ips: &[Ipv4Addr], ttl: u32) -> Message {
    let mut answer = error_response(request, ResponseCode::NoError);
    for ip in ips {
        answer.add_answer(Record::from_rdata(
            request.queries.first().unwrap().name().clone(),
            ttl,
            RData::A(A(*ip)),
        ));
    }
    answer
}
async fn ask(state: &DnsState, name: &str) -> Message {
    Message::from_vec(
        &state
            .query(&query(name, RecordType::A, 321).to_vec().unwrap(), false)
            .await
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn each_a_record_uses_ordered_rules_and_is_published_before_response() {
    let sink = Arc::new(Sink::default());
    let ips = vec!["10.0.0.2".parse().unwrap(), "203.0.113.1".parse().unwrap()];
    let transport = Arc::new(MockTransport::new(ips.clone(), 120));
    let state = DnsState::new(
        snapshot(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "DOMAIN-SUFFIX,example.com,REJECT",
            "MATCH,proxy",
        ]),
        sink.clone(),
        transport,
    )
    .unwrap();
    let response = ask(&state, "WWW.EXAMPLE.COM.").await;
    assert_eq!(response.metadata.id, 321);
    assert_eq!(response.answers.len(), 2);
    let records = sink.records.lock().unwrap();
    assert_eq!((records[&ips[0]].target, records[&ips[0]].rule_id), (0, 0));
    assert_eq!((records[&ips[1]].target, records[&ips[1]].rule_id), (1, 1));
    assert_eq!(records[&ips[0]].domain, "www.example.com");
    assert!(records[&ips[0]].expires_at.duration_since(Instant::now()) > Duration::from_secs(179));
}

#[tokio::test]
async fn cached_answer_survives_rule_reload_and_refreshes_map_with_current_rules() {
    let sink = Arc::new(Sink::default());
    let ip = "203.0.113.1".parse().unwrap();
    let transport = Arc::new(MockTransport::new(vec![ip], 120));
    let state =
        DnsState::new(snapshot(&["MATCH,DIRECT"]), sink.clone(), transport.clone()).unwrap();
    ask(&state, "example.com").await;
    let original = state.reverse_records().unwrap()[&ip].expires_at;
    // Age the raw cache deterministically, without waiting for wall time.
    state.cache.lock().unwrap().update_all(|cached| {
        cached.inserted -= Duration::from_secs(10);
    });
    state.update_snapshot(snapshot(&["MATCH,proxy"])).unwrap();
    assert_eq!(state.reverse_records().unwrap()[&ip].expires_at, original);
    assert_eq!(sink.records.lock().unwrap()[&ip].target, 2);
    let response = ask(&state, "example.com").await;
    assert_eq!(response.answers[0].ttl, 110);
    assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
    assert_eq!(sink.writes.load(Ordering::Relaxed), 3);
    assert!(
        sink.records.lock().unwrap()[&ip]
            .expires_at
            .duration_since(Instant::now())
            <= Duration::from_secs(170)
    );
}

#[tokio::test]
async fn replacing_upstream_transport_invalidates_cached_answers() {
    let transport = Arc::new(MockTransport::new(vec![Ipv4Addr::LOCALHOST], 120));
    let state = DnsState::new(
        snapshot(&["MATCH,DIRECT"]),
        Arc::new(Sink::default()),
        transport.clone(),
    )
    .unwrap();
    ask(&state, "upstream.test").await;
    ask(&state, "upstream.test").await;
    assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
    let mut next = snapshot(&["MATCH,DIRECT"]);
    next.config.upstreams[0].servers = vec!["127.0.0.1:5354".into()];
    state.update_snapshot(next).unwrap();
    assert!(state.cache_view(100).unwrap().is_empty());
    ask(&state, "upstream.test").await;
    assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn replacing_policy_provider_updates_cached_upstream_selection() {
    let with_policy = |domain: &str| {
        let mut value = snapshot(&["MATCH,DIRECT"]);
        value.config.upstreams.push(DnsUpstream {
            name: "policy".into(),
            ..value.config.upstreams[0].clone()
        });
        value
            .config
            .policy
            .insert("rule-set:domains".into(), "policy".into());
        let providers = BTreeMap::from([(
            "domains".into(),
            crate::rules::RuleSet::clash(domain, "domain").unwrap(),
        )]);
        value.resolver = Arc::new(RulesResolver::new(
            Arc::new(
                Rules::compile(&["MATCH,DIRECT".into()], &BTreeMap::new(), &providers).unwrap(),
            ),
            Arc::new(providers),
        ));
        value
    };
    let transport = Arc::new(MockTransport::new(vec![Ipv4Addr::LOCALHOST], 120));
    let state = DnsState::new(
        with_policy("first.test\n"),
        Arc::new(Sink::default()),
        transport.clone(),
    )
    .unwrap();
    ask(&state, "first.test").await;
    assert_eq!(state.cache_view(100).unwrap()[0].upstream, "policy");
    state.update_snapshot(with_policy("second.test\n")).unwrap();
    ask(&state, "first.test").await;
    assert_eq!(state.cache_view(100).unwrap()[0].upstream, "default");
    assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn shared_ip_uses_latest_domain_and_reports_conflict() {
    let sink = Arc::new(Sink::default());
    let ip = "203.0.113.2".parse().unwrap();
    let state = DnsState::new(
        snapshot(&["DOMAIN,a.test,DIRECT", "MATCH,proxy"]),
        sink.clone(),
        Arc::new(MockTransport::new(vec![ip], 60)),
    )
    .unwrap();
    ask(&state, "a.test").await;
    ask(&state, "b.test").await;
    assert_eq!(state.conflict_count(), 1);
    assert_eq!(state.reverse_records().unwrap()[&ip].domain, "b.test");
    assert_eq!(state.domain_for_ip(ip).unwrap().as_deref(), Some("b.test"));
    assert!(
        state
            .domain_for_ip(Ipv4Addr::UNSPECIFIED)
            .unwrap()
            .is_none()
    );
    state
        .update_snapshot(snapshot(&["DOMAIN,b.test,REJECT", "MATCH,DIRECT"]))
        .unwrap();
    assert_eq!(sink.records.lock().unwrap()[&ip].target, 1);
    state.reverse.lock().unwrap().update_all(|record| {
        record.expires_at = Instant::now();
    });
    assert!(state.domain_for_ip(ip).unwrap().is_none());
}

#[tokio::test]
async fn map_failure_returns_servfail_and_withholds_answers() {
    let sink = Arc::new(Sink::default());
    sink.fail.store(true, Ordering::Relaxed);
    let state = DnsState::new(
        snapshot(&["MATCH,DIRECT"]),
        sink.clone(),
        Arc::new(MockTransport::new(vec![Ipv4Addr::new(1, 2, 3, 4)], 120)),
    )
    .unwrap();
    let answer = ask(&state, "test.example").await;
    assert_eq!(answer.metadata.response_code, ResponseCode::ServFail);
    assert!(answer.answers.is_empty());
    assert!(state.reverse_records().unwrap().is_empty());
}

#[tokio::test]
async fn aaaa_is_noerror_empty_without_upstream_or_map() {
    let sink = Arc::new(Sink::default());
    let transport = Arc::new(MockTransport::new(vec![], 120));
    let state =
        DnsState::new(snapshot(&["MATCH,DIRECT"]), sink.clone(), transport.clone()).unwrap();
    let answer = Message::from_vec(
        &state
            .query(
                &query("example.com", RecordType::AAAA, 43).to_vec().unwrap(),
                false,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(answer.metadata.response_code, ResponseCode::NoError);
    assert_eq!(answer.metadata.id, 43);
    assert!(answer.answers.is_empty());
    assert_eq!(transport.calls.load(Ordering::Relaxed), 0);
    assert_eq!(sink.writes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn multi_question_formerr_and_malformed_input_rejected() {
    let transport = Arc::new(MockTransport::new(vec![], 120));
    let state = DnsState::new(
        snapshot(&["MATCH,DIRECT"]),
        Arc::new(Sink::default()),
        transport.clone(),
    )
    .unwrap();
    let mut request = query("one.test", RecordType::A, 1);
    request.add_query(Query::query(
        Name::from_ascii("two.test").unwrap(),
        RecordType::A,
    ));
    let response = Message::from_vec(
        &state
            .query(&request.to_vec().unwrap(), false)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::FormErr);
    assert_eq!(transport.calls.load(Ordering::Relaxed), 0);
    assert!(state.query(&[0, 1, 2], false).await.is_err());
}

#[tokio::test]
async fn truncated_udp_falls_back_to_tcp_and_checks_transaction() {
    let mut transport = MockTransport::new(vec![Ipv4Addr::LOCALHOST], 30);
    transport.truncated_udp = true;
    let transport = Arc::new(transport);
    let state = DnsState::new(
        snapshot(&["MATCH,DIRECT"]),
        Arc::new(Sink::default()),
        transport.clone(),
    )
    .unwrap();
    assert_eq!(ask(&state, "example.com").await.answers.len(), 1);
    assert_eq!(
        *transport.paths.lock().unwrap(),
        vec![("DIRECT".into(), false), ("DIRECT".into(), true)]
    );
    let mut invalid = MockTransport::new(vec![Ipv4Addr::LOCALHOST], 30);
    invalid.wrong_id = true;
    let state = DnsState::new(
        snapshot(&["MATCH,DIRECT"]),
        Arc::new(Sink::default()),
        Arc::new(invalid),
    )
    .unwrap();
    assert_eq!(
        ask(&state, "example.com").await.metadata.response_code,
        ResponseCode::ServFail
    );
}

#[tokio::test]
async fn upstream_policy_is_independent_of_flow_target() {
    let transport = Arc::new(MockTransport::new(vec![Ipv4Addr::LOCALHOST], 60));
    let sink = Arc::new(Sink::default());
    let mut snapshot = snapshot(&["DOMAIN,global.test,DIRECT", "MATCH,proxy"]);
    snapshot.config.upstreams.push(DnsUpstream {
        name: "global".into(),
        servers: vec!["1.1.1.1".into()],
        via: "proxy".into(),
        bootstrap: BTreeMap::new(),
    });
    snapshot
        .config
        .policy
        .insert("global.test".into(), "global".into());
    let state = DnsState::new(snapshot, sink.clone(), transport.clone()).unwrap();
    ask(&state, "global.test").await;
    assert_eq!(transport.paths.lock().unwrap()[0].0, "proxy");
    assert_eq!(sink.records.lock().unwrap()[&Ipv4Addr::LOCALHOST].target, 0);
}

#[tokio::test]
async fn zero_ttl_is_not_cached_and_expired_cache_queries_upstream() {
    let transport = Arc::new(MockTransport::new(vec![Ipv4Addr::LOCALHOST], 0));
    let state = DnsState::new(
        snapshot(&["MATCH,DIRECT"]),
        Arc::new(Sink::default()),
        transport.clone(),
    )
    .unwrap();
    ask(&state, "test").await;
    ask(&state, "test").await;
    assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
    let transport = Arc::new(MockTransport::new(vec![Ipv4Addr::LOCALHOST], 1));
    let state = DnsState::new(
        snapshot(&["MATCH,DIRECT"]),
        Arc::new(Sink::default()),
        transport.clone(),
    )
    .unwrap();
    ask(&state, "test").await;
    state.cache.lock().unwrap().update_all(|cached| {
        cached.inserted -= Duration::from_secs(2);
    });
    ask(&state, "test").await;
    assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
}

#[test]
fn negative_cache_uses_soa_minimum_and_direct_server_parsing() {
    let request = query("missing.test", RecordType::A, 1);
    let mut response = error_response(&request, ResponseCode::NXDomain);
    response.add_authority(Record::from_rdata(
        Name::from_ascii("test").unwrap(),
        300,
        RData::SOA(SOA::new(
            Name::from_ascii("ns.test").unwrap(),
            Name::from_ascii("admin.test").unwrap(),
            1,
            60,
            60,
            3600,
            30,
        )),
    ));
    assert_eq!(cache_lifetime(&response), Some(Duration::from_secs(30)));
    assert_eq!(
        parse_server("1.1.1.1").unwrap(),
        "1.1.1.1:53".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(parse_server("1.1.1.1:5353").unwrap().port(), 5353);
    assert!(parse_server("resolver.test").is_err());
}

async fn stub_upstream() -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(address).await.unwrap();
    let udp_task = tokio::spawn(async move {
        let mut bytes = vec![0; 65535];
        loop {
            let (length, peer) = udp.recv_from(&mut bytes).await.unwrap();
            let request = Message::from_vec(&bytes[..length]).unwrap();
            let response = answer(&request, &[Ipv4Addr::new(203, 0, 113, 5)], 60)
                .to_vec()
                .unwrap();
            udp.send_to(&response, peer).await.unwrap();
        }
    });
    let tcp_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            tokio::spawn(async move {
                while let Ok(length) = stream.read_u16().await {
                    let mut bytes = vec![0; usize::from(length)];
                    stream.read_exact(&mut bytes).await.unwrap();
                    let request = Message::from_vec(&bytes).unwrap();
                    let response = answer(&request, &[Ipv4Addr::new(203, 0, 113, 5)], 60)
                        .to_vec()
                        .unwrap();
                    stream.write_u16(response.len() as u16).await.unwrap();
                    stream.write_all(&response).await.unwrap();
                }
            });
        }
    });
    (address, udp_task, tcp_task)
}

#[tokio::test]
async fn real_udp_and_tcp_forwarding_and_reusable_downstream_tcp() {
    let (upstream, udp_task, tcp_task) = stub_upstream().await;
    let mut snapshot = snapshot(&["MATCH,DIRECT"]);
    snapshot.config.upstreams[0].servers = vec![upstream.to_string()];
    let sink = Arc::new(Sink::default());
    let state = Arc::new(
        DnsState::new(
            snapshot,
            sink.clone(),
            Arc::new(DirectDnsTransport::default()),
        )
        .unwrap(),
    );
    let server = DnsServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let bind = server.local_addr().unwrap();
    let (shutdown, rx) = watch::channel(false);
    let handle = tokio::spawn(server.run(state.clone(), rx));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let request = query("udp.test", RecordType::A, 44).to_vec().unwrap();
    client.send_to(&request, bind).await.unwrap();
    let mut buffer = vec![0; 2048];
    let (length, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::from_vec(&buffer[..length]).unwrap().metadata.id,
        44
    );
    assert!(
        sink.records
            .lock()
            .unwrap()
            .contains_key(&Ipv4Addr::new(203, 0, 113, 5))
    );
    let mut client = TcpStream::connect(bind).await.unwrap();
    for id in [45, 46] {
        let request = query(&format!("tcp{id}.test"), RecordType::A, id)
            .to_vec()
            .unwrap();
        client.write_u16(request.len() as u16).await.unwrap();
        client.write_all(&request).await.unwrap();
        let length = client.read_u16().await.unwrap();
        let mut answer = vec![0; usize::from(length)];
        client.read_exact(&mut answer).await.unwrap();
        let answer = Message::from_vec(&answer).unwrap();
        assert_eq!(answer.metadata.id, id);
        assert_eq!(answer.answers.len(), 1);
    }
    shutdown.send(true).unwrap();
    handle.await.unwrap().unwrap();
    udp_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn real_udp_transport_ignores_wrong_id_then_receives_valid_response() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = upstream.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut bytes = [0; 2048];
        let (length, peer) = upstream.recv_from(&mut bytes).await.unwrap();
        let request = Message::from_vec(&bytes[..length]).unwrap();
        let mut response = answer(&request, &[Ipv4Addr::LOCALHOST], 20);
        response.metadata.id = request.metadata.id.wrapping_add(1);
        upstream
            .send_to(&response.to_vec().unwrap(), peer)
            .await
            .unwrap();
        response.metadata.id = request.metadata.id;
        upstream
            .send_to(&response.to_vec().unwrap(), peer)
            .await
            .unwrap();
    });
    let request = query("test", RecordType::A, 123);
    let result = DirectDnsTransport::default()
        .exchange(address, "DIRECT", request.to_vec().unwrap(), false)
        .await
        .unwrap();
    assert_eq!(Message::from_vec(&result).unwrap().metadata.id, 123);
    handle.await.unwrap();
}

#[tokio::test]
async fn upstream_deadline_and_failover_are_real() {
    let unresponsive = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (address, udp_task, tcp_task) = stub_upstream().await;
    let mut snapshot = snapshot(&["MATCH,DIRECT"]);
    snapshot.config.upstreams[0].servers = vec![
        unresponsive.local_addr().unwrap().to_string(),
        address.to_string(),
    ];
    let state = DnsState::new(
        snapshot,
        Arc::new(Sink::default()),
        Arc::new(DirectDnsTransport::with_timeout(Duration::from_millis(100))),
    )
    .unwrap();
    assert_eq!(ask(&state, "test").await.answers.len(), 1);
    udp_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn reload_map_failure_restores_previous_maps_reverse_table_and_snapshot() {
    struct FailOnceSink {
        sink: Sink,
        calls: AtomicUsize,
        fail_on: AtomicUsize,
    }
    impl DnsMapSink for FailOnceSink {
        fn upsert(&self, ip: Ipv4Addr, record: &DnsIpRecord) -> Result<()> {
            let number = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
            if number == self.fail_on.load(Ordering::Relaxed) {
                bail!("injected reload failure");
            }
            self.sink.upsert(ip, record)
        }
    }
    let sink = Arc::new(FailOnceSink {
        sink: Sink::default(),
        calls: AtomicUsize::new(0),
        fail_on: AtomicUsize::new(usize::MAX),
    });
    let ips = vec![Ipv4Addr::new(203, 0, 113, 1), Ipv4Addr::new(203, 0, 113, 2)];
    let transport = Arc::new(MockTransport::new(ips.clone(), 120));
    let state =
        DnsState::new(snapshot(&["MATCH,DIRECT"]), sink.clone(), transport.clone()).unwrap();
    ask(&state, "test").await;
    let originals = state.reverse_records().unwrap();
    sink.fail_on.store(4, Ordering::Relaxed);
    assert!(state.update_snapshot(snapshot(&["MATCH,proxy"])).is_err());
    for ip in &ips {
        assert_eq!(sink.sink.records.lock().unwrap()[ip].target, 0);
        assert_eq!(
            state.reverse_records().unwrap()[ip].expires_at,
            originals[ip].expires_at
        );
    }
    ask(&state, "test").await;
    for ip in &ips {
        assert_eq!(sink.sink.records.lock().unwrap()[ip].target, 0);
    }
    assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn rules_reloaded_during_upstream_wait_apply_to_first_response() {
    struct PausedTransport {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }
    impl DnsTransport for PausedTransport {
        fn exchange<'a>(
            &'a self,
            _server: SocketAddr,
            _via: &'a str,
            request: Vec<u8>,
            _tcp: bool,
        ) -> ExchangeFuture<'a> {
            Box::pin(async move {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(answer(&Message::from_vec(&request)?, &[Ipv4Addr::LOCALHOST], 60).to_vec()?)
            })
        }
    }
    let transport = Arc::new(PausedTransport {
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    let sink = Arc::new(Sink::default());
    let state = Arc::new(
        DnsState::new(snapshot(&["MATCH,DIRECT"]), sink.clone(), transport.clone()).unwrap(),
    );
    let state_for_query = state.clone();
    let pending = tokio::spawn(async move { ask(&state_for_query, "test").await });
    transport.entered.notified().await;
    state.update_snapshot(snapshot(&["MATCH,proxy"])).unwrap();
    transport.release.notify_one();
    assert_eq!(pending.await.unwrap().answers.len(), 1);
    assert_eq!(sink.records.lock().unwrap()[&Ipv4Addr::LOCALHOST].target, 2);
}

#[tokio::test]
async fn query_metrics_include_cache_hits_local_aaaa_and_upstream_servfail() {
    let transport = Arc::new(MockTransport::new(vec![Ipv4Addr::LOCALHOST], 60));
    let state = DnsState::new(
        snapshot(&["MATCH,DIRECT"]),
        Arc::new(Sink::default()),
        transport,
    )
    .unwrap();
    ask(&state, "test").await;
    ask(&state, "test").await;
    state
        .query(&query("test", RecordType::AAAA, 1).to_vec().unwrap(), false)
        .await
        .unwrap();
    assert_eq!(state.query_totals().unwrap()[&("default".into(), 0)], 2);
    assert_eq!(state.query_totals().unwrap()[&("local".into(), 0)], 1);
}

#[tokio::test]
async fn edns_client_specific_options_bypass_shared_cache() {
    use hickory_proto::{op::Edns, rr::rdata::opt::EdnsOption};
    let transport = Arc::new(MockTransport::new(vec![Ipv4Addr::LOCALHOST], 60));
    let state = DnsState::new(
        snapshot(&["MATCH,DIRECT"]),
        Arc::new(Sink::default()),
        transport.clone(),
    )
    .unwrap();
    let mut request = query("test", RecordType::A, 1);
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Unknown(10, vec![1, 2, 3, 4, 5, 6, 7, 8]));
    request.set_edns(edns);
    for _ in 0..2 {
        state
            .query(&request.to_vec().unwrap(), false)
            .await
            .unwrap();
    }
    assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
}

struct DelayedTransport {
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
    calls: AtomicUsize,
}
impl DnsTransport for DelayedTransport {
    fn exchange<'a>(
        &'a self,
        _server: SocketAddr,
        _via: &'a str,
        packet: Vec<u8>,
        _tcp: bool,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            let number = self.calls.fetch_add(1, Ordering::Relaxed);
            if number == 0 {
                self.started.notify_one();
                self.release.notified().await;
            }
            let request = Message::from_vec(&packet)?;
            Ok(answer(&request, &["203.0.113.10".parse().unwrap()], 60).to_vec()?)
        })
    }
}

#[tokio::test]
async fn upstream_change_rejects_old_inflight_reply_and_preserves_new_cache() {
    let transport = Arc::new(DelayedTransport {
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        calls: AtomicUsize::new(0),
    });
    let sink = Arc::new(Sink::default());
    let state = Arc::new(
        DnsState::new(snapshot(&["MATCH,DIRECT"]), sink.clone(), transport.clone()).unwrap(),
    );
    let waiting = state.clone();
    let pending = tokio::spawn(async move { ask(&waiting, "switch.test").await });
    transport.started.notified().await;
    let mut next = snapshot(&["MATCH,DIRECT"]);
    next.config.upstreams[0].name = "new".into();
    next.config.default_upstream = "new".into();
    state.update_snapshot(next).unwrap();
    assert_eq!(ask(&state, "switch.test").await.answers.len(), 1);
    transport.release.notify_one();
    let old = pending.await.unwrap();
    assert_eq!(old.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(sink.writes.load(Ordering::Relaxed), 1);
    assert_eq!(state.cache_view(100).unwrap()[0].upstream, "new");
    ask(&state, "switch.test").await;
    assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
}
#[tokio::test]
async fn cache_clear_linearizes_against_inflight_fill_but_preserves_reply_and_mapping() {
    let transport = Arc::new(DelayedTransport {
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        calls: AtomicUsize::new(0),
    });
    let sink = Arc::new(Sink::default());
    let state = Arc::new(
        DnsState::new(snapshot(&["MATCH,proxy"]), sink.clone(), transport.clone()).unwrap(),
    );
    state.set_generation(42);
    let waiting = state.clone();
    let query = tokio::spawn(async move { ask(&waiting, "clear.test").await });
    transport.started.notified().await;
    let cleared = state.clear_cache(Some("CLEAR.TEST."), None, false).unwrap();
    assert_eq!(cleared.removed, 0);
    assert_eq!(cleared.revision, "1");
    transport.release.notify_one();
    let answer = query.await.unwrap();
    assert_eq!(answer.answers.len(), 1);
    assert!(state.cache_view(100).unwrap().is_empty());
    let mappings = state.mappings_view(100).unwrap();
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0].config_generation, 42);
    assert_eq!(sink.writes.load(Ordering::Relaxed), 1);
    ask(&state, "clear.test").await;
    assert_eq!(state.cache_view(100).unwrap().len(), 1);
    assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
    let clear = state.clear_cache(None, None, true).unwrap();
    assert_eq!(clear.removed, 1);
    assert_eq!(state.mappings_view(100).unwrap().len(), 1);
}

#[tokio::test]
async fn diagnostic_resolution_has_no_business_state_side_effects() {
    let transport = Arc::new(MockTransport::new(vec!["203.0.113.8".parse().unwrap()], 60));
    let sink = Arc::new(Sink::default());
    let state = DnsState::new(snapshot(&["MATCH,proxy"]), sink.clone(), transport).unwrap();
    let business_before = state.business_counts().unwrap();
    let result = state.resolve_preview("Preview.Test.").await.unwrap();
    assert_eq!(
        result.addresses,
        vec!["203.0.113.8".parse::<Ipv4Addr>().unwrap()]
    );
    assert_eq!(result.upstream, "default");
    assert!(state.cache_view(100).unwrap().is_empty());
    assert!(state.mappings_view(100).unwrap().is_empty());
    assert_eq!(sink.writes.load(Ordering::Relaxed), 0);
    assert!(state.query_totals().unwrap().is_empty());
    assert_eq!(
        state.upstream_views().unwrap()[0].servers[0].queries_total,
        "0"
    );
    assert_eq!(state.business_counts().unwrap(), business_before);
}

#[tokio::test]
async fn business_counts_measure_client_answers_cache_hits_and_each_published_a() {
    let ips = vec![
        "203.0.113.1".parse().unwrap(),
        "203.0.113.2".parse().unwrap(),
    ];
    let transport = Arc::new(MockTransport::new(ips, 120));
    let state = DnsState::new(
        snapshot(&["MATCH,proxy"]),
        Arc::new(Sink::default()),
        transport.clone(),
    )
    .unwrap();
    state.set_generation(7);
    ask(&state, "count.test").await;
    ask(&state, "count.test").await;
    let counts = state.business_counts().unwrap();
    assert_eq!(
        (
            counts.queries_total,
            counts.cache_hits_total,
            counts.aaaa_suppressed_total
        ),
        (2, 1, 0)
    );
    assert_eq!(counts.decisions_total, 4);
    assert_eq!(counts.decisions, BTreeMap::from([((7, 0, 2), 4)]));
    assert!(counts.decision_counts_complete);
    assert_eq!(counts.decision_overflow_total, 0);
    assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn business_counts_suppress_aaaa_once_and_exclude_invalid_packets() {
    let transport = Arc::new(MockTransport::new(vec![], 60));
    let state = DnsState::new(
        snapshot(&["MATCH,proxy"]),
        Arc::new(Sink::default()),
        transport.clone(),
    )
    .unwrap();
    assert!(state.query(&[1, 2, 3], false).await.is_err());
    let mut response = query("response.test", RecordType::A, 1);
    response.metadata.message_type = MessageType::Response;
    assert!(
        state
            .query(&response.to_vec().unwrap(), false)
            .await
            .is_err()
    );
    let request = query("v6.test", RecordType::AAAA, 2);
    let answer = Message::from_vec(
        &state
            .query(&request.to_vec().unwrap(), false)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(answer.metadata.response_code, ResponseCode::NoError);
    assert!(answer.answers.is_empty());
    let mut invalid_count = request.clone();
    invalid_count.add_query(Query::query(
        Name::from_ascii("extra.test").unwrap(),
        RecordType::A,
    ));
    let reply = Message::from_vec(
        &state
            .query(&invalid_count.to_vec().unwrap(), false)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reply.metadata.response_code, ResponseCode::FormErr);
    let counts = state.business_counts().unwrap();
    assert_eq!(
        (
            counts.queries_total,
            counts.cache_hits_total,
            counts.aaaa_suppressed_total,
            counts.decisions_total
        ),
        (2, 0, 1, 0)
    );
    assert!(counts.decisions.is_empty());
    assert_eq!(transport.calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn business_decisions_preserve_generation_and_skip_administrative_reclassification() {
    let sink = Arc::new(Sink::default());
    let transport = Arc::new(MockTransport::new(
        vec!["10.0.0.1".parse().unwrap(), "203.0.113.1".parse().unwrap()],
        120,
    ));
    let state = DnsState::new(snapshot(&["MATCH,proxy"]), sink.clone(), transport.clone()).unwrap();
    state.set_generation(7);
    ask(&state, "generation.test").await;
    let before = state.business_counts().unwrap();
    state
        .update_snapshot_at_generation(snapshot(&["IP-CIDR,10.0.0.0/8,DIRECT", "MATCH,proxy"]), 8)
        .unwrap();
    assert_eq!(state.business_counts().unwrap(), before);
    assert_eq!(sink.writes.load(Ordering::Relaxed), 4);
    ask(&state, "generation.test").await;
    let counts = state.business_counts().unwrap();
    assert_eq!(counts.decisions_total, 4);
    assert_eq!(
        counts.decisions,
        BTreeMap::from([((7, 0, 2), 2), ((8, 0, 0), 1), ((8, 1, 2), 1)])
    );
    assert_eq!((counts.queries_total, counts.cache_hits_total), (2, 1));
    assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn business_decision_overflow_keeps_existing_keys_exact_and_accounts_missing_keys() {
    let mut state = DnsState::new(
        snapshot(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR,192.168.0.0/16,REJECT",
            "MATCH,proxy",
        ]),
        Arc::new(Sink::default()),
        Arc::new(MockTransport::new(
            vec![
                "10.0.0.1".parse().unwrap(),
                "192.168.1.1".parse().unwrap(),
                "203.0.113.1".parse().unwrap(),
            ],
            120,
        )),
    )
    .unwrap();
    state.decision_count_limit = 2;
    state.set_generation(9);
    ask(&state, "overflow.test").await;
    ask(&state, "overflow.test").await;
    let counts = state.business_counts().unwrap();
    assert_eq!(counts.decisions_total, 6);
    assert_eq!(counts.decision_overflow_total, 2);
    assert!(!counts.decision_counts_complete);
    assert_eq!(
        counts.decisions,
        BTreeMap::from([((9, 0, 0), 2), ((9, 1, 1), 2)])
    );
    assert_eq!(counts.decisions.len(), 2);
}

#[tokio::test]
async fn business_counts_count_only_successful_map_publications_even_before_servfail() {
    #[derive(Default)]
    struct PartialSink(AtomicUsize);
    impl DnsMapSink for PartialSink {
        fn upsert(&self, _: Ipv4Addr, _: &DnsIpRecord) -> Result<()> {
            if self.0.fetch_add(1, Ordering::Relaxed) == 1 {
                bail!("second publication failed");
            }
            Ok(())
        }
    }
    let state = DnsState::new(
        snapshot(&["MATCH,proxy"]),
        Arc::new(PartialSink::default()),
        Arc::new(MockTransport::new(
            vec![
                "203.0.113.1".parse().unwrap(),
                "203.0.113.2".parse().unwrap(),
            ],
            120,
        )),
    )
    .unwrap();
    state.set_generation(3);
    let reply = ask(&state, "partial.test").await;
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    let counts = state.business_counts().unwrap();
    assert_eq!(counts.queries_total, 1);
    assert_eq!(counts.decisions_total, 1);
    assert_eq!(counts.decisions, BTreeMap::from([((3, 0, 2), 1)]));
}

#[tokio::test]
async fn business_counters_and_existing_decision_counts_saturate() {
    let mut state = DnsState::new(
        snapshot(&["IP-CIDR,10.0.0.0/8,DIRECT", "MATCH,proxy"]),
        Arc::new(Sink::default()),
        Arc::new(MockTransport::new(
            vec!["10.0.0.1".parse().unwrap(), "203.0.113.1".parse().unwrap()],
            120,
        )),
    )
    .unwrap();
    state.decision_count_limit = 1;
    state.set_generation(1);
    ask(&state, "saturate.test").await;
    state.business_queries.store(u64::MAX, Ordering::Relaxed);
    state.business_cache_hits.store(u64::MAX, Ordering::Relaxed);
    state
        .business_aaaa_suppressed
        .store(u64::MAX, Ordering::Relaxed);
    state.business_decisions.store(u64::MAX, Ordering::Relaxed);
    {
        let mut counts = state.decision_counts.lock().unwrap();
        counts.entries.insert((1, 0, 0), u64::MAX);
        counts.overflow = u64::MAX;
    }
    ask(&state, "saturate.test").await;
    state
        .query(
            &query("v6.test", RecordType::AAAA, 3).to_vec().unwrap(),
            false,
        )
        .await
        .unwrap();
    let counts = state.business_counts().unwrap();
    assert_eq!(
        (
            counts.queries_total,
            counts.cache_hits_total,
            counts.aaaa_suppressed_total,
            counts.decisions_total,
            counts.decision_overflow_total
        ),
        (u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX)
    );
    assert_eq!(counts.decisions[&(1, 0, 0)], u64::MAX);
    assert!(!counts.decision_counts_complete);
}

#[tokio::test]
async fn same_target_overwrite_is_not_a_conflict_and_actual_conflict_retains_previous_metadata() {
    let ip = "203.0.113.9".parse().unwrap();
    let sink = Arc::new(Sink::default());
    let state = DnsState::new(
        snapshot(&["DOMAIN,direct.test,DIRECT", "MATCH,proxy"]),
        sink.clone(),
        Arc::new(MockTransport::new(vec![ip], 60)),
    )
    .unwrap();
    state.set_generation(4);
    ask(&state, "one.test").await;
    ask(&state, "two.test").await;
    assert_eq!(state.conflict_count(), 0);
    assert!(!state.mappings_view(100).unwrap()[0].conflict);
    ask(&state, "direct.test").await;
    let view = state.mappings_view(100).unwrap().pop().unwrap();
    assert!(view.conflict);
    assert_eq!(view.previous.unwrap().domain, "two.test");
    assert_eq!(state.conflict_count(), 1);
    state
        .update_snapshot_at_generation(snapshot(&["MATCH,REJECT"]), 5)
        .unwrap();
    let view = state.mappings_view(100).unwrap().pop().unwrap();
    assert_eq!(view.config_generation, 5);
    assert_eq!(view.target, 1);
    assert!(view.conflict);
    assert_eq!(sink.records.lock().unwrap()[&ip].generation, 5);
}

#[tokio::test]
async fn cache_clear_scope_is_exact_and_revision_exhaustion_is_non_destructive() {
    let state = DnsState::new(
        snapshot(&["MATCH,DIRECT"]),
        Arc::new(Sink::default()),
        Arc::new(MockTransport::new(vec!["203.0.113.1".parse().unwrap()], 60)),
    )
    .unwrap();
    ask(&state, "example.test").await;
    ask(&state, "sub.example.test").await;
    assert!(state.clear_cache(None, None, false).is_err());
    assert_eq!(
        state
            .clear_cache(Some("EXAMPLE.TEST."), Some(RecordType::A), false)
            .unwrap()
            .removed,
        1
    );
    assert_eq!(state.cache_view(100).unwrap()[0].domain, "sub.example.test");
    assert!(domain_suffix_matches("sub.example.test", "example.test"));
    assert!(!domain_suffix_matches("badexample.test", "example.test"));
    state.cache_revision.store(u64::MAX, Ordering::Release);
    assert!(state.clear_cache(None, None, true).is_err());
    assert_eq!(state.cache_view(100).unwrap().len(), 1);
}

#[tokio::test]
async fn upstream_observations_count_network_attempts_separately_from_cached_clients() {
    let state = DnsState::new(
        snapshot(&["MATCH,DIRECT"]),
        Arc::new(Sink::default()),
        Arc::new(MockTransport::new(vec!["203.0.113.1".parse().unwrap()], 60)),
    )
    .unwrap();
    ask(&state, "metrics.test").await;
    ask(&state, "metrics.test").await;
    let upstream = state.upstream_views().unwrap();
    let server = &upstream[0].servers[0];
    assert_eq!(server.queries_total, "1");
    assert_eq!(server.failures_total, "0");
    assert_eq!(server.up, Some(true));
    assert_eq!(state.query_totals().unwrap()[&("default".into(), 0)], 2);
}

/// Exercise the production state and UDP listener against a TCP-only upstream.
/// A successful direct transport call alone would miss downstream/upstream coupling.
#[tokio::test]
async fn udp_client_uses_explicit_tcp_upstream_and_preview_uses_same_protocol() {
    let (upstream, udp_task, tcp_task) = stub_upstream().await;
    udp_task.abort();
    let mut snapshot = snapshot(&["MATCH,DIRECT"]);
    snapshot.config.upstreams[0].servers = vec![format!("tcp://{upstream}")];
    let state = Arc::new(
        DnsState::new(
            snapshot,
            Arc::new(Sink::default()),
            Arc::new(DirectDnsTransport::default()),
        )
        .unwrap(),
    );
    let server = DnsServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let address = server.local_addr().unwrap();
    let (shutdown, receiver) = watch::channel(false);
    let task = tokio::spawn(server.run(state.clone(), receiver));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let request = query("tcp-only.test", RecordType::A, 710).to_vec().unwrap();
    client.send_to(&request, address).await.unwrap();
    let mut packet = [0; 2048];
    let (length, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut packet))
        .await
        .unwrap()
        .unwrap();
    let response = Message::from_vec(&packet[..length]).unwrap();
    assert_eq!(response.metadata.id, 710);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(
        state
            .resolve_preview("preview.test")
            .await
            .unwrap()
            .addresses,
        vec![Ipv4Addr::new(203, 0, 113, 5)]
    );
    assert_eq!(
        state.upstream_views().unwrap()[0].servers[0].queries_total,
        "1"
    );
    shutdown.send(true).unwrap();
    task.await.unwrap().unwrap();
    tcp_task.abort();
}

#[tokio::test]
async fn explicit_udp_truncation_retries_tcp_even_for_tcp_downstream() {
    let mut transport = MockTransport::new(vec![Ipv4Addr::LOCALHOST], 30);
    transport.truncated_udp = true;
    let transport = Arc::new(transport);
    let mut snapshot = snapshot(&["MATCH,DIRECT"]);
    snapshot.config.upstreams[0].servers = vec!["udp://127.0.0.1:5353".into()];
    let state = DnsState::new(snapshot, Arc::new(Sink::default()), transport.clone()).unwrap();
    let request = query("udp-fallback.test", RecordType::A, 711)
        .to_vec()
        .unwrap();
    let response = Message::from_vec(&state.query(&request, true).await.unwrap()).unwrap();
    assert_eq!(response.answers.len(), 1);
    assert_eq!(
        *transport.paths.lock().unwrap(),
        vec![("DIRECT".into(), false), ("DIRECT".into(), true)]
    );
}

#[tokio::test]
async fn bounded_cache_replacement_preserves_reverse_conflicts_and_reload() {
    let ips = vec![Ipv4Addr::new(203, 0, 113, 1), Ipv4Addr::new(203, 0, 113, 2)];
    let sink = Arc::new(Sink::default());
    let transport = Arc::new(MockTransport::new(ips.clone(), 120));
    let mut state = DnsState::new(
        snapshot(&["DOMAIN,first.test,DIRECT", "MATCH,proxy"]),
        sink.clone(),
        transport.clone(),
    )
    .unwrap();
    state.cache_limit = 2;
    ask(&state, "first.test").await;
    ask(&state, "second.test").await;
    ask(&state, "third.test").await;
    assert_eq!(state.cache_count().unwrap(), 2);
    let previous = state.reverse_records().unwrap();
    for record in previous.values() {
        assert_eq!(record.domain, "third.test");
        assert_eq!(record.previous.as_ref().unwrap().domain, "first.test");
    }
    state.update_snapshot(snapshot(&["MATCH,REJECT"])).unwrap();
    for ip in ips {
        let current = state.reverse_records().unwrap()[&ip].clone();
        assert_eq!(current.expires_at, previous[&ip].expires_at);
        assert_eq!(current.previous.as_ref().unwrap().domain, "first.test");
        assert_eq!(sink.records.lock().unwrap()[&ip].target, 1);
    }
    state.clear_cache(Some("second.test"), None, false).unwrap();
    ask(&state, "fourth.test").await;
    assert_eq!(state.cache_count().unwrap(), 2);
    ask(&state, "third.test").await;
    assert_eq!(transport.calls.load(Ordering::Relaxed), 4);
}
