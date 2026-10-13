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
                answer.set_id(request.id().wrapping_add(1));
            }
            if self.truncated_udp && !tcp {
                answer.set_truncated(true);
                answer.answers_mut().clear();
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
    let mut message = Message::new();
    message
        .set_id(id)
        .set_recursion_desired(true)
        .add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    message
}
fn answer(request: &Message, ips: &[Ipv4Addr], ttl: u32) -> Message {
    let mut answer = error_response(request, ResponseCode::NoError);
    for ip in ips {
        answer.add_answer(Record::from_rdata(
            request.query().unwrap().name().clone(),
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
    assert_eq!(response.id(), 321);
    assert_eq!(response.answers().len(), 2);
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
    for cached in state.cache.lock().unwrap().values_mut() {
        cached.inserted -= Duration::from_secs(10);
    }
    state.update_snapshot(snapshot(&["MATCH,proxy"])).unwrap();
    assert_eq!(state.reverse_records().unwrap()[&ip].expires_at, original);
    assert_eq!(sink.records.lock().unwrap()[&ip].target, 2);
    let response = ask(&state, "example.com").await;
    assert_eq!(response.answers()[0].ttl(), 110);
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
    state
        .reverse
        .lock()
        .unwrap()
        .get_mut(&ip)
        .unwrap()
        .expires_at = Instant::now();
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
    assert_eq!(answer.response_code(), ResponseCode::ServFail);
    assert!(answer.answers().is_empty());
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
    assert_eq!(answer.response_code(), ResponseCode::NoError);
    assert_eq!(answer.id(), 43);
    assert!(answer.answers().is_empty());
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
    assert_eq!(response.response_code(), ResponseCode::FormErr);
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
    assert_eq!(ask(&state, "example.com").await.answers().len(), 1);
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
        ask(&state, "example.com").await.response_code(),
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
    for cached in state.cache.lock().unwrap().values_mut() {
        cached.inserted -= Duration::from_secs(2);
    }
    ask(&state, "test").await;
    assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
}

#[test]
fn negative_cache_uses_soa_minimum_and_direct_server_parsing() {
    let request = query("missing.test", RecordType::A, 1);
    let mut response = error_response(&request, ResponseCode::NXDomain);
    response.add_name_server(Record::from_rdata(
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
    assert_eq!(Message::from_vec(&buffer[..length]).unwrap().id(), 44);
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
        assert_eq!(answer.id(), id);
        assert_eq!(answer.answers().len(), 1);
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
        response.set_id(request.id().wrapping_add(1));
        upstream
            .send_to(&response.to_vec().unwrap(), peer)
            .await
            .unwrap();
        response.set_id(request.id());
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
    assert_eq!(Message::from_vec(&result).unwrap().id(), 123);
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
        Arc::new(DirectDnsTransport {
            timeout: Duration::from_millis(100),
        }),
    )
    .unwrap();
    assert_eq!(ask(&state, "test").await.answers().len(), 1);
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
    assert_eq!(pending.await.unwrap().answers().len(), 1);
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
