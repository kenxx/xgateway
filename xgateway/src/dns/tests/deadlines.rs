use super::*;
use crate::dns::failure::{DnsFailure, category};
use tokio::sync::{Semaphore, mpsc};

struct SlowTransport {
    calls: AtomicUsize,
    fallback: bool,
}
impl DnsTransport for SlowTransport {
    fn exchange<'a>(
        &'a self,
        _: SocketAddr,
        _: &'a str,
        bytes: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(if self.fallback { 6 } else { 3 })).await;
            if self.fallback {
                let request = Message::from_vec(&bytes)?;
                let mut answer = error_response(&request, ResponseCode::NoError);
                answer.metadata.truncation = !tcp;
                return Ok(answer.to_vec()?);
            }
            bail!("simulated server failure")
        })
    }
}

#[tokio::test(start_paused = true)]
async fn all_servers_share_ten_second_query_budget() {
    let mut snapshot = snapshot(&["MATCH,DIRECT"]);
    snapshot.config.upstreams[0].servers = (1..=20).map(|n| format!("192.0.2.{n}:53")).collect();
    let transport = Arc::new(SlowTransport {
        calls: AtomicUsize::new(0),
        fallback: false,
    });
    let state = DnsState::new(snapshot, Arc::new(Sink::default()), transport.clone()).unwrap();
    let started = tokio::time::Instant::now();
    let answer = ask(&state, "budget.example").await;
    assert_eq!(answer.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(started.elapsed(), QUERY_BUDGET);
    assert_eq!(transport.calls.load(Ordering::Relaxed), 4);
    let observations = state.upstream_observations.lock().unwrap();
    assert_eq!(observations.values().map(|v| v.timeouts).sum::<u64>(), 1);
}

#[tokio::test(start_paused = true)]
async fn tcp_fallback_inherits_remaining_budget_and_stops_before_next_server() {
    let mut snapshot = snapshot(&["MATCH,DIRECT"]);
    snapshot.config.upstreams[0]
        .servers
        .push("192.0.2.2:53".into());
    let transport = Arc::new(SlowTransport {
        calls: AtomicUsize::new(0),
        fallback: true,
    });
    let state = DnsState::new(snapshot, Arc::new(Sink::default()), transport.clone()).unwrap();
    let started = tokio::time::Instant::now();
    let answer = ask(&state, "fallback-budget.example").await;
    assert_eq!(answer.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(started.elapsed(), QUERY_BUDGET);
    assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn real_bootstrap_sockets_cannot_multiply_endpoint_deadline() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = first.local_addr().unwrap().port();
    let mut sockets = vec![first];
    for number in 2..=8 {
        sockets.push(
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, number), port))
                .await
                .unwrap(),
        );
    }
    let endpoint = DnsEndpoint::parse(&format!("udp://budget.test:{port}")).unwrap();
    let upstream = DnsUpstream {
        name: "budget".into(),
        servers: vec![],
        via: "DIRECT".into(),
        bootstrap: BTreeMap::from([(
            "budget.test".into(),
            (1..=8)
                .map(|number| Ipv4Addr::new(127, 0, 0, number).into())
                .collect(),
        )]),
    };
    let transport = DirectDnsTransport::with_timeout(Duration::from_millis(60));
    let started = tokio::time::Instant::now();
    let deadline = started + Duration::from_millis(90);
    let error = transport
        .exchange_server_until(
            &endpoint,
            &upstream,
            query("budget.example", RecordType::A, 1).to_vec().unwrap(),
            false,
            deadline,
        )
        .await
        .unwrap_err();
    assert_eq!(category(&error), Some(DnsFailure::Timeout));
    assert!(started.elapsed() < Duration::from_millis(220));
    // Both addresses received real datagrams; neither returned a response.
    let mut bytes = [0; 512];
    assert!(sockets[0].try_recv(&mut bytes).unwrap() >= 12);
    assert!(sockets[1].try_recv(&mut bytes).unwrap() >= 12);
}

struct PendingTransport(mpsc::UnboundedSender<()>);
impl DnsTransport for PendingTransport {
    fn exchange<'a>(
        &'a self,
        _: SocketAddr,
        _: &'a str,
        _: Vec<u8>,
        _: bool,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            self.0.send(()).unwrap();
            std::future::pending().await
        })
    }
}

#[tokio::test]
async fn timed_out_udp_and_tcp_queries_release_same_capacity_while_tcp_stays_open() {
    let (started, mut observed) = mpsc::unbounded_channel();
    let state = Arc::new(
        DnsState::new(
            snapshot(&["MATCH,DIRECT"]),
            Arc::new(Sink::default()),
            Arc::new(PendingTransport(started)),
        )
        .unwrap(),
    );
    let server = DnsServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let address = server.local_addr().unwrap();
    let permits = Arc::new(Semaphore::new(1));
    let (shutdown, receiver) = watch::channel(false);
    let running = tokio::spawn(server.run_with_permits(state, receiver, permits.clone()));
    let mut tcp = TcpStream::connect(address).await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for use_tcp in [false, true, false] {
        let request = query("capacity.example", RecordType::A, 7)
            .to_vec()
            .unwrap();
        if use_tcp {
            tcp.write_all(&(request.len() as u16).to_be_bytes())
                .await
                .unwrap();
            tcp.write_all(&request).await.unwrap();
        } else {
            udp.send_to(&request, address).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), observed.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(permits.available_permits(), 0);
        tokio::time::pause();
        tokio::time::advance(QUERY_BUDGET + Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
        let bytes = tokio::time::timeout(Duration::from_secs(2), async {
            if use_tcp {
                let length = tcp.read_u16().await.unwrap();
                let mut bytes = vec![0; usize::from(length)];
                tcp.read_exact(&mut bytes).await.unwrap();
                bytes
            } else {
                let mut bytes = vec![0; 512];
                let (length, _) = udp.recv_from(&mut bytes).await.unwrap();
                bytes.truncate(length);
                bytes
            }
        })
        .await
        .unwrap();
        assert_eq!(
            Message::from_vec(&bytes).unwrap().metadata.response_code,
            ResponseCode::ServFail
        );
        assert_eq!(permits.available_permits(), 1);
    }
    shutdown.send(true).unwrap();
    running.await.unwrap().unwrap();
}

#[tokio::test]
async fn timeout_word_in_upstream_error_does_not_count_as_timeout() {
    struct TextError;
    impl DnsTransport for TextError {
        fn exchange<'a>(
            &'a self,
            _: SocketAddr,
            _: &'a str,
            _: Vec<u8>,
            _: bool,
        ) -> ExchangeFuture<'a> {
            Box::pin(async { bail!("HTTP body contains the words timed out") })
        }
    }
    let state = DnsState::new(
        snapshot(&["MATCH,DIRECT"]),
        Arc::new(Sink::default()),
        Arc::new(TextError),
    )
    .unwrap();
    assert_eq!(
        ask(&state, "text.example").await.metadata.response_code,
        ResponseCode::ServFail
    );
    let observations = state.upstream_observations.lock().unwrap();
    let entry = observations.values().next().unwrap();
    assert_eq!(entry.failures, 1);
    assert_eq!(entry.timeouts, 0);
}
