use super::*;
use crate::dns::failure::DnsFailure;

struct ResourceFailure {
    calls: AtomicUsize,
    errno: libc::c_int,
    truncate_udp: bool,
}

impl DnsTransport for ResourceFailure {
    fn exchange<'a>(
        &'a self,
        _: SocketAddr,
        _: &'a str,
        bytes: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.truncate_udp && !tcp {
                let request = Message::from_vec(&bytes)?;
                let mut answer = error_response(&request, ResponseCode::NoError);
                answer.metadata.truncation = true;
                return Ok(answer.to_vec()?);
            }
            Err(
                anyhow::Error::from(std::io::Error::from_raw_os_error(self.errno))
                    .context("create upstream socket")
                    .context(DnsFailure::UpstreamIo),
            )
        })
    }
}

#[tokio::test]
async fn fd_exhaustion_does_not_retry_other_upstreams() {
    for errno in [libc::EMFILE, libc::ENFILE] {
        let mut snapshot = snapshot(&["MATCH,DIRECT"]);
        snapshot.config.upstreams[0].servers = (1..=8).map(|n| format!("192.0.2.{n}:53")).collect();
        let transport = Arc::new(ResourceFailure {
            calls: AtomicUsize::new(0),
            errno,
            truncate_udp: false,
        });
        let state = DnsState::new(snapshot, Arc::new(Sink::default()), transport.clone()).unwrap();
        let answer = ask(&state, "fd-limit.example").await;
        assert_eq!(answer.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test]
async fn fd_exhaustion_in_tcp_fallback_stops_upstream_retry() {
    let mut snapshot = snapshot(&["MATCH,DIRECT"]);
    snapshot.config.upstreams[0].servers = (1..=8).map(|n| format!("192.0.2.{n}:53")).collect();
    let transport = Arc::new(ResourceFailure {
        calls: AtomicUsize::new(0),
        errno: libc::EMFILE,
        truncate_udp: true,
    });
    let state = DnsState::new(snapshot, Arc::new(Sink::default()), transport.clone()).unwrap();
    let answer = ask(&state, "fd-fallback.example").await;
    assert_eq!(answer.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
}
