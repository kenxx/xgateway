//! Session ownership, retained history, and termination invariants.
use super::*;
use crate::config::NodeConfig;
use anyhow::{Result, bail};
use std::sync::atomic::AtomicUsize;
use tokio::time::timeout;

#[derive(Default)]
struct TestFlows {
    cookie: AtomicU64,
    capacity: AtomicUsize,
    finish_failures: AtomicUsize,
    cancel_failures: AtomicUsize,
    events: Arc<Mutex<Vec<&'static str>>>,
    deleted: AtomicU64,
    reserved: Mutex<BTreeSet<u64>>,
    guard_closed: Mutex<BTreeSet<u64>>,
}
impl TestFlows {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cookie: AtomicU64::new(11),
            capacity: AtomicUsize::new(4),
            ..Default::default()
        })
    }
}
impl FlowControl for TestFlows {
    fn flow_cookie(
        &self,
        _: SessionProtocol,
        _: SocketAddr,
        _: SocketAddr,
        _: u16,
    ) -> Result<Option<u64>> {
        Ok(Some(self.cookie.load(Ordering::Acquire)))
    }
    fn tcp_termination_supported(&self) -> bool {
        true
    }
    fn udp_termination_supported(&self) -> bool {
        true
    }
    fn prepare_tcp_termination(&self, identity: &FlowIdentity) -> Result<()> {
        if self.capacity.load(Ordering::Acquire) == 0 {
            bail!("guard_capacity_exhausted")
        }
        if identity.cookie != self.cookie.load(Ordering::Acquire) {
            bail!("stale_flow_cookie")
        }
        self.events.lock().unwrap().push("guard");
        self.reserved.lock().unwrap().insert(identity.cookie);
        Ok(())
    }
    fn prepare_tcp_termination_owned(&self, identity: &FlowIdentity) -> Result<bool> {
        if self.reserved.lock().unwrap().contains(&identity.cookie) {
            return Ok(false);
        }
        self.prepare_tcp_termination(identity)?;
        Ok(true)
    }
    fn cancel_tcp_reservation(&self, identity: &FlowIdentity) -> Result<bool> {
        if self
            .cancel_failures
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
        {
            bail!("temporary rollback failure")
        }
        if self.guard_closed.lock().unwrap().contains(&identity.cookie) {
            return Ok(false);
        }
        self.events.lock().unwrap().push("rollback");
        Ok(self.reserved.lock().unwrap().remove(&identity.cookie))
    }
    fn invalidate_flow(&self, identity: &FlowIdentity) -> Result<bool> {
        self.events.lock().unwrap().push("invalidate");
        let matched = identity.cookie == self.cookie.load(Ordering::Acquire);
        if matched {
            self.deleted.store(identity.cookie, Ordering::Release);
        }
        Ok(matched)
    }
    fn finish_tcp_termination(&self, identity: &FlowIdentity) -> Result<()> {
        if self
            .finish_failures
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
        {
            bail!("temporary_finish_failure")
        }
        self.events.lock().unwrap().push("guard_closed");
        self.guard_closed.lock().unwrap().insert(identity.cookie);
        Ok(())
    }
}
fn node() -> NodeConfig {
    NodeConfig {
        prepared: Default::default(),
        name: "node".into(),
        node_type: "ss2022".into(),
        address: "127.0.0.1:8388".into(),
        method: "2022-blake3-aes-128-gcm".into(),
        password: "secret".into(),
    }
}
fn register(
    registry: &Arc<SessionRegistry>,
    protocol: SessionProtocol,
    control: Arc<dyn FlowControl>,
    port: u16,
) -> SessionOwner {
    registry
        .register(
            protocol,
            SocketAddr::from(([10, 0, 0, 2], port)),
            "203.0.113.2:443".parse().unwrap(),
            3,
            "proxy",
            &node(),
            SessionAttribution {
                config_generation: Some(7),
                rule_index: Some(3),
                rule_text: Some("MATCH,proxy".into()),
                domain: Some("example.org".into()),
                ..Default::default()
            },
            control,
        )
        .unwrap()
}
struct SocketDrop(Arc<Mutex<Vec<&'static str>>>);
impl Drop for SocketDrop {
    fn drop(&mut self) {
        self.0.lock().unwrap().push("socket_drop");
    }
}
async fn actor(
    owner: SessionOwner,
    events: Arc<Mutex<Vec<&'static str>>>,
) -> tokio::task::JoinHandle<Result<()>> {
    let (started, ready) = tokio::sync::oneshot::channel();
    let handle = owner.handle();
    let task = tokio::spawn(
        SessionTask::new(owner, async move {
            let _socket = SocketDrop(events);
            handle.active();
            started.send(()).unwrap();
            std::future::pending::<Result<()>>().await
        })
        .run(),
    );
    ready.await.unwrap();
    task
}

mod registry;
mod termination;
