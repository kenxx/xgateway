//! Owned proxy listeners and cancellation-safe task handles.

use super::*;

pub(super) struct Listener {
    pub(super) shutdown: watch::Sender<bool>,
    pub(super) task: JoinHandle<Result<()>>,
}
impl Listener {
    pub(super) async fn stop(mut self) -> Result<()> {
        let _ = self.shutdown.send(true);
        match tokio::time::timeout(Duration::from_secs(5), &mut self.task).await {
            Ok(result) => result.context("proxy listener task panic")?,
            Err(_) => {
                self.task.abort();
                let _ = (&mut self.task).await;
                Ok(())
            }
        }
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub(super) struct AbortTask<T> {
    pub(super) task: JoinHandle<T>,
}
impl<T> Drop for AbortTask<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl<T> AbortTask<T> {
    pub(super) fn new(task: JoinHandle<T>) -> Self {
        Self { task }
    }
}
pub(super) async fn new_listeners(
    next: &Snapshot,
    selector: Arc<Selector>,
) -> Result<Vec<(u16, ProxyServer)>> {
    let mut result = Vec::new();
    for entry in &next.registry.added {
        let address = SocketAddr::new(
            next.config.lan.address.addr().into(),
            next.config.proxy.port_base + entry.id,
        );
        selector.sessions.unblock_target(entry.target);
        result.push((
            entry.target,
            ProxyServer::bind_managed(
                entry.name.clone(),
                entry.target,
                address,
                selector.clone(),
                next.config.flow.udp_idle,
                selector.sessions.clone(),
                selector.flow_control.clone(),
            )
            .await?,
        ));
    }
    Ok(result)
}
pub(super) fn launch(servers: Vec<(u16, ProxyServer)>, listeners: &mut HashMap<u16, Listener>) {
    for (target, server) in servers {
        let (tx, rx) = watch::channel(false);
        listeners.insert(
            target,
            Listener {
                shutdown: tx,
                task: tokio::spawn(server.run(rx)),
            },
        );
    }
}
