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
        selector.sessions.unblock_target(entry.target);
        for lan in &next.config.lans {
            let address = SocketAddr::new(
                lan.address.addr().into(),
                next.config.proxy.port_base + entry.id,
            );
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
                .await
                .with_context(|| format!("bind proxy group {} on LAN {}", entry.name, lan.name))?,
            ));
        }
    }
    Ok(result)
}
pub(super) fn launch(servers: Vec<(u16, ProxyServer)>, listeners: &mut HashMap<u16, Listener>) {
    let mut grouped = BTreeMap::<u16, Vec<ProxyServer>>::new();
    for (target, server) in servers {
        grouped.entry(target).or_default().push(server);
    }
    for (target, servers) in grouped {
        let (tx, rx) = watch::channel(false);
        listeners.insert(
            target,
            Listener {
                shutdown: tx,
                task: tokio::spawn(run_group_listeners(servers, rx)),
            },
        );
    }
}

/// A target owns one listener on every LAN. Its handle stops all of them before
/// maintenance can release the shared group ID or remove its flow protection.
async fn run_group_listeners(
    servers: Vec<ProxyServer>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    // Poll the LAN servers in this task, so cancellation drops every listening
    // socket before the target handle reports completion.
    let runs = servers.into_iter().map(|server| {
        let shutdown = shutdown.clone();
        async move {
            server.run(shutdown.clone()).await?;
            if !*shutdown.borrow() {
                bail!("proxy LAN listener stopped unexpectedly");
            }
            Ok::<(), anyhow::Error>(())
        }
    });
    futures::future::try_join_all(runs).await?;
    Ok(())
}
