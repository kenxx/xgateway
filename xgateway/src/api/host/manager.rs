//! Host-management context and executor injection boundary.
use super::{HostExecutor, HostOwnership, SystemExecutor};
use crate::{config::Config, network::management_input_rules};
use anyhow::Result;
use std::{net::SocketAddrV4, sync::Arc};
#[derive(Clone)]
pub struct HostManager {
    pub(super) config: Config,
    pub(super) metrics: Option<SocketAddrV4>,
    pub(super) ownership: HostOwnership,
    pub(super) executor: Arc<dyn HostExecutor>,
}
impl HostManager {
    pub async fn open(config: &Config, metrics: Option<SocketAddrV4>) -> Result<Self> {
        Self::with_executor(config, metrics, Arc::new(SystemExecutor)).await
    }
    pub async fn with_executor(
        config: &Config,
        metrics: Option<SocketAddrV4>,
        executor: Arc<dyn HostExecutor>,
    ) -> Result<Self> {
        management_input_rules(config, metrics)?;
        Ok(Self {
            config: config.clone(),
            metrics,
            ownership: HostOwnership::open(&config.storage.path).await?,
            executor,
        })
    }
    pub fn ownership(&self) -> &HostOwnership {
        &self.ownership
    }
}
