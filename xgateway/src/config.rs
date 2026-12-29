//! Configuration schema, validation and secret-safe serialization.
mod codec;
mod node;
mod types;
mod validation;

pub use codec::redact_url;
pub(crate) use types::DHCP_EGRESS_LISTENER;
pub use types::{
    ApiConfig, ApiRole, ApiTokenConfig, Config, DEFAULT_LAN_NAME, DhcpConfig, DhcpEgress,
    DnsConfig, DnsUpstream, FlowConfig, GroupConfig, GroupKind, INTERNAL_ROUTE_RULE_PRIORITY,
    INTERNAL_ROUTE_TABLE_BASE, InternalRoute, LanConfig, LanNetwork, LbStrategy, NodeConfig,
    ProviderConfig, ProxyConfig, RETURN_MAIN_PRIORITY, RETURN_ROUTE_PRIORITY,
    RETURN_ROUTE_TABLE_BASE, RETURN_UNREACHABLE_PRIORITY, RoutingConfig, RuntimeConfig,
    StaticLease, StorageConfig, WanConfig,
};
pub use validation::valid_interface;
pub(crate) use validation::valid_proxy_name;

use anyhow::{Context, Result};
use std::path::Path;

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let options = serde_saphyr::options! {
            strict_booleans: true,
            duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
        };
        let config: Self = serde_saphyr::from_str_with_options(text, options)
            .context("invalid YAML configuration")?;
        config.validate()?;
        Ok(config)
    }
    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(&std::fs::read_to_string(path).context("read config")?)
    }
}

#[cfg(test)]
mod tests;
