//! Configuration schema, validation and secret-safe serialization.
mod codec;
mod types;
mod validation;

pub use codec::redact_url;
pub use types::{
    ApiConfig, ApiRole, ApiTokenConfig, Config, DhcpConfig, DnsConfig, DnsUpstream, FlowConfig,
    GroupConfig, GroupKind, LanConfig, LbStrategy, NodeConfig, ProviderConfig, ProxyConfig,
    RoutingConfig, StaticLease, StorageConfig, WanConfig,
};
pub use validation::valid_interface;

use anyhow::{Context, Result};
use std::path::Path;

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let mut options = serde_saphyr::Options::default();
        options.strict_booleans = true;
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
