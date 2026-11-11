//! Immutable SS configuration shared by connections of one node definition.
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use shadowsocks::config::{ServerAddr, ServerConfig};

use super::NodeConfig;

// Do not derive Debug: this identity contains credentials. NodeConfig's custom
// Debug and serde deliberately exclude the entire preparation cache.
pub(crate) struct PreparedServer {
    address: String,
    method: String,
    password: String,
    server: Arc<ServerConfig>,
}
impl PreparedServer {
    fn matches(&self, node: &NodeConfig) -> bool {
        self.address == node.address && self.method == node.method && self.password == node.password
    }
}

impl Clone for NodeConfig {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            node_type: self.node_type.clone(),
            address: self.address.clone(),
            method: self.method.clone(),
            password: self.password.clone(),
            prepared: arc_swap::ArcSwapOption::new(self.prepared.load_full()),
        }
    }
}

impl NodeConfig {
    pub(crate) fn prepared_server(&self) -> Result<Arc<ServerConfig>> {
        if self.node_type != "ss2022" {
            bail!("unsupported node protocol")
        }
        if let Some(prepared) = self.prepared.load().as_ref()
            && prepared.matches(self)
        {
            return Ok(prepared.server.clone());
        }
        let method: shadowsocks::crypto::CipherKind = self
            .method
            .parse()
            .map_err(|error| anyhow::anyhow!("Shadowsocks method: {error}"))?;
        if !method.is_aead_2022() {
            bail!("node requires a Shadowsocks 2022 cipher")
        }
        let address = self
            .address
            .parse::<ServerAddr>()
            .map_err(|error| anyhow::anyhow!("Shadowsocks node address: {error}"))?;
        let server = Arc::new(
            ServerConfig::new(address, self.password.clone(), method)
                .context("Shadowsocks node key")?,
        );
        let prepared = Arc::new(PreparedServer {
            address: self.address.clone(),
            method: self.method.clone(),
            password: self.password.clone(),
            server: server.clone(),
        });
        // Only immutable configuration is shared. Each connection/association
        // still creates its own cipher salt, nonce, session and replay state.
        // A cloned, subsequently edited node gets a separate cache slot, so
        // it cannot change the definition retained by existing connections.
        self.prepared.store(Some(prepared));
        Ok(server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, prelude::BASE64_STANDARD};

    fn node() -> NodeConfig {
        NodeConfig {
            name: "prepared".into(),
            node_type: "ss2022".into(),
            address: "127.0.0.1:8388".into(),
            method: "2022-blake3-chacha20-poly1305".into(),
            password: BASE64_STANDARD.encode([7; 32]),
            prepared: Default::default(),
        }
    }

    #[test]
    fn node_preparation_reuses_definition_and_keeps_edits_separate() {
        let original = node();
        let first = original.prepared_server().unwrap();
        assert!(Arc::ptr_eq(&first, &original.prepared_server().unwrap()));
        let mut next = original.clone();
        next.password = BASE64_STANDARD.encode([8; 32]);
        next.address = "127.0.0.1:8389".into();
        let changed = next.prepared_server().unwrap();
        assert_eq!(first.key(), &[7; 32]);
        assert_eq!(changed.key(), &[8; 32]);
        assert!(Arc::ptr_eq(&changed, &next.prepared_server().unwrap()));
        assert_eq!(first.addr().to_string(), "127.0.0.1:8388");
        assert_eq!(changed.addr().to_string(), "127.0.0.1:8389");
        next.method = "2022-blake3-aes-128-gcm".into();
        assert!(next.prepared_server().is_err()); // wrong length, no stale fallback
        next.node_type = "unsupported".into();
        assert!(next.prepared_server().is_err());
        assert!(Arc::ptr_eq(&first, &original.prepared_server().unwrap()));
        let json = serde_json::to_string(&original).unwrap();
        assert!(!json.contains("prepared_server") && !json.contains(&original.password));
        assert!(!format!("{original:?}").contains(&original.password));
    }
    #[test]
    #[ignore = "CPU microbenchmark; run alone with --nocapture"]
    fn benchmark_node_preparation() {
        use std::{hint::black_box, time::Instant};
        for method in [
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
        ] {
            let mut node = node();
            node.method = method.into();
            node.password =
                BASE64_STANDARD.encode(vec![7; if method.contains("128") { 16 } else { 32 }]);
            let first = node.prepared_server().unwrap();
            for round in 0..3 {
                for prepared in if round % 2 == 0 {
                    [false, true]
                } else {
                    [true, false]
                } {
                    let started = Instant::now();
                    for _ in 0..100_000 {
                        if prepared {
                            let config = black_box(&node).prepared_server().unwrap();
                            assert_eq!(black_box(config.key()), first.key());
                        } else {
                            // Original per-connection work at e77d941.
                            let node = black_box(&node);
                            assert_eq!(node.node_type, "ss2022");
                            let method: shadowsocks::crypto::CipherKind =
                                node.method.parse().unwrap();
                            assert!(method.is_aead_2022());
                            let address: ServerAddr = node.address.parse().unwrap();
                            let config =
                                ServerConfig::new(address, node.password.clone(), method).unwrap();
                            assert_eq!(black_box(config.key()), first.key());
                        }
                    }
                    println!(
                        "{{\"method\":\"{method}\",\"prepared\":{prepared},\"round\":{round},\"calls\":100000,\"wall_ns\":{}}}",
                        started.elapsed().as_nanos()
                    );
                }
            }
        }
    }
}
