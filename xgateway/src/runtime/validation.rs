//! Local YAML configuration validation without loading external dependencies.

use crate::config::Config;
use anyhow::Result;
use std::path::Path;

pub async fn check(path: &Path) -> Result<()> {
    // Config::load checks YAML syntax, schema and static configuration constraints.
    // Provider contents and token files belong to startup/reload validation.
    Config::load(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::ErrorKind, net::TcpListener, time::Duration};

    fn yaml() -> &'static str {
        "lan: {interface: lan0, address: 10.88.0.1/24}
wan: {interface: wan0}
dhcp: {range: [10.88.0.100, 10.88.0.200], lease: 12h}
storage: {path: state/gateway.db}
dns:
  listen-port: 53
  grace: 1m
  upstreams: [{name: public, servers: [1.1.1.1], via: DIRECT}]
  default-upstream: public
rules: ['MATCH,DIRECT']
"
    }

    #[tokio::test]
    async fn check_does_not_connect_or_read_dependencies_or_create_state() {
        let directory = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let missing_token = directory.path().join("missing-token");
        let source = format!(
            "{}\nrule-providers:
  remote:
    type: clash
    behavior: domain
    url: http://{}/rules.yaml
  local:
    type: clash
    behavior: domain
    path: missing-provider.yaml
api:
  tokens:
    - name: admin
      role: admin
      token-file: {}
",
            yaml(),
            listener.local_addr().unwrap(),
            missing_token.display(),
        );
        let path = directory.path().join("config.yaml");
        std::fs::write(&path, source).unwrap();
        tokio::time::timeout(Duration::from_secs(1), check(&path))
            .await
            .expect("local YAML validation must not wait for a provider")
            .unwrap();
        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn check_rejects_invalid_yaml_schema_and_static_constraints() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.yaml");
        std::fs::write(&path, yaml()).unwrap();
        check(&path).await.unwrap();
        for source in [
            "lan: [".to_owned(),
            format!("{}\nunknown-field: true\n", yaml()),
            yaml().replace("lease: 12h", "lease: true"),
            yaml().replace("interface: wan0", "interface: lan0"),
            format!(
                "{}\nrule-providers:\n  invalid:\n    type: clash\n    behavior: domain\n    url: ftp://example.invalid/rules.yaml\n",
                yaml()
            ),
        ] {
            std::fs::write(&path, source).unwrap();
            assert!(check(&path).await.is_err());
        }
    }

    #[tokio::test]
    async fn check_rejects_missing_config() {
        let directory = tempfile::tempdir().unwrap();
        assert!(check(&directory.path().join("missing.yaml")).await.is_err());
    }
}
