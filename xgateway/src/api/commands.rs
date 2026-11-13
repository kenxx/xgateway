//! Shared command adaptation for HTTP and automatic management clients.
use super::{ApiResult, persistence::ApiError};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandRoute {
    ValidateConfig,
    ReloadConfig,
    UpdateProviders(Option<String>),
    ReconcileHost,
    ClearDns,
    TerminateFlows(Option<String>),
    SelectGroup(String),
    CheckGroup(String),
    CheckNode(String),
    RevokeLease(String),
}
impl CommandRoute {
    pub fn parse(method: &str, path: &str) -> Option<Self> {
        if path.ends_with('/') || path.contains("//") {
            return None;
        }
        let parts = path.strip_prefix('/')?.split('/').collect::<Vec<_>>();
        match (method, parts.as_slice()) {
            ("POST", ["config", "validate"]) => Some(Self::ValidateConfig),
            ("POST", ["config", "reload"]) => Some(Self::ReloadConfig),
            ("POST", ["rule-providers", "update"]) => Some(Self::UpdateProviders(None)),
            ("POST", ["rule-providers", name, "update"]) => {
                Some(Self::UpdateProviders(Some((*name).into())))
            }
            ("POST", ["system", "host", "reconcile"]) => Some(Self::ReconcileHost),
            ("DELETE", ["dns", "cache"]) => Some(Self::ClearDns),
            ("POST", ["flows", "terminate"]) => Some(Self::TerminateFlows(None)),
            ("DELETE", ["flows", id]) => Some(Self::TerminateFlows(Some((*id).into()))),
            ("PUT" | "DELETE", ["groups", name, "selection"]) => {
                Some(Self::SelectGroup((*name).into()))
            }
            ("POST", ["groups", name, "healthcheck"]) => Some(Self::CheckGroup((*name).into())),
            ("POST", ["nodes", name, "healthcheck"]) => Some(Self::CheckNode((*name).into())),
            ("DELETE", ["dhcp", "leases", mac]) => Some(Self::RevokeLease((*mac).into())),
            _ => None,
        }
    }
    pub fn operation_type(&self) -> &'static str {
        match self {
            Self::ValidateConfig => "config.validate",
            Self::ReloadConfig => "config.reload",
            Self::UpdateProviders(_) => "rule_provider.update",
            Self::ReconcileHost => "host.reconcile",
            Self::ClearDns => "dns.cache_clear",
            Self::TerminateFlows(_) => "flow.terminate",
            Self::SelectGroup(_) => "selection.changed",
            Self::CheckGroup(_) => "group.healthcheck",
            Self::CheckNode(_) => "node.healthcheck",
            Self::RevokeLease(_) => "dhcp.revoke",
        }
    }
}

/// Configuration commands cross the core boundary with typed arguments. Other
/// mutations retain validated payloads while their route is resolved only once.
#[derive(Clone, Debug)]
pub enum ControlCommand {
    ValidateConfig,
    ReloadConfig {
        candidate_id: String,
        expected_generation: u32,
    },
    UpdateProviders {
        names: Option<BTreeSet<String>>,
        expected_generation: u32,
    },
    Mutation(CommandRoute),
}
impl ControlCommand {
    pub fn parse(
        method: &str,
        path: &str,
        query: &BTreeMap<String, String>,
        body: &Value,
    ) -> ApiResult<Self> {
        let route = CommandRoute::parse(method, path)
            .ok_or_else(|| ApiError::new("not_found", "resource not found", 404))?;
        let method = method
            .parse()
            .map_err(|_| ApiError::new("invalid_argument", "invalid method", 400))?;
        super::server::write_validation::validate_write(&method, path, query, body)?;
        Ok(match route {
            CommandRoute::ValidateConfig => Self::ValidateConfig,
            CommandRoute::ReloadConfig => Self::ReloadConfig {
                candidate_id: body["candidate_id"]
                    .as_str()
                    .expect("validated candidate")
                    .into(),
                expected_generation: body["expected_generation"]
                    .as_u64()
                    .expect("validated generation") as u32,
            },
            CommandRoute::UpdateProviders(name) => Self::UpdateProviders {
                names: name.map(|name| BTreeSet::from([name])),
                expected_generation: body["expected_generation"]
                    .as_u64()
                    .expect("validated generation") as u32,
            },
            other => Self::Mutation(other),
        })
    }
    pub fn operation_type(&self) -> &'static str {
        match self {
            Self::ValidateConfig => "config.validate",
            Self::ReloadConfig { .. } => "config.reload",
            Self::UpdateProviders { .. } => "rule_provider.update",
            Self::Mutation(route) => route.operation_type(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn http_and_automatic_provider_commands_share_validation_and_operation_name() {
        for path in ["/rule-providers/update", "/rule-providers/remote/update"] {
            let command = ControlCommand::parse(
                "POST",
                path,
                &BTreeMap::new(),
                &json!({"expected_generation":7}),
            )
            .unwrap();
            assert_eq!(command.operation_type(), "rule_provider.update");
            match command {
                ControlCommand::UpdateProviders {
                    names,
                    expected_generation: 7,
                } => assert_eq!(
                    names,
                    (path == "/rule-providers/remote/update")
                        .then(|| BTreeSet::from(["remote".into()])),
                ),
                _ => panic!("expected a provider update command"),
            }
            assert_eq!(
                ControlCommand::parse(
                    "POST",
                    path,
                    &BTreeMap::new(),
                    &json!({"expected_generation":"7"})
                )
                .unwrap_err()
                .http_status,
                400
            );
        }
    }
    #[test]
    fn configuration_commands_require_typed_preconditions_before_acceptance() {
        let command = ControlCommand::parse(
            "POST",
            "/config/reload",
            &BTreeMap::new(),
            &json!({"candidate_id":"candidate", "expected_generation":3}),
        )
        .unwrap();
        assert!(
            matches!(command, ControlCommand::ReloadConfig { candidate_id, expected_generation:3 } if candidate_id == "candidate")
        );
        assert!(
            ControlCommand::parse(
                "POST",
                "/config/reload",
                &BTreeMap::new(),
                &json!({"candidate_id":"candidate", "expected_generation":4294967296u64})
            )
            .is_err()
        );
        assert!(
            ControlCommand::parse("DELETE", "/config/reload", &BTreeMap::new(), &json!({}))
                .is_err()
        );
    }
}
