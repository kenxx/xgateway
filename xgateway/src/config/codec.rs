//! Duration encoding and secret-safe management serialization.
use serde::{Deserialize, Deserializer, Serializer};
use std::time::Duration;

pub(super) fn serialize_duration<S: Serializer>(
    value: &Duration,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&humantime::format_duration(*value).to_string())
}
/// Drop all userinfo, query and fragments: a provider query can carry credentials.
pub fn redact_url(value: &str) -> String {
    match reqwest::Url::parse(value) {
        Ok(mut url) => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        Err(_) => "<invalid-url>".to_owned(),
    }
}
pub(super) fn serialize_redacted_url<S: Serializer>(
    value: &str,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&redact_url(value))
}
pub(super) fn serialize_redacted_optional_url<S: Serializer>(
    value: &Option<String>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match value {
        Some(value) => serializer.serialize_some(&redact_url(value)),
        None => serializer.serialize_none(),
    }
}

pub(super) fn direct() -> String {
    "DIRECT".into()
}
pub(super) fn health_url() -> String {
    "http://www.gstatic.com/generate_204".into()
}
pub(super) fn health_interval() -> Duration {
    Duration::from_secs(300)
}
pub(super) fn tolerance() -> Duration {
    Duration::from_millis(50)
}
pub(super) fn provider_interval() -> Duration {
    Duration::from_secs(86400)
}
pub(super) fn duration<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Duration, D::Error> {
    let value = String::deserialize(d)?;
    humantime::parse_duration(&value).map_err(serde::de::Error::custom)
}

impl super::Config {
    /// Schema based management view. Never serialize or return the source YAML.
    pub fn redacted_json(&self) -> serde_json::Value {
        let mut value = serde_json::to_value(self).expect("configuration serializer is infallible");
        // Existing management clients can keep reading the original shape for
        // one LAN; multi-LAN clients must use the explicit scoped list.
        if let [lan] = self.lans.as_slice() {
            value["lan"] = serde_json::json!({
                "interface": lan.interface,
                "address": lan.address.to_string(),
            });
            if !lan.internal_routes.is_empty() {
                value["lan"]["internal-routes"] = value["lans"][0]["internal-routes"].clone();
            }
            for field in ["return-gateway", "return-networks"] {
                if let Some(defined) = value["lans"][0].get(field).cloned() {
                    value["lan"][field] = defined;
                }
            }
            value["dhcp"] = value["lans"][0]["dhcp"].clone();
        } else {
            value["lan"] = serde_json::Value::Null;
            value["dhcp"] = serde_json::Value::Null;
        }
        if let Some(nodes) = value
            .get_mut("nodes")
            .and_then(serde_json::Value::as_array_mut)
        {
            for (node, config) in nodes.iter_mut().zip(&self.nodes) {
                node["has_secret"] = serde_json::Value::Bool(!config.password.is_empty());
            }
        }
        if let Some(tokens) = value
            .get_mut("api")
            .and_then(|api| api.get_mut("tokens"))
            .and_then(serde_json::Value::as_array_mut)
        {
            for token in tokens {
                token["has_secret"] = serde_json::Value::Bool(true);
            }
        }
        value
    }
}
