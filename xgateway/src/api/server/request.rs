//! Strict URI and JSON decoding at the HTTP boundary.
use super::{super::persistence::ApiError, response::invalid};
use serde_json::{Value, json};
use std::collections::BTreeMap;
pub(super) fn visible(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}
fn query_component(value: &str) -> Result<String, ApiError> {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(invalid("invalid query escape"));
                }
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                    .map_err(|_| invalid("invalid query escape"))?;
                out.push(u8::from_str_radix(hex, 16).map_err(|_| invalid("invalid query escape"))?);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    let out = String::from_utf8(out).map_err(|_| invalid("invalid query UTF8"))?;
    if out.contains('\0') {
        return Err(invalid("invalid query value"));
    }
    Ok(out)
}
pub(super) fn query(uri: &axum::http::Uri) -> Result<BTreeMap<String, String>, ApiError> {
    let mut query = BTreeMap::new();
    if let Some(raw) = uri.query().filter(|q| !q.is_empty()) {
        for part in raw.split('&') {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            let name = query_component(name)?;
            let value = query_component(value)?;
            if name.is_empty() || query.insert(name, value).is_some() {
                return Err(invalid("empty or duplicate query parameter"));
            }
        }
    }
    Ok(query)
}
pub(super) fn decode_path(path: &str) -> Result<String, ApiError> {
    let mut output = Vec::new();
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ApiError::new(
                    "invalid_argument",
                    "invalid path escape",
                    400,
                ));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| ApiError::new("invalid_argument", "invalid path", 400))?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| ApiError::new("invalid_argument", "invalid path escape", 400))?;
            if matches!(byte, b'/' | b'\\' | 0) {
                return Err(ApiError::new(
                    "invalid_argument",
                    "invalid resource name",
                    400,
                ));
            }
            output.push(byte);
            i += 3;
        } else {
            output.push(bytes[i]);
            i += 1;
        }
    }
    let path = String::from_utf8(output)
        .map_err(|_| ApiError::new("invalid_argument", "invalid path encoding", 400))?;
    if path.contains('\\') || path.split('/').any(|part| matches!(part, "." | "..")) {
        return Err(ApiError::new(
            "invalid_argument",
            "invalid resource name",
            400,
        ));
    }
    Ok(path)
}
/// serde_json's ordinary Value parser accepts duplicate keys. Management does not.
pub(super) fn strict_json(bytes: &[u8]) -> Result<Value, ApiError> {
    struct Strict(Value);
    impl<'de> serde::Deserialize<'de> for Strict {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = Strict;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("JSON")
                }
                fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_none<E: serde::de::Error>(self) -> Result<Strict, E> {
                    Ok(Strict(Value::Null))
                }
                fn visit_unit<E: serde::de::Error>(self) -> Result<Strict, E> {
                    Ok(Strict(Value::Null))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut a: A,
                ) -> Result<Strict, A::Error> {
                    let mut values = vec![];
                    while let Some(Strict(value)) = a.next_element()? {
                        values.push(value);
                    }
                    Ok(Strict(Value::Array(values)))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut a: A,
                ) -> Result<Strict, A::Error> {
                    let mut values = serde_json::Map::new();
                    while let Some((key, Strict(value))) = a.next_entry::<String, Strict>()? {
                        if values.insert(key, value).is_some() {
                            return Err(serde::de::Error::custom("duplicate JSON key"));
                        }
                    }
                    Ok(Strict(Value::Object(values)))
                }
            }
            d.deserialize_any(Visitor)
        }
    }
    serde_json::from_slice::<Strict>(bytes)
        .map(|v| v.0)
        .map_err(|_| ApiError::new("invalid_argument", "invalid JSON or duplicate key", 400))
}

pub(super) fn take_limit(query: &mut BTreeMap<String, String>) -> Result<usize, ApiError> {
    let limit = query
        .remove("limit")
        .map(|v| {
            v.parse::<usize>()
                .map_err(|_| ApiError::new("invalid_argument", "invalid limit", 400))
        })
        .transpose()?
        .unwrap_or(100);
    if !(1..=1000).contains(&limit) {
        return Err(ApiError::new(
            "invalid_argument",
            "limit must be 1..1000",
            400,
        ));
    }
    Ok(limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_duplicate_json_and_invalid_keys_rejected() {
        assert!(strict_json(br#"{"a":{"b":1,"b":2}}"#).is_err());
        assert!(strict_json(br#"{"a":[{"b":1,"b":2}]}"#).is_err());
        assert_eq!(
            strict_json(br#"{"a":[null,true,1]}"#).unwrap(),
            json!({"a":[null,true,1]})
        );
    }
}
