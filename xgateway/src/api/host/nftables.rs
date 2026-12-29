//! Canonical nftables state and the expected owned-table representation.
use crate::{config::Config, network::management_input_rules};
use anyhow::Result;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::net::SocketAddrV4;
pub fn canonical_nft_json(value: &Value) -> Value {
    fn canonical(value: &Value) -> Value {
        match value {
            Value::Object(object) => {
                let mut output = serde_json::Map::new();
                for (key, value) in object {
                    if matches!(key.as_str(), "handle" | "expires" | "last_used") {
                        continue;
                    }
                    if key == "counter"
                        && let Some(counter) = value.as_object()
                    {
                        let mut counter = counter.clone();
                        counter.remove("packets");
                        counter.remove("bytes");
                        output.insert(key.clone(), canonical(&Value::Object(counter)));
                        continue;
                    }
                    let mut value = canonical(value);
                    if key == "dev"
                        && let Some(dev) = value.as_array_mut()
                    {
                        dev.sort_by_key(Value::to_string);
                    }
                    output.insert(key.clone(), value);
                }
                Value::Object(output)
            }
            Value::Array(array) => Value::Array(array.iter().map(canonical).collect()),
            _ => value.clone(),
        }
    }
    let mut result = canonical(value);
    if let Some(items) = result.get_mut("nftables").and_then(Value::as_array_mut) {
        items.retain(|value| value.get("metainfo").is_none());
        // Declaration output order is immaterial; retain each chain's rule order.
        let mut declarations = items
            .iter()
            .filter(|v| v.get("rule").is_none())
            .cloned()
            .collect::<Vec<_>>();
        declarations.sort_by_key(Value::to_string);
        let mut rules = std::collections::BTreeMap::<String, Vec<Value>>::new();
        for item in items.iter().filter(|v| v.get("rule").is_some()) {
            let rule = &item["rule"];
            let key = format!("{}:{}:{}", rule["family"], rule["table"], rule["chain"]);
            rules.entry(key).or_default().push(item.clone());
        }
        for chain in rules.into_values() {
            declarations.extend(chain)
        }
        *items = declarations;
    }
    result
}
pub fn nft_digest(value: &Value) -> String {
    Sha256::digest(canonical_nft_json(value).to_string().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn nft_record(kind: &str, value: Value) -> Value {
    let mut map = serde_json::Map::new();
    map.insert(kind.into(), value);
    Value::Object(map)
}
fn nft_match(left: Value, right: Value, op: &str) -> Value {
    json!({"match":{"op":op,"left":left,"right":right}})
}
fn nft_prefix(net: ipnet::Ipv4Net) -> Value {
    if net.prefix_len() == 32 {
        json!(net.network())
    } else {
        json!({"prefix":{"addr":net.network(),"len":net.prefix_len()}})
    }
}
/// Expected declarations and expressions for our exclusive inet table.
pub fn expected_nft_json(config: &Config, metrics: Option<SocketAddrV4>) -> Result<Value> {
    let devices = std::iter::once(config.wan.interface.clone())
        .chain(config.lans.iter().map(|lan| lan.interface.clone()))
        .collect::<Vec<_>>();
    let mut items = vec![
        nft_record("table", json!({"family":"inet","name":"xgateway"})),
        nft_record(
            "flowtable",
            json!({"family":"inet","table":"xgateway","name":"ft","hook":"ingress","prio":0,"dev":devices}),
        ),
        nft_record(
            "chain",
            json!({"family":"inet","table":"xgateway","name":"forward","type":"filter","hook":"forward","prio":0,"policy":"accept"}),
        ),
        nft_record(
            "chain",
            json!({"family":"inet","table":"xgateway","name":"postrouting","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}),
        ),
    ];
    for (_, net) in config.return_scopes() {
        items.push(nft_record("rule", json!({"family":"inet","table":"xgateway","chain":"postrouting","expr":[
            nft_match(json!({"payload":{"protocol":"ip","field":"daddr"}}), nft_prefix(net), "=="), {"return":null}
        ]})));
    }
    items.push(nft_record("rule", json!({"family":"inet","table":"xgateway","chain":"postrouting","expr":[nft_match(json!({"meta":{"key":"oifname"}}),json!(config.wan.interface),"=="),{"masquerade":null}]})));
    if config.egress_bindings().next().is_some() {
        items.push(nft_record("chain",json!({"family":"inet","table":"xgateway","name":"dhcp_egress_dns","type":"filter","hook":"input","prio":-9,"policy":"accept"})));
    }
    for (lan, lease, _) in config.egress_bindings() {
        let ingress = nft_match(
            json!({"meta":{"key":"iifname"}}),
            json!(lan.interface),
            "==",
        );
        let ipv4 = nft_match(
            json!({"payload":{"protocol":"ip","field":"saddr"}}),
            json!(lease.ip),
            "==",
        );
        items.push(nft_record("rule", json!({"family":"inet","table":"xgateway","chain":"forward","expr":[ingress, ipv4, {"drop":null}]})));
        items.push(nft_record("rule", json!({"family":"inet","table":"xgateway","chain":"forward","expr":[
            ingress,
            nft_match(json!({"meta":{"key":"nfproto"}}), json!("ipv6"), "=="),
            nft_match(json!({"payload":{"protocol":"ether","field":"saddr"}}), json!(lease.mac.to_ascii_lowercase()), "=="),
            {"drop":null}
        ]})));
        for port in config.dns.ingress_ports() {
            for protocol in ["tcp", "udp"] {
                items.push(nft_record("rule", json!({"family":"inet","table":"xgateway","chain":"dhcp_egress_dns","expr":[
                    ingress, ipv4,
                    nft_match(json!({"payload":{"protocol":protocol,"field":"dport"}}), json!(port), "=="),
                    nft_match(json!({"meta":{"key":"mark"}}), json!(config.routing.fwmark), "!="),
                    {"drop":null}
                ]})));
            }
        }
    }
    for lan in &config.lans {
        for route in &lan.internal_routes {
            let destination = if route.destination.prefix_len() == 32 {
                json!(route.destination.network())
            } else {
                json!({"prefix":{"addr":route.destination.network(),"len":route.destination.prefix_len()}})
            };
            let ingress = nft_match(
                json!({"meta":{"key":"iifname"}}),
                json!(lan.interface),
                "==",
            );
            let target = nft_match(
                json!({"payload":{"protocol":"ip","field":"daddr"}}),
                destination,
                "==",
            );
            items.push(nft_record("rule", json!({"family":"inet","table":"xgateway","chain":"forward","expr":[
                ingress, target, nft_match(json!({"meta":{"key":"oifname"}}),json!(config.wan.interface),"=="), {"drop":null}
            ]})));
            items.push(nft_record("rule", json!({"family":"inet","table":"xgateway","chain":"forward","expr":[ingress,target,{"accept":null}]})));
        }
    }
    for (lan, net) in config.return_scopes() {
        for (interface_field, address_field) in [("iifname", "saddr"), ("oifname", "daddr")] {
            items.push(nft_record("rule", json!({"family":"inet","table":"xgateway","chain":"forward","expr":[
                nft_match(json!({"meta":{"key":interface_field}}),json!(lan.interface),"=="),
                nft_match(json!({"payload":{"protocol":"ip","field":address_field}}),nft_prefix(net),"=="),
                nft_match(json!({"payload":{"protocol":"ip","field":address_field}}),nft_prefix(lan.address.trunc()),"!="),
                {"accept":null}
            ]})));
        }
    }
    items.push(nft_record(
        "rule",
        json!({"family":"inet","table":"xgateway","chain":"forward","expr":[nft_match(json!({"ct":{"key":"state"}}),json!(["established","related"]),"in"),{"flow":{"op":"add","flowtable":"@ft"}}]}),
    ));
    if !management_input_rules(config, metrics)?.is_empty() {
        items.push(nft_record("chain",json!({"family":"inet","table":"xgateway","name":"management_input","type":"filter","hook":"input","prio":-10,"policy":"accept"})));
        let mut endpoints = Vec::new();
        if let Some(listen) = config.api.as_ref().and_then(|api| api.listen) {
            endpoints.push(listen)
        }
        if let Some(listen) = metrics {
            endpoints.push(listen)
        }
        endpoints.sort();
        endpoints.dedup();
        for lan in &config.lans {
            for listen in &endpoints {
                let mut expr = vec![nft_match(
                    json!({"meta":{"key":"iifname"}}),
                    json!(lan.interface),
                    "==",
                )];
                expr.push(if listen.ip().is_unspecified() {
                    nft_match(json!({"meta":{"key":"nfproto"}}), json!("ipv4"), "==")
                } else {
                    nft_match(
                        json!({"payload":{"protocol":"ip","field":"daddr"}}),
                        json!(listen.ip().to_string()),
                        "==",
                    )
                });
                expr.push(nft_match(
                    json!({"fib":{"result":"type","flags":["daddr"]}}),
                    json!("local"),
                    "==",
                ));
                expr.push(nft_match(
                    json!({"payload":{"protocol":"tcp","field":"dport"}}),
                    json!(listen.port()),
                    "==",
                ));
                expr.push(json!({"drop":null}));
                items.push(nft_record(
                "rule",
                json!({"family":"inet","table":"xgateway","chain":"management_input","expr":expr}),
            ));
            }
        }
    }
    Ok(json!({"nftables":items}))
}
