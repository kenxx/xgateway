//! Read-only repair planning and guarded, verified application of owned actions.
use super::{
    HostAction, HostManager, HostPlan,
    inspection::{local_route_matches, numeric_u32, policy_rule_matches, sysctl_expectations},
    interfaces::{interface_address_present, interface_link_up},
    nftables::{expected_nft_json, nft_digest},
};
use crate::network::{lan_address_resource, lan_link_resource, nft_rules_with_metrics};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

impl HostManager {
    pub async fn plan(&self, generation: u32, dry_run: bool) -> HostPlan {
        let snapshot = self.snapshot(generation).await;
        let mut planned = Vec::new();
        for lan in &snapshot.lan_interfaces {
            if lan["wan_overlap"] != false {
                continue;
            }
            let interface = lan["interface"]
                .as_str()
                .expect("observed configured interface");
            if lan["address_present"] == false && lan["address_owned"] == true {
                planned.push(HostAction::LanAddress {
                    interface: interface.to_owned(),
                    address: lan["expected_address"]
                        .as_str()
                        .expect("observed configured address")
                        .to_owned(),
                });
            }
            if lan["link_up"] == false && lan["link_owned"] == true {
                planned.push(HostAction::LanLinkUp {
                    interface: interface.to_owned(),
                });
            }
        }
        for item in &snapshot.sysctl {
            if item.in_sync == Some(false) {
                let path = sysctl_expectations(&self.config)
                    .into_iter()
                    .find(|(key, _, _)| key == &item.key)
                    .unwrap()
                    .1;
                planned.push(HostAction::Sysctl {
                    key: item.key.clone(),
                    path,
                    before: item.actual.clone(),
                    after: item.expected.clone(),
                });
            }
        }
        if snapshot.nftables["in_sync"] == false || snapshot.nftables["present"] == false {
            planned.push(HostAction::Nftables {
                table: "inet xgateway".into(),
                before: snapshot.nftables["actual_digest"]
                    .as_str()
                    .map(str::to_owned),
                after: nft_rules_with_metrics(
                    &self.config,
                    snapshot.nftables["present"] == true,
                    self.metrics,
                )
                .expect("validated nft rules"),
            });
        }
        if snapshot.policy_routing["rule_present"] == false {
            planned.push(HostAction::PolicyRule {
                table: self.config.routing.table,
                fwmark: self.config.routing.fwmark,
                priority: 100,
            })
        }
        if snapshot.policy_routing["route_present"] == false {
            planned.push(HostAction::LocalRoute {
                table: self.config.routing.table,
            })
        }
        HostPlan {
            dry_run,
            config_generation: generation,
            in_sync: snapshot.in_sync,
            planned,
            applied: Vec::new(),
            failed: Vec::new(),
            change_ids: Vec::new(),
        }
    }
    /// Caller holds the runtime resource gate and rechecks generation before each item.
    /// TC actions require the loaded-program executor supplied by the runtime.
    pub async fn apply_action(&self, action: &HostAction) -> Result<Value> {
        match action {
            HostAction::LanAddress { interface, address } => {
                let lan = self
                    .config
                    .lans
                    .iter()
                    .find(|lan| lan.interface == *interface && lan.address.to_string() == *address)
                    .context("LAN address action does not belong to current expected state")?;
                if !self
                    .ownership
                    .owns(&lan_address_resource(interface, lan.address))
                    .await?
                {
                    bail!("LAN address is not owned by this host")
                }
                self.validate_lan_wan_overlap(lan.address).await?;
                let actual = self
                    .command_json("ip", &["-4", "-j", "address", "show", "dev", interface])
                    .await?;
                match interface_address_present(&actual, lan.address) {
                    Some(false) => {
                        self.success_command(
                            "ip",
                            &["-4", "address", "add", address, "dev", interface],
                            None,
                        )
                        .await?
                    }
                    Some(true) => {}
                    None => bail!("invalid LAN address inspection output"),
                }
                let verified = self
                    .command_json("ip", &["-4", "-j", "address", "show", "dev", interface])
                    .await?;
                if interface_address_present(&verified, lan.address) != Some(true) {
                    bail!("LAN address repair verification failed")
                }
                Ok(
                    json!({"kind":"lan_address","interface":interface,"address":address,"verified":true}),
                )
            }
            HostAction::LanLinkUp { interface } => {
                let lan = self
                    .config
                    .lans
                    .iter()
                    .find(|lan| lan.interface == *interface)
                    .context("LAN link action does not belong to current expected state")?;
                if !self.ownership.owns(&lan_link_resource(interface)).await? {
                    bail!("LAN link action is not owned by this host")
                }
                self.validate_lan_wan_overlap(lan.address).await?;
                self.success_command("ip", &["link", "set", "dev", interface, "up"], None)
                    .await?;
                let verified = self
                    .command_json("ip", &["-4", "-j", "address", "show", "dev", interface])
                    .await?;
                if interface_link_up(&verified) != Some(true) {
                    bail!("LAN link repair verification failed")
                }
                Ok(json!({"kind":"lan_link_up","interface":interface,"verified":true}))
            }
            HostAction::Sysctl {
                key, path, after, ..
            } => {
                if !sysctl_expectations(&self.config)
                    .iter()
                    .any(|(k, p, v)| k == key && p == path && v == after)
                {
                    bail!("sysctl action does not belong to current expected state")
                }
                let before = self.executor.read(path).await?;
                self.ownership.record_sysctl(key, &before, after).await?;
                self.executor.write(path, after).await?;
                let actual = self.executor.read(path).await?;
                if actual != *after {
                    bail!("sysctl repair verification failed")
                };
                Ok(
                    json!({"kind":"sysctl","key":key,"before":before,"after":actual,"verified":true}),
                )
            }
            HostAction::Nftables { table, .. } => {
                if table != "inet xgateway" || !self.ownership.owns(table).await? {
                    bail!("nft table is not owned by this host")
                }
                let present = self
                    .command_json("nft", &["-j", "list", "table", "inet", "xgateway"])
                    .await
                    .is_ok();
                let text = nft_rules_with_metrics(&self.config, present, self.metrics)?;
                self.success_command("nft", &["-f", "-"], Some(text))
                    .await?;
                let actual = self
                    .command_json("nft", &["-j", "list", "table", "inet", "xgateway"])
                    .await?;
                let digest = nft_digest(&actual);
                if digest != nft_digest(&expected_nft_json(&self.config, self.metrics)?) {
                    bail!("nft repair verification failed")
                };
                Ok(json!({"kind":"nftables","table":table,"after":digest,"verified":true}))
            }
            HostAction::PolicyRule {
                table,
                fwmark,
                priority,
            } => {
                if *table != self.config.routing.table
                    || *fwmark != self.config.routing.fwmark
                    || *priority != 100
                {
                    bail!("policy rule action does not belong to current expected state")
                }
                if !self
                    .ownership
                    .owns(&format!("policy-rule:{fwmark}:{table}:100"))
                    .await?
                {
                    bail!("policy rule is not owned by this host")
                }
                let rules = self
                    .command_json("ip", &["-4", "-N", "-j", "rule", "list"])
                    .await?;
                if !rules
                    .as_array()
                    .context("rule output is not an array")?
                    .iter()
                    .any(|r| policy_rule_matches(r, &self.config))
                {
                    if rules
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r["priority"] == 100 && numeric_u32(&r["fwmark"]) == Some(*fwmark))
                    {
                        bail!("conflicting policy rule is owned by another configuration")
                    }
                    self.success_command(
                        "ip",
                        &[
                            "rule",
                            "add",
                            "priority",
                            "100",
                            "fwmark",
                            &fwmark.to_string(),
                            "lookup",
                            &table.to_string(),
                        ],
                        None,
                    )
                    .await?;
                }
                let verified = self
                    .command_json("ip", &["-4", "-N", "-j", "rule", "list"])
                    .await?
                    .as_array()
                    .is_some_and(|r| r.iter().any(|r| policy_rule_matches(r, &self.config)));
                if !verified {
                    bail!("policy rule verification failed")
                };
                Ok(json!({"kind":"policy_rule","verified":true}))
            }
            HostAction::LocalRoute { table } => {
                if *table != self.config.routing.table {
                    bail!("route action does not belong to current expected state")
                }
                if !self
                    .ownership
                    .owns(&format!("local-route:{table}:0.0.0.0/0:lo"))
                    .await?
                {
                    bail!("local route is not owned by this host")
                }
                let table = table.to_string();
                let routes = self
                    .command_json("ip", &["-4", "-N", "-j", "route", "list", "table", &table])
                    .await?;
                if !routes
                    .as_array()
                    .context("route output is not an array")?
                    .iter()
                    .any(local_route_matches)
                {
                    if routes
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r["dst"] == "default")
                    {
                        bail!("conflicting route is not safe to replace")
                    }
                    self.success_command(
                        "ip",
                        &[
                            "route", "add", "local", "default", "dev", "lo", "table", &table,
                        ],
                        None,
                    )
                    .await?;
                }
                let verified = self
                    .command_json("ip", &["-4", "-N", "-j", "route", "list", "table", &table])
                    .await?
                    .as_array()
                    .is_some_and(|r| r.iter().any(local_route_matches));
                if !verified {
                    bail!("local route verification failed")
                };
                Ok(json!({"kind":"local_route","verified":true}))
            }
            HostAction::TcAttach { .. } => {
                bail!("tc repair requires runtime loaded-program executor")
            }
        }
    }
}
