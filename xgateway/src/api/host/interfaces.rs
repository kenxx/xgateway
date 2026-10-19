//! Per-LAN interface observations and address parsing shared by guarded repairs.
use super::HostManager;
use crate::network::{lan_address_resource, lan_link_resource, networks_overlap};
use anyhow::{Context, Result, bail};
use ipnet::Ipv4Net;
use serde_json::{Value, json};

pub(super) fn interface_networks(value: &Value) -> Option<Vec<Ipv4Net>> {
    let mut networks = Vec::new();
    for interface in value.as_array()? {
        for address in interface.get("addr_info")?.as_array()? {
            if address["family"] != "inet" {
                continue;
            }
            let ip = address["local"].as_str()?.parse().ok()?;
            let prefix = u8::try_from(address["prefixlen"].as_u64()?).ok()?;
            networks.push(Ipv4Net::new(ip, prefix).ok()?);
        }
    }
    Some(networks)
}

pub(super) fn interface_address_present(value: &Value, expected: Ipv4Net) -> Option<bool> {
    Some(
        interface_networks(value)?
            .into_iter()
            .any(|address| address == expected),
    )
}

pub(super) fn interface_link_up(value: &Value) -> Option<bool> {
    let interfaces = value.as_array()?;
    if interfaces.is_empty() {
        return Some(false);
    }
    let flags = interfaces.first()?.get("flags")?.as_array()?;
    Some(flags.iter().any(|flag| flag == "UP"))
}

impl HostManager {
    pub(super) async fn inspect_lan_interfaces(&self) -> Vec<Value> {
        let wan = self
            .command_json(
                "ip",
                &[
                    "-4",
                    "-j",
                    "address",
                    "show",
                    "dev",
                    &self.config.wan.interface,
                ],
            )
            .await;
        let wan_networks = wan.as_ref().ok().and_then(interface_networks);
        let mut observations = Vec::with_capacity(self.config.lans.len());
        for lan in &self.config.lans {
            let actual = self
                .command_json(
                    "ip",
                    &["-4", "-j", "address", "show", "dev", &lan.interface],
                )
                .await;
            let address_present = actual
                .as_ref()
                .ok()
                .and_then(|value| interface_address_present(value, lan.address));
            let link_up = actual.as_ref().ok().and_then(interface_link_up);
            let address_owned = self
                .ownership
                .owns(&lan_address_resource(&lan.interface, lan.address))
                .await;
            let link_owned = self
                .ownership
                .owns(&lan_link_resource(&lan.interface))
                .await;
            let wan_overlap = wan_networks.as_ref().map(|networks| {
                networks
                    .iter()
                    .any(|network| networks_overlap(lan.address, *network))
            });
            let in_sync = super::inspection::combine([
                address_present,
                link_up,
                wan_overlap.map(|overlap| !overlap),
            ]);
            let error = actual
                .as_ref()
                .err()
                .map(ToString::to_string)
                .or_else(|| wan.as_ref().err().map(ToString::to_string))
                .or_else(|| address_owned.as_ref().err().map(ToString::to_string))
                .or_else(|| link_owned.as_ref().err().map(ToString::to_string))
                .or_else(|| {
                    (address_present.is_none() || link_up.is_none() || wan_overlap.is_none())
                        .then(|| "invalid interface inspection output".into())
                });
            observations.push(json!({
                "name":lan.name,"interface":lan.interface,"expected_address":lan.address.to_string(),
                "address_present":address_present,"link_up":link_up,
                "address_owned":address_owned.ok(),"link_owned":link_owned.ok(),
                "wan_overlap":wan_overlap,"in_sync":in_sync,"error":error
            }));
        }
        observations
    }

    pub(super) async fn validate_lan_wan_overlap(&self, address: Ipv4Net) -> Result<()> {
        let wan = self
            .command_json(
                "ip",
                &[
                    "-4",
                    "-j",
                    "address",
                    "show",
                    "dev",
                    &self.config.wan.interface,
                ],
            )
            .await?;
        let networks = interface_networks(&wan).context("invalid WAN address inspection output")?;
        if networks
            .into_iter()
            .any(|network| networks_overlap(address, network))
        {
            bail!("LAN address overlaps the current WAN network")
        }
        Ok(())
    }
}
