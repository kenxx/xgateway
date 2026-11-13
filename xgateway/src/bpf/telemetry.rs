//! Aggregated counters and observed program, map and attachment metadata.
use super::{
    Bpf, MapSample,
    attachment::{interface_index, link_info},
    query::ingress_program_ids,
    sampling::bounded_sample,
    schema::map_data,
};
use anyhow::{Context, Result};
use aya::maps::{PerCpuArray, PerCpuHashMap};
use std::path::PathBuf;
use xgateway_common::{Stats, StatsKey};

impl Bpf {
    pub fn client_traffic(
        &self,
    ) -> Result<
        Vec<(
            xgateway_common::traffic::ClientTrafficKey,
            xgateway_common::traffic::ClientTraffic,
        )>,
    > {
        use xgateway_common::traffic::{ClientTraffic, ClientTrafficKey};
        let map = PerCpuHashMap::<_, ClientTrafficKey, ClientTraffic>::try_from(
            self.ebpf
                .map("CLIENT_TRAFFIC")
                .context("CLIENT_TRAFFIC missing")?,
        )?;
        map.iter()
            .map(|entry| {
                let (key, values) = entry?;
                let mut total = ClientTraffic::default();
                for value in values.iter() {
                    total.upload = total.upload.wrapping_add(value.upload);
                    total.download = total.download.wrapping_add(value.download);
                    if value.last_seen_ns > total.last_seen_ns {
                        total.last_seen_ns = value.last_seen_ns;
                        total.mac = value.mac;
                    }
                }
                Ok((key, total))
            })
            .collect()
    }

    pub fn destination_traffic(
        &self,
    ) -> Result<
        Vec<(
            xgateway_common::traffic::DestinationTrafficKey,
            xgateway_common::traffic::ClientTraffic,
        )>,
    > {
        use xgateway_common::traffic::{ClientTraffic, DestinationTrafficKey};
        let map = PerCpuHashMap::<_, DestinationTrafficKey, ClientTraffic>::try_from(
            self.ebpf
                .map("DEST_TRAFFIC")
                .context("DEST_TRAFFIC missing")?,
        )?;
        map.iter()
            .map(|entry| {
                let (key, values) = entry?;
                let mut total = ClientTraffic::default();
                for value in values.iter() {
                    total.upload = total.upload.wrapping_add(value.upload);
                    total.download = total.download.wrapping_add(value.download);
                }
                Ok((key, total))
            })
            .collect()
    }

    pub fn destination_traffic_lost(&self) -> Result<(u64, u64)> {
        use xgateway_common::traffic::ClientTraffic;
        let map = PerCpuArray::<_, ClientTraffic>::try_from(
            self.ebpf.map("DEST_LOST").context("DEST_LOST missing")?,
        )?;
        Ok(map.get(&0, 0)?.iter().fold((0u64, 0u64), |total, value| {
            (
                total.0.wrapping_add(value.upload),
                total.1.wrapping_add(value.download),
            )
        }))
    }

    pub fn client_traffic_lost(&self) -> Result<(u64, u64)> {
        use xgateway_common::traffic::ClientTraffic;
        let map = PerCpuArray::<_, ClientTraffic>::try_from(
            self.ebpf
                .map("CLIENT_TRAFFIC_LOST")
                .context("CLIENT_TRAFFIC_LOST missing")?,
        )?;
        let values = map.get(&0, 0)?;
        Ok(values.iter().fold((0u64, 0u64), |total, value| {
            (
                total.0.wrapping_add(value.upload),
                total.1.wrapping_add(value.download),
            )
        }))
    }

    pub fn traffic_attachments_complete(&self) -> Result<bool> {
        for interface in &self.attached_interfaces {
            let Some(link) = self.egress_links.get(interface) else {
                return Ok(false);
            };
            let info = link_info(link)?;
            if info.ifindex != interface_index(interface)?
                || !super::query::egress_program_ids(interface)?.contains(&info.prog_id)
            {
                return Ok(false);
            }
        }
        Ok(!self.attached_interfaces.is_empty() && self.classifier_attached())
    }

    pub fn stats(&self) -> Result<Vec<(StatsKey, Stats)>> {
        let map = PerCpuHashMap::<_, StatsKey, Stats>::try_from(
            self.ebpf.map("STATS").context("STATS map missing")?,
        )?;
        map.iter()
            .map(|entry| {
                let (key, values) = entry?;
                Ok((key, aggregate_stats(values.iter())))
            })
            .collect()
    }

    pub fn stats_lost(&self) -> Result<Stats> {
        let map = PerCpuArray::<_, Stats>::try_from(
            self.ebpf.map("STATS_LOST").context("STATS_LOST missing")?,
        )?;
        let values = map.get(&0, 0)?;
        Ok(aggregate_stats(values.iter()))
    }

    pub fn host_metadata(&self) -> Result<BpfHostMetadata> {
        let interfaces = self
            .attached_interfaces
            .iter()
            .map(|interface| self.interface_metadata(interface))
            .collect::<Result<Vec<_>>>()?;
        let mut programs = Vec::new();
        for (name, program) in self.ebpf.programs() {
            if let Ok(info) = program.info() {
                programs.push(BpfProgramMetadata {
                    name: name.to_owned(),
                    id: info.id(),
                    tag: format!("{:016x}", info.tag()),
                });
            }
        }
        let mut maps = Vec::new();
        for (name, map) in self.ebpf.maps() {
            let info = map_data(map)?.info()?;
            maps.push(BpfMapMetadata {
                name: name.to_owned(),
                id: info.id(),
                map_type: format!("{:?}", info.map_type()?),
                key_size: info.key_size(),
                value_size: info.value_size(),
                max_entries: info.max_entries(),
                map_flags: info.map_flags(),
                pinned: name == "TCP_GUARD" || name == "GUARD_META",
                logical_entries: match name {
                    "CIDR" => Some(self.cidr.len()),
                    "GROUP_PORT" => {
                        Some(self.group_ports.iter().filter(|port| **port != 0).count())
                    }
                    "CONFIG" => Some(self.lan_configs.len()),
                    "LAN_PREFIXES" => Some(self.lan_prefixes.len()),
                    "OWNER" | "GUARD_META" | "STATS_LOST" => Some(1),
                    _ => None,
                },
            });
        }
        let single = if interfaces.len() == 1 {
            interfaces.first()
        } else {
            None
        };
        Ok(BpfHostMetadata {
            classifier_attached: !interfaces.is_empty()
                && interfaces.iter().all(|item| item.classifier_attached),
            protection_attached: !interfaces.is_empty()
                && interfaces.iter().all(|item| item.protection_attached),
            classifier_link_id: single.and_then(|item| item.classifier_link_id),
            protection_link_id: single.and_then(|item| item.protection_link_id),
            protection_pin: single.and_then(|item| item.protection_pin.clone()),
            interfaces,
            programs,
            maps,
        })
    }

    pub(super) fn interface_metadata(&self, interface: &str) -> Result<BpfInterfaceMetadata> {
        let ifindex = interface_index(interface)?;
        let classifier = self.links.get(interface).map(link_info).transpose()?;
        let protection = self.guard_links.get(interface).map(link_info).transpose()?;
        let attached = if ifindex == 0 {
            Vec::new()
        } else {
            ingress_program_ids(interface)?
        };
        let classifier_position = classifier
            .as_ref()
            .filter(|link| ifindex != 0 && link.ifindex == ifindex)
            .and_then(|link| attached.iter().position(|id| *id == link.prog_id));
        let protection_position = protection
            .as_ref()
            .filter(|link| ifindex != 0 && link.ifindex == ifindex)
            .and_then(|link| attached.iter().position(|id| *id == link.prog_id));
        let pin = self.guard_pin_root.join(format!("guard-{interface}"));
        let egress = self
            .egress_links
            .get(interface)
            .map(link_info)
            .transpose()?;
        let egress_attached = if let Some(link) = &egress {
            ifindex != 0
                && link.ifindex == ifindex
                && super::query::egress_program_ids(interface)?.contains(&link.prog_id)
        } else {
            false
        };
        Ok(BpfInterfaceMetadata {
            interface: interface.to_owned(),
            classifier_attached: classifier_position.is_some()
                && classifier_position
                    .zip(protection_position)
                    .is_none_or(|(classifier, protection)| classifier < protection),
            protection_attached: protection_position.is_some(),
            traffic_egress_attached: egress_attached,
            traffic_egress_link_id: egress.as_ref().map(|link| link.id),
            classifier_link_id: classifier.as_ref().map(|link| link.id),
            protection_link_id: protection.as_ref().map(|link| link.id),
            protection_pin: pin.exists().then_some(pin),
        })
    }

    pub fn bounded_stats(&self, limit: usize) -> Result<MapSample<(StatsKey, Stats)>> {
        let map = PerCpuHashMap::<_, StatsKey, Stats>::try_from(
            self.ebpf.map("STATS").context("STATS missing")?,
        )?;
        let entries = map
            .iter()
            .map(|entry| entry.map(|(key, values)| (key, aggregate_stats(values.iter()))));
        bounded_sample(entries, limit, |_| true)
    }
}

fn aggregate_stats<'a>(values: impl Iterator<Item = &'a Stats>) -> Stats {
    values.fold(Stats::default(), |mut total, value| {
        total.packets = total.packets.saturating_add(value.packets);
        total.bytes = total.bytes.saturating_add(value.bytes);
        total.flows_created = total.flows_created.saturating_add(value.flows_created);
        total
    })
}

#[derive(Debug)]
pub struct BpfHostMetadata {
    pub classifier_attached: bool,
    pub protection_attached: bool,
    pub classifier_link_id: Option<u32>,
    pub protection_link_id: Option<u32>,
    pub protection_pin: Option<PathBuf>,
    pub interfaces: Vec<BpfInterfaceMetadata>,
    pub programs: Vec<BpfProgramMetadata>,
    pub maps: Vec<BpfMapMetadata>,
}
impl BpfHostMetadata {
    pub(crate) fn traffic_attachments_complete(&self) -> bool {
        self.classifier_attached
            && !self.interfaces.is_empty()
            && self
                .interfaces
                .iter()
                .all(|item| item.traffic_egress_attached)
    }
}
#[derive(Debug)]
pub struct BpfInterfaceMetadata {
    pub interface: String,
    pub classifier_attached: bool,
    pub protection_attached: bool,
    pub traffic_egress_attached: bool,
    pub traffic_egress_link_id: Option<u32>,
    pub classifier_link_id: Option<u32>,
    pub protection_link_id: Option<u32>,
    pub protection_pin: Option<PathBuf>,
}
#[derive(Debug)]
pub struct BpfProgramMetadata {
    pub name: String,
    pub id: u32,
    pub tag: String,
}
#[derive(Debug)]
pub struct BpfMapMetadata {
    pub name: String,
    pub id: u32,
    pub map_type: String,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub pinned: bool,
    pub logical_entries: Option<usize>,
}

#[cfg(test)]
mod attachment_tests {
    use super::*;

    #[test]
    fn traffic_health_requires_ingress_and_egress_on_every_lan() {
        let interface = |name: &str, egress| BpfInterfaceMetadata {
            interface: name.into(),
            classifier_attached: true,
            protection_attached: true,
            traffic_egress_attached: egress,
            traffic_egress_link_id: None,
            classifier_link_id: None,
            protection_link_id: None,
            protection_pin: None,
        };
        let mut metadata = BpfHostMetadata {
            classifier_attached: true,
            protection_attached: true,
            classifier_link_id: None,
            protection_link_id: None,
            protection_pin: None,
            programs: vec![],
            maps: vec![],
            interfaces: vec![interface("lan0", true), interface("lan1", false)],
        };
        assert!(
            !metadata.traffic_attachments_complete(),
            "one missing LAN hook must degrade statistics"
        );
        metadata.interfaces[1].traffic_egress_attached = true;
        assert!(metadata.traffic_attachments_complete());
        metadata.classifier_attached = false;
        assert!(!metadata.traffic_attachments_complete());
        metadata.classifier_attached = true;
        metadata.interfaces.clear();
        assert!(!metadata.traffic_attachments_complete());
    }
}
