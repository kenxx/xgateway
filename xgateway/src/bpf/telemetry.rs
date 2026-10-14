//! Aggregated counters and observed program, map and attachment metadata.
use super::{Bpf, MapSample, attachment::link_info, sampling::bounded_sample, schema::map_data};
use anyhow::{Context, Result};
use aya::{
    maps::{PerCpuArray, PerCpuHashMap},
    programs::{SchedClassifier, TcAttachType},
};
use std::path::PathBuf;
use xgateway_common::{Stats, StatsKey};

impl Bpf {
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
        let classifier = self.link.as_ref().map(link_info).transpose()?;
        let protection = self.guard_link.as_ref().map(link_info).transpose()?;
        let attached = if let Some(interface) = &self.attached_interface {
            SchedClassifier::query_tcx(interface, TcAttachType::Ingress)?.1
        } else {
            Vec::new()
        };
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
        // On restart the protection program belongs to the previous Ebpf object.
        if let Some(link) = &protection
            && !programs.iter().any(|program| program.id == link.prog_id)
            && let Some(info) = attached.iter().find(|program| program.id() == link.prog_id)
        {
            programs.push(BpfProgramMetadata {
                name: "xgateway_guard".into(),
                id: info.id(),
                tag: format!("{:016x}", info.tag()),
            });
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
                    "CONFIG" | "OWNER" | "GUARD_META" | "STATS_LOST" => Some(1),
                    _ => None,
                },
            });
        }
        Ok(BpfHostMetadata {
            classifier_attached: classifier
                .as_ref()
                .is_some_and(|link| attached.iter().any(|program| program.id() == link.prog_id)),
            protection_attached: protection
                .as_ref()
                .is_some_and(|link| attached.iter().any(|program| program.id() == link.prog_id)),
            classifier_link_id: classifier.as_ref().map(|link| link.id),
            protection_link_id: protection.as_ref().map(|link| link.id),
            protection_pin: self
                .attached_interface
                .as_ref()
                .map(|interface| self.guard_pin_root.join(format!("guard-{interface}"))),
            programs,
            maps,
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
    pub programs: Vec<BpfProgramMetadata>,
    pub maps: Vec<BpfMapMetadata>,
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
