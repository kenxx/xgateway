//! Validate reused protection maps before assigning a new owner.
use anyhow::{Context, Result, anyhow, ensure};
use aya::{Ebpf, maps::MapData};

pub(super) fn validate_maps(ebpf: &Ebpf) -> Result<()> {
    for name in [
        "CONFIG",
        "DHCP_EGRESS",
        "LAN_PREFIXES",
        "INTERNAL_ROUTES",
        "RETURN_NETWORKS",
        "FLOW_LOCK",
        "GROUP_PORT",
        "CIDR",
        "DNS_IP",
        "FLOW",
        "STATS",
        "STATS_LOST",
        "CLIENT_TRAFFIC",
        "CLIENT_TRAFFIC_LOST",
        "DEST_TRAFFIC",
        "DEST_LOST",
        "TCP_GUARD",
        "GUARD_META",
        "CONTROL",
        "OWNER",
        "SESSION_META",
        "LOCAL_TCP",
    ] {
        ensure!(ebpf.map(name).is_some(), "missing eBPF map {name}");
    }
    for (name, map_type, key_size, value_size, max_entries, map_flags) in [
        (
            "DHCP_EGRESS",
            aya::maps::MapType::Hash,
            8,
            2,
            xgateway_common::MAX_DHCP_EGRESS,
            0,
        ),
        (
            "DEST_TRAFFIC",
            aya::maps::MapType::PerCpuHash,
            12,
            32,
            xgateway_common::traffic::DESTINATION_TRAFFIC_CAPACITY,
            0,
        ),
        ("DEST_LOST", aya::maps::MapType::PerCpuArray, 4, 32, 1, 0),
        (
            "CLIENT_TRAFFIC",
            aya::maps::MapType::PerCpuHash,
            8,
            32,
            xgateway_common::traffic::CLIENT_TRAFFIC_CAPACITY,
            0,
        ),
        (
            "CLIENT_TRAFFIC_LOST",
            aya::maps::MapType::PerCpuArray,
            4,
            32,
            1,
            0,
        ),
        (
            "CONFIG",
            aya::maps::MapType::Hash,
            4,
            24,
            xgateway_common::MAX_LANS * 2 + 1,
            0,
        ),
        (
            "INTERNAL_ROUTES",
            aya::maps::MapType::LpmTrie,
            12,
            4,
            xgateway_common::MAX_INTERNAL_ROUTES,
            1,
        ),
        (
            "RETURN_NETWORKS",
            aya::maps::MapType::LpmTrie,
            8,
            4,
            xgateway_common::MAX_INTERNAL_ROUTES,
            1,
        ),
        (
            "LAN_PREFIXES",
            aya::maps::MapType::LpmTrie,
            8,
            4,
            xgateway_common::MAX_LANS * 2,
            1,
        ),
    ] {
        let info = map_data(ebpf.map(name).context("LAN map missing")?)?.info()?;
        ensure!(
            info.map_type()? == map_type
                && (
                    info.key_size(),
                    info.value_size(),
                    info.max_entries(),
                    info.map_flags()
                ) == (key_size, value_size, max_entries, map_flags),
            "map {name} schema incompatible; rebuild the eBPF object for multi-LAN support"
        );
    }
    for (name, key_size, value_size, max_entries, map_flags) in [
        ("TCP_GUARD", 16, 32, xgateway_common::GUARD_CAPACITY, 1),
        ("GUARD_META", 4, 16, 1, 0),
    ] {
        let data = map_data(ebpf.map(name).context("pinned map missing")?)?;
        let info = data.info()?;
        ensure!(
            info.map_type()?
                == if name == "TCP_GUARD" {
                    aya::maps::MapType::Hash
                } else {
                    aya::maps::MapType::Array
                },
            "persistent map {name} type incompatible"
        );
        ensure!(
            (
                info.key_size(),
                info.value_size(),
                info.max_entries(),
                info.map_flags()
            ) == (key_size, value_size, max_entries, map_flags),
            "persistent map {name} schema incompatible; protection must be migrated before startup"
        );
    }
    Ok(())
}

pub(super) fn map_data(map: &aya::maps::Map) -> Result<&MapData> {
    match map {
        aya::maps::Map::HashMap(data)
        | aya::maps::Map::LruHashMap(data)
        | aya::maps::Map::Array(data)
        | aya::maps::Map::PerCpuArray(data)
        | aya::maps::Map::PerCpuHashMap(data)
        | aya::maps::Map::LpmTrie(data) => Ok(data),
        _ => Err(anyhow!("unsupported gateway map type")),
    }
}
