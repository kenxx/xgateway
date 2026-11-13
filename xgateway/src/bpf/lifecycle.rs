//! Load the object under a namespace lock without attaching packet hooks.
use super::{Bpf, schema::validate_maps};
use anyhow::{Context, Result, ensure};
use aya::{EbpfLoader, maps::MapData, programs::SocketFilter};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
};
use xgateway_common::MAX_GROUPS;

impl Bpf {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
        let namespace = std::fs::metadata("/proc/self/ns/net")?.ino();
        let pin_base = std::env::var_os("XGATEWAY_GUARD_PIN_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/sys/fs/bpf"));
        let guard_pin_root = pin_base.join(format!("xgateway-guard-v2-{namespace}"));
        std::fs::create_dir_all(&guard_pin_root)
            .context("create bpffs TCP protection directory (mount bpffs at /sys/fs/bpf)")?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create("/run/xgateway")
            .context("create gateway runtime directory")?;
        let owner_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(format!("/run/xgateway/guard-v2-{namespace}.lock"))?;
        ensure!(
            unsafe { libc::flock(owner_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "another gateway owns TCP protection in this network namespace"
        );
        // Never let the loader create replacement protection maps while an old
        // pinned link may still enforce them. Keep the original IDs through load.
        let has_guard = std::fs::read_dir(&guard_pin_root)?.try_fold(false, |found, entry| {
            Ok::<_, std::io::Error>(
                found || entry?.file_name().to_string_lossy().starts_with("guard-"),
            )
        })?;
        let mut retained_maps = Vec::new();
        if has_guard {
            for name in ["TCP_GUARD", "GUARD_META"] {
                let map = MapData::from_pin(guard_pin_root.join(name))
                    .with_context(|| format!("existing guardian requires original {name} pin; preserve protection and restore the original map pin"))?;
                retained_maps.push((name, map.info()?.id(), map));
            }
        }
        let ebpf = EbpfLoader::new()
            .default_map_pin_directory(&guard_pin_root)
            .load_file(path.as_ref())
            .with_context(|| format!("load eBPF object {}", path.as_ref().display()))?;
        validate_maps(&ebpf)?;
        for (name, id, _retained) in retained_maps {
            ensure!(
                super::schema::map_data(ebpf.map(name).context("retained map missing")?)?
                    .info()?
                    .id()
                    == id,
                "persistent map {name} changed during load; protection was preserved"
            );
        }
        let mut result = Self {
            links: BTreeMap::new(),
            egress_links: BTreeMap::new(),
            ebpf,
            cidr: BTreeMap::new(),
            group_ports: [0; MAX_GROUPS as usize],
            lan_configs: BTreeMap::new(),
            lan_interfaces: BTreeMap::new(),
            lan_prefixes: BTreeSet::new(),
            guard_pin_root,
            guard_links: BTreeMap::new(),
            attached_interfaces: BTreeSet::new(),
            owner: 0,
            history_scan: Default::default(),
            flow_cleanup_cursor: Default::default(),
            dns_cleanup_cursor: Default::default(),
            guard_reclaim_cursor: Default::default(),
            session_reclaim_cursor: Default::default(),
            _owner_lock: owner_lock,
        };
        let control: &mut SocketFilter = result
            .ebpf
            .program_mut("xgateway_control")
            .context("missing xgateway_control")?
            .try_into()?;
        control
            .load()
            .context("verify kernel flow control program")?;
        result.initialize_owner()?;
        Ok(result)
    }
}
