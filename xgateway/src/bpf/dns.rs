//! DNS attribution updates, bounded observation and expiry.
use super::{
    Bpf, MapSample, batch::scan_budget, policy::valid_target, sampling::bounded_sample,
    schema::map_data,
};
use anyhow::{Context, Result, ensure};
use aya::maps::HashMap;
use xgateway_common::DnsEntry;

impl Bpf {
    pub(super) fn visit_dns(&self, mut visit: impl FnMut(u32, DnsEntry)) -> Result<()> {
        let map = map_data(self.ebpf.map("DNS_IP").context("DNS_IP missing")?)?;
        let mut scan = super::batch::BatchCursor::<DnsEntry, u32>::default();
        while !scan.complete() {
            for (key, entry) in scan.read(map, 1024)? {
                visit(key, entry);
            }
        }
        Ok(())
    }

    pub fn upsert_dns(&mut self, ip: u32, entry: DnsEntry) -> Result<()> {
        validate_entry(&entry)?;
        HashMap::<_, u32, DnsEntry>::try_from(
            self.ebpf.map_mut("DNS_IP").context("DNS_IP map missing")?,
        )?
        .insert(ip, entry, 0)
        .context("write DNS_IP")
    }

    pub fn dns_entries(&self) -> Result<Vec<(u32, DnsEntry)>> {
        let map = HashMap::<_, u32, DnsEntry>::try_from(
            self.ebpf.map("DNS_IP").context("DNS_IP map missing")?,
        )?;
        map.iter().map(|entry| entry.map_err(Into::into)).collect()
    }

    /// In-place overwrite: no DNS map clear and no FLOW changes during reload.
    pub fn reclassify_dns(&mut self, entries: &[(u32, DnsEntry)]) -> Result<()> {
        for (_, entry) in entries {
            validate_entry(entry)?;
        }
        let mut map = HashMap::<_, u32, DnsEntry>::try_from(
            self.ebpf.map_mut("DNS_IP").context("DNS_IP map missing")?,
        )?;
        for (ip, entry) in entries {
            let entry = *entry;
            map.insert(*ip, entry, 0).context("reclassify DNS_IP")?;
        }
        Ok(())
    }

    pub fn bounded_dns(&self, limit: usize) -> Result<MapSample<(u32, DnsEntry)>> {
        let map = HashMap::<_, u32, DnsEntry>::try_from(
            self.ebpf.map("DNS_IP").context("DNS_IP missing")?,
        )?;
        bounded_sample(map.iter(), limit, |_| true)
    }

    pub(super) fn expire_dns(&mut self, now_ns: u64) -> Result<usize> {
        let expired = scan_budget(
            map_data(self.ebpf.map("DNS_IP").context("DNS_IP map missing")?)?,
            &mut self.dns_cleanup_cursor,
            1024,
        )?;
        let mut removed = 0;
        {
            let mut map = HashMap::<_, u32, DnsEntry>::try_from(
                self.ebpf.map_mut("DNS_IP").context("DNS_IP map missing")?,
            )?;
            for (key, old) in expired
                .into_iter()
                .filter(|(_, value)| value.expire_ns <= now_ns)
                .take(128)
            {
                // A buffered batch row may predate a refresh between ticks.
                // All userspace writers hold the BPF mutex; recheck before delete.
                if map.get(&key, 0).is_ok_and(|current| current == old) {
                    match map.remove(&key) {
                        Ok(()) => removed += 1,
                        Err(aya::maps::MapError::KeyNotFound) => (),
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        }
        Ok(removed)
    }
}

fn validate_entry(entry: &DnsEntry) -> Result<()> {
    ensure!(
        valid_target(entry.target),
        "invalid DNS target {}",
        entry.target
    );
    ensure!(
        entry.generation != 0,
        "DNS attribution generation must be nonzero"
    );
    Ok(())
}
