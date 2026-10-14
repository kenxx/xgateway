//! Boot identity and monotonic absence time used by conservative archive GC.

use anyhow::{Context, Result};

#[derive(Clone)]
pub(super) struct ArchiveClock {
    pub(super) utc: i64,
    pub(super) boot_id: String,
    pub(super) boottime_ms: u64,
}
impl ArchiveClock {
    pub(super) fn current(utc: i64) -> Result<Self> {
        let mut value = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("read rule archive monotonic clock");
        }
        let seconds = u64::try_from(value.tv_sec).context("negative boottime")?;
        let boottime_ms = seconds
            .checked_mul(1000)
            .and_then(|value_ms| value_ms.checked_add(value.tv_nsec as u64 / 1_000_000))
            .context("boottime overflow")?;
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .context("read archive boot identity")?
            .trim()
            .to_owned();
        Ok(Self {
            utc,
            boot_id,
            boottime_ms,
        })
    }
}
