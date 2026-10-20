//! Process-wide admission for socket descriptors.
//!
//! Reservations are not a count of every kernel FD. BPF, SQLite, netlink,
//! files, and libc's resolver need the separately retained headroom. Kernel
//! resource errors remain recoverable even when an untracked allocation or
//! an external limit change exhausts that headroom.
mod io;

pub use io::{Budgeted, accept_tcp, accept_unix};

use serde::Serialize;
use std::{
    error::Error,
    fmt, io as stdio,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::{sync::Notify, time::Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FdClass {
    Proxy,
    Dns,
    Control,
}
impl FdClass {
    fn index(self) -> usize {
        match self {
            Self::Proxy => 0,
            Self::Dns => 1,
            Self::Control => 2,
        }
    }
}

#[derive(Debug)]
pub struct FdBudgetExhausted;
impl fmt::Display for FdBudgetExhausted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("local socket FD budget exhausted")
    }
}
impl Error for FdBudgetExhausted {}

fn exhausted() -> stdio::Error {
    stdio::Error::new(stdio::ErrorKind::WouldBlock, FdBudgetExhausted)
}

/// Preserve local-resource attribution through anyhow, TLS and I/O wrappers.
pub fn is_local_resource_error(error: &anyhow::Error) -> bool {
    error.chain().any(local_cause)
}
fn local_cause(error: &(dyn Error + 'static)) -> bool {
    if error.is::<FdBudgetExhausted>() {
        return true;
    }
    if let Some(error) = error.downcast_ref::<stdio::Error>() {
        if matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
            return true;
        }
        if let Some(inner) = error.get_ref() {
            return local_cause(inner);
        }
    }
    error.source().is_some_and(local_cause)
}

#[derive(Debug, Default)]
struct State {
    used: [u32; 3],
    peak: u32,
    denied: u64,
    waits: u64,
    emfile: u64,
    enfile: u64,
    accept_retries: u64,
    retry_at: [Option<Instant>; 3],
    retry_ms: [u64; 3],
    last_warning: Option<Instant>,
}
#[derive(Debug)]
pub struct FdBudget {
    soft: u64,
    hard: u64,
    baseline: u64,
    headroom: u64,
    capacity: u32,
    dns_reserved: u32,
    control_reserved: u32,
    initialization_error: Option<String>,
    state: Mutex<State>,
    changed: Notify,
}

#[derive(Clone, Debug, Serialize)]
pub struct FdSnapshot {
    pub soft_limit: u64,
    pub hard_limit: u64,
    pub baseline_open_fds: u64,
    pub headroom: u64,
    pub capacity: u32,
    pub dns_reserved: u32,
    pub control_reserved: u32,
    pub used_total: u32,
    pub used_proxy: u32,
    pub used_dns: u32,
    pub used_control: u32,
    pub peak_used: u32,
    pub denied_total: u64,
    pub waits_total: u64,
    pub emfile_total: u64,
    pub enfile_total: u64,
    pub accept_retries_total: u64,
    pub open_fds: Option<u64>,
}

static GLOBAL: OnceLock<Arc<FdBudget>> = OnceLock::new();

pub fn initialize() -> stdio::Result<&'static Arc<FdBudget>> {
    let budget = global();
    if let Some(error) = &budget.initialization_error {
        Err(stdio::Error::other(error.clone()))
    } else {
        Ok(budget)
    }
}

/// The same owner survives reloads and is shared by every listener/transport.
/// Initialization failure is fail-closed for library users; daemon startup
/// calls initialize() explicitly to return an actionable error.
pub fn global() -> &'static Arc<FdBudget> {
    GLOBAL.get_or_init(|| match FdBudget::from_process() {
        Ok(budget) => Arc::new(budget),
        Err(error) => {
            let mut budget = FdBudget::new(0, 0, 0);
            budget.initialization_error = Some(error.to_string());
            Arc::new(budget)
        }
    })
}

/// Reading /proc itself opens one descriptor, excluded from this observation.
pub fn open_fd_count() -> stdio::Result<u64> {
    let entries = std::fs::read_dir("/proc/self/fd")?;
    let mut count = 0u64;
    for entry in entries {
        entry?;
        count += 1;
    }
    Ok(count.saturating_sub(1))
}

impl FdBudget {
    fn new(capacity: u32, dns_reserved: u32, control_reserved: u32) -> Self {
        assert!(dns_reserved.saturating_add(control_reserved) <= capacity);
        Self {
            soft: capacity.into(),
            hard: capacity.into(),
            baseline: 0,
            headroom: 0,
            capacity,
            dns_reserved,
            control_reserved,
            initialization_error: None,
            state: Mutex::new(State::default()),
            changed: Notify::new(),
        }
    }

    /// Independent owners for deterministic tests; never replaces GLOBAL.
    pub fn with_capacity(capacity: u32, dns_reserved: u32, control_reserved: u32) -> Arc<Self> {
        Arc::new(Self::new(capacity, dns_reserved, control_reserved))
    }

    fn from_process() -> stdio::Result<Self> {
        let mut limits = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit initializes this valid, writable rlimit.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) } != 0 {
            return Err(stdio::Error::last_os_error());
        }
        let soft = limits.rlim_cur;
        let hard = limits.rlim_max;
        let baseline = open_fd_count()?;
        let headroom = (soft / 8).clamp(128, 4096);
        let available = soft.saturating_sub(baseline).saturating_sub(headroom);
        if available < 64 {
            return Err(stdio::Error::other(format!(
                "RLIMIT_NOFILE soft={soft} leaves insufficient FD budget \
                 (open={baseline}, headroom={headroom}); raise the service LimitNOFILE"
            )));
        }
        // u32 counters deliberately stay well below arithmetic overflow.
        let capacity = available.min(u32::MAX as u64 / 2) as u32;
        let mut budget = Self::new(
            capacity,
            (capacity / 8).clamp(8, 1024),
            (capacity / 16).clamp(4, 256),
        );
        budget.soft = soft;
        budget.hard = hard;
        budget.baseline = baseline;
        budget.headroom = headroom;
        Ok(budget)
    }

    fn maximum(&self, class: FdClass) -> u32 {
        self.capacity
            - if class == FdClass::Dns {
                0
            } else {
                self.dns_reserved
            }
            - if class == FdClass::Control {
                0
            } else {
                self.control_reserved
            }
    }

    fn fits(&self, state: &State, class: FdClass, count: u32) -> bool {
        let total: u32 = state.used.iter().sum();
        let protected_dns = if class == FdClass::Dns {
            0
        } else {
            self.dns_reserved.saturating_sub(state.used[1])
        };
        let protected_control = if class == FdClass::Control {
            0
        } else {
            self.control_reserved.saturating_sub(state.used[2])
        };
        total as u64 + count as u64 + protected_dns as u64 + protected_control as u64
            <= self.capacity as u64
    }

    fn reserve(self: &Arc<Self>, state: &mut State, class: FdClass, count: u32) -> FdPermit {
        state.used[class.index()] += count;
        state.peak = state.peak.max(state.used.iter().sum());
        FdPermit {
            owner: self.clone(),
            class,
            count,
        }
    }

    pub fn try_acquire(self: &Arc<Self>, class: FdClass, count: u32) -> stdio::Result<FdPermit> {
        let mut state = self.state.lock().unwrap();
        if !self.fits(&state, class, count) {
            state.denied = state.denied.saturating_add(1);
            return Err(exhausted());
        }
        Ok(self.reserve(&mut state, class, count))
    }

    /// Listener admission only. Outbound work should use try_acquire so it
    /// never waits for a second reservation while holding its first one.
    pub async fn acquire(self: &Arc<Self>, class: FdClass, count: u32) -> stdio::Result<FdPermit> {
        if count > self.maximum(class) {
            let mut state = self.state.lock().unwrap();
            state.denied = state.denied.saturating_add(1);
            return Err(exhausted());
        }
        let mut waited = false;
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            // Register before inspecting state: a drop between inspection and
            // await must not be lost, even with multiple listener waiters.
            notified.as_mut().enable();
            {
                let mut state = self.state.lock().unwrap();
                if self.fits(&state, class, count) {
                    return Ok(self.reserve(&mut state, class, count));
                }
                if !waited {
                    state.waits = state.waits.saturating_add(1);
                    waited = true;
                }
            }
            notified.await;
        }
    }

    pub fn snapshot(&self) -> FdSnapshot {
        // Do filesystem I/O outside the admission lock.
        let open_fds = open_fd_count().ok();
        let state = self.state.lock().unwrap();
        FdSnapshot {
            soft_limit: self.soft,
            hard_limit: self.hard,
            baseline_open_fds: self.baseline,
            headroom: self.headroom,
            capacity: self.capacity,
            dns_reserved: self.dns_reserved,
            control_reserved: self.control_reserved,
            used_total: state.used.iter().sum(),
            used_proxy: state.used[0],
            used_dns: state.used[1],
            used_control: state.used[2],
            peak_used: state.peak,
            denied_total: state.denied,
            waits_total: state.waits,
            emfile_total: state.emfile,
            enfile_total: state.enfile,
            accept_retries_total: state.accept_retries,
            open_fds,
        }
    }

    async fn wait_retry(&self, class: FdClass) {
        loop {
            let deadline = self.state.lock().unwrap().retry_at[class.index()];
            match deadline {
                Some(deadline) if deadline > Instant::now() => {
                    tokio::time::sleep_until(deadline).await;
                }
                _ => return,
            }
        }
    }

    fn accepted(&self, class: FdClass) {
        let mut state = self.state.lock().unwrap();
        state.retry_ms[class.index()] = 0;
        state.retry_at[class.index()] = None;
    }

    fn retry_accept(&self, class: FdClass, error: &stdio::Error) {
        let now = Instant::now();
        let warn = {
            let mut state = self.state.lock().unwrap();
            match error.raw_os_error() {
                Some(libc::EMFILE) => state.emfile = state.emfile.saturating_add(1),
                Some(libc::ENFILE) => state.enfile = state.enfile.saturating_add(1),
                _ => {}
            }
            state.accept_retries = state.accept_retries.saturating_add(1);
            let index = class.index();
            state.retry_ms[index] = (state.retry_ms[index] * 2).clamp(50, 1000);
            state.retry_at[index] = Some(now + Duration::from_millis(state.retry_ms[index]));
            if state
                .last_warning
                .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(5))
            {
                state.last_warning = Some(now);
                true
            } else {
                false
            }
        };
        if warn {
            tracing::warn!(?class, %error, "listener temporarily paused; retrying without dropping existing connections");
        }
    }
}

#[derive(Debug)]
pub struct FdPermit {
    owner: Arc<FdBudget>,
    class: FdClass,
    count: u32,
}
impl FdPermit {
    pub fn split_one(&mut self) -> Self {
        assert!(self.count > 0, "cannot split an empty FD reservation");
        self.count -= 1;
        Self {
            owner: self.owner.clone(),
            class: self.class,
            count: 1,
        }
    }
    pub fn class(&self) -> FdClass {
        self.class
    }
}
impl Drop for FdPermit {
    fn drop(&mut self) {
        if self.count != 0 {
            let mut state = self.owner.state.lock().unwrap();
            state.used[self.class.index()] -= self.count;
            drop(state);
            self.owner.changed.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod reload_tests;
