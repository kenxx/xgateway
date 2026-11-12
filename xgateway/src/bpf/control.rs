//! Serialized kernel mutations through the verified socket-filter program.
use super::Bpf;
use anyhow::{Context, Result, anyhow, ensure};
use aya::{maps::Array, programs::SocketFilter};
use std::{
    os::fd::{AsFd, AsRawFd},
    time::{Duration, Instant},
};
use xgateway_common::FlowCommand;

impl Bpf {
    pub(super) fn command(&mut self, mut command: FlowCommand) -> Result<u32> {
        command._pad = 0;
        Array::<_, FlowCommand>::try_from(
            self.ebpf.map_mut("CONTROL").context("CONTROL missing")?,
        )?
        .set(0, command, 0)?;
        let program: &SocketFilter = self
            .ebpf
            .program("xgateway_control")
            .context("control missing")?
            .try_into()?;
        let fd = program.fd()?.as_fd().as_raw_fd();
        #[cfg(feature = "benchmark-tcp")]
        {
            static LEGACY: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
                std::env::var("XGATEWAY_BENCH_CONTROL_RETRY").as_deref() == Ok("legacy")
            });
            if *LEGACY {
                for _ in 0..128 {
                    let status = program_test_run(fd, &[0u8; 64])?;
                    if status != 6 {
                        return Ok(status);
                    }
                    std::thread::yield_now();
                }
                return Err(anyhow!("kernel flow control busy; no mutation performed"));
            }
        }
        let started = Instant::now();
        retry_control(
            || program_test_run(fd, &[0u8; 64]),
            || started.elapsed(),
            |delay| {
                if delay.is_zero() {
                    std::thread::yield_now();
                } else {
                    std::thread::sleep(delay);
                }
            },
        )
    }
}

// Status 6 is returned before acquiring FlowLock and before any mutation. Only
// this status is retryable. Holding the userspace BPF mutex keeps CONTROL from
// being overwritten while a retry waits for a preempted packet CPU to finish.
fn retry_control(
    mut run: impl FnMut() -> Result<u32>,
    mut elapsed: impl FnMut() -> Duration,
    mut pause: impl FnMut(Duration),
) -> Result<u32> {
    const BUDGET: Duration = Duration::from_millis(2);
    for attempt in 0..32 {
        if attempt > 0 && elapsed() >= BUDGET {
            break;
        }
        let status = run()?;
        if status != 6 {
            return Ok(status);
        }
        let spent = elapsed();
        if spent >= BUDGET || attempt == 31 {
            break;
        }
        let delay = if attempt < 3 {
            Duration::ZERO
        } else {
            Duration::from_micros(50 << (attempt - 3).min(2))
        };
        pause(delay.min(BUDGET - spent));
    }
    Err(anyhow!("kernel flow control busy; no mutation performed"))
}

#[cfg(test)]
mod retry_tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn busy_then_success_mutates_once_and_never_replays_success() {
        let calls = Cell::new(0);
        let result = retry_control(
            || {
                let n = calls.get();
                calls.set(n + 1);
                if n < 4 {
                    Ok(6)
                } else if n == 4 {
                    Ok(0)
                } else {
                    panic!("replayed successful mutation")
                }
            },
            || Duration::ZERO,
            |_| {},
        );
        assert_eq!(result.unwrap(), 0);
        assert_eq!(calls.get(), 5);
    }

    #[test]
    fn stale_capacity_owner_and_other_failures_are_not_retried() {
        for code in [0, 1, 2, 3, 4, 5] {
            let calls = Cell::new(0);
            assert_eq!(
                retry_control(
                    || {
                        calls.set(calls.get() + 1);
                        Ok(code)
                    },
                    || Duration::ZERO,
                    |_| panic!("paused after non-busy result")
                )
                .unwrap(),
                code
            );
            assert_eq!(calls.get(), 1);
        }
    }

    #[test]
    fn busy_wait_yields_then_backs_off_with_a_deadline() {
        let time = Cell::new(Duration::ZERO);
        let pauses = std::cell::RefCell::new(Vec::new());
        let result = retry_control(
            || Ok(6),
            || time.get(),
            |delay| {
                pauses.borrow_mut().push(delay);
                time.set(time.get() + delay);
            },
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("no mutation performed")
        );
        assert_eq!(time.get(), Duration::from_millis(2));
        assert_eq!(&pauses.borrow()[..3], &[Duration::ZERO; 3]);
        assert!(pauses.borrow().len() < 32);
    }

    #[test]
    fn attempts_remain_bounded_even_if_clock_does_not_advance() {
        let calls = Cell::new(0);
        assert!(
            retry_control(
                || {
                    calls.set(calls.get() + 1);
                    Ok(6)
                },
                || Duration::ZERO,
                |_| {}
            )
            .is_err()
        );
        assert_eq!(calls.get(), 32);
    }

    #[test]
    fn syscall_failure_is_not_retried() {
        assert!(
            retry_control(
                || Err(anyhow!("syscall failed")),
                || Duration::ZERO,
                |_| panic!("retried syscall failure")
            )
            .unwrap_err()
            .to_string()
            .contains("syscall failed")
        );
    }
}

pub(super) fn program_test_run(fd: i32, packet: &[u8]) -> Result<u32> {
    #[repr(C)]
    #[derive(Default)]
    struct TestRun {
        prog_fd: u32,
        retval: u32,
        data_size_in: u32,
        data_size_out: u32,
        data_in: u64,
        data_out: u64,
        repeat: u32,
        duration: u32,
        ctx_size_in: u32,
        ctx_size_out: u32,
        ctx_in: u64,
        ctx_out: u64,
        flags: u32,
        cpu: u32,
        batch_size: u32,
        _pad: u32,
    }
    let mut attr = TestRun {
        prog_fd: fd as u32,
        data_size_in: packet.len() as u32,
        data_in: packet.as_ptr() as u64,
        repeat: 1,
        ..TestRun::default()
    };
    ensure!(
        unsafe {
            libc::syscall(
                libc::SYS_bpf,
                10u32,
                &mut attr as *mut TestRun,
                std::mem::size_of::<TestRun>(),
            )
        } == 0,
        "BPF_PROG_TEST_RUN: {}",
        std::io::Error::last_os_error()
    );
    Ok(attr.retval)
}
