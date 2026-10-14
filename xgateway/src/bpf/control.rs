//! Serialized kernel mutations through the verified socket-filter program.
use super::Bpf;
use anyhow::{Context, Result, anyhow, ensure};
use aya::{maps::Array, programs::SocketFilter};
use std::os::fd::{AsFd, AsRawFd};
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
        for _ in 0..128 {
            let status = program_test_run(fd, &[0u8; 64])?;
            if status != 6 {
                return Ok(status);
            }
            std::thread::yield_now();
        }
        Err(anyhow!("kernel flow control busy; no mutation performed"))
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
