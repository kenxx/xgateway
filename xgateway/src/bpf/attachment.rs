//! Repair owned TCX links while preserving maps and the pinned guardian.
use super::{Bpf, schema::map_data};
use anyhow::{Context, Result, ensure};
use aya::programs::{
    MultiProgLink, SchedClassifier, TcAttachType,
    links::{FdLink, LinkOrder, PinnedLink},
    tc::{SchedClassifierLink, TcAttachOptions},
};
use std::os::fd::AsRawFd;

impl Bpf {
    pub fn classifier_attached(&self) -> bool {
        self.link
            .as_ref()
            .and_then(|link| link_info(link).ok())
            .is_some_and(|link| link.ifindex != 0)
    }

    pub fn udp_termination_supported(&self) -> bool {
        self.link
            .as_ref()
            .and_then(|link| link_info(link).ok())
            .is_some_and(|info| info.ifindex != 0)
    }

    pub fn attach(&mut self, interface: &str) -> Result<()> {
        ensure!(self.link.is_none(), "tcx already attached");
        self.reconcile_attachment(interface)
    }

    /// Repair only owned links, preserving every map. Publish and pin the new
    /// guardian before replacing the previous pin/reference.
    pub fn reconcile_attachment(&mut self, interface: &str) -> Result<()> {
        let name = std::ffi::CString::new(interface)?;
        let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
        ensure!(ifindex != 0, "LAN interface {interface} is unavailable");
        let pin = self.guard_pin_root.join(format!("guard-{interface}"));
        let pending = self
            .guard_pin_root
            .join(format!("guard-{interface}-pending"));
        if self.guard_link.is_none() && pin.exists() {
            let fd: FdLink = PinnedLink::from_pin(&pin)?.into();
            self.guard_link = Some(fd.try_into()?);
        }
        let guard_map = map_data(self.ebpf.map("TCP_GUARD").context("TCP_GUARD missing")?)?
            .info()?
            .id();
        if pending.exists() {
            let fd: FdLink = PinnedLink::from_pin(&pending)?.into();
            let link: SchedClassifierLink = fd.try_into()?;
            let metadata = link_info(&link)?;
            if metadata.ifindex == 0 {
                std::fs::remove_file(&pending)?;
                drop(link);
            } else {
                ensure!(
                    metadata.ifindex == ifindex,
                    "pending guardian belongs to another interface"
                );
                let attached = SchedClassifier::query_tcx(interface, TcAttachType::Ingress)?.1;
                let program = attached
                    .iter()
                    .find(|program| program.id() == metadata.prog_id)
                    .context("pending guardian is not attached")?;
                ensure!(
                    program
                        .map_ids()?
                        .is_some_and(|ids| ids.contains(&guard_map)),
                    "pending guardian uses a different protection map"
                );
                std::fs::rename(&pending, &pin).context("publish recovered guardian pin")?;
                self.guard_link = Some(link);
            }
        }
        let attached = SchedClassifier::query_tcx(interface, TcAttachType::Ingress)?.1;
        let guardian_live = if let Some(link) = &self.guard_link {
            let metadata = link_info(link)?;
            ensure!(
                metadata.ifindex == 0 || metadata.ifindex == ifindex,
                "guardian belongs to another interface"
            );
            if metadata.ifindex == ifindex {
                let program = attached
                    .iter()
                    .find(|program| program.id() == metadata.prog_id)
                    .context("guardian attachment is inconsistent")?;
                ensure!(
                    program
                        .map_ids()?
                        .is_some_and(|ids| ids.contains(&guard_map)),
                    "guardian refers to a different protection map"
                );
                true
            } else {
                false
            }
        } else {
            false
        };
        if !guardian_live {
            let program: &mut SchedClassifier = self
                .ebpf
                .program_mut("xgateway_guard")
                .context("guard program missing")?
                .try_into()?;
            if program.info().is_err() {
                program.load().context("verify TCP protection program")?;
            }
            let id = program.attach_with_options(
                interface,
                TcAttachType::Ingress,
                TcAttachOptions::TcxOrder(LinkOrder::last()),
            )?;
            let fd: FdLink = program.take_link(id)?.try_into()?;
            let pinned = fd.pin(&pending).context("pin repaired TCP protection")?;
            let fd: FdLink = pinned.into();
            let link: SchedClassifierLink = fd.try_into()?;
            // Atomic bpffs rename publishes the new pin. If interrupted, the
            // pending pin survives and the next reconciliation adopts it.
            std::fs::rename(&pending, &pin).context("publish repaired TCP protection pin")?;
            self.guard_link = Some(link);
        }
        let attached = SchedClassifier::query_tcx(interface, TcAttachType::Ingress)?.1;
        let guard_id = link_info(self.guard_link.as_ref().context("guardian missing")?)?.prog_id;
        let classifier_live = if let Some(link) = &self.link {
            let info = link_info(link)?;
            ensure!(
                info.ifindex == 0 || info.ifindex == ifindex,
                "classifier belongs to another interface"
            );
            let ordinary = attached
                .iter()
                .position(|program| program.id() == info.prog_id);
            let protection = attached.iter().position(|program| program.id() == guard_id);
            info.ifindex == ifindex
                && ordinary
                    .zip(protection)
                    .is_some_and(|(ordinary, protection)| ordinary < protection)
        } else {
            false
        };
        if !classifier_live {
            self.link.take();
            let program: &mut SchedClassifier = self
                .ebpf
                .program_mut("xgateway_ingress")
                .context("ingress program missing")?
                .try_into()?;
            if program.info().is_err() {
                program.load().context("verify TCP/UDP classifier")?;
            }
            let id = program.attach_with_options(
                interface,
                TcAttachType::Ingress,
                TcAttachOptions::TcxOrder(LinkOrder::first()),
            )?;
            self.link = Some(program.take_link(id)?);
        }
        self.attached_interface = Some(interface.to_owned());
        let observed = self.host_metadata()?;
        ensure!(
            observed.classifier_attached && observed.protection_attached,
            "repaired TCX attachment could not be verified"
        );
        Ok(())
    }

    pub fn detach(&mut self) {
        self.link.take();
    }
}

#[repr(C)]
#[derive(Default)]
pub(super) struct LinkMetadata {
    link_type: u32,
    pub(super) id: u32,
    pub(super) prog_id: u32,
    _pad: u32,
    pub(super) ifindex: u32,
    attach_type: u32,
}
pub(super) fn link_info(link: &SchedClassifierLink) -> Result<LinkMetadata> {
    #[repr(C)]
    struct InfoAttr {
        bpf_fd: u32,
        info_len: u32,
        info: u64,
    }
    let mut info = LinkMetadata::default();
    let mut attr = InfoAttr {
        bpf_fd: link.fd()?.as_raw_fd() as u32,
        info_len: std::mem::size_of::<LinkMetadata>() as u32,
        info: (&mut info as *mut LinkMetadata) as u64,
    };
    ensure!(
        unsafe {
            libc::syscall(
                libc::SYS_bpf,
                15u32,
                &mut attr as *mut InfoAttr,
                std::mem::size_of::<InfoAttr>(),
            )
        } == 0,
        "BPF link metadata: {}",
        std::io::Error::last_os_error()
    );
    Ok(info)
}
