//! Repair owned TCX links while preserving maps and the pinned guardian.
use super::{
    Bpf,
    query::{BPF_TCX_INGRESS, ingress_program_ids, program_map_ids},
    schema::map_data,
};
use anyhow::{Context, Result, bail, ensure};
use aya::programs::{
    MultiProgLink, SchedClassifier, TcAttachType,
    links::{FdLink, LinkOrder, PinnedLink},
    tc::{SchedClassifierLink, TcAttachOptions},
};
use std::{os::fd::AsRawFd, os::unix::fs::PermissionsExt, path::PathBuf};

impl Bpf {
    /// Socket bindings and network cleanup still belong to the startup instance.
    /// Reattaching BPF alone cannot safely adopt a newly created device.
    pub fn validate_interface_instances(&self) -> Result<()> {
        for (interface, expected) in &self.lan_interfaces {
            let actual = interface_index(interface)?;
            ensure!(
                actual == *expected,
                "restart_required: LAN interface {interface} instance changed ({expected} -> {actual})"
            );
        }
        Ok(())
    }

    pub fn classifier_attached(&self) -> bool {
        !self.attached_interfaces.is_empty()
            && self.attached_interfaces.iter().all(|interface| {
                self.interface_metadata(interface)
                    .is_ok_and(|metadata| metadata.classifier_attached)
            })
    }

    pub fn udp_termination_supported(&self) -> bool {
        self.classifier_attached()
    }

    pub fn attach(&mut self, interface: &str) -> Result<()> {
        ensure!(!self.links.contains_key(interface), "tcx already attached");
        self.reconcile_attachment(interface)
    }

    pub fn attach_interfaces(&mut self, interfaces: &[String]) -> Result<()> {
        ensure!(self.links.is_empty(), "tcx already attached");
        self.reconcile_attachments(interfaces)
    }

    pub fn reconcile_attachments(&mut self, interfaces: &[String]) -> Result<()> {
        validate_interfaces(interfaces)?;
        let targets = interfaces.iter().cloned().collect();
        ensure!(
            self.attached_interfaces.is_empty() || self.attached_interfaces == targets,
            "LAN attachment topology changes require a daemon restart"
        );
        // Register every target before attaching the first one. A partial
        // failure must never advertise termination support for the whole LAN.
        self.attached_interfaces = targets;
        for interface in interfaces {
            self.reconcile_attachment(interface)?;
        }
        Ok(())
    }

    /// Validate the previous program through its pin, then atomically update its
    /// live link. The shared protection maps and TCX slot survive replacement.
    pub fn reconcile_attachment(&mut self, interface: &str) -> Result<()> {
        let mut interfaces: Vec<_> = self.attached_interfaces.iter().cloned().collect();
        if !self.attached_interfaces.contains(interface) {
            interfaces.push(interface.to_owned());
        }
        validate_interfaces(&interfaces)?;
        self.attached_interfaces.insert(interface.to_owned());
        let ifindex = interface_index(interface)?;
        ensure!(ifindex != 0, "LAN interface {interface} is unavailable");
        validate_interface_instance(self.lan_interfaces.get(interface).copied(), ifindex)?;
        self.publish_interface_config(interface, ifindex)?;
        let egress_live = if let Some(link) = self.egress_links.get(interface) {
            let info = link_info(link)?;
            info.ifindex == ifindex
                && super::query::egress_program_ids(interface)?.contains(&info.prog_id)
        } else {
            false
        };
        if !egress_live {
            self.egress_links.remove(interface);
            let program: &mut SchedClassifier = self
                .ebpf
                .program_mut("xgateway_egress")
                .context("traffic egress program missing; rebuild the eBPF object")?
                .try_into()?;
            if program.fd().is_err() {
                program.load().context("verify traffic egress program")?;
            }
            let id = program.attach_with_options(
                interface,
                TcAttachType::Egress,
                TcAttachOptions::TcxOrder(LinkOrder::first()),
            )?;
            self.egress_links
                .insert(interface.to_owned(), program.take_link(id)?);
        }
        let pin = self.guard_pin_root.join(format!("guard-{interface}"));
        let pending = self
            .guard_pin_root
            .join(format!("guard-{interface}-pending"));
        if !self.guard_links.contains_key(interface) && pin.exists() {
            let fd: FdLink = PinnedLink::from_pin(&pin)?.into();
            self.guard_links
                .insert(interface.to_owned(), fd.try_into()?);
        }
        let guard_map = map_data(self.ebpf.map("TCP_GUARD").context("TCP_GUARD missing")?)?
            .info()?
            .id();
        if pending.exists() {
            let fd: FdLink = PinnedLink::from_pin(&pending)?.into();
            let link: SchedClassifierLink = fd.try_into()?;
            let metadata = link_info(&link)?;
            validate_guard_link(&metadata, ifindex)?;
            if metadata.ifindex == 0 {
                std::fs::remove_file(&pending)?;
            } else {
                ensure!(
                    ingress_program_ids(interface)?.contains(&metadata.prog_id),
                    "pending guardian is not attached"
                );
                let program_pin =
                    self.validate_guard_pin(interface, metadata.prog_id, guard_map)?;
                self.publish_guard_program_pin(interface, &program_pin)?;
                std::fs::rename(&pending, &pin).context("publish recovered guardian pin")?;
                self.guard_links.insert(interface.to_owned(), link);
            }
        }
        let attached = ingress_program_ids(interface)?;
        let guardian_live = if let Some(link) = self.guard_links.get(interface) {
            let metadata = link_info(link)?;
            validate_guard_link(&metadata, ifindex)?;
            if metadata.ifindex == ifindex {
                ensure!(
                    attached.contains(&metadata.prog_id),
                    "guardian attachment is inconsistent"
                );
                let program_pin =
                    self.validate_guard_pin(interface, metadata.prog_id, guard_map)?;
                self.publish_guard_program_pin(interface, &program_pin)?;
                true
            } else {
                false
            }
        } else {
            false
        };
        let guard_id = {
            let program = self.guard_program()?;
            if program.fd().is_err() {
                program.load().context("verify TCP protection program")?;
            }
            program.info()?.id()
        };
        if guardian_live {
            let current_id = link_info(
                self.guard_links
                    .get(interface)
                    .context("guardian missing")?,
            )?
            .prog_id;
            if current_id != guard_id {
                self.stage_guard_program_pin(interface)?;
                let link = self
                    .guard_links
                    .remove(interface)
                    .context("guardian missing")?;
                // Failure closes only this FD; the old link pin keeps protection
                // alive. Success changes the existing slot without detaching it.
                let program = self.guard_program()?;
                let id = program
                    .attach_to_link(link)
                    .context("update pinned TCP protection")?;
                let link = program.take_link(id)?;
                self.guard_links.insert(interface.to_owned(), link);
                self.publish_guard_program_pin(
                    interface,
                    &self
                        .guard_pin_root
                        .join(format!("program-{interface}-pending")),
                )?;
            }
        } else {
            self.stage_guard_program_pin(interface)?;
            let program = self.guard_program()?;
            let id = program.attach_with_options(
                interface,
                TcAttachType::Ingress,
                TcAttachOptions::TcxOrder(LinkOrder::last()),
            )?;
            let fd: FdLink = program.take_link(id)?.try_into()?;
            let pinned = fd.pin(&pending).context("pin repaired TCP protection")?;
            let fd: FdLink = pinned.into();
            let link: SchedClassifierLink = fd.try_into()?;
            self.publish_guard_program_pin(
                interface,
                &self
                    .guard_pin_root
                    .join(format!("program-{interface}-pending")),
            )?;
            std::fs::rename(&pending, &pin).context("publish repaired guardian pin")?;
            self.guard_links.insert(interface.to_owned(), link);
        }
        let attached = ingress_program_ids(interface)?;
        let guard_id = link_info(
            self.guard_links
                .get(interface)
                .context("guardian missing")?,
        )?
        .prog_id;
        let classifier_live = if let Some(link) = self.links.get(interface) {
            let info = link_info(link)?;
            ensure!(
                info.ifindex == 0 || info.ifindex == ifindex,
                "classifier belongs to another interface"
            );
            let ordinary = attached.iter().position(|id| *id == info.prog_id);
            let protection = attached.iter().position(|id| *id == guard_id);
            info.ifindex == ifindex
                && ordinary
                    .zip(protection)
                    .is_some_and(|(ordinary, protection)| ordinary < protection)
        } else {
            false
        };
        if !classifier_live {
            self.links.remove(interface);
            let program: &mut SchedClassifier = self
                .ebpf
                .program_mut("xgateway_ingress")
                .context("ingress program missing")?
                .try_into()?;
            if program.fd().is_err() {
                program.load().context("verify TCP/UDP classifier")?;
            }
            let id = program.attach_with_options(
                interface,
                TcAttachType::Ingress,
                TcAttachOptions::TcxOrder(LinkOrder::first()),
            )?;
            self.links
                .insert(interface.to_owned(), program.take_link(id)?);
        }
        let observed = self.interface_metadata(interface)?;
        ensure!(
            observed.classifier_attached
                && observed.protection_attached
                && observed.traffic_egress_attached,
            "repaired TCX attachment could not be verified"
        );
        Ok(())
    }

    fn guard_program(&mut self) -> Result<&mut SchedClassifier> {
        Ok(self
            .ebpf
            .program_mut("xgateway_guard")
            .context("guard program missing")?
            .try_into()?)
    }

    fn validate_guard_pin(&self, interface: &str, id: u32, guard_map: u32) -> Result<PathBuf> {
        for name in [
            format!("program-{interface}"),
            format!("program-{interface}-pending"),
        ] {
            let pin = self.guard_pin_root.join(name);
            if !pin.exists() {
                continue;
            }
            let program =
                SchedClassifier::from_pin(&pin).context("open pinned guardian program")?;
            if program.info()?.id() != id {
                continue;
            }
            ensure!(
                program_map_ids(&program)?.contains(&guard_map),
                "pinned guardian refers to a different TCP_GUARD map; preserve existing pins"
            );
            return Ok(pin);
        }
        bail!(
            "guardian program pin for {interface} is missing or mismatched; stop xgateway and run xgatewayd --migrate-guardian-pins as root before starting; existing protection was preserved"
        )
    }

    fn stage_guard_program_pin(&mut self, interface: &str) -> Result<()> {
        let staging = self
            .guard_pin_root
            .join(format!("staging-guardian-{interface}"));
        let pending = self
            .guard_pin_root
            .join(format!("program-{interface}-pending"));
        if staging.exists() {
            std::fs::remove_file(&staging)?;
        }
        self.guard_program()?
            .pin(&staging)
            .context("pin current guardian program")?;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(staging, pending).context("stage guardian program pin")?;
        Ok(())
    }

    fn publish_guard_program_pin(&self, interface: &str, source: &std::path::Path) -> Result<()> {
        let target = self.guard_pin_root.join(format!("program-{interface}"));
        if source != target {
            std::fs::rename(source, target).context("publish guardian program pin")?;
        }
        Ok(())
    }

    pub fn detach(&mut self) {
        self.links.clear();
        self.egress_links.clear();
    }
}

pub(super) fn validate_interface_instance(expected: Option<u32>, actual: u32) -> Result<()> {
    ensure!(
        expected.is_none_or(|expected| expected == actual),
        "restart_required: LAN interface instance changed"
    );
    Ok(())
}

pub(super) fn interface_index(interface: &str) -> Result<u32> {
    let name = std::ffi::CString::new(interface)?;
    Ok(unsafe { libc::if_nametoindex(name.as_ptr()) })
}

pub(super) fn validate_interfaces(interfaces: &[String]) -> Result<()> {
    ensure!(
        !interfaces.is_empty() && interfaces.len() <= xgateway_common::MAX_LANS as usize,
        "configure between 1 and {} LAN interfaces",
        xgateway_common::MAX_LANS
    );
    let mut names = std::collections::BTreeSet::new();
    for interface in interfaces {
        ensure!(
            !interface.is_empty()
                && interface.len() < libc::IFNAMSIZ
                && !interface.contains(['/', '\0'])
                && interface != "."
                && interface != "..",
            "invalid LAN interface name {interface}"
        );
        ensure!(
            names.insert(interface.as_str()),
            "duplicate LAN interface {interface}"
        );
    }
    for interface in interfaces {
        ensure!(
            !names.contains(format!("{interface}-pending").as_str()),
            "LAN interface names conflict with persistent guardian pins"
        );
    }
    Ok(())
}

pub(super) fn validate_guard_link(info: &LinkMetadata, ifindex: u32) -> Result<()> {
    ensure!(
        info.ifindex == 0 || info.ifindex == ifindex,
        "guardian belongs to another interface"
    );
    ensure!(
        info.attach_type == BPF_TCX_INGRESS,
        "guardian is not a TCX ingress link"
    );
    Ok(())
}

#[repr(C)]
#[derive(Default)]
pub(super) struct LinkMetadata {
    pub(super) link_type: u32,
    pub(super) id: u32,
    pub(super) prog_id: u32,
    _pad: u32,
    pub(super) ifindex: u32,
    pub(super) attach_type: u32,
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
    // SAFETY: both stack structs remain valid and writable for this syscall.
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
