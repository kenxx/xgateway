//! Explicit, offline migration of legacy guard link pins to program pins.
//!
//! This is the only recovery path allowed to open programs by ID. The daemon
//! must use the resulting program pins and must never call this implicitly.
use super::{attachment::link_info, query::BPF_TCX_INGRESS};
use anyhow::{Context, Result, bail, ensure};
use aya::{
    maps::{MapData, MapType},
    programs::{
        SchedClassifier, TcAttachType,
        links::{FdLink, PinnedLink},
        tc::SchedClassifierLink,
    },
};
use std::{
    ffi::{CStr, CString},
    fs::{DirBuilder, OpenOptions, Permissions},
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd},
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
};

/// Pin each live legacy guardian's actual program without changing its link.
///
/// Run as root, with the service stopped and CAP_SYS_ADMIN available. Returns
/// the number of newly published program pins; matching existing pins are
/// accepted, and conflicting pins are never overwritten.
pub fn migrate_guardian_pins() -> Result<usize> {
    // SAFETY: geteuid has no arguments or memory preconditions.
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "guardian migration requires root"
    );
    let namespace = std::fs::metadata("/proc/self/ns/net")?.ino();
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create("/run/xgateway")
        .context("create gateway runtime directory")?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(format!("/run/xgateway/guard-v2-{namespace}.lock"))
        .context("open guardian migration owner lock")?;
    ensure!(
        lock.metadata()?.uid() == 0,
        "guardian owner lock is not root-owned"
    );
    // SAFETY: lock remains open until this function returns.
    ensure!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "another gateway owns TCP protection in this network namespace; stop the service before migration"
    );

    let pin_base = std::env::var_os("XGATEWAY_GUARD_PIN_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/sys/fs/bpf"));
    let root = pin_base.join(format!("xgateway-guard-v2-{namespace}"));
    if !root
        .try_exists()
        .context("inspect guardian pin directory")?
    {
        return Ok(0);
    }
    let directory = std::fs::symlink_metadata(&root)?;
    ensure!(
        directory.is_dir() && directory.uid() == 0 && directory.mode() & 0o022 == 0,
        "guardian pin directory must be a root-owned directory without group or other write access"
    );

    let mut entries = std::fs::read_dir(&root)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    let mut candidates = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("guard-") {
            continue;
        }
        let path = entry.path();
        require_root_pin(&path)?;
        let fd: FdLink = PinnedLink::from_pin(&path)
            .with_context(|| format!("open guardian link {}", path.display()))?
            .into();
        let link: SchedClassifierLink = fd.try_into().context("guardian pin is not a TCX link")?;
        let metadata = link_info(&link)?;
        ensure!(
            metadata.attach_type == BPF_TCX_INGRESS,
            "guardian link is not TCX ingress"
        );
        if metadata.ifindex == 0 {
            // A detached link no longer protects traffic and cannot be updated.
            // Leave its pin for the daemon's existing attachment repair path.
            continue;
        }
        let mut interface = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: interface has the IF_NAMESIZE bytes required by this API.
        let resolved = unsafe { libc::if_indextoname(metadata.ifindex, interface.as_mut_ptr()) };
        if resolved.is_null() {
            return Err(io::Error::last_os_error()).context("resolve guardian interface");
        }
        // SAFETY: successful if_indextoname writes a NUL-terminated name.
        let interface = unsafe { CStr::from_ptr(interface.as_ptr()) }
            .to_str()
            .context("guardian interface name is not UTF-8")?;
        let ordinary_name = format!("guard-{interface}");
        let pending_name = format!("guard-{interface}-pending");
        let suffix = if name == ordinary_name {
            ""
        } else if name == pending_name {
            "-pending"
        } else {
            bail!(
                "guardian pin {} belongs to interface {interface}",
                path.display()
            );
        };
        candidates.push((
            link,
            interface.to_owned(),
            root.join(format!("program-{interface}{suffix}")),
        ));
    }
    if candidates.is_empty() {
        return Ok(0);
    }

    // Never create or replace maps while migrating an existing guardian.
    let guard_path = root.join("TCP_GUARD");
    let meta_path = root.join("GUARD_META");
    require_root_pin(&guard_path)?;
    require_root_pin(&meta_path)?;
    let guard = MapData::from_pin(&guard_path).context("open existing TCP_GUARD pin")?;
    let meta = MapData::from_pin(&meta_path).context("open existing GUARD_META pin")?;
    for (map, expected_type, key, value, capacity, flags) in [
        (
            &guard,
            MapType::Hash,
            16,
            32,
            xgateway_common::GUARD_CAPACITY,
            1,
        ),
        (&meta, MapType::Array, 4, 16, 1, 0),
    ] {
        let info = map.info()?;
        ensure!(
            info.map_type()? == expected_type
                && (
                    info.key_size(),
                    info.value_size(),
                    info.max_entries(),
                    info.map_flags()
                ) == (key, value, capacity, flags),
            "existing guardian map schema is incompatible; migration left maps and links intact"
        );
    }
    let guard_id = guard.info()?.id();
    let mut prepared = Vec::new();
    for (link, interface, destination) in candidates {
        let metadata = link_info(&link)?;
        ensure!(metadata.ifindex != 0, "guardian detached during migration");
        // Aya opens these program IDs with CAP_SYS_ADMIN. Keep this operation
        // confined to the explicitly requested, offline migration command.
        let programs = SchedClassifier::query_tcx(&interface, TcAttachType::Ingress)?.1;
        let info = programs
            .into_iter()
            .find(|info| info.id() == metadata.prog_id)
            .context("guardian program is not attached to this interface's TCX ingress")?;
        ensure!(
            info.map_ids()?.is_some_and(|ids| ids.contains(&guard_id)),
            "guardian uses a different TCP_GUARD map; migration left maps and links intact"
        );
        let fd = info
            .fd()
            .context("open legacy guardian program; migration requires CAP_SYS_ADMIN")?;
        prepared.push((link, fd, info.id(), destination));
    }

    let mut published = 0;
    for (link, fd, program_id, destination) in prepared {
        let metadata = link_info(&link)?;
        ensure!(
            metadata.ifindex != 0 && metadata.prog_id == program_id,
            "guardian changed during migration; retry with other BPF administration stopped"
        );
        if existing_program_matches(&destination, program_id)? {
            continue;
        }
        let temporary = root.join(format!(
            "migration-{}-{}-{:016x}",
            destination
                .file_name()
                .context("program pin has no filename")?
                .to_string_lossy(),
            std::process::id(),
            rand::random::<u64>(),
        ));
        pin_program(fd.as_fd(), &temporary)?;
        let temporary = TemporaryPin(temporary);
        std::fs::set_permissions(&temporary.0, Permissions::from_mode(0o600))
            .context("restrict migrated program pin permissions")?;
        match publish_without_replacement(&temporary.0, &destination) {
            Ok(()) => published += 1,
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                ensure!(
                    existing_program_matches(&destination, program_id)?,
                    "program pin disappeared during migration"
                );
            }
            Err(error) => return Err(error).context("publish migrated guardian program pin"),
        }
        // Closing either FD only releases our reference: the original link pin
        // remains present throughout every success, failure, and process exit.
        drop(fd);
    }
    Ok(published)
}

fn require_root_pin(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect existing guardian pin {}", path.display()))?;
    ensure!(
        metadata.is_file() && metadata.uid() == 0,
        "guardian pin {} must be a root-owned regular bpffs pin",
        path.display()
    );
    Ok(())
}

fn existing_program_matches(path: &Path, expected_id: u32) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("inspect existing guardian program pin"),
        Ok(_) => require_root_pin(path)?,
    }
    let program = SchedClassifier::from_pin(path).context("open existing guardian program pin")?;
    // ProgramInfo's generic INFO syscall cannot distinguish program/map ID
    // collisions on its own. Verify the pinned FD is actually a program FD.
    let details = std::fs::read_to_string(format!(
        "/proc/self/fdinfo/{}",
        program.fd()?.as_fd().as_raw_fd()
    ))?;
    ensure!(
        details.lines().any(|line| line
            .strip_prefix("prog_type:")
            .is_some_and(|value| value.trim() == "3")),
        "existing guardian program pin is not a SCHED_CLS program"
    );
    ensure!(
        program.info()?.id() == expected_id,
        "existing guardian program pin {} refers to a different program; refusing to overwrite",
        path.display()
    );
    std::fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(true)
}

fn pin_program(fd: BorrowedFd<'_>, path: &Path) -> Result<()> {
    // Linux union bpf_attr's BPF_OBJ_PIN member, including __aligned_u64.
    #[repr(C, align(8))]
    struct PinAttr {
        pathname: u64,
        bpf_fd: u32,
        file_flags: u32,
    }
    let path = CString::new(path.as_os_str().as_bytes())?;
    let attr = PinAttr {
        pathname: path.as_ptr() as u64,
        bpf_fd: fd.as_raw_fd() as u32,
        file_flags: 0,
    };
    // SAFETY: attr matches the kernel ABI; path and FD remain live for the call.
    let result =
        unsafe { libc::syscall(libc::SYS_bpf, 6u32, &attr, std::mem::size_of::<PinAttr>()) };
    if result != 0 {
        return Err(io::Error::last_os_error()).context("pin legacy guardian program");
    }
    Ok(())
}

fn publish_without_replacement(source: &Path, destination: &Path) -> io::Result<()> {
    let source = CString::new(source.as_os_str().as_bytes())?;
    let destination = CString::new(destination.as_os_str().as_bytes())?;
    // SAFETY: both paths remain live NUL-terminated strings for this call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct TemporaryPin(PathBuf);

impl Drop for TemporaryPin {
    fn drop(&mut self) {
        // This path was successfully created by this invocation. A crash may
        // leave it pinned, but it never replaces or removes an existing pin.
        let _ = std::fs::remove_file(&self.0);
    }
}
