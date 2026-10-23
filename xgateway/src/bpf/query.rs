//! Inspect attachments and held programs without opening programs by ID.

use anyhow::{Context, Result, bail, ensure};
use aya::programs::SchedClassifier;
use std::{
    ffi::CString,
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd},
};

// Linux v6.12 include/uapi/linux/bpf.h: enum bpf_cmd and enum bpf_attach_type.
// Neither libc nor the current rtnetlink reexports expose these BPF constants.
const BPF_PROG_QUERY: u32 = 16;
const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
pub(super) const BPF_TCX_INGRESS: u32 = 46;
const MAX_QUERY_ATTEMPTS: usize = 8;
// Application bound, not a kernel limit: BPF_PROG_BIND_MAP may append maps
// beyond the verifier's MAX_USED_MAPS limit. Cap this metadata buffer at 16 KiB.
const MAX_PROGRAM_MAP_IDS: usize = 4096;

// Linux v6.12 union bpf_attr.query. The explicit padding and struct alignment
// preserve __aligned_u64 fields on both 32-bit and 64-bit targets.
#[repr(C, align(8))]
#[derive(Default)]
struct QueryAttr {
    target_ifindex: u32,
    attach_type: u32,
    query_flags: u32,
    attach_flags: u32,
    prog_ids: u64,
    count: u32,
    _pad: u32,
    prog_attach_flags: u64,
    link_ids: u64,
    link_attach_flags: u64,
    revision: u64,
}

// Linux v6.12 union bpf_attr.info and the bpf_prog_info prefix through map_ids.
#[repr(C, align(8))]
struct InfoAttr {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

#[repr(C, align(8))]
#[derive(Default)]
struct ProgramMapInfo {
    program_type: u32,
    id: u32,
    tag: [u8; 8],
    jited_prog_len: u32,
    xlated_prog_len: u32,
    jited_prog_insns: u64,
    xlated_prog_insns: u64,
    load_time: u64,
    created_by_uid: u32,
    nr_map_ids: u32,
    map_ids: u64,
}

// These are ABI invariants, including on targets where u64 has 4-byte alignment.
const _: () = {
    assert!(std::mem::size_of::<QueryAttr>() == 64);
    assert!(std::mem::align_of::<QueryAttr>() == 8);
    assert!(std::mem::offset_of!(QueryAttr, prog_ids) == 16);
    assert!(std::mem::offset_of!(QueryAttr, count) == 24);
    assert!(std::mem::offset_of!(QueryAttr, prog_attach_flags) == 32);
    assert!(std::mem::offset_of!(QueryAttr, revision) == 56);
    assert!(std::mem::size_of::<InfoAttr>() == 16);
    assert!(std::mem::align_of::<InfoAttr>() == 8);
    assert!(std::mem::offset_of!(InfoAttr, info) == 8);
    assert!(std::mem::size_of::<ProgramMapInfo>() == 64);
    assert!(std::mem::align_of::<ProgramMapInfo>() == 8);
    assert!(std::mem::offset_of!(ProgramMapInfo, jited_prog_insns) == 24);
    assert!(std::mem::offset_of!(ProgramMapInfo, nr_map_ids) == 52);
    assert!(std::mem::offset_of!(ProgramMapInfo, map_ids) == 56);
};

/// Return the programs attached to TCX ingress in their execution order.
///
/// This is one successful kernel query's snapshot. It neither opens program
/// FDs nor prevents later attachment changes. Concurrent growth between the
/// count query and the ID query is retried a bounded number of times.
pub(super) fn ingress_program_ids(interface: &str) -> Result<Vec<u32>> {
    tcx_program_ids(interface, BPF_TCX_INGRESS)
}

pub(super) fn egress_program_ids(interface: &str) -> Result<Vec<u32>> {
    tcx_program_ids(interface, 47)
}

fn tcx_program_ids(interface: &str, attach_type: u32) -> Result<Vec<u32>> {
    let name = CString::new(interface).context("interface name contains a NUL byte")?;
    // SAFETY: name is a live, NUL-terminated string for this call.
    let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if ifindex == 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("resolve TCX interface {interface}"));
    }

    let mut ids = Vec::<u32>::new();
    for _ in 0..MAX_QUERY_ATTEMPTS {
        let mut attr = QueryAttr {
            target_ifindex: ifindex,
            attach_type,
            // TCX accepts no query flags; BPF_F_QUERY_EFFECTIVE is for cgroups.
            query_flags: 0,
            prog_ids: if ids.is_empty() {
                0
            } else {
                ids.as_mut_ptr() as u64
            },
            count: ids.len().try_into().context("too many TCX programs")?,
            ..QueryAttr::default()
        };
        // SAFETY: attr has the bpf_attr.query ABI, contains no uninitialized
        // padding, and remains writable for this synchronous syscall. prog_ids
        // is either null for the count query or points to count writable u32s;
        // the vector is not moved or resized until the syscall completes.
        let result = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_QUERY,
                &mut attr as *mut QueryAttr,
                std::mem::size_of::<QueryAttr>(),
            )
        };
        let count = attr.count as usize;
        if result == 0 {
            if count <= ids.len() {
                ids.truncate(count);
                return Ok(ids);
            }
            // A null prog_ids pointer asks only for the count, so success can
            // still require another query to fetch the actual IDs.
        } else {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ENOSPC) => {
                    // The kernel returns the required count even on ENOSPC.
                }
                _ => {
                    return Err(error)
                        .with_context(|| format!("query TCX ingress programs on {interface}"));
                }
            }
        }

        // Do not consume a partial ENOSPC result. Grow only when necessary;
        // another attach/detach may make the next query fit the current buffer.
        if count > ids.len() {
            ids.try_reserve(count - ids.len())
                .context("allocate TCX program ID query buffer")?;
            ids.resize(count, 0);
        }
    }

    bail!("TCX ingress attachments on {interface} kept changing during query")
}

/// Return map IDs using the FD already held by the loaded classifier.
///
/// BPF_PROG_BIND_MAP can append map associations after program loading. Reject
/// a changed count instead of accepting the kernel's truncated ID list.
pub(super) fn program_map_ids(program: &SchedClassifier) -> Result<Vec<u32>> {
    let fd = program.fd().context("get held BPF program FD")?.as_fd();
    let initial = program_map_info(fd, &mut []).context("query BPF program map count")?;
    let count = initial.nr_map_ids as usize;
    ensure!(
        count <= MAX_PROGRAM_MAP_IDS,
        "BPF program has {count} map IDs, exceeding the supported limit {MAX_PROGRAM_MAP_IDS}"
    );
    if count == 0 {
        return Ok(Vec::new());
    }

    let mut ids = Vec::new();
    ids.try_reserve_exact(count)
        .context("allocate BPF program map ID buffer")?;
    ids.resize(count, 0);
    let observed = program_map_info(fd, &mut ids).context("query BPF program map IDs")?;
    ensure!(
        observed.nr_map_ids == initial.nr_map_ids,
        "BPF program map associations changed during query"
    );
    Ok(ids)
}

fn program_map_info(fd: BorrowedFd<'_>, map_ids: &mut [u32]) -> Result<ProgramMapInfo> {
    // Reinitialize the entire prefix for every call. Reusing output would also
    // request JIT/translated instructions through the returned nonzero lengths.
    let mut info = ProgramMapInfo {
        nr_map_ids: map_ids.len().try_into().context("too many BPF map IDs")?,
        map_ids: if map_ids.is_empty() {
            0
        } else {
            map_ids.as_mut_ptr() as u64
        },
        ..ProgramMapInfo::default()
    };
    let mut attr = InfoAttr {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: std::mem::size_of::<ProgramMapInfo>() as u32,
        info: (&mut info as *mut ProgramMapInfo) as u64,
    };
    // SAFETY: both structs have the asserted UAPI layouts and no uninitialized
    // padding. info and its optional map_ids buffer remain writable and live
    // throughout the synchronous syscall; all instruction pointers are zero.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET_INFO_BY_FD,
            &mut attr as *mut InfoAttr,
            std::mem::size_of::<InfoAttr>(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error()).context("BPF_OBJ_GET_INFO_BY_FD");
    }
    ensure!(
        attr.info_len as usize >= std::mem::size_of::<ProgramMapInfo>(),
        "kernel returned incomplete BPF program map metadata"
    );
    Ok(info)
}
