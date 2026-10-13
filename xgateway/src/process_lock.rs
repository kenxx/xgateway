//! Advisory lock retained for the daemon lifetime; stale files are harmless.
use anyhow::{Context, Result};
use std::{
    fs::{File, OpenOptions},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};
pub struct ProcessLock {
    _file: File,
}
impl ProcessLock {
    pub fn acquire(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .context("open daemon lock")?;
        // Separate open file descriptions contend even in one process. The
        // kernel releases the lock when the fd closes or the process dies.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("another xgatewayd instance holds the network ownership lock");
        }
        Ok(Self { _file: file })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclusive_until_last_holder_exits() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lock");
        let first = ProcessLock::acquire(&path).unwrap();
        assert!(ProcessLock::acquire(&path).is_err());
        drop(first);
        assert!(ProcessLock::acquire(&path).is_ok());
    }
    #[test]
    fn refuses_symlink() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        std::fs::write(&target, b"keep").unwrap();
        let link = temp.path().join("lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(ProcessLock::acquire(&link).is_err());
        assert_eq!(std::fs::read(target).unwrap(), b"keep");
    }
}
