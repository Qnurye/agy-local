use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{FlockOperation, Mode, OFlags};

pub const RETRY_INTERVAL: Duration = Duration::from_millis(200);
pub const NOTICE_AFTER: Duration = Duration::from_secs(1);
pub const BUSY_AFTER: Duration = Duration::from_secs(120);

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error("another agy-local command still holds the lock after {0:?}")]
    Busy(Duration),
    #[error("cannot lock {path}: {source}")]
    Io { path: String, source: io::Error },
}

#[derive(Debug)]
pub struct LockGuard {
    _fd: OwnedFd,
    path: PathBuf,
}

impl LockGuard {
    pub fn unlink(&self) -> io::Result<()> {
        match std::fs::remove_file(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

pub fn acquire(path: &Path, timeout: Duration, on_wait: &dyn Fn()) -> Result<LockGuard, LockError> {
    let started = Instant::now();
    let mut notified = false;
    let io_error = |source: io::Error| LockError::Io {
        path: path.display().to_string(),
        source,
    };
    loop {
        let fd = rustix::fs::open(
            path,
            OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o644),
        )
        .map_err(|e| io_error(e.into()))?;
        loop {
            match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => break,
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    let waited = started.elapsed();
                    if waited >= timeout {
                        return Err(LockError::Busy(waited));
                    }
                    if !notified && waited >= NOTICE_AFTER {
                        notified = true;
                        on_wait();
                    }
                    std::thread::sleep(RETRY_INTERVAL.min(timeout.saturating_sub(waited)));
                }
                Err(e) => return Err(io_error(e.into())),
            }
        }
        let held = rustix::fs::fstat(&fd).map_err(|e| io_error(e.into()))?;
        match rustix::fs::stat(path) {
            Ok(current) if current.st_ino == held.st_ino && current.st_dev == held.st_dev => {
                return Ok(LockGuard {
                    _fd: fd,
                    path: path.to_path_buf(),
                });
            }
            Ok(_) | Err(rustix::io::Errno::NOENT) => continue,
            Err(e) => return Err(io_error(e.into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn second_holder_waits_then_reports_busy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agy-local.lock");
        let first = acquire(&path, BUSY_AFTER, &|| {}).unwrap();
        let waited = Cell::new(false);
        let error = acquire(&path, Duration::from_millis(1300), &|| waited.set(true)).unwrap_err();
        assert!(matches!(error, LockError::Busy(_)));
        assert!(waited.get());
        drop(first);
        assert!(acquire(&path, Duration::from_millis(450), &|| {}).is_ok());
    }

    #[test]
    fn replaced_lock_file_is_reopened() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agy-local.lock");
        let first = acquire(&path, BUSY_AFTER, &|| {}).unwrap();
        std::fs::remove_file(&path).unwrap();
        let second = acquire(&path, Duration::from_millis(450), &|| {}).unwrap();
        drop((first, second));
    }

    #[test]
    fn unlinking_while_held_keeps_commands_serialized() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agy-local.lock");
        let uninstall = acquire(&path, BUSY_AFTER, &|| {}).unwrap();
        let (acquired, wait) = std::sync::mpsc::channel();
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let queued = path.clone();
        let start = std::thread::spawn(move || {
            let guard = acquire(&queued, BUSY_AFTER, &|| {}).unwrap();
            acquired.send(()).unwrap();
            hold.recv().unwrap();
            drop(guard);
        });
        std::thread::sleep(Duration::from_millis(300));
        uninstall.unlink().unwrap();
        uninstall.unlink().unwrap();
        drop(uninstall);
        wait.recv().unwrap();
        let third = acquire(&path, Duration::from_millis(600), &|| {});
        release.send(()).unwrap();
        start.join().unwrap();
        assert!(matches!(third, Err(LockError::Busy(_))), "two commands held the lock at once");
    }

    #[test]
    fn symlinked_lock_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere");
        let path = dir.path().join("agy-local.lock");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(matches!(
            acquire(&path, Duration::from_millis(100), &|| {}),
            Err(LockError::Io { .. })
        ));
        assert!(!target.exists());
    }
}
