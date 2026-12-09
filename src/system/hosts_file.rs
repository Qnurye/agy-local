use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use super::files::sync_dir;
use super::{HostsFile, SysError};
use crate::domain::Digest;

pub const TEMP_NAME: &str = ".hosts.agy-local.tmp";

#[derive(Clone, Debug)]
pub struct SystemHosts {
    path: PathBuf,
}

impl SystemHosts {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl HostsFile for SystemHosts {
    fn read(&self) -> io::Result<Vec<u8>> {
        fs::read(&self.path)
    }

    fn replace(&self, expected: &Digest, contents: &[u8]) -> Result<(), SysError> {
        let target = fs::canonicalize(&self.path)?;
        let metadata = fs::metadata(&target)?;
        let parent = target
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "hosts has no parent"))?;
        let tmp = parent.join(TEMP_NAME);
        let _ = fs::remove_file(&tmp);
        let perm = metadata.mode() & 0o7777;
        let staged = (|| -> Result<(), SysError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(perm)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp)?;
            file.write_all(contents)?;
            file.set_permissions(fs::Permissions::from_mode(perm))?;
            if super::privilege::is_root() {
                std::os::unix::fs::fchown(&file, Some(metadata.uid()), Some(metadata.gid()))?;
            }
            file.sync_all()?;
            if Digest::of(&fs::read(&target)?) != *expected {
                return Err(SysError::Concurrent);
            }
            fs::rename(&tmp, &target)?;
            sync_dir(parent)?;
            Ok(())
        })();
        if staged.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        staged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_swaps_content_through_symlink_and_keeps_mode() {
        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("private/etc");
        fs::create_dir_all(&private).unwrap();
        let real = private.join("hosts");
        fs::write(&real, b"127.0.0.1 localhost\n").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();
        let link = dir.path().join("etc-hosts");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let hosts = SystemHosts::new(link.clone());
        let before = hosts.read().unwrap();
        hosts
            .replace(&Digest::of(&before), b"127.0.0.1 localhost\n::1 x.example.com\n")
            .unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&real).unwrap(), b"127.0.0.1 localhost\n::1 x.example.com\n");
        assert_eq!(fs::metadata(&real).unwrap().mode() & 0o7777, 0o644);
        assert!(!private.join(TEMP_NAME).exists());
    }

    #[test]
    fn replace_detects_concurrent_modification() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        fs::write(&path, b"a\n").unwrap();
        let hosts = SystemHosts::new(path.clone());
        let stale = Digest::of(b"a\n");
        fs::write(&path, b"b\n").unwrap();
        assert!(matches!(hosts.replace(&stale, b"c\n"), Err(SysError::Concurrent)));
        assert_eq!(fs::read(&path).unwrap(), b"b\n");
        assert!(!dir.path().join(TEMP_NAME).exists());
    }
}
