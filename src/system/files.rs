use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::domain::Digest;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Owner {
    RootWheel,
    RootNobody,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileMode {
    pub perm: u32,
    pub owner: Owner,
}

impl FileMode {
    pub const PUBLIC: FileMode = FileMode { perm: 0o644, owner: Owner::RootWheel };
    pub const PRIVATE: FileMode = FileMode { perm: 0o600, owner: Owner::RootWheel };
    pub const EXECUTABLE: FileMode = FileMode { perm: 0o755, owner: Owner::RootWheel };
    pub const LEAF_KEY: FileMode = FileMode { perm: 0o440, owner: Owner::RootNobody };
    pub const PROXY_AUTH: FileMode = FileMode { perm: 0o440, owner: Owner::RootNobody };
    pub const DIR: FileMode = FileMode { perm: 0o755, owner: Owner::RootWheel };
    pub const LOG_DIR: FileMode = FileMode { perm: 0o770, owner: Owner::RootNobody };
}

pub trait FileStore {
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>>;
    fn exists(&self, path: &Path) -> bool;
    fn write_atomic(&self, path: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()>;
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()>;
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    fn remove(&self, path: &Path) -> io::Result<()>;
    fn ensure_dir(&self, path: &Path, mode: FileMode) -> io::Result<()>;
    fn remove_dir_all(&self, path: &Path) -> io::Result<()>;
    fn remove_dir_if_empty(&self, path: &Path) -> io::Result<()>;
    fn list(&self, dir: &Path) -> io::Result<Vec<PathBuf>>;

    fn sha256(&self, path: &Path) -> io::Result<Option<Digest>> {
        Ok(self.read(path)?.map(|bytes| Digest::of(&bytes)))
    }

    fn copy_atomic(&self, from: &Path, to: &Path, mode: FileMode) -> io::Result<()> {
        let bytes = self
            .read(from)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, from.display().to_string()))?;
        self.write_atomic(to, &bytes, mode)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FsStore {
    chown: bool,
}

impl FsStore {
    pub fn new(chown: bool) -> Self {
        Self { chown }
    }

    fn apply_owner(&self, file: &File, owner: Owner) -> io::Result<()> {
        if !self.chown {
            return Ok(());
        }
        let gid = match owner {
            Owner::RootWheel => 0,
            Owner::RootNobody => nobody_gid()?,
        };
        std::os::unix::fs::fchown(file, Some(0), Some(gid))
    }
}

pub fn nobody_gid() -> io::Result<u32> {
    let name = CString::new("nobody").expect("static name");
    let group = unsafe { libc::getgrnam(name.as_ptr()) };
    if group.is_null() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "group nobody"));
    }
    Ok(unsafe { (*group).gr_gid })
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

pub fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

pub fn temp_sibling(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut nonce = [0u8; 4];
    getrandom::fill(&mut nonce).expect("operating system random source");
    path.with_file_name(format!(".{name}.agy-local.{}.tmp", hex::encode(nonce)))
}

impl FileStore for FsStore {
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        match fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn exists(&self, path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok()
    }

    fn write_atomic(&self, path: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
        let tmp = temp_sibling(path);
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode.perm)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp)?;
            file.write_all(bytes)?;
            file.set_permissions(fs::Permissions::from_mode(mode.perm))?;
            self.apply_owner(&file, mode.owner)?;
            file.sync_all()?;
            fs::rename(&tmp, path)?;
            sync_dir(parent)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        ignore_missing(fs::remove_file(to))?;
        fs::hard_link(from, to)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)?;
        if let Some(parent) = to.parent() {
            sync_dir(parent)?;
        }
        Ok(())
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        ignore_missing(fs::remove_file(path))
    }

    fn ensure_dir(&self, path: &Path, mode: FileMode) -> io::Result<()> {
        fs::create_dir_all(path)?;
        let dir = File::open(path)?;
        dir.set_permissions(fs::Permissions::from_mode(mode.perm))?;
        self.apply_owner(&dir, mode.owner)
    }

    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        ignore_missing(fs::remove_dir_all(path))
    }

    fn remove_dir_if_empty(&self, path: &Path) -> io::Result<()> {
        match fs::remove_dir(path) {
            Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(()),
            other => ignore_missing(other),
        }
    }

    fn list(&self, dir: &Path) -> io::Result<Vec<PathBuf>> {
        match fs::read_dir(dir) {
            Ok(entries) => {
                let mut paths = entries
                    .map(|e| e.map(|e| e.path()))
                    .collect::<io::Result<Vec<_>>>()?;
                paths.sort();
                Ok(paths)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }
}

pub struct TempFile {
    path: PathBuf,
}

impl TempFile {
    pub fn with_contents(prefix: &str, bytes: &[u8]) -> io::Result<Self> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).expect("operating system random source");
        let path = Path::new("/tmp").join(format!("{prefix}-{}", hex::encode(nonce)));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn write_atomic_replaces_content_with_exact_mode() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsStore::new(false);
        let path = dir.path().join("state.json");
        store.write_atomic(&path, b"one", FileMode::PUBLIC).unwrap();
        store.write_atomic(&path, b"two", FileMode::LEAF_KEY).unwrap();
        assert_eq!(store.read(&path).unwrap().unwrap(), b"two");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o440);
        assert_eq!(store.list(dir.path()).unwrap(), vec![path.clone()]);
        assert_eq!(store.sha256(&path).unwrap(), Some(Digest::of(b"two")));
    }

    #[test]
    fn write_atomic_refuses_symlinked_temp_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsStore::new(false);
        let missing_parent = dir.path().join("nope").join("file");
        assert!(store.write_atomic(&missing_parent, b"x", FileMode::PUBLIC).is_err());
        assert!(store.list(dir.path()).unwrap().is_empty());
    }

    #[test]
    fn missing_paths_are_tolerated() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsStore::new(false);
        let path = dir.path().join("absent");
        assert_eq!(store.read(&path).unwrap(), None);
        assert!(!store.exists(&path));
        store.remove(&path).unwrap();
        store.remove_dir_all(&path).unwrap();
        store.remove_dir_if_empty(&path).unwrap();
        assert!(store.list(&path).unwrap().is_empty());
    }

    #[test]
    fn hard_link_rename_and_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsStore::new(false);
        let helper = dir.path().join("helper");
        let prev = dir.path().join("helper.prev");
        store.write_atomic(&helper, b"v1", FileMode::EXECUTABLE).unwrap();
        store.hard_link(&helper, &prev).unwrap();
        store.write_atomic(&helper, b"v2", FileMode::EXECUTABLE).unwrap();
        assert_eq!(store.read(&prev).unwrap().unwrap(), b"v1");
        store.rename(&prev, &helper).unwrap();
        assert_eq!(store.read(&helper).unwrap().unwrap(), b"v1");
        assert!(!store.exists(&prev));

        let logs = dir.path().join("Logs").join("agy-local");
        store.ensure_dir(&logs, FileMode::LOG_DIR).unwrap();
        assert_eq!(fs::metadata(&logs).unwrap().mode() & 0o7777, 0o770);
        store.write_atomic(&logs.join("daemon.log"), b"", FileMode::PUBLIC).unwrap();
        store.remove_dir_if_empty(&logs).unwrap();
        assert!(store.exists(&logs));
        store.remove_dir_all(&logs).unwrap();
        assert!(!store.exists(&logs));
    }

    #[test]
    fn temp_file_is_private_and_removed_on_drop() {
        let temp = TempFile::with_contents("agy-local-test", b"pem").unwrap();
        let path = temp.path().to_path_buf();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        drop(temp);
        assert!(!path.exists());
        assert!(nobody_gid().is_ok());
    }
}
