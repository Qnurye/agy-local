use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, ExitStatus};

use super::files::TempFile;
use crate::domain::ProxyUrl;

pub const SUDO: &str = "/usr/bin/sudo";
pub const CALLER_PROXY_FLAG: &str = "--caller-proxy";
pub const CALLER_PROXY_FILE_FLAG: &str = "--caller-proxy-file";
pub const MAX_CALLER_PROXY_BYTES: usize = 8192;
pub const PROXY_VARIABLES: [&str; 4] = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];

pub fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

pub fn caller_proxy<F>(lookup: F) -> Option<ProxyUrl>
where
    F: Fn(&str) -> Option<String>,
{
    PROXY_VARIABLES
        .iter()
        .filter_map(|name| lookup(name))
        .find_map(|value| ProxyUrl::parse(value.trim()).ok())
}

pub fn write_caller_proxy_file(proxy: &ProxyUrl) -> io::Result<TempFile> {
    TempFile::with_contents("agy-local-proxy", proxy.to_url().as_bytes())
}

pub fn read_and_unlink_caller_proxy_file(path: &Path) -> Result<ProxyUrl, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("cannot open caller proxy file {}: {e}", path.display()))?;
    let is_regular = file
        .metadata()
        .map_err(|e| format!("cannot inspect caller proxy file {}: {e}", path.display()))?
        .is_file();
    if !is_regular {
        return Err(format!("caller proxy file {} is not a regular file", path.display()));
    }
    let mut bytes = Vec::new();
    let read_result = file
        .take(MAX_CALLER_PROXY_BYTES as u64 + 1)
        .read_to_end(&mut bytes);
    let _ = fs::remove_file(path);
    read_result.map_err(|e| format!("cannot read caller proxy file {}: {e}", path.display()))?;
    if bytes.len() > MAX_CALLER_PROXY_BYTES {
        return Err(format!(
            "caller proxy file exceeds {MAX_CALLER_PROXY_BYTES} bytes"
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| "caller proxy file is not valid UTF-8".to_owned())?;
    ProxyUrl::parse(text.trim()).map_err(|e| e.to_string())
}

pub fn sudo_arguments(exe: &Path, args: &[OsString], caller_proxy_file: Option<&Path>) -> Vec<OsString> {
    let mut out: Vec<OsString> = vec!["--".into(), exe.as_os_str().to_owned()];
    out.extend(args.iter().cloned());
    if let Some(path) = caller_proxy_file {
        out.push(CALLER_PROXY_FILE_FLAG.into());
        out.push(path.as_os_str().to_owned());
    }
    out
}

#[derive(Debug, thiserror::Error)]
pub enum ElevationError {
    #[error("sudo authentication failed or was cancelled")]
    Refused,
    #[error("cannot run sudo: {0}")]
    Io(#[from] io::Error),
}

pub fn reexec_with_sudo(
    exe: &Path,
    args: &[OsString],
    caller_proxy: Option<&ProxyUrl>,
) -> Result<ExitStatus, ElevationError> {
    let validated = Command::new(SUDO).arg("-v").status()?;
    if !validated.success() {
        return Err(ElevationError::Refused);
    }
    let proxy_file = caller_proxy.map(write_caller_proxy_file).transpose()?;
    Ok(Command::new(SUDO)
        .args(sudo_arguments(exe, args, proxy_file.as_ref().map(TempFile::path)))
        .status()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn caller_proxy_takes_first_valid_variable_in_priority_order() {
        let env: HashMap<&str, &str> = [
            ("HTTPS_PROXY", "not a url"),
            ("https_proxy", "http://127.0.0.1:7890"),
            ("ALL_PROXY", "socks5://127.0.0.1:7891"),
        ]
        .into_iter()
        .collect();
        let proxy = caller_proxy(|name| env.get(name).map(|v| v.to_string())).unwrap();
        assert_eq!(proxy.authority(), "127.0.0.1:7890");
        assert!(caller_proxy(|_| None).is_none());
    }

    #[test]
    fn sudo_arguments_pass_temp_file_instead_of_proxy_credentials() {
        let proxy = ProxyUrl::parse("http://alice:Sup3rSecret@127.0.0.1:7890").unwrap();
        let file = write_caller_proxy_file(&proxy).unwrap();
        let path = file.path().to_path_buf();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let args = sudo_arguments(
            Path::new("/usr/local/bin/agy-local"),
            &["start".into(), "--tier".into(), "pro".into()],
            Some(&path),
        );
        assert_eq!(
            args,
            [
                "--",
                "/usr/local/bin/agy-local",
                "start",
                "--tier",
                "pro",
                "--caller-proxy-file",
                path.to_str().unwrap(),
            ]
            .map(OsString::from)
            .to_vec()
        );
        assert!(args.iter().all(|a| !a.to_string_lossy().contains("Sup3rSecret")));
        assert_eq!(read_and_unlink_caller_proxy_file(&path).unwrap(), proxy);
        assert!(!path.exists());
        assert_eq!(sudo_arguments(Path::new("/x"), &[], None).len(), 2);
    }

    #[test]
    fn caller_proxy_file_unlinks_malformed_input_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad-proxy");
        fs::write(&bad, b"http://alice:Sup3rSecret%zz@127.0.0.1:7890").unwrap();
        let err = read_and_unlink_caller_proxy_file(&bad).unwrap_err();
        assert!(!err.contains("Sup3rSecret"), "{err}");
        assert!(!bad.exists());

        let target = dir.path().join("target");
        fs::write(&target, b"http://127.0.0.1:7890").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(read_and_unlink_caller_proxy_file(&link).is_err());
        assert!(target.exists());
    }

    #[test]
    fn tests_do_not_run_as_root() {
        assert!(!is_root());
    }
}
