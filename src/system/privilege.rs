use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::process::{Command, ExitStatus};

use crate::domain::ProxyUrl;

pub const SUDO: &str = "/usr/bin/sudo";
pub const CALLER_PROXY_FLAG: &str = "--caller-proxy";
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

pub fn sudo_arguments(exe: &Path, args: &[OsString], caller_proxy: Option<&ProxyUrl>) -> Vec<OsString> {
    let mut out: Vec<OsString> = vec!["--".into(), exe.as_os_str().to_owned()];
    out.extend(args.iter().cloned());
    if let Some(proxy) = caller_proxy {
        out.push(CALLER_PROXY_FLAG.into());
        out.push(proxy.to_url().into());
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
    Ok(Command::new(SUDO)
        .args(sudo_arguments(exe, args, caller_proxy))
        .status()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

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
    fn sudo_arguments_append_caller_proxy_with_credentials() {
        let proxy = ProxyUrl::parse("http://u:p@127.0.0.1:7890").unwrap();
        let args = sudo_arguments(
            Path::new("/usr/local/bin/agy-local"),
            &["start".into(), "--tier".into(), "pro".into()],
            Some(&proxy),
        );
        assert_eq!(
            args,
            ["--", "/usr/local/bin/agy-local", "start", "--tier", "pro", "--caller-proxy", "http://u:p@127.0.0.1:7890"]
                .map(OsString::from)
                .to_vec()
        );
        assert_eq!(sudo_arguments(Path::new("/x"), &[], None).len(), 2);
    }

    #[test]
    fn tests_do_not_run_as_root() {
        assert!(!is_root());
    }
}
