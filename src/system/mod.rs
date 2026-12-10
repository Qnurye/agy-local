pub mod curl;
pub mod dns_cache;
pub mod files;
pub mod hosts_file;
pub mod keychain;
pub mod launchd;
pub mod lock;
pub mod privilege;
pub mod process;
pub mod proxy_bypass;
pub mod session_env;

use std::ffi::OsStr;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use crate::domain::{CaId, Digest, Generation, Hostname};
use crate::ipc::{ClientError, ControlClient, DaemonStatus, UpstreamSummary};

pub use curl::{CurlResponse, Expectation, ProbeRequest, VerifyError};
pub use files::{FileMode, FileStore, Owner};
pub use keychain::KeychainCert;
pub use proxy_bypass::ProxyBypass;
pub use session_env::SessionEnv;

pub const LABEL: &str = "dev.agy-local.daemon";
pub const SAFE_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub cli_binary: PathBuf,
    pub helper: PathBuf,
    pub helper_prev: PathBuf,
    pub plist: PathBuf,
    pub env_agent: PathBuf,
    pub state_dir: PathBuf,
    pub tls_dir: PathBuf,
    pub log_dir: PathBuf,
    pub socket: PathBuf,
    pub lock: PathBuf,
    pub hosts: PathBuf,
    pub legacy_ca_file: PathBuf,
}

impl Layout {
    pub fn system() -> Self {
        Self::under(Path::new("/"))
    }

    pub fn under(root: &Path) -> Self {
        let at = |path: &str| root.join(path.trim_start_matches('/'));
        let state_dir = at("/Library/Application Support/agy-local");
        Self {
            cli_binary: at("/usr/local/bin/agy-local"),
            helper: at("/Library/PrivilegedHelperTools/dev.agy-local.daemon"),
            helper_prev: at("/Library/PrivilegedHelperTools/dev.agy-local.daemon.prev"),
            plist: at("/Library/LaunchDaemons/dev.agy-local.daemon.plist"),
            env_agent: at(session_env::ENV_AGENT_PLIST),
            tls_dir: state_dir.join("tls"),
            state_dir,
            log_dir: at("/Library/Logs/agy-local"),
            socket: at("/var/run/agy-local.sock"),
            lock: at("/var/run/agy-local.lock"),
            hosts: at("/private/etc/hosts"),
            legacy_ca_file: at(crate::legacy::LEGACY_CA_FILE),
        }
    }

    pub fn state(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }

    pub fn proxy_auth(&self) -> PathBuf {
        self.state_dir.join("proxy-auth.json")
    }

    pub fn owned(&self) -> PathBuf {
        self.state_dir.join("owned.json")
    }

    pub fn txn(&self) -> PathBuf {
        self.state_dir.join("txn.json")
    }

    pub fn ca_cert(&self, id: CaId) -> PathBuf {
        self.tls_dir.join(format!("ca-{id}.crt"))
    }

    pub fn leaf_cert(&self, id: CaId) -> PathBuf {
        self.tls_dir.join(format!("leaf-{id}.crt"))
    }

    pub fn leaf_key(&self, id: CaId) -> PathBuf {
        self.tls_dir.join(format!("leaf-{id}.key"))
    }

    pub fn tls_id_of(path: &Path) -> Option<CaId> {
        let name = path.file_name()?.to_str()?;
        let stem = name
            .strip_suffix(".crt")
            .or_else(|| name.strip_suffix(".key"))?;
        stem.strip_prefix("ca-")
            .or_else(|| stem.strip_prefix("leaf-"))?
            .parse()
            .ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    pub health_timeout: Duration,
    pub health_interval: Duration,
    pub dns_timeout: Duration,
    pub dns_interval: Duration,
}

impl Timing {
    pub const SYSTEM: Timing = Timing {
        health_timeout: Duration::from_secs(10),
        health_interval: Duration::from_millis(100),
        dns_timeout: Duration::from_secs(2),
        dns_interval: Duration::from_millis(50),
    };
}

#[derive(Debug, thiserror::Error)]
pub enum SysError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("{program} failed: {detail}")]
    Command { program: String, detail: String },
    #[error("macOS denied the System Keychain authorization ({0}); run agy-local from a local graphical Terminal session")]
    TrustDenied(String),
    #[error("/etc/hosts changed while it was being rewritten")]
    Concurrent,
    #[error("{address} is already in use by {}", if .holders.is_empty() { "an unknown process".to_owned() } else { .holders.join(", ") })]
    PortInUse { address: String, holders: Vec<String> },
    #[error(transparent)]
    Verify(#[from] VerifyError),
    #[error(transparent)]
    Control(#[from] ClientError),
}

pub trait HostsFile {
    fn read(&self) -> io::Result<Vec<u8>>;
    fn replace(&self, expected: &Digest, contents: &[u8]) -> Result<(), SysError>;
}

pub trait Keychain {
    fn list(&self) -> Result<Vec<KeychainCert>, SysError>;
    fn export_pem(&self, sha256: &Digest) -> Result<Option<Vec<u8>>, SysError>;
    fn add_trusted_root(&self, ca_cert: &Path) -> Result<(), SysError>;
    fn verify_chain(&self, leaf: &Path, ca: &Path, host: &Hostname) -> Result<(), SysError>;
    fn remove(&self, sha256: &Digest, pem: &[u8]) -> Result<(), SysError>;
}

pub trait Launchd {
    fn is_loaded(&self) -> bool;
    fn bootstrap(&self, plist: &Path) -> Result<(), SysError>;
    fn bootout(&self) -> Result<(), SysError>;
    fn kickstart(&self) -> Result<(), SysError>;
}

pub trait DaemonControl {
    fn status(&self) -> Result<DaemonStatus, ClientError>;
    fn reload(&self, generation: Generation) -> Result<Generation, ClientError>;
    fn reprobe(&self) -> Result<UpstreamSummary, ClientError>;
}

pub trait CurlProbe {
    fn probe(&self, request: &ProbeRequest) -> Result<CurlResponse, SysError>;
}

pub trait DnsCache {
    fn flush(&self) -> Result<(), SysError>;
    fn lookup(&self, host: &Hostname) -> Result<Vec<IpAddr>, SysError>;
}

pub trait PortPreflight {
    fn check(&self) -> Result<(), SysError>;
}

pub trait ProcessInspector {
    fn listeners(&self, port: u16) -> Vec<String>;
    fn find(&self, needle: &str) -> Vec<process::ProcessInfo>;
    fn environment(&self, pid: u32) -> Option<String>;
}

impl DaemonControl for ControlClient {
    fn status(&self) -> Result<DaemonStatus, ClientError> {
        ControlClient::status(self)
    }

    fn reload(&self, generation: Generation) -> Result<Generation, ClientError> {
        ControlClient::reload(self, generation)
    }

    fn reprobe(&self) -> Result<UpstreamSummary, ClientError> {
        ControlClient::reprobe(self)
    }
}

pub struct Machine<'a> {
    pub layout: Layout,
    pub self_exe: PathBuf,
    pub hosts: &'a dyn HostsFile,
    pub keychain: &'a dyn Keychain,
    pub launchd: &'a dyn Launchd,
    pub daemon: &'a dyn DaemonControl,
    pub curl: &'a dyn CurlProbe,
    pub dns: &'a dyn DnsCache,
    pub files: &'a dyn FileStore,
    pub ports: &'a dyn PortPreflight,
    pub proxy_bypass: &'a dyn ProxyBypass,
    pub session_env: &'a dyn SessionEnv,
    pub timing: Timing,
    pub progress: &'a dyn Fn(&str),
}

pub struct RealSystem {
    pub layout: Layout,
    pub hosts: hosts_file::SystemHosts,
    pub keychain: keychain::SystemKeychain,
    pub launchd: launchd::SystemLaunchd,
    pub daemon: ControlClient,
    pub curl: curl::SystemCurl,
    pub dns: dns_cache::SystemDns,
    pub files: files::FsStore,
    pub ports: process::SystemPorts,
    pub processes: process::SystemProcesses,
    pub proxy_bypass: proxy_bypass::SystemProxyBypass,
    pub session_env: session_env::SystemSessionEnv,
}

impl RealSystem {
    pub fn new(layout: Layout) -> Self {
        Self {
            hosts: hosts_file::SystemHosts::new(layout.hosts.clone()),
            keychain: keychain::SystemKeychain::system(),
            launchd: launchd::SystemLaunchd,
            daemon: ControlClient::new(layout.socket.clone()),
            curl: curl::SystemCurl,
            dns: dns_cache::SystemDns,
            files: files::FsStore::new(privilege::is_root()),
            ports: process::SystemPorts::loopback_https(),
            processes: process::SystemProcesses,
            proxy_bypass: proxy_bypass::SystemProxyBypass,
            session_env: session_env::SystemSessionEnv::of_caller(),
            layout,
        }
    }

    pub fn machine<'a>(&'a self, self_exe: PathBuf, progress: &'a dyn Fn(&str)) -> Machine<'a> {
        Machine {
            layout: self.layout.clone(),
            self_exe,
            hosts: &self.hosts,
            keychain: &self.keychain,
            launchd: &self.launchd,
            daemon: &self.daemon,
            curl: &self.curl,
            dns: &self.dns,
            files: &self.files,
            ports: &self.ports,
            proxy_bypass: &self.proxy_bypass,
            session_env: &self.session_env,
            timing: Timing::SYSTEM,
            progress,
        }
    }
}

pub fn run<I, S>(program: &str, args: I) -> io::Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .stdin(Stdio::null())
        .output()
}

pub fn run_checked<I, S>(program: &str, args: I) -> Result<Output, SysError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = run(program, args)?;
    if output.status.success() {
        return Ok(output);
    }
    Err(SysError::Command {
        program: program.to_owned(),
        detail: describe_output(&output),
    })
}

pub fn describe_output(output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let text = if stderr.trim().is_empty() { stdout } else { stderr };
    format!("{} ({})", text.trim(), output.status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_layout_matches_design_paths() {
        let layout = Layout::system();
        assert_eq!(layout.helper, Path::new("/Library/PrivilegedHelperTools/dev.agy-local.daemon"));
        assert_eq!(layout.plist, Path::new("/Library/LaunchDaemons/dev.agy-local.daemon.plist"));
        assert_eq!(layout.env_agent, Path::new("/Library/LaunchAgents/dev.agy-local.env.plist"));
        assert_eq!(layout.state(), Path::new("/Library/Application Support/agy-local/state.json"));
        assert_eq!(layout.proxy_auth(), Path::new("/Library/Application Support/agy-local/proxy-auth.json"));
        assert_eq!(layout.socket, Path::new("/var/run/agy-local.sock"));
        assert_eq!(layout.lock, Path::new("/var/run/agy-local.lock"));
        assert_eq!(layout.hosts, Path::new("/private/etc/hosts"));
        let id: CaId = "3f9a1c2e".parse().unwrap();
        assert_eq!(
            layout.leaf_key(id),
            Path::new("/Library/Application Support/agy-local/tls/leaf-3f9a1c2e.key")
        );
        assert_eq!(Layout::tls_id_of(&layout.leaf_key(id)), Some(id));
        assert_eq!(Layout::tls_id_of(&layout.ca_cert(id)), Some(id));
        assert_eq!(Layout::tls_id_of(Path::new("/x/notes.txt")), None);
    }

    #[test]
    fn rooted_layout_stays_inside_root() {
        let layout = Layout::under(Path::new("/tmp/root"));
        assert_eq!(layout.hosts, Path::new("/tmp/root/private/etc/hosts"));
        assert_eq!(layout.env_agent, Path::new("/tmp/root/Library/LaunchAgents/dev.agy-local.env.plist"));
        assert!(layout.legacy_ca_file.starts_with("/tmp/root/Library"));
    }

    #[test]
    fn commands_run_with_cleared_environment() {
        let output = run("/usr/bin/env", std::iter::empty::<&str>()).unwrap();
        assert_eq!(String::from_utf8(output.stdout).unwrap(), format!("PATH={SAFE_PATH}\n"));
        assert!(matches!(
            run_checked("/usr/bin/false", std::iter::empty::<&str>()),
            Err(SysError::Command { .. })
        ));
    }
}
