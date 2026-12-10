#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use agy_local::domain::{
    CaId, Desired, Digest, Generation, Hostname, HostsDocument, ManagedHosts, OwnedLedger,
    Payload, ServingConfig, Target, Tier, TxnCommand, UpstreamPolicy,
};
use agy_local::ipc::{
    ClientError, Counters, CtlError, DaemonStatus, ErrorCode, TlsStatus, UpstreamSummary,
};
use agy_local::pki;
use agy_local::reconcile::{self, EngineError, Outcome, Request};
use agy_local::system::{
    CurlProbe, CurlResponse, DaemonControl, DnsCache, FileMode, FileStore, HostsFile, Keychain,
    KeychainCert, Launchd, Layout, Machine, PortPreflight, ProbeRequest, ProxyBypass, SessionEnv,
    SysError, Timing,
};
use time::OffsetDateTime;

pub const SELF_EXE: &str = "/usr/local/bin/agy-local";
pub const BUILD_A: &[u8] = b"agy-local build A";
pub const MACOS_HOSTS: &str = "##\n# Host Database\n##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost\n";
pub const LEGACY_LINE: &str = "192.168.31.22 daily-cloudcode-pa.googleapis.com";
pub const MACOS_BYPASS: [&str; 2] = ["*.local", "169.254/16"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkService {
    pub enabled: bool,
    pub settable: bool,
    pub domains: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct FakeDaemon {
    pub pid: u32,
    pub instance: String,
    pub version: String,
    pub config: ServingConfig,
}

#[derive(Debug, Default)]
pub struct State {
    pub files: BTreeMap<PathBuf, (Vec<u8>, FileMode)>,
    pub dirs: BTreeSet<PathBuf>,
    pub hosts: Vec<u8>,
    pub keychain: BTreeMap<Digest, (String, Vec<u8>)>,
    pub loaded: bool,
    pub daemon: Option<FakeDaemon>,
    pub port_busy: bool,
    pub fail: BTreeSet<String>,
    pub crash: Option<String>,
    pub next_pid: u32,
    pub ops: Vec<String>,
    pub trust_prompts: u32,
    pub versions: BTreeMap<Vec<u8>, String>,
    pub services: BTreeMap<String, NetworkService>,
    pub session: BTreeMap<String, String>,
    pub no_session: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub hosts: String,
    pub files: BTreeMap<PathBuf, (Digest, FileMode)>,
    pub dirs: BTreeSet<PathBuf>,
    pub keychain: BTreeSet<Digest>,
    pub loaded: bool,
    pub bypass: BTreeMap<String, Vec<String>>,
    pub session: BTreeMap<String, String>,
}

pub struct World {
    pub layout: Layout,
    state: Mutex<State>,
}

pub fn now() -> OffsetDateTime {
    time::macros::datetime!(2026-12-09 12:00:00 UTC)
}

pub fn desired(tier: Tier) -> Desired {
    Desired {
        payload: Payload::builtin(tier),
        hosts: ManagedHosts::default(),
        upstream: UpstreamPolicy::default(),
        disable_conflicting_hosts: false,
        fresh_ca: CaId::random(),
    }
}

pub fn start_request(desired: Desired) -> Request {
    Request {
        command: TxnCommand::Start,
        target: Target::Active(Box::new(desired)),
        now: now(),
    }
}

pub fn request(command: TxnCommand, target: Target) -> Request {
    Request {
        command,
        target,
        now: now(),
    }
}

impl World {
    pub fn absent(hosts: &str) -> Self {
        let layout = Layout::system();
        let mut state = State {
            hosts: hosts.as_bytes().to_vec(),
            next_pid: 800,
            ..State::default()
        };
        for dir in [
            "/usr/local/bin",
            "/Library/PrivilegedHelperTools",
            "/Library/LaunchDaemons",
            "/Library/LaunchAgents",
            "/Library/Application Support",
            "/Library/Logs",
            "/var/run",
        ] {
            state.dirs.insert(PathBuf::from(dir));
        }
        state
            .files
            .insert(PathBuf::from(SELF_EXE), (BUILD_A.to_vec(), FileMode::EXECUTABLE));
        Self {
            layout,
            state: Mutex::new(state),
        }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn fail(&self, op: &str) {
        self.state().fail.insert(op.to_owned());
    }

    pub fn crash_at(&self, op: &str) {
        self.state().crash = Some(op.to_owned());
    }

    pub fn fingerprint(&self) -> Fingerprint {
        let state = self.state();
        Fingerprint {
            hosts: String::from_utf8_lossy(&state.hosts).into_owned(),
            files: state
                .files
                .iter()
                .map(|(path, (bytes, mode))| (path.clone(), (Digest::of(bytes), *mode)))
                .collect(),
            dirs: state.dirs.clone(),
            keychain: state.keychain.keys().copied().collect(),
            loaded: state.loaded,
            bypass: state
                .services
                .iter()
                .map(|(name, service)| (name.clone(), service.domains.clone()))
                .collect(),
            session: state.session.clone(),
        }
    }

    pub fn hosts_text(&self) -> String {
        String::from_utf8(self.state().hosts.clone()).unwrap()
    }

    pub fn daemon(&self) -> Option<FakeDaemon> {
        self.state().daemon.clone()
    }

    pub fn file(&self, path: &Path) -> Option<Vec<u8>> {
        self.state().files.get(path).map(|(bytes, _)| bytes.clone())
    }

    pub fn file_mode(&self, path: &Path) -> Option<FileMode> {
        self.state().files.get(path).map(|(_, mode)| *mode)
    }

    pub fn put_file(&self, path: &Path, bytes: &[u8], mode: FileMode) {
        self.state()
            .files
            .insert(path.to_path_buf(), (bytes.to_vec(), mode));
    }

    pub fn committed(&self) -> Option<ServingConfig> {
        let state = self.file(&self.layout.state())?;
        let auth = self.file(&self.layout.proxy_auth());
        ServingConfig::from_storage(&state, auth.as_deref()).ok()
    }

    pub fn ledger(&self) -> OwnedLedger {
        self.file(&self.layout.owned())
            .map(|bytes| serde_json::from_slice(&bytes).unwrap())
            .unwrap_or_default()
    }

    pub fn trust(&self, label: &str, pem: &[u8]) -> Digest {
        let sha = pki::certificate_sha256(pem).unwrap();
        self.state()
            .keychain
            .insert(sha, (label.to_owned(), pem.to_vec()));
        sha
    }

    pub fn add_service(&self, name: &str, enabled: bool, settable: bool, domains: &[&str]) {
        self.state().services.insert(
            name.to_owned(),
            NetworkService {
                enabled,
                settable,
                domains: domains.iter().map(|d| (*d).to_owned()).collect(),
            },
        );
    }

    pub fn bypass(&self, service: &str) -> Vec<String> {
        self.state()
            .services
            .get(service)
            .map(|s| s.domains.clone())
            .unwrap_or_default()
    }

    pub fn set_session(&self, name: &str, value: &str) {
        self.state().session.insert(name.to_owned(), value.to_owned());
    }

    pub fn session(&self, name: &str) -> String {
        self.state().session.get(name).cloned().unwrap_or_default()
    }

    pub fn without_session(&self, absent: bool) {
        self.state().no_session = absent;
    }

    pub fn ops(&self) -> Vec<String> {
        self.state().ops.clone()
    }

    pub fn label_build(&self, build: &[u8], version: &str) {
        let mut state = self.state();
        state.versions.insert(build.to_vec(), version.to_owned());
        let helper = state.files.get(&self.layout.helper).map(|(bytes, _)| bytes.clone());
        if helper.as_deref() == Some(build)
            && let Some(daemon) = state.daemon.as_mut()
        {
            daemon.version = version.to_owned();
        }
    }

    pub fn machine<'a>(&'a self, progress: &'a dyn Fn(&str)) -> Machine<'a> {
        Machine {
            layout: self.layout.clone(),
            self_exe: PathBuf::from(SELF_EXE),
            hosts: self,
            keychain: self,
            launchd: self,
            daemon: self,
            curl: self,
            dns: self,
            files: self,
            ports: self,
            proxy_bypass: self,
            session_env: self,
            timing: Timing {
                health_timeout: Duration::from_millis(30),
                health_interval: Duration::from_millis(5),
                dns_timeout: Duration::from_millis(20),
                dns_interval: Duration::from_millis(5),
            },
            progress,
        }
    }

    pub fn converge(&self, request: &Request) -> Result<Outcome, EngineError> {
        let quiet = |_: &str| {};
        reconcile::converge(&self.machine(&quiet), request)
    }

    pub fn start(&self, tier: Tier) -> Outcome {
        self.converge(&start_request(desired(tier))).expect("start converges")
    }

    fn gate(&self, op: &str) -> Result<(), SysError> {
        let (crash, fail) = {
            let mut state = self.state();
            state.ops.push(op.to_owned());
            let crash = state.crash.as_deref() == Some(op);
            if crash {
                state.crash = None;
            }
            (crash, state.fail.remove(op))
        };
        if crash {
            panic!("simulated SIGKILL at {op}");
        }
        if fail {
            return Err(SysError::Command {
                program: op.to_owned(),
                detail: "failure injected by the fake world".to_owned(),
            });
        }
        Ok(())
    }

    fn spawn(state: &mut State, layout: &Layout) {
        let helper = state.files.get(&layout.helper).map(|(bytes, _)| bytes.clone());
        let helper_ok = helper
            .as_ref()
            .is_some_and(|bytes| !bytes.windows(6).any(|w| w == b"broken"));
        let version = helper
            .and_then(|bytes| state.versions.get(&bytes).cloned())
            .unwrap_or_else(|| agy_local::version().to_owned());
        let auth = state
            .files
            .get(&layout.proxy_auth())
            .map(|(bytes, _)| bytes.as_slice());
        let config = state
            .files
            .get(&layout.state())
            .and_then(|(bytes, _)| ServingConfig::from_storage(bytes, auth).ok());
        let refuse = state.fail.remove("daemon-start");
        state.daemon = match (helper_ok, config, refuse) {
            (true, Some(config), false) => {
                state.next_pid += 1;
                let mut nonce = [0u8; 8];
                getrandom::fill(&mut nonce).unwrap();
                Some(FakeDaemon {
                    pid: state.next_pid,
                    instance: hex::encode(nonce),
                    version,
                    config,
                })
            }
            _ => None,
        };
    }

    fn block_hosts(state: &State) -> Option<ManagedHosts> {
        HostsDocument::parse(&state.hosts).ok()?.view().block
    }
}

fn file_key(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

impl FileStore for World {
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        Ok(self.file(path))
    }

    fn exists(&self, path: &Path) -> bool {
        let state = self.state();
        state.files.contains_key(path) || state.dirs.contains(path)
    }

    fn write_atomic(&self, path: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
        let key = file_key(path);
        let wildcard = key.split('-').next().map(|p| format!("write:{p}-*")).unwrap_or_default();
        self.gate(&format!("write:{key}"))
            .and_then(|_| self.gate(&wildcard))
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.put_file(path, bytes, mode);
        Ok(())
    }

    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        let entry = self.state().files.get(from).cloned();
        let entry = entry.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        self.state().files.insert(to.to_path_buf(), entry);
        Ok(())
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let mut state = self.state();
        let entry = state
            .files
            .remove(from)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        state.files.insert(to.to_path_buf(), entry);
        Ok(())
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        self.state().files.remove(path);
        Ok(())
    }

    fn ensure_dir(&self, path: &Path, _mode: FileMode) -> io::Result<()> {
        self.gate(&format!("mkdir:{}", file_key(path)))
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.state().dirs.insert(path.to_path_buf());
        Ok(())
    }

    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        let mut state = self.state();
        state.files.retain(|p, _| !p.starts_with(path));
        state.dirs.retain(|p| !p.starts_with(path));
        Ok(())
    }

    fn remove_dir_if_empty(&self, path: &Path) -> io::Result<()> {
        let mut state = self.state();
        let occupied = state.files.keys().any(|p| p.starts_with(path))
            || state.dirs.iter().any(|p| p != path && p.starts_with(path));
        if !occupied {
            state.dirs.remove(path);
        }
        Ok(())
    }

    fn list(&self, dir: &Path) -> io::Result<Vec<PathBuf>> {
        Ok(self
            .state()
            .files
            .keys()
            .filter(|p| p.parent() == Some(dir))
            .cloned()
            .collect())
    }
}

impl HostsFile for World {
    fn read(&self) -> io::Result<Vec<u8>> {
        Ok(self.state().hosts.clone())
    }

    fn replace(&self, expected: &Digest, contents: &[u8]) -> Result<(), SysError> {
        self.gate("hosts-replace")?;
        let mut state = self.state();
        if Digest::of(&state.hosts) != *expected {
            return Err(SysError::Concurrent);
        }
        state.hosts = contents.to_vec();
        Ok(())
    }
}

impl Keychain for World {
    fn list(&self) -> Result<Vec<KeychainCert>, SysError> {
        Ok(self
            .state()
            .keychain
            .iter()
            .map(|(sha, (label, _))| KeychainCert {
                sha256: *sha,
                label: label.clone(),
            })
            .collect())
    }

    fn export_pem(&self, sha256: &Digest) -> Result<Option<Vec<u8>>, SysError> {
        Ok(self.state().keychain.get(sha256).map(|(_, pem)| pem.clone()))
    }

    fn add_trusted_root(&self, ca_cert: &Path) -> Result<(), SysError> {
        self.gate("trust")?;
        if self.state().fail.remove("trust-denied") {
            return Err(SysError::TrustDenied("no user interaction was possible".into()));
        }
        let pem = self
            .file(ca_cert)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        self.state().trust_prompts += 1;
        self.trust("agy-local Root CA", &pem);
        Ok(())
    }

    fn verify_chain(&self, _leaf: &Path, ca: &Path, _host: &Hostname) -> Result<(), SysError> {
        self.gate("verify-chain")?;
        let pem = self
            .file(ca)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let sha = pki::certificate_sha256(&pem).unwrap();
        if !self.state().keychain.contains_key(&sha) {
            return Err(SysError::Command {
                program: "security verify-cert".into(),
                detail: "untrusted".into(),
            });
        }
        Ok(())
    }

    fn remove(&self, sha256: &Digest, _pem: &[u8]) -> Result<(), SysError> {
        self.gate("untrust")?;
        self.state().keychain.remove(sha256);
        Ok(())
    }
}

impl Launchd for World {
    fn is_loaded(&self) -> bool {
        self.state().loaded
    }

    fn bootstrap(&self, plist: &Path) -> Result<(), SysError> {
        self.gate("bootstrap")?;
        let mut state = self.state();
        if !state.files.contains_key(plist) {
            return Err(SysError::Command {
                program: "launchctl bootstrap".into(),
                detail: "plist missing".into(),
            });
        }
        state.loaded = true;
        World::spawn(&mut state, &self.layout);
        Ok(())
    }

    fn bootout(&self) -> Result<(), SysError> {
        self.gate("bootout")?;
        let mut state = self.state();
        state.loaded = false;
        state.daemon = None;
        Ok(())
    }

    fn kickstart(&self) -> Result<(), SysError> {
        self.gate("kickstart")?;
        let mut state = self.state();
        if state.loaded {
            World::spawn(&mut state, &self.layout);
        }
        Ok(())
    }
}

impl DaemonControl for World {
    fn status(&self) -> Result<DaemonStatus, ClientError> {
        let daemon = self.daemon().ok_or_else(|| {
            ClientError::Unavailable(io::Error::from(io::ErrorKind::ConnectionRefused))
        })?;
        let config = &daemon.config;
        Ok(DaemonStatus {
            version: daemon.version.clone(),
            pid: daemon.pid,
            instance: daemon.instance.clone(),
            started_at: now(),
            state: "serving".into(),
            generation: config.generation,
            tier: config.tier(),
            expected_paid_tier_id: config.payload.expected_paid_tier_id().to_owned(),
            payload_sha256: config.payload.sha256(),
            tls: TlsStatus {
                id: config.tls.id,
                leaf_sha256: config.tls.leaf_sha256,
                not_after: config.tls.not_after,
            },
            hosts: config.hosts.to_strings(),
            listeners: vec!["127.0.0.1:443".into(), "[::1]:443".into()],
            upstream: UpstreamSummary::default(),
            counters: Counters::default(),
        })
    }

    fn reload(&self, generation: Generation) -> Result<Generation, ClientError> {
        self.gate("reload")
            .map_err(|e| ClientError::Remote(CtlError::new(ErrorCode::InvalidState, e.to_string())))?;
        let config = self
            .committed()
            .ok_or_else(|| ClientError::Remote(CtlError::new(ErrorCode::InvalidState, "no state")))?;
        let mut state = self.state();
        let daemon = state.daemon.as_mut().ok_or_else(|| {
            ClientError::Unavailable(io::Error::from(io::ErrorKind::ConnectionRefused))
        })?;
        if config.generation != generation {
            return Err(ClientError::Remote(CtlError::new(
                ErrorCode::GenerationMismatch,
                "state.json generation differs",
            )));
        }
        daemon.config = config;
        Ok(generation)
    }

    fn reprobe(&self) -> Result<UpstreamSummary, ClientError> {
        Ok(UpstreamSummary::default())
    }
}

impl CurlProbe for World {
    fn probe(&self, request: &ProbeRequest) -> Result<CurlResponse, SysError> {
        let op = if request.resolve.is_some() { "curl-resolve" } else { "curl-real" };
        if self.gate(op).is_err() {
            return Ok(CurlResponse {
                error: "curl: (35) injected".into(),
                ..CurlResponse::default()
            });
        }
        let state = self.state();
        let refused = CurlResponse {
            error: "curl: (7) Failed to connect".into(),
            ..CurlResponse::default()
        };
        let Some(daemon) = &state.daemon else {
            return Ok(refused);
        };
        if request.resolve.is_none()
            && !World::block_hosts(&state).is_some_and(|hosts| hosts.contains(request.host.as_str()))
        {
            return Ok(CurlResponse {
                success: true,
                http_code: 200,
                remote_ip: "192.168.31.22".into(),
                body: Tier::Pro.builtin_body().to_vec(),
                ..CurlResponse::default()
            });
        }
        if !state.keychain.contains_key(&daemon.config.tls.ca_sha256) {
            return Ok(CurlResponse {
                error: "curl: (60) SSL certificate problem".into(),
                ..CurlResponse::default()
            });
        }
        let config = &daemon.config;
        Ok(CurlResponse {
            success: true,
            error: String::new(),
            http_code: 200,
            remote_ip: request
                .resolve
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "127.0.0.1".into()),
            headers: vec![(
                "x-agy-local".into(),
                format!(
                    "mock; tier={}; generation={}; instance={}",
                    config.payload.label(),
                    config.generation,
                    daemon.instance
                ),
            )],
            body: config.payload.body().to_vec(),
        })
    }
}

impl DnsCache for World {
    fn flush(&self) -> Result<(), SysError> {
        self.gate("flush")
    }

    fn lookup(&self, host: &Hostname) -> Result<Vec<IpAddr>, SysError> {
        let state = self.state();
        if World::block_hosts(&state).is_some_and(|hosts| hosts.contains(host.as_str())) {
            return Ok(vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()]);
        }
        Ok(vec!["142.250.1.1".parse().unwrap()])
    }
}

impl PortPreflight for World {
    fn check(&self) -> Result<(), SysError> {
        self.gate("ports")?;
        if self.state().port_busy {
            return Err(SysError::PortInUse {
                address: "127.0.0.1:443".into(),
                holders: vec!["nginx (pid 4242) on 127.0.0.1:443".into()],
            });
        }
        Ok(())
    }
}

impl ProxyBypass for World {
    fn list_services(&self) -> Result<Vec<String>, SysError> {
        self.gate("networksetup-list")?;
        Ok(self
            .state()
            .services
            .iter()
            .filter(|(_, service)| service.enabled)
            .map(|(name, _)| name.clone())
            .collect())
    }

    fn get_bypass(&self, service: &str) -> Result<Vec<String>, SysError> {
        self.gate(&format!("bypass-get:{service}"))?;
        self.state()
            .services
            .get(service)
            .map(|s| s.domains.clone())
            .ok_or_else(|| SysError::Command {
                program: "networksetup".into(),
                detail: "** Error: Unable to find item in network database.".into(),
            })
    }

    fn set_bypass(&self, service: &str, domains: &[String]) -> Result<(), SysError> {
        self.gate(&format!("bypass-set:{service}"))?;
        let mut state = self.state();
        match state.services.get_mut(service) {
            Some(entry) if entry.settable => {
                entry.domains = domains.to_vec();
                Ok(())
            }
            _ => Err(SysError::Command {
                program: "networksetup".into(),
                detail: "** Error: The parameters were not valid.".into(),
            }),
        }
    }
}

impl World {
    fn session_gate(&self, op: &str, name: &str) -> Result<(), SysError> {
        self.gate(&format!("session-{op}:{name}"))?;
        if self.state().no_session {
            return Err(SysError::Command {
                program: format!("launchctl {op}env"),
                detail: agy_local::system::session_env::NO_SESSION.to_owned(),
            });
        }
        Ok(())
    }
}

impl SessionEnv for World {
    fn get(&self, name: &str) -> Result<String, SysError> {
        self.session_gate("get", name)?;
        Ok(self.session(name))
    }

    fn set(&self, name: &str, value: &str) -> Result<(), SysError> {
        self.session_gate("set", name)?;
        self.set_session(name, value);
        Ok(())
    }

    fn unset(&self, name: &str) -> Result<(), SysError> {
        self.session_gate("unset", name)?;
        self.state().session.remove(name);
        Ok(())
    }
}
