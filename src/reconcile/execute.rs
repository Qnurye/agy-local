use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use time::OffsetDateTime;

use super::plan::{BypassChange, Check, CommitSpec, FailureKind, NoProxyChange, Step, TlsChoice};
use crate::domain::{
    CaId, Digest, Generation, HostsDocument, HostsError, ManagedHosts, NoProxyVar, OwnedBypass,
    OwnedLedger, OwnedNoProxy, ServingConfig, TlsRef,
};
use crate::pki::{self, PkiError};
use crate::system::dns_cache::resolves_to_loopback_pair;
use crate::system::keychain::AUTHORIZATION_NOTICE;
use crate::system::launchd::render_plist;
use crate::system::proxy_bypass::lists_host;
use crate::system::session_env::{ENV_AGENT_LABEL, clear_variable, env_agent_plist, merge_no_proxy};
use crate::system::{curl, FileMode, Machine, ProbeRequest, SysError};

pub const HOSTS_ATTEMPTS: usize = 3;
pub const HTTPS_PORT: u16 = 443;

#[derive(Debug, thiserror::Error)]
pub enum StepFailure {
    #[error(transparent)]
    Sys(#[from] SysError),
    #[error(transparent)]
    Pki(#[from] PkiError),
    #[error(transparent)]
    Hosts(#[from] HostsError),
    #[error(
        "daemon did not report {}generation {generation} within {waited:?}",
        .version.as_deref().map(|v| format!("version {v} at ")).unwrap_or_default()
    )]
    Unhealthy {
        version: Option<String>,
        generation: Generation,
        waited: Duration,
    },
    #[error("{0}")]
    Invalid(String),
    #[error("fault injected through AGY_LOCAL_FAULT")]
    Injected,
}

impl From<io::Error> for StepFailure {
    fn from(error: io::Error) -> Self {
        StepFailure::Sys(SysError::Io(error))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{step}: {failure}")]
pub struct StepError {
    pub step: &'static str,
    pub kind: FailureKind,
    pub failure: StepFailure,
}

impl StepError {
    fn new(step: &Step, failure: StepFailure) -> Self {
        Self {
            step: step.name(),
            kind: classify(step, &failure),
            failure,
        }
    }
}

fn classify(step: &Step, failure: &StepFailure) -> FailureKind {
    match failure {
        StepFailure::Injected => step.failure_kind(),
        StepFailure::Sys(SysError::TrustDenied(_)) => FailureKind::TrustDenied,
        StepFailure::Sys(SysError::PortInUse { .. }) | StepFailure::Hosts(_) => {
            FailureKind::Conflict
        }
        StepFailure::Sys(SysError::Verify(_)) => FailureKind::VerifyFailed,
        _ => match step.failure_kind() {
            FailureKind::TrustDenied | FailureKind::Conflict => FailureKind::Internal,
            kind => kind,
        },
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub executed: Vec<&'static str>,
    pub warnings: Vec<String>,
    pub response: Option<Vec<u8>>,
}

pub struct Executor<'m, 'a> {
    m: &'m Machine<'a>,
    now: OffsetDateTime,
    inject_faults: bool,
    pub report: Report,
}

#[cfg(feature = "fault-injection")]
fn injected(step: &Step) -> bool {
    std::env::var("AGY_LOCAL_FAULT").is_ok_and(|fault| fault == step.name())
}

#[cfg(not(feature = "fault-injection"))]
fn injected(_: &Step) -> bool {
    false
}

impl<'m, 'a> Executor<'m, 'a> {
    pub fn new(m: &'m Machine<'a>, now: OffsetDateTime, inject_faults: bool) -> Self {
        Self {
            m,
            now,
            inject_faults,
            report: Report::default(),
        }
    }

    pub fn run(&mut self, step: &Step) -> Result<(), StepError> {
        (self.m.progress)(&format!("agy-local: {}", step.name()));
        if self.inject_faults && injected(step) {
            return Err(StepError::new(step, StepFailure::Injected));
        }
        self.apply(step).map_err(|failure| StepError::new(step, failure))?;
        self.report.executed.push(step.name());
        Ok(())
    }

    fn apply(&mut self, step: &Step) -> Result<(), StepFailure> {
        let m = self.m;
        let layout = &m.layout;
        let files = m.files;
        match step {
            Step::PreflightPorts => m.ports.check()?,
            Step::EnsureDirs => {
                files.ensure_dir(&layout.state_dir, FileMode::DIR)?;
                files.ensure_dir(&layout.tls_dir, FileMode::DIR)?;
                files.ensure_dir(&layout.log_dir, FileMode::LOG_DIR)?;
                for parent in [layout.helper.parent(), layout.plist.parent(), layout.env_agent.parent()]
                    .into_iter()
                    .flatten()
                {
                    if !files.exists(parent) {
                        files.ensure_dir(parent, FileMode::DIR)?;
                    }
                }
            }
            Step::InstallHelper => {
                if files.exists(&layout.helper) {
                    files.hard_link(&layout.helper, &layout.helper_prev)?;
                }
                files.copy_atomic(&m.self_exe, &layout.helper, FileMode::EXECUTABLE)?;
            }
            Step::RestoreHelper => files.rename(&layout.helper_prev, &layout.helper)?,
            Step::RemoveHelper => {
                files.remove(&layout.helper)?;
                files.remove(&layout.helper_prev)?;
            }
            Step::RemoveHelperPrev => files.remove(&layout.helper_prev)?,
            Step::IssuePki { id, hosts } => self.issue(*id, hosts)?,
            Step::TrustCa { id } => {
                (m.progress)(&format!("agy-local: {AUTHORIZATION_NOTICE}"));
                m.keychain.add_trusted_root(&layout.ca_cert(*id))?;
            }
            Step::VerifyChain { id, host } => {
                m.keychain
                    .verify_chain(&layout.leaf_cert(*id), &layout.ca_cert(*id), host)?;
                let sha = self.issued_tls(*id)?.ca_sha256;
                self.update_ledger(|ledger| ledger.mark_trusted(&sha))?;
            }
            Step::WriteCommitted(spec) => self.commit(spec)?,
            Step::RestoreCommitted(config) => self.write_committed(config)?,
            Step::RemoveCommitted => {
                files.remove(&layout.state())?;
                files.remove(&layout.proxy_auth())?;
            }
            Step::InstallPlist => {
                files.write_atomic(&layout.plist, &render_plist(layout), FileMode::PUBLIC)?
            }
            Step::Bootstrap => m.launchd.bootstrap(&layout.plist)?,
            Step::Kickstart => m.launchd.kickstart()?,
            Step::Bootout => m.launchd.bootout()?,
            Step::RemovePlist => files.remove(&layout.plist)?,
            Step::WaitHealthy {
                generation,
                expected_version,
            } => self.wait_healthy(*generation, expected_version.as_deref())?,
            Step::Reload(generation) => {
                let confirmed = m.daemon.reload(*generation).map_err(SysError::from)?;
                if confirmed != *generation {
                    return Err(StepFailure::Invalid(format!(
                        "daemon confirmed generation {confirmed} instead of {generation}"
                    )));
                }
            }
            Step::ProbeLoopback(check) => {
                for host in &check.hosts {
                    for ip in ["127.0.0.1", "::1"] {
                        self.probe(check, host, Some(ip.parse().expect("literal")))?;
                    }
                }
            }
            Step::WriteHosts(view) => self.rewrite_hosts(|doc| Ok(doc.render(view)))?,
            Step::SyncProxyBypass(change) => self.sync_bypass(change)?,
            Step::InstallEnvAgent => files.write_atomic(
                &layout.env_agent,
                &env_agent_plist(&layout.helper),
                FileMode::PUBLIC,
            )?,
            Step::RemoveEnvAgent => files.remove(&layout.env_agent)?,
            Step::SyncSessionEnv(change) => self.sync_session(change)?,
            Step::PurgeLegacyHosts(hosts) => {
                self.rewrite_hosts(|doc| Ok(doc.without_legacy(hosts)))?
            }
            Step::FlushDns => m.dns.flush()?,
            Step::AwaitDns(hosts) => self.await_dns(hosts)?,
            Step::VerifyRealPath(check) => {
                let body = self.probe(check, check.hosts.primary(), None)?;
                self.report.response = Some(body);
            }
            Step::RetireCa { sha256, id } => self.retire(sha256, *id)?,
            Step::PruneTls { keep } => {
                for path in files.list(&layout.tls_dir)? {
                    if crate::system::Layout::tls_id_of(&path) != *keep {
                        files.remove(&path)?;
                    }
                }
            }
            Step::RemoveLegacyCa(sha256) => {
                let pem = m.keychain.export_pem(sha256)?.ok_or_else(|| {
                    StepFailure::Invalid(format!("legacy CA {} not exportable", sha256.to_hex_upper()))
                })?;
                m.keychain.remove(sha256, &pem)?;
            }
            Step::RemoveLegacyFile => {
                files.remove(&layout.legacy_ca_file)?;
                if let Some(dir) = layout.legacy_ca_file.parent() {
                    files.remove_dir_if_empty(dir)?;
                }
            }
            Step::RemoveSocket => files.remove(&layout.socket)?,
            Step::RemoveStateDir => files.remove_dir_all(&layout.state_dir)?,
            Step::RemoveLogDir => files.remove_dir_all(&layout.log_dir)?,
        }
        Ok(())
    }

    fn load_ledger(&self) -> Result<OwnedLedger, StepFailure> {
        Ok(self
            .m
            .files
            .read(&self.m.layout.owned())?
            .map(|bytes| {
                serde_json::from_slice(&bytes)
                    .map_err(|e| StepFailure::Invalid(format!("owned.json is corrupt: {e}")))
            })
            .transpose()?
            .unwrap_or_default())
    }

    fn update_ledger(&self, change: impl FnOnce(&mut OwnedLedger)) -> Result<(), StepFailure> {
        let mut ledger = self.load_ledger()?;
        change(&mut ledger);
        let mut bytes = serde_json::to_vec_pretty(&ledger).expect("ledger serializes");
        bytes.push(b'\n');
        self.m
            .files
            .write_atomic(&self.m.layout.owned(), &bytes, FileMode::PRIVATE)?;
        Ok(())
    }

    fn issue(&mut self, id: CaId, hosts: &ManagedHosts) -> Result<(), StepFailure> {
        let issued = pki::issue(id, hosts, self.now)?;
        let now = self.now;
        self.update_ledger(|ledger| ledger.record_intent(id, issued.tls.ca_sha256, now))?;
        let layout = &self.m.layout;
        let files = self.m.files;
        files.write_atomic(&layout.ca_cert(id), issued.ca_pem.as_bytes(), FileMode::PUBLIC)?;
        files.write_atomic(&layout.leaf_cert(id), issued.leaf_pem.as_bytes(), FileMode::PUBLIC)?;
        files.write_atomic(&layout.leaf_key(id), issued.leaf_key_pem.as_bytes(), FileMode::LEAF_KEY)?;
        Ok(())
    }

    fn issued_tls(&self, id: CaId) -> Result<TlsRef, StepFailure> {
        let layout = &self.m.layout;
        let read = |path: std::path::PathBuf| -> Result<Vec<u8>, StepFailure> {
            self.m.files.read(&path)?.ok_or_else(|| {
                StepFailure::Invalid(format!("{} is missing", path.display()))
            })
        };
        let leaf = pki::inspect(&read(layout.leaf_cert(id))?)?;
        let ca_sha256 = pki::certificate_sha256(&read(layout.ca_cert(id))?)?;
        Ok(TlsRef {
            id,
            ca_sha256,
            leaf_sha256: leaf.sha256,
            not_after: leaf.not_after,
        })
    }

    fn write_committed(&self, config: &ServingConfig) -> Result<(), StepFailure> {
        let layout = &self.m.layout;
        let files = self.m.files;
        match config.proxy_auth_json() {
            Some(auth) => {
                files.write_atomic(&layout.proxy_auth(), &auth, FileMode::PROXY_AUTH)?;
                files.write_atomic(&layout.state(), &config.to_json(), FileMode::PUBLIC)?;
            }
            None => {
                files.write_atomic(&layout.state(), &config.to_json(), FileMode::PUBLIC)?;
                files.remove(&layout.proxy_auth())?;
            }
        }
        Ok(())
    }

    fn commit(&self, spec: &CommitSpec) -> Result<(), StepFailure> {
        let tls = match &spec.tls {
            TlsChoice::Existing(tls) => tls.clone(),
            TlsChoice::Issued(id) => self.issued_tls(*id)?,
        };
        let config = ServingConfig {
            generation: spec.generation,
            payload: spec.payload.clone(),
            hosts: spec.hosts.clone(),
            upstream: spec.upstream.clone(),
            tls,
            committed_at: self.now,
        };
        self.write_committed(&config)
    }

    fn wait_healthy(&self, generation: Generation, version: Option<&str>) -> Result<(), StepFailure> {
        let timing = self.m.timing;
        let started = Instant::now();
        loop {
            let healthy = self.m.daemon.status().is_ok_and(|status| {
                status.generation == generation && version.is_none_or(|v| status.version == v)
            });
            if healthy {
                return Ok(());
            }
            if started.elapsed() >= timing.health_timeout {
                return Err(StepFailure::Unhealthy {
                    version: version.map(str::to_owned),
                    generation,
                    waited: started.elapsed(),
                });
            }
            std::thread::sleep(timing.health_interval);
        }
    }

    fn probe(
        &self,
        check: &Check,
        host: &crate::domain::Hostname,
        resolve: Option<IpAddr>,
    ) -> Result<Vec<u8>, StepFailure> {
        let status = self.m.daemon.status().map_err(SysError::from)?;
        let response = self.m.curl.probe(&ProbeRequest {
            host: host.clone(),
            port: HTTPS_PORT,
            resolve,
        })?;
        let expectation = curl::Expectation {
            instance: &status.instance,
            generation: check.generation,
            paid_tier_id: &check.expected_paid_tier_id,
        };
        Ok(curl::assess(&response, &expectation).map_err(SysError::from)?)
    }

    fn rewrite_hosts(
        &self,
        render: impl Fn(&HostsDocument) -> Result<Vec<u8>, StepFailure>,
    ) -> Result<(), StepFailure> {
        let mut last = None;
        for _ in 0..HOSTS_ATTEMPTS {
            let current = self.m.hosts.read()?;
            let doc = HostsDocument::parse(&current)?;
            let next = render(&doc)?;
            if next == current {
                return Ok(());
            }
            match self.m.hosts.replace(&Digest::of(&current), &next) {
                Ok(()) => return Ok(()),
                Err(SysError::Concurrent) => last = Some(SysError::Concurrent),
                Err(e) => return Err(e.into()),
            }
        }
        Err(last.unwrap_or(SysError::Concurrent).into())
    }

    fn await_dns(&mut self, hosts: &ManagedHosts) -> Result<(), StepFailure> {
        let timing = self.m.timing;
        for host in hosts {
            let started = Instant::now();
            loop {
                let addresses = self.m.dns.lookup(host)?;
                if resolves_to_loopback_pair(&addresses) {
                    break;
                }
                if started.elapsed() >= timing.dns_timeout {
                    self.report.warnings.push(format!(
                        "{host} still resolves to {addresses:?} after {:?}; continuing with the end-to-end check",
                        timing.dns_timeout
                    ));
                    break;
                }
                std::thread::sleep(timing.dns_interval);
            }
        }
        Ok(())
    }

    fn sync_bypass(&mut self, change: &BypassChange) -> Result<(), StepFailure> {
        for (service, entries) in by_service(&change.remove) {
            self.release_bypass(service, &entries)?;
        }
        for (service, entries) in by_service(&change.add) {
            self.claim_bypass(service, &entries)?;
        }
        Ok(())
    }

    fn release_bypass(&mut self, service: &str, entries: &[&OwnedBypass]) -> Result<(), StepFailure> {
        let bypass = self.m.proxy_bypass;
        let current = match bypass.get_bypass(service) {
            Ok(current) => current,
            Err(error) if !bypass.list_services().is_ok_and(|services| services.iter().any(|s| s == service)) => {
                self.report.warnings.push(format!(
                    "network service {service} is gone ({error}); forgetting its agy-local proxy bypass entries"
                ));
                return self.update_ledger(|ledger| entries.iter().for_each(|entry| ledger.release_bypass(entry)));
            }
            Err(error) => return Err(error.into()),
        };
        let mut next = current.clone();
        for entry in entries {
            if let Some(index) = next.iter().position(|domain| domain == &entry.host) {
                next.remove(index);
            }
        }
        if next != current {
            bypass.set_bypass(service, &next)?;
        }
        self.update_ledger(|ledger| entries.iter().for_each(|entry| ledger.release_bypass(entry)))
    }

    fn claim_bypass(&mut self, service: &str, entries: &[&OwnedBypass]) -> Result<(), StepFailure> {
        let bypass = self.m.proxy_bypass;
        let skipped = |error: SysError| {
            let hosts: Vec<&str> = entries.iter().map(|entry| entry.host.as_str()).collect();
            format!(
                "network service {service} rejected proxy bypass domains ({error}); add {} to its bypass list by hand if a proxy tool routes it",
                hosts.join(", ")
            )
        };
        let current = match bypass.get_bypass(service) {
            Ok(current) => current,
            Err(error) => {
                self.report.warnings.push(skipped(error));
                return Ok(());
            }
        };
        let missing: Vec<&OwnedBypass> = entries
            .iter()
            .copied()
            .filter(|entry| !lists_host(&current, &entry.host))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        self.update_ledger(|ledger| missing.iter().for_each(|entry| ledger.claim_bypass(entry)))?;
        let mut next = current;
        next.extend(missing.iter().map(|entry| entry.host.clone()));
        if let Err(error) = bypass.set_bypass(service, &next) {
            self.update_ledger(|ledger| missing.iter().for_each(|entry| ledger.release_bypass(entry)))?;
            self.report.warnings.push(skipped(error));
        }
        Ok(())
    }

    fn sync_session(&mut self, change: &NoProxyChange) -> Result<(), StepFailure> {
        for (variable, entries) in by_variable(&change.remove) {
            self.release_no_proxy(variable, &entries)?;
        }
        for (variable, entries) in by_variable(&change.add) {
            self.claim_no_proxy(variable, &entries)?;
        }
        Ok(())
    }

    fn release_no_proxy(&mut self, variable: NoProxyVar, entries: &[&OwnedNoProxy]) -> Result<(), StepFailure> {
        let env = self.m.session_env;
        let hosts: Vec<&str> = entries.iter().map(|entry| entry.host.as_str()).collect();
        let current = match env.get(variable.name()) {
            Ok(current) => current,
            Err(error) => {
                self.report.warnings.push(format!(
                    "{variable} in the macOS login session still lists {} ({error}); it clears at the next logout",
                    hosts.join(", ")
                ));
                return Ok(());
            }
        };
        clear_variable(env, variable, &current, &hosts)?;
        self.update_ledger(|ledger| entries.iter().for_each(|entry| ledger.release_no_proxy(entry)))
    }

    fn claim_no_proxy(&mut self, variable: NoProxyVar, entries: &[&OwnedNoProxy]) -> Result<(), StepFailure> {
        let env = self.m.session_env;
        let skipped = |error: SysError| {
            format!(
                "{variable} in the macOS login session was not updated ({error}); the {ENV_AGENT_LABEL} LaunchAgent sets it at the next GUI login"
            )
        };
        let current = match env.get(variable.name()) {
            Ok(current) => current,
            Err(error) => {
                self.report.warnings.push(skipped(error));
                return Ok(());
            }
        };
        let hosts: Vec<&str> = entries.iter().map(|entry| entry.host.as_str()).collect();
        let (merged, added) = merge_no_proxy(&current, &hosts);
        if added.is_empty() {
            return Ok(());
        }
        let claimed: Vec<OwnedNoProxy> = added.iter().map(|host| OwnedNoProxy::new(variable, host)).collect();
        self.update_ledger(|ledger| claimed.iter().for_each(|entry| ledger.claim_no_proxy(entry)))?;
        if let Err(error) = env.set(variable.name(), &merged) {
            self.update_ledger(|ledger| claimed.iter().for_each(|entry| ledger.release_no_proxy(entry)))?;
            self.report.warnings.push(skipped(error));
        }
        Ok(())
    }

    fn retire(&self, sha256: &Digest, id: CaId) -> Result<(), StepFailure> {
        let layout = &self.m.layout;
        let files = self.m.files;
        let in_keychain = self.m.keychain.list()?.iter().any(|c| &c.sha256 == sha256);
        if in_keychain {
            let from_disk = files
                .read(&layout.ca_cert(id))?
                .filter(|pem| pki::certificate_sha256(pem).is_ok_and(|s| &s == sha256));
            let pem = match from_disk {
                Some(pem) => pem,
                None => self.m.keychain.export_pem(sha256)?.ok_or_else(|| {
                    StepFailure::Invalid(format!("CA {} cannot be exported", sha256.to_hex_upper()))
                })?,
            };
            self.m.keychain.remove(sha256, &pem)?;
        }
        self.update_ledger(|ledger| ledger.remove(sha256))?;
        for path in [layout.ca_cert(id), layout.leaf_cert(id), layout.leaf_key(id)] {
            files.remove(&path)?;
        }
        Ok(())
    }
}

fn by_variable(entries: &[OwnedNoProxy]) -> BTreeMap<NoProxyVar, Vec<&OwnedNoProxy>> {
    let mut grouped: BTreeMap<NoProxyVar, Vec<&OwnedNoProxy>> = BTreeMap::new();
    for entry in entries {
        grouped.entry(entry.variable).or_default().push(entry);
    }
    grouped
}

fn by_service(entries: &[OwnedBypass]) -> BTreeMap<&str, Vec<&OwnedBypass>> {
    let mut grouped: BTreeMap<&str, Vec<&OwnedBypass>> = BTreeMap::new();
    for entry in entries {
        grouped.entry(entry.service.as_str()).or_default().push(entry);
    }
    grouped
}
