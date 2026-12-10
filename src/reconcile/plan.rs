use time::OffsetDateTime;

use super::observe::Observed;
use crate::domain::{
    CaId, Desired, Digest, Generation, Hostname, HostsError, HostsView, ManagedHosts, NoProxyVar,
    OwnedBypass, OwnedNoProxy, Payload, ServingConfig, Snapshot, Target, TlsRef, UpstreamPolicy,
};
use crate::legacy::LegacyAction;
use crate::system::proxy_bypass::lists_host;
use crate::system::session_env::lists_no_proxy;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsChoice {
    Existing(TlsRef),
    Issued(CaId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitSpec {
    pub generation: Generation,
    pub payload: Payload,
    pub hosts: ManagedHosts,
    pub upstream: UpstreamPolicy,
    pub tls: TlsChoice,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub generation: Generation,
    pub expected_paid_tier_id: String,
    pub hosts: ManagedHosts,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BypassChange {
    pub add: Vec<OwnedBypass>,
    pub remove: Vec<OwnedBypass>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoProxyChange {
    pub add: Vec<OwnedNoProxy>,
    pub remove: Vec<OwnedNoProxy>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    PreflightPorts,
    EnsureDirs,
    InstallHelper,
    RestoreHelper,
    RemoveHelper,
    RemoveHelperPrev,
    IssuePki { id: CaId, hosts: ManagedHosts },
    TrustCa { id: CaId },
    VerifyChain { id: CaId, host: Hostname },
    WriteCommitted(Box<CommitSpec>),
    RestoreCommitted(Box<ServingConfig>),
    RemoveCommitted,
    InstallPlist,
    Bootstrap,
    Kickstart,
    Bootout,
    RemovePlist,
    WaitHealthy {
        generation: Generation,
        expected_version: Option<String>,
    },
    Reload(Generation),
    ProbeLoopback(Check),
    WriteHosts(HostsView),
    SyncProxyBypass(BypassChange),
    InstallEnvAgent,
    RemoveEnvAgent,
    SyncSessionEnv(NoProxyChange),
    FlushDns,
    AwaitDns(ManagedHosts),
    VerifyRealPath(Check),
    RetireCa { sha256: Digest, id: CaId },
    PruneTls { keep: Option<CaId> },
    PurgeLegacyHosts(ManagedHosts),
    RemoveLegacyCa(Digest),
    RemoveLegacyFile,
    RemoveSocket,
    RemoveStateDir,
    RemoveLogDir,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    Internal,
    Conflict,
    TrustDenied,
    DaemonUnhealthy,
    VerifyFailed,
}

impl Step {
    pub fn name(&self) -> &'static str {
        match self {
            Step::PreflightPorts => "preflight-ports",
            Step::EnsureDirs => "ensure-dirs",
            Step::InstallHelper => "install-helper",
            Step::RestoreHelper => "restore-helper",
            Step::RemoveHelper => "remove-helper",
            Step::RemoveHelperPrev => "remove-helper-prev",
            Step::IssuePki { .. } => "issue-pki",
            Step::TrustCa { .. } => "trust-ca",
            Step::VerifyChain { .. } => "verify-chain",
            Step::WriteCommitted(_) => "write-committed",
            Step::RestoreCommitted(_) => "restore-committed",
            Step::RemoveCommitted => "remove-committed",
            Step::InstallPlist => "install-plist",
            Step::Bootstrap => "bootstrap",
            Step::Kickstart => "kickstart",
            Step::Bootout => "bootout",
            Step::RemovePlist => "remove-plist",
            Step::WaitHealthy { .. } => "wait-healthy",
            Step::Reload(_) => "reload",
            Step::ProbeLoopback(_) => "probe-loopback",
            Step::WriteHosts(_) => "write-hosts",
            Step::SyncProxyBypass(_) => "sync-proxy-bypass",
            Step::InstallEnvAgent => "install-env-agent",
            Step::RemoveEnvAgent => "remove-env-agent",
            Step::SyncSessionEnv(_) => "sync-session-env",
            Step::FlushDns => "flush-dns",
            Step::AwaitDns(_) => "await-dns",
            Step::VerifyRealPath(_) => "verify",
            Step::RetireCa { .. } => "retire-ca",
            Step::PruneTls { .. } => "prune-tls",
            Step::PurgeLegacyHosts(_) => "purge-legacy-hosts",
            Step::RemoveLegacyCa(_) => "remove-legacy-ca",
            Step::RemoveLegacyFile => "remove-legacy-file",
            Step::RemoveSocket => "remove-socket",
            Step::RemoveStateDir => "remove-state-dir",
            Step::RemoveLogDir => "remove-log-dir",
        }
    }

    pub fn failure_kind(&self) -> FailureKind {
        match self {
            Step::PreflightPorts | Step::WriteHosts(_) | Step::PurgeLegacyHosts(_) => {
                FailureKind::Conflict
            }
            Step::TrustCa { .. } => FailureKind::TrustDenied,
            Step::InstallPlist
            | Step::Bootstrap
            | Step::Kickstart
            | Step::WaitHealthy { .. }
            | Step::Reload(_) => FailureKind::DaemonUnhealthy,
            Step::VerifyChain { .. }
            | Step::ProbeLoopback(_)
            | Step::AwaitDns(_)
            | Step::VerifyRealPath(_) => FailureKind::VerifyFailed,
            _ => FailureKind::Internal,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub steps: Vec<Step>,
    pub cleanup: Vec<Step>,
    pub generation: Option<Generation>,
    pub residue: Vec<String>,
}

impl Plan {
    pub fn names(&self) -> Vec<&'static str> {
        self.steps.iter().chain(&self.cleanup).map(Step::name).collect()
    }

    pub fn all_steps(&self) -> impl Iterator<Item = &Step> {
        self.steps.iter().chain(&self.cleanup)
    }
}

fn wait_for(generation: Generation, expected_version: Option<&str>) -> Step {
    Step::WaitHealthy {
        generation,
        expected_version: expected_version.map(str::to_owned),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    #[error(transparent)]
    Hosts(#[from] HostsError),
}

pub fn plan(observed: &Observed, target: &Target, now: OffsetDateTime) -> Result<Plan, PlanError> {
    match target {
        Target::Active(desired) => plan_active(observed, desired, now),
        Target::Restore(snapshot) => Ok(plan_restore(observed, snapshot)),
        Target::Dormant => Ok(plan_release(observed, false)),
        Target::Absent => Ok(plan_release(observed, true)),
        Target::PurgeLegacy(_) => Ok(plan_purge_legacy(observed)),
    }
}

fn next_generation(o: &Observed) -> Generation {
    let committed = o.committed.as_ref().map(|c| c.generation);
    let running = o.daemon.as_ref().map(|d| d.generation);
    committed
        .max(running)
        .map(Generation::next)
        .unwrap_or(Generation::FIRST)
}

fn tls_reusable(o: &Observed, config: &ServingConfig, hosts: &ManagedHosts, now: OffsetDateTime) -> bool {
    o.tls.as_ref().is_some_and(|disk| {
        disk.id == config.tls.id
            && disk.leaf.sha256 == config.tls.leaf_sha256
            && disk.ca_sha256 == config.tls.ca_sha256
            && disk.key_present
            && disk.leaf.covers(hosts)
            && disk.leaf.fresh_at(now)
    }) && o.trusted(&config.tls.ca_sha256)
}

fn healthy_generation(o: &Observed) -> Option<Generation> {
    o.daemon
        .as_ref()
        .filter(|status| status.version == crate::version())
        .map(|status| status.generation)
}

fn sync_bypass(o: &Observed, wanted: Vec<OwnedBypass>) -> Option<Step> {
    let remove: Vec<OwnedBypass> = o
        .ledger
        .proxy_bypass
        .iter()
        .filter(|owned| !wanted.contains(owned))
        .cloned()
        .collect();
    let add: Vec<OwnedBypass> = wanted
        .into_iter()
        .filter(|entry| {
            o.bypass_lists
                .get(&entry.service)
                .is_some_and(|domains| !lists_host(domains, &entry.host))
        })
        .collect();
    (!add.is_empty() || !remove.is_empty()).then_some(Step::SyncProxyBypass(BypassChange { add, remove }))
}

fn bypass_for(o: &Observed, hosts: &ManagedHosts) -> Vec<OwnedBypass> {
    o.bypass_lists
        .keys()
        .flat_map(|service| hosts.iter().map(move |host| OwnedBypass::new(service, host.as_str())))
        .collect()
}

fn sync_session(o: &Observed, wanted: Vec<OwnedNoProxy>) -> Option<Step> {
    let owned = &o.ledger.no_proxy;
    let remove: Vec<OwnedNoProxy> = owned.iter().filter(|entry| !wanted.contains(entry)).cloned().collect();
    let add: Vec<OwnedNoProxy> = wanted
        .into_iter()
        .filter(|entry| match &o.session_no_proxy {
            Ok(env) => !lists_no_proxy(env.value(entry.variable), &entry.host),
            Err(_) => !owned.contains(entry),
        })
        .collect();
    (!add.is_empty() || !remove.is_empty()).then_some(Step::SyncSessionEnv(NoProxyChange { add, remove }))
}

fn no_proxy_for(o: &Observed, hosts: &ManagedHosts) -> Vec<OwnedNoProxy> {
    let variables: Vec<NoProxyVar> = match &o.session_no_proxy {
        Ok(env) => env.managed(),
        Err(_) => NoProxyVar::ALL
            .into_iter()
            .filter(|variable| {
                *variable == NoProxyVar::Upper || o.ledger.no_proxy.iter().any(|entry| entry.variable == *variable)
            })
            .collect(),
    };
    variables
        .into_iter()
        .flat_map(|variable| hosts.iter().map(move |host| OwnedNoProxy::new(variable, host.as_str())))
        .collect()
}

fn plan_active(o: &Observed, desired: &Desired, now: OffsetDateTime) -> Result<Plan, PlanError> {
    let doc = o.hosts.as_ref().map_err(|e| PlanError::Hosts(e.clone()))?;
    let target_view = doc.active_view(&desired.hosts, desired.disable_conflicting_hosts)?;
    let mut steps = Vec::new();

    if !o.job_loaded {
        steps.push(Step::PreflightPorts);
    }
    if !o.dirs_ready {
        steps.push(Step::EnsureDirs);
    }
    let helper_replaced = o.helper_sha256 != Some(o.self_sha256);
    if helper_replaced {
        steps.push(Step::InstallHelper);
    }

    let committed = o.committed.as_ref();
    let released_block = committed.is_some_and(|c| c.hosts != desired.hosts) && doc.has_block();
    if released_block {
        steps.push(Step::WriteHosts(HostsView {
            block: None,
            disabled: doc.view().disabled,
            trailing_newline: None,
        }));
        steps.push(Step::FlushDns);
    }

    let reusable = committed
        .filter(|c| tls_reusable(o, c, &desired.hosts, now))
        .map(|c| c.tls.clone());
    let tls = match &reusable {
        Some(existing) => TlsChoice::Existing(existing.clone()),
        None => {
            let id = desired.fresh_ca;
            steps.push(Step::IssuePki {
                id,
                hosts: desired.hosts.clone(),
            });
            steps.push(Step::TrustCa { id });
            steps.push(Step::VerifyChain {
                id,
                host: desired.hosts.primary().clone(),
            });
            TlsChoice::Issued(id)
        }
    };

    let auth_matches = o.proxy_auth_present == desired.upstream.proxy_credentials().is_some();
    let unchanged = reusable.is_some() && auth_matches && committed.is_some_and(|c| c.serves(desired));
    let generation = match committed {
        Some(c) if unchanged => c.generation,
        _ => next_generation(o),
    };
    if !unchanged {
        steps.push(Step::WriteCommitted(Box::new(CommitSpec {
            generation,
            payload: desired.payload.clone(),
            hosts: desired.hosts.clone(),
            upstream: desired.upstream.clone(),
            tls,
        })));
    }

    let running = healthy_generation(o);
    let wait = wait_for(generation, Some(crate::version()));
    let daemon_changed = if !o.job_loaded {
        steps.extend([Step::InstallPlist, Step::Bootstrap, wait]);
        true
    } else if !o.plist_matches {
        steps.extend([Step::Bootout, Step::InstallPlist, Step::Bootstrap, wait]);
        true
    } else if helper_replaced || running.is_none() {
        steps.extend([Step::Kickstart, wait]);
        true
    } else if running != Some(generation) {
        steps.push(Step::Reload(generation));
        true
    } else {
        false
    };

    let check = Check {
        generation,
        expected_paid_tier_id: desired.payload.expected_paid_tier_id().to_owned(),
        hosts: desired.hosts.clone(),
    };
    if !unchanged || daemon_changed {
        steps.push(Step::ProbeLoopback(check.clone()));
    }
    if released_block || doc.needs(&target_view) {
        steps.push(Step::WriteHosts(target_view));
    }
    steps.extend(sync_bypass(o, bypass_for(o, &desired.hosts)));
    if !o.env_agent_matches {
        steps.push(Step::InstallEnvAgent);
    }
    steps.extend(sync_session(o, no_proxy_for(o, &desired.hosts)));
    steps.extend([
        Step::FlushDns,
        Step::AwaitDns(desired.hosts.clone()),
        Step::VerifyRealPath(check),
    ]);

    let mut cleanup = Vec::new();
    let keep_sha = reusable.as_ref().map(|t| t.ca_sha256);
    for ca in &o.ledger.cas {
        if Some(ca.sha256) != keep_sha {
            cleanup.push(Step::RetireCa {
                sha256: ca.sha256,
                id: ca.id,
            });
        }
    }
    let keep_id = reusable.as_ref().map(|t| t.id).unwrap_or(desired.fresh_ca);
    if o.tls_ids.iter().any(|id| *id != keep_id) {
        cleanup.push(Step::PruneTls { keep: Some(keep_id) });
    }
    if (helper_replaced && o.helper_sha256.is_some()) || o.helper_prev {
        cleanup.push(Step::RemoveHelperPrev);
    }
    Ok(Plan {
        steps,
        cleanup,
        generation: Some(generation),
        residue: Vec::new(),
    })
}

pub fn plan_restore(o: &Observed, snapshot: &Snapshot) -> Plan {
    let mut steps = Vec::new();
    let mut residue = Vec::new();
    match &o.hosts {
        Ok(doc) if doc.needs(&snapshot.hosts) => {
            steps.push(Step::WriteHosts(snapshot.hosts.clone()));
            steps.push(Step::FlushDns);
        }
        Ok(_) => {}
        Err(e) => residue.push(format!("cannot restore /etc/hosts: {e}")),
    }
    steps.extend(sync_bypass(o, snapshot.proxy_bypass.clone()));
    if snapshot.env_agent && !o.env_agent_present {
        steps.push(Step::InstallEnvAgent);
    }
    if !snapshot.env_agent && o.env_agent_present {
        steps.push(Step::RemoveEnvAgent);
    }
    steps.extend(sync_session(o, snapshot.no_proxy.clone()));

    let helper_restored = o.helper_sha256 != snapshot.helper_sha256
        && snapshot.helper_sha256.is_some()
        && o.helper_prev;
    if helper_restored {
        steps.push(Step::RestoreHelper);
    }

    let serving = match &snapshot.committed {
        Some(old) => Some(old.clone()),
        None if snapshot.is_drifted() => o.committed.clone(),
        None => None,
    };
    if let Some(old) = &snapshot.committed
        && (o.committed.as_ref() != Some(old)
            || o.proxy_auth_present != old.upstream.proxy_credentials().is_some())
    {
        steps.push(Step::RestoreCommitted(Box::new(old.clone())));
    }
    if !snapshot.job_loaded {
        if o.job_loaded {
            steps.push(Step::Bootout);
        }
        if o.plist_present {
            steps.push(Step::RemovePlist);
        }
    } else if let Some(config) = &serving {
        let generation = config.generation;
        let running = o.daemon.as_ref().map(|status| status.generation);
        if !o.job_loaded {
            steps.extend([Step::InstallPlist, Step::Bootstrap, wait_for(generation, None)]);
        } else if helper_restored || running.is_none() {
            steps.extend([Step::Kickstart, wait_for(generation, None)]);
        } else if running != Some(generation) {
            steps.push(Step::Reload(generation));
        }
    }
    if serving.is_none() && o.state_file_present {
        steps.push(Step::RemoveCommitted);
    }

    if snapshot.helper_sha256.is_none() && (o.helper_sha256.is_some() || o.helper_prev) {
        steps.push(Step::RemoveHelper);
    }
    let serving_ca = serving.as_ref().map(|c| c.tls.ca_sha256);
    for ca in &o.ledger.cas {
        if !snapshot.trusted_cas.contains(&ca.sha256) && Some(ca.sha256) != serving_ca {
            steps.push(Step::RetireCa {
                sha256: ca.sha256,
                id: ca.id,
            });
        }
    }
    let keep = serving.as_ref().map(|c| c.tls.id);
    let unknown_tls = snapshot.is_drifted() && serving.is_none();
    if !unknown_tls && o.tls_ids.iter().any(|id| Some(*id) != keep) {
        steps.push(Step::PruneTls { keep });
    }
    if o.helper_prev && !helper_restored && snapshot.helper_sha256.is_some() {
        steps.push(Step::RemoveHelperPrev);
    }
    if snapshot.is_absent() {
        if o.socket_present {
            steps.push(Step::RemoveSocket);
        }
        if o.state_dir {
            steps.push(Step::RemoveStateDir);
        }
        if o.log_dir {
            steps.push(Step::RemoveLogDir);
        }
    }
    Plan {
        steps,
        cleanup: Vec::new(),
        generation: serving.as_ref().map(|c| c.generation),
        residue,
    }
}

fn plan_release(o: &Observed, uninstall: bool) -> Plan {
    let mut steps = Vec::new();
    let mut residue = Vec::new();
    let released = HostsView::released();
    match &o.hosts {
        Ok(doc) if doc.needs(&released) => {
            steps.push(Step::WriteHosts(released));
            steps.push(Step::FlushDns);
        }
        Ok(_) => {}
        Err(e) => residue.push(format!("cannot release /etc/hosts: {e}")),
    }
    steps.extend(sync_bypass(o, Vec::new()));
    if o.env_agent_present {
        steps.push(Step::RemoveEnvAgent);
    }
    steps.extend(sync_session(o, Vec::new()));
    if o.job_loaded {
        steps.push(Step::Bootout);
    }
    if o.plist_present {
        steps.push(Step::RemovePlist);
    }
    if !uninstall {
        if o.helper_prev {
            steps.push(Step::RemoveHelperPrev);
        }
        return Plan {
            steps,
            cleanup: Vec::new(),
            generation: None,
            residue,
        };
    }
    for ca in &o.ledger.cas {
        steps.push(Step::RetireCa {
            sha256: ca.sha256,
            id: ca.id,
        });
    }
    if o.helper_sha256.is_some() || o.helper_prev {
        steps.push(Step::RemoveHelper);
    }
    if o.socket_present {
        steps.push(Step::RemoveSocket);
    }
    if o.state_dir {
        steps.push(Step::RemoveStateDir);
    }
    if o.log_dir {
        steps.push(Step::RemoveLogDir);
    }
    Plan {
        steps,
        cleanup: Vec::new(),
        generation: None,
        residue,
    }
}

fn plan_purge_legacy(o: &Observed) -> Plan {
    let mut steps = Vec::new();
    for action in o.legacy.purge_actions() {
        match action {
            LegacyAction::RemoveHostsLines => {
                steps.push(Step::PurgeLegacyHosts(o.legacy_hosts.clone()));
                steps.push(Step::FlushDns);
            }
            LegacyAction::RemoveCa(sha256) => steps.push(Step::RemoveLegacyCa(sha256)),
            LegacyAction::RemoveFile => steps.push(Step::RemoveLegacyFile),
        }
    }
    Plan {
        steps,
        cleanup: Vec::new(),
        generation: None,
        residue: Vec::new(),
    }
}
