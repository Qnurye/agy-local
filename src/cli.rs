use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::daemon::upstream::netconf::{NetSnapshot, NetSource, SystemNet, SystemProxy};
use crate::domain::{
    CaId, Desired, Digest, HostsDocument, Hostname, ManagedHosts, NoProxyVar, OwnedLedger, Payload,
    ProxyUrl, PurgeLegacy, ServingConfig, Target, Tier, TxnCommand, UpstreamPolicy,
};
use crate::ipc::{ControlClient, DaemonStatus, UpstreamSummary};
use crate::legacy::{self, LegacyFile};
use crate::pki::RENEW_BEFORE_DAYS;
use crate::reconcile::{EngineError, FailureKind, Outcome, Request, converge};
use crate::system::dns_cache::{SystemDns, resolves_to_loopback_pair};
use crate::system::keychain::{KeychainCert, SystemKeychain};
use crate::system::lock::{self, LockError, LockGuard};
use crate::system::privilege::{self, ElevationError};
use crate::system::process::SystemProcesses;
use crate::system::session_env::{self, NoProxyEnv, SystemSessionEnv};
use crate::system::{DnsCache, Keychain, Layout, ProcessInspector, RealSystem, SysError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exit(pub u8);

impl Exit {
    pub const OK: Exit = Exit(0);
    pub const INTERNAL: Exit = Exit(1);
    pub const USAGE: Exit = Exit(2);
    pub const PRIVILEGE: Exit = Exit(3);
    pub const CONFLICT: Exit = Exit(4);
    pub const TRUST_DENIED: Exit = Exit(5);
    pub const DAEMON_UNHEALTHY: Exit = Exit(6);
    pub const VERIFY_FAILED: Exit = Exit(7);
    pub const BUSY: Exit = Exit(8);
    pub const ROLLBACK_INCOMPLETE: Exit = Exit(9);
    pub const NOT_ACTIVE: Exit = Exit(10);
    pub const DEGRADED: Exit = Exit(11);

    pub fn name(self) -> &'static str {
        match self.0 {
            0 => "ok",
            1 => "internal",
            2 => "usage",
            3 => "privilege",
            4 => "conflict",
            5 => "trust_denied",
            6 => "daemon_unhealthy",
            7 => "verify_failed",
            8 => "busy",
            9 => "rollback_incomplete",
            10 => "not_active",
            11 => "degraded",
            _ => "unknown",
        }
    }
}

const ANTIGRAVITY_NOTICE: &str = "Antigravity is running; restart it so connections it already holds to Google switch to the local endpoint";
const BACKGROUND_ITEM_HINT: &str = "if System Settings > General > Login Items & Extensions has agy-local disabled, re-enable it and rerun the command";
const HOSTS_CONFLICT_HINT: &str = "rerun with --disable-conflicting-hosts to disable single-host lines reversibly; multi-host lines must be edited by hand";
const OFFLINE_WARNING: &str = "no upstream route is reachable right now; loadCodeAssist is still served locally and other requests return 502 until the network recovers";

#[derive(Debug, Parser)]
#[command(
    name = "agy-local",
    version,
    about = "Local loadCodeAssist mock and transparent passthrough for Antigravity on macOS",
    propagate_version = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    #[command(about = "Serve the chosen plan locally and verify it end to end with /usr/bin/curl")]
    Start(StartArgs),
    #[command(about = "Stop serving and restore /etc/hosts, keeping certificates for a prompt-free restart")]
    Stop(ElevatedArgs),
    #[command(about = "Remove every agy-local object from this Mac")]
    Uninstall(UninstallArgs),
    #[command(name = "purge-legacy", about = "Remove the legacy 192.168.31.22 hosts line, Prism CA and root.crt")]
    PurgeLegacy(PurgeArgs),
    #[command(about = "Summarize the running state")]
    Status(OutputArgs),
    #[command(about = "Run every health check, including an upstream route probe")]
    Doctor(OutputArgs),
    #[command(about = "Print a built-in loadCodeAssist payload")]
    Payload(PayloadArgs),
    #[command(about = "Print the version")]
    Version,
    #[command(hide = true)]
    Serve,
    #[command(name = "apply-env", hide = true)]
    ApplyEnv(ApplyEnvArgs),
}

#[derive(Debug, Args)]
pub struct ApplyEnvArgs {
    #[arg(long = "clear", value_name = "HOST", num_args = 1..)]
    pub clear: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ElevatedArgs {
    #[arg(long, help = "Exit with code 3 instead of invoking sudo when not root")]
    pub no_sudo: bool,
    #[arg(long, help = "Print a structured JSON summary on stdout")]
    pub json: bool,
    #[arg(long = "caller-proxy", hide = true)]
    pub caller_proxy: Option<String>,
    #[arg(long = "caller-proxy-file", hide = true)]
    pub caller_proxy_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct StartArgs {
    #[arg(long, value_enum, default_value_t = Tier::Ultra, help = "Built-in plan to serve")]
    pub tier: Tier,
    #[arg(long, value_name = "FILE", help = "Serve this loadCodeAssist JSON instead of the built-in plan")]
    pub payload: Option<PathBuf>,
    #[arg(long = "host", value_name = "HOST", help = "Managed host name (repeatable, replaces the default)")]
    pub hosts: Vec<String>,
    #[arg(long, value_name = "auto|direct|URL", default_value = "auto", help = "Upstream route policy for passthrough traffic")]
    pub upstream_proxy: String,
    #[arg(long, help = "Reversibly disable conflicting single-host /etc/hosts lines")]
    pub disable_conflicting_hosts: bool,
    #[arg(long, help = "Run purge-legacy after a successful start")]
    pub purge_legacy: bool,
    #[command(flatten)]
    pub elevated: ElevatedArgs,
}

#[derive(Debug, Args)]
pub struct UninstallArgs {
    #[arg(long, help = "Also remove the legacy hosts line, Prism CA and root.crt")]
    pub purge_legacy: bool,
    #[command(flatten)]
    pub elevated: ElevatedArgs,
}

#[derive(Debug, Args)]
pub struct PurgeArgs {
    #[arg(long, value_name = "HEX", help = "Remove a legacy Prism CA whose SHA-256 differs from the known one")]
    pub legacy_ca_sha256: Option<String>,
    #[command(flatten)]
    pub elevated: ElevatedArgs,
}

#[derive(Debug, Args)]
pub struct OutputArgs {
    #[arg(long, help = "Print JSON instead of a human summary")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct PayloadArgs {
    #[arg(long, value_enum, default_value_t = Tier::Ultra, help = "Built-in plan to print")]
    pub tier: Tier,
}

fn say(line: &str) {
    eprintln!("agy-local: {line}");
}

fn emit_json(value: &Value) {
    let mut out = io::stdout().lock();
    let _ = serde_json::to_writer_pretty(&mut out, value);
    let _ = out.write_all(b"\n");
}

fn fail_usage(json: bool, command: &str, message: &str) -> Exit {
    report_failure(json, command, Exit::USAGE, message, &[], &[])
}

fn report_failure(json: bool, command: &str, exit: Exit, message: &str, residue: &[String], executed: &[&str]) -> Exit {
    say(message);
    for note in residue {
        say(&format!("residue: {note}"));
    }
    if json {
        emit_json(&json!({
            "ok": false,
            "command": command,
            "exit": exit.name(),
            "code": exit.0,
            "error": message,
            "residue": residue,
            "executed": executed,
        }));
    }
    exit
}

pub fn parse_hosts(values: &[String]) -> Result<ManagedHosts, String> {
    if values.is_empty() {
        return Ok(ManagedHosts::default());
    }
    let parsed = values
        .iter()
        .map(|v| Hostname::parse(v).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    ManagedHosts::new(parsed).map_err(|e| e.to_string())
}

pub fn desired(args: &StartArgs, caller_proxy: Option<ProxyUrl>) -> Result<Desired, String> {
    let payload = match &args.payload {
        Some(path) => Payload::from_file(path, args.tier).map_err(|e| e.to_string())?,
        None => Payload::builtin(args.tier),
    };
    let hosts = parse_hosts(&args.hosts)?;
    let upstream = UpstreamPolicy::parse(&args.upstream_proxy, caller_proxy).map_err(|e| e.to_string())?;
    upstream.ensure_not_managed(&hosts).map_err(|e| e.to_string())?;
    Ok(Desired {
        payload,
        hosts,
        upstream,
        disable_conflicting_hosts: args.disable_conflicting_hosts,
        fresh_ca: CaId::random(),
    })
}

fn caller_proxy(args: &ElevatedArgs) -> Result<Option<ProxyUrl>, String> {
    if let Some(path) = &args.caller_proxy_file {
        return privilege::read_and_unlink_caller_proxy_file(path).map(Some);
    }
    match &args.caller_proxy {
        Some(url) => ProxyUrl::parse(url).map(Some).map_err(|e| e.to_string()),
        None => Ok(privilege::caller_proxy(|name| std::env::var(name).ok())),
    }
}

fn strip_caller_proxy_args(args: &[OsString]) -> Vec<OsString> {
    let mut out = Vec::with_capacity(args.len());
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let text = arg.to_string_lossy();
        if text == privilege::CALLER_PROXY_FLAG || text == privilege::CALLER_PROXY_FILE_FLAG {
            let _ = iter.next();
            continue;
        }
        if text.starts_with(&format!("{}=", privilege::CALLER_PROXY_FLAG))
            || text.starts_with(&format!("{}=", privilege::CALLER_PROXY_FILE_FLAG))
        {
            continue;
        }
        out.push(arg.clone());
    }
    out
}

fn self_exe() -> io::Result<PathBuf> {
    std::env::current_exe()?.canonicalize()
}

enum Privilege {
    Root,
    Delegated(Exit),
}

fn elevate(args: &ElevatedArgs, command: &str, proxy: Option<&ProxyUrl>) -> Privilege {
    if privilege::is_root() {
        return Privilege::Root;
    }
    if args.no_sudo {
        return Privilege::Delegated(report_failure(
            args.json,
            command,
            Exit::PRIVILEGE,
            &format!("{command} needs root; rerun with sudo or without --no-sudo"),
            &[],
            &[],
        ));
    }
    let exe = match self_exe() {
        Ok(exe) => exe,
        Err(error) => return Privilege::Delegated(report_failure(args.json, command, Exit::INTERNAL, &format!("cannot locate own executable: {error}"), &[], &[])),
    };
    let raw: Vec<OsString> = std::env::args_os().skip(1).collect();
    let forwarded = strip_caller_proxy_args(&raw);
    match privilege::reexec_with_sudo(&exe, &forwarded, proxy) {
        Ok(status) => Privilege::Delegated(Exit(status.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(1))),
        Err(ElevationError::Refused) => Privilege::Delegated(report_failure(args.json, command, Exit::PRIVILEGE, "sudo authentication failed or was cancelled", &[], &[])),
        Err(ElevationError::Io(error)) => Privilege::Delegated(report_failure(args.json, command, Exit::PRIVILEGE, &format!("cannot run sudo: {error}"), &[], &[])),
    }
}

fn with_lock(layout: &Layout, json: bool, command: &str, body: impl FnOnce(&LockGuard) -> Exit) -> Exit {
    let waiting = || say("waiting for another agy-local command to finish");
    match lock::acquire(&layout.lock, lock::BUSY_AFTER, &waiting) {
        Ok(guard) => {
            let exit = body(&guard);
            drop(guard);
            exit
        }
        Err(error @ LockError::Busy(_)) => report_failure(json, command, Exit::BUSY, &error.to_string(), &[], &[]),
        Err(error) => report_failure(json, command, Exit::INTERNAL, &error.to_string(), &[], &[]),
    }
}

fn engine(layout: &Layout, command: TxnCommand, target: Target) -> Result<Outcome, EngineError> {
    let system = RealSystem::new(layout.clone());
    let progress = |line: &str| eprintln!("{line}");
    let exe = self_exe().map_err(SysError::from)?;
    let machine = system.machine(exe, &progress);
    converge(
        &machine,
        &Request {
            command,
            target,
            now: OffsetDateTime::now_utc(),
        },
    )
}

pub fn exit_for_outcome(outcome: &Outcome) -> Exit {
    if outcome.residue.is_empty() {
        Exit::OK
    } else {
        Exit::ROLLBACK_INCOMPLETE
    }
}

pub fn exit_for(error: &EngineError) -> Exit {
    match error {
        EngineError::System(SysError::TrustDenied(_)) => Exit::TRUST_DENIED,
        EngineError::System(SysError::PortInUse { .. }) => Exit::CONFLICT,
        EngineError::System(_) => Exit::INTERNAL,
        EngineError::Plan(_) => Exit::CONFLICT,
        EngineError::Failed { residue, .. } if !residue.is_empty() => Exit::ROLLBACK_INCOMPLETE,
        EngineError::Failed { error, .. } => match error.kind {
            FailureKind::Internal => Exit::INTERNAL,
            FailureKind::Conflict => Exit::CONFLICT,
            FailureKind::TrustDenied => Exit::TRUST_DENIED,
            FailureKind::DaemonUnhealthy => Exit::DAEMON_UNHEALTHY,
            FailureKind::VerifyFailed => Exit::VERIFY_FAILED,
        },
        EngineError::Incomplete { .. } => Exit::ROLLBACK_INCOMPLETE,
    }
}

fn engine_failure(json: bool, command: &str, error: &EngineError) -> Exit {
    let exit = exit_for(error);
    let executed: Vec<&str> = match error {
        EngineError::Failed { report, .. } | EngineError::Incomplete { report, .. } => report.executed.clone(),
        _ => Vec::new(),
    };
    let result = report_failure(json, command, exit, &error.to_string(), error.residue(), &executed);
    match exit {
        Exit::DAEMON_UNHEALTHY => say(BACKGROUND_ITEM_HINT),
        Exit::CONFLICT if matches!(error, EngineError::Plan(_)) => say(HOSTS_CONFLICT_HINT),
        _ => {}
    }
    result
}

fn warn_all(outcome: &Outcome) {
    if let Some(command) = outcome.recovered {
        say(&format!("recovered an interrupted {command:?} transaction first"));
    }
    for warning in &outcome.report.warnings {
        say(&format!("warning: {warning}"));
    }
    for note in &outcome.residue {
        say(&format!("residue: {note}"));
    }
}

fn response_value(bytes: Option<&[u8]>) -> Value {
    match bytes {
        Some(bytes) => serde_json::from_slice(bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(bytes).into_owned())),
        None => Value::Null,
    }
}

pub fn no_proxy_covers(env: &NoProxyEnv, host: &str) -> bool {
    let values: Vec<&str> = NoProxyVar::ALL
        .into_iter()
        .map(|variable| env.value(variable))
        .filter(|value| !value.trim().is_empty())
        .collect();
    !values.is_empty()
        && values
            .iter()
            .all(|value| value.split(',').any(|entry| no_proxy_matches(entry, host)))
}

fn uncovered<'a>(env: &NoProxyEnv, hosts: &'a ManagedHosts) -> Vec<&'a str> {
    hosts.iter().map(Hostname::as_str).filter(|host| !no_proxy_covers(env, host)).collect()
}

pub fn session_env_notice(hosts: &ManagedHosts, proxy_active: bool, applied: bool, session_covers: bool) -> Option<String> {
    let joined = hosts.to_strings().join(",");
    (session_covers && (proxy_active || applied)).then(|| {
        format!(
            "NO_PROXY lists {joined} in the macOS login session, so every shell and GUI app picks it up after you restart your terminal or Antigravity; in an already-open shell run: export NO_PROXY=\"${{NO_PROXY:+$NO_PROXY,}}{joined}\""
        )
    })
}

fn post_start_notices(layout: &Layout, outcome: &Outcome, hosts: &ManagedHosts, purging: bool) {
    if outcome.legacy.present() && !purging {
        say(legacy::SECURITY_NOTICE);
    }
    let session_covers = NoProxyEnv::read(&SystemSessionEnv::of_caller()).is_ok_and(|env| uncovered(&env, hosts).is_empty());
    let proxy_active = !SystemNet.snapshot(hosts.primary().as_str()).system_proxies.is_empty();
    let applied = outcome.report.executed.contains(&"sync-session-env");
    if let Some(notice) = session_env_notice(hosts, proxy_active, applied, session_covers) {
        say(&notice);
    }
    if !SystemProcesses.find("Antigravity.app").is_empty() {
        say(ANTIGRAVITY_NOTICE);
    }
    if let Ok(status) = ControlClient::new(layout.socket.clone()).status()
        && status.upstream.probed_at.is_some()
        && status.upstream.route.is_none()
    {
        say(&format!("warning: {OFFLINE_WARNING}"));
    }
}

fn purge_after(layout: &Layout, json: bool, command: &str) -> Result<Outcome, Exit> {
    engine(layout, TxnCommand::PurgeLegacy, Target::PurgeLegacy(PurgeLegacy::default()))
        .inspect(warn_all)
        .map_err(|error| engine_failure(json, command, &error))
}

fn start(args: StartArgs) -> Exit {
    let json = args.elevated.json;
    let proxy = match caller_proxy(&args.elevated) {
        Ok(proxy) => proxy,
        Err(message) => return fail_usage(json, "start", &message),
    };
    let desired = match desired(&args, proxy.clone()) {
        Ok(desired) => desired,
        Err(message) => return fail_usage(json, "start", &message),
    };
    if let Privilege::Delegated(exit) = elevate(&args.elevated, "start", proxy.as_ref()) {
        return exit;
    }
    let layout = Layout::system();
    with_lock(&layout, json, "start", |_| {
        let outcome = match engine(&layout, TxnCommand::Start, Target::Active(Box::new(desired.clone()))) {
            Ok(outcome) => outcome,
            Err(error) => return engine_failure(json, "start", &error),
        };
        warn_all(&outcome);
        post_start_notices(&layout, &outcome, &desired.hosts, args.purge_legacy);
        let purged = if args.purge_legacy {
            match purge_after(&layout, json, "start") {
                Ok(purged) => Some(purged),
                Err(exit) => return exit,
            }
        } else {
            None
        };
        let response = outcome.report.response.as_deref();
        if json {
            emit_json(&json!({
                "ok": true,
                "command": "start",
                "exit": Exit::OK.name(),
                "generation": outcome.generation,
                "tier": desired.payload.tier(),
                "payload": desired.payload.label(),
                "expected_paid_tier_id": desired.payload.expected_paid_tier_id(),
                "hosts": desired.hosts.to_strings(),
                "upstream": desired.upstream.mode(),
                "executed": outcome.report.executed,
                "warnings": outcome.report.warnings,
                "residue": outcome.residue,
                "legacy_present": outcome.legacy.present(),
                "legacy_purged": purged.map(|p| p.report.executed),
                "response": response_value(response),
            }));
        } else if let Some(bytes) = response {
            let mut out = io::stdout().lock();
            let _ = out.write_all(bytes);
            let _ = out.flush();
        }
        Exit::OK
    })
}

fn summary(json: bool, command: &str, outcome: &Outcome, extra: Value) -> Exit {
    warn_all(outcome);
    let exit = exit_for_outcome(outcome);
    if json {
        let mut value = json!({
            "ok": exit == Exit::OK,
            "command": command,
            "exit": exit.name(),
            "code": exit.0,
            "executed": outcome.report.executed,
            "warnings": outcome.report.warnings,
            "residue": outcome.residue,
        });
        if let (Value::Object(map), Value::Object(more)) = (&mut value, extra) {
            map.extend(more);
        }
        emit_json(&value);
    } else if exit != Exit::OK {
        say(&format!("{command}: incomplete; the residue above needs manual attention"));
    } else if outcome.report.executed.is_empty() {
        say(&format!("{command}: nothing to change"));
    } else {
        say(&format!("{command}: done ({})", outcome.report.executed.join(", ")));
    }
    exit
}

fn stop(args: ElevatedArgs) -> Exit {
    if let Privilege::Delegated(exit) = elevate(&args, "stop", None) {
        return exit;
    }
    let layout = Layout::system();
    with_lock(&layout, args.json, "stop", |_| {
        match engine(&layout, TxnCommand::Stop, Target::Dormant) {
            Ok(outcome) => summary(args.json, "stop", &outcome, json!({})),
            Err(error) => engine_failure(args.json, "stop", &error),
        }
    })
}

fn remove_installed_cli(layout: &Layout) {
    let installed = layout.cli_binary.canonicalize().ok();
    if installed.is_some() && installed == self_exe().ok() {
        match fs::remove_file(&layout.cli_binary) {
            Ok(()) => say(&format!("removed {}", layout.cli_binary.display())),
            Err(error) => say(&format!("could not remove {}: {error}", layout.cli_binary.display())),
        }
    }
}

fn uninstall(args: UninstallArgs) -> Exit {
    let json = args.elevated.json;
    if let Privilege::Delegated(exit) = elevate(&args.elevated, "uninstall", None) {
        return exit;
    }
    let layout = Layout::system();
    with_lock(&layout, json, "uninstall", |guard| {
        let purged = if args.purge_legacy {
            match purge_after(&layout, json, "uninstall") {
                Ok(purged) => Some(purged.report.executed),
                Err(exit) => return exit,
            }
        } else {
            None
        };
        let exit = match engine(&layout, TxnCommand::Uninstall, Target::Absent) {
            Ok(outcome) => summary(json, "uninstall", &outcome, json!({ "legacy_purged": purged })),
            Err(error) => engine_failure(json, "uninstall", &error),
        };
        if exit == Exit::OK {
            remove_installed_cli(&layout);
            if let Err(error) = guard.unlink() {
                say(&format!("could not remove {}: {error}", layout.lock.display()));
            }
        }
        exit
    })
}

fn purge_legacy(args: PurgeArgs) -> Exit {
    let json = args.elevated.json;
    let purge = match args.legacy_ca_sha256.as_deref().map(str::parse::<Digest>) {
        Some(Ok(ca_sha256)) => PurgeLegacy { ca_sha256 },
        Some(Err(_)) => return fail_usage(json, "purge-legacy", "--legacy-ca-sha256 must be 64 hexadecimal characters"),
        None => PurgeLegacy::default(),
    };
    if let Privilege::Delegated(exit) = elevate(&args.elevated, "purge-legacy", None) {
        return exit;
    }
    let layout = Layout::system();
    with_lock(&layout, json, "purge-legacy", |_| {
        match engine(&layout, TxnCommand::PurgeLegacy, Target::PurgeLegacy(purge)) {
            Ok(outcome) => {
                for note in outcome.legacy.residue() {
                    say(&note);
                }
                summary(json, "purge-legacy", &outcome, json!({ "legacy": outcome.legacy }))
            }
            Err(error) => engine_failure(json, "purge-legacy", &error),
        }
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct Committed {
    pub generation: u64,
    pub tier: Tier,
    pub payload: &'static str,
    pub expected_paid_tier_id: String,
    pub payload_sha256: Digest,
    pub hosts: Vec<String>,
    pub upstream: &'static str,
    pub tls_id: CaId,
    pub ca_sha256: Digest,
    pub leaf_sha256: Digest,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub committed_at: OffsetDateTime,
}

impl From<&ServingConfig> for Committed {
    fn from(config: &ServingConfig) -> Self {
        Self {
            generation: config.generation.get(),
            tier: config.tier(),
            payload: config.payload.label(),
            expected_paid_tier_id: config.payload.expected_paid_tier_id().to_owned(),
            payload_sha256: config.payload.sha256(),
            hosts: config.hosts.to_strings(),
            upstream: config.upstream.mode(),
            tls_id: config.tls.id,
            ca_sha256: config.tls.ca_sha256,
            leaf_sha256: config.tls.leaf_sha256,
            not_after: config.tls.not_after,
            committed_at: config.committed_at,
        }
    }
}

pub struct Observation {
    pub daemon: Result<DaemonStatus, String>,
    pub committed: Result<Option<ServingConfig>, String>,
    pub hosts: Result<HostsDocument, String>,
    pub keychain: Result<Vec<KeychainCert>, String>,
    pub now: OffsetDateTime,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Assessment {
    pub state: &'static str,
    pub issues: Vec<String>,
}

impl Assessment {
    pub fn exit(&self) -> Exit {
        match self.state {
            "active" => Exit::OK,
            "degraded" => Exit::DEGRADED,
            _ => Exit::NOT_ACTIVE,
        }
    }
}

fn block_of(hosts: &Result<HostsDocument, String>) -> Option<ManagedHosts> {
    hosts.as_ref().ok().and_then(|doc| doc.view().block)
}

pub fn assess(o: &Observation) -> Assessment {
    let mut issues = Vec::new();
    let committed = match &o.committed {
        Ok(committed) => committed.as_ref(),
        Err(error) => {
            issues.push(format!("state.json is unreadable: {error}"));
            None
        }
    };
    let block = block_of(&o.hosts);
    let has_block = o.hosts.as_ref().is_ok_and(HostsDocument::has_block);
    if let Err(error) = &o.hosts {
        issues.push(format!("/etc/hosts cannot be parsed: {error}"));
    }
    let daemon = match &o.daemon {
        Ok(daemon) => daemon,
        Err(error) => {
            issues.push(format!("daemon is not reachable: {error}"));
            if has_block {
                issues.push("/etc/hosts still sends managed hosts to loopback while nothing serves them; run `agy-local start` or `agy-local stop`".to_owned());
            }
            return Assessment {
                state: "not_active",
                issues,
            };
        }
    };
    match committed {
        None => issues.push("daemon is running without a committed state.json".to_owned()),
        Some(config) => {
            if config.generation != daemon.generation {
                issues.push(format!(
                    "daemon serves generation {} but state.json holds {}",
                    daemon.generation, config.generation
                ));
            }
            if config.payload.sha256() != daemon.payload_sha256 {
                issues.push("daemon payload differs from state.json".to_owned());
            }
            match &block {
                None if !has_block => issues.push("/etc/hosts has no agy-local managed block; Antigravity bypasses the local endpoint".to_owned()),
                Some(hosts) if hosts.same_set(&config.hosts) => {}
                mapped => issues.push(format!(
                    "/etc/hosts managed block maps {:?} to both 127.0.0.1 and ::1 but state.json expects {:?}; run `agy-local start` to rewrite it",
                    mapped.as_ref().map(ManagedHosts::to_strings).unwrap_or_default(),
                    config.hosts.to_strings()
                )),
            }
            if let Ok(certs) = &o.keychain
                && !certs.iter().any(|c| c.sha256 == config.tls.ca_sha256)
            {
                issues.push(format!(
                    "agy-local CA {} is not in the System Keychain",
                    config.tls.ca_sha256.to_hex_upper()
                ));
            }
            if config.tls.not_after - o.now < time::Duration::days(RENEW_BEFORE_DAYS) {
                issues.push(format!(
                    "leaf certificate expires {}; run `agy-local start` to rotate it",
                    config.tls.not_after.format(&Rfc3339).unwrap_or_default()
                ));
            }
        }
    }
    if daemon.upstream.probed_at.is_some() && daemon.upstream.route.is_none() {
        issues.push(OFFLINE_WARNING.to_owned());
    }
    Assessment {
        state: if issues.is_empty() { "active" } else { "degraded" },
        issues,
    }
}

fn observe_readonly(layout: &Layout) -> Observation {
    let committed = match fs::read(layout.state()) {
        Ok(bytes) => ServingConfig::from_json(&bytes).map(Some).map_err(|e| e.to_string()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    };
    let hosts = fs::read(&layout.hosts)
        .map_err(|e| e.to_string())
        .and_then(|bytes| HostsDocument::parse(&bytes).map_err(|e| e.to_string()));
    Observation {
        daemon: ControlClient::new(layout.socket.clone()).status().map_err(|e| e.to_string()),
        committed,
        hosts,
        keychain: SystemKeychain::system().list().map_err(|e| e.to_string()),
        now: OffsetDateTime::now_utc(),
    }
}

fn status_value(o: &Observation, assessment: &Assessment) -> Value {
    json!({
        "version": crate::version(),
        "state": assessment.state,
        "issues": assessment.issues,
        "daemon": o.daemon.as_ref().ok(),
        "committed": o.committed.as_ref().ok().and_then(|c| c.as_ref()).map(Committed::from),
        "hosts_block": block_of(&o.hosts).map(|h| h.to_strings()),
    })
}

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

fn describe_upstream(upstream: &UpstreamSummary) -> String {
    match (&upstream.route, &upstream.peer) {
        (Some(route), Some(peer)) => format!(
            "{route} via {peer} ({}, {})",
            upstream.network,
            upstream.alpn.as_deref().unwrap_or("?")
        ),
        _ if upstream.probed_at.is_none() => "not probed yet".to_owned(),
        _ => format!("unreachable ({})", upstream.network),
    }
}

fn print_status(o: &Observation, assessment: &Assessment) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "agy-local {}: {}", crate::version(), assessment.state.replace('_', " "));
    if let Ok(d) = &o.daemon {
        let _ = writeln!(out, "  generation   {} ({}, paidTier {})", d.generation, d.tier, d.expected_paid_tier_id);
        let _ = writeln!(out, "  instance     {} (pid {}, since {})", d.instance, d.pid, rfc3339(d.started_at));
        let _ = writeln!(out, "  listeners    {}", d.listeners.join(", "));
        let _ = writeln!(out, "  hosts        {}", d.hosts.join(", "));
        let _ = writeln!(out, "  certificate  {} (expires {})", d.tls.id, rfc3339(d.tls.not_after));
        let _ = writeln!(out, "  upstream     {}", describe_upstream(&d.upstream));
        let _ = writeln!(
            out,
            "  requests     mock {}, passthrough {}, upstream errors {}, loops {}",
            d.counters.mock, d.counters.passthrough, d.counters.upstream_errors, d.counters.loops
        );
    } else if let Ok(Some(config)) = &o.committed {
        let _ = writeln!(out, "  committed    generation {} ({}), daemon stopped", config.generation, config.tier());
    }
    if !assessment.issues.is_empty() {
        let _ = writeln!(out, "issues:");
        for issue in &assessment.issues {
            let _ = writeln!(out, "  - {issue}");
        }
    }
}

fn status(args: OutputArgs) -> Exit {
    let layout = Layout::system();
    let observation = observe_readonly(&layout);
    let assessment = assess(&observation);
    if args.json {
        emit_json(&status_value(&observation, &assessment));
    } else {
        print_status(&observation, &assessment);
    }
    assessment.exit()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Ok,
    Warn,
    Fail,
    Skip,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub verdict: Verdict,
    pub detail: String,
}

fn check(name: &'static str, verdict: Verdict, detail: impl Into<String>) -> Check {
    Check {
        name,
        verdict,
        detail: detail.into(),
    }
}

pub fn endpoint_hosts(command: &str) -> Vec<String> {
    let mut hosts: Vec<String> = command
        .split(|c: char| c.is_whitespace() || c == '=' || c == '"' || c == '\'')
        .filter(|token| token.contains("googleapis.com"))
        .map(|token| {
            let bare = token.split("://").last().unwrap_or(token);
            bare.split(['/', ':']).next().unwrap_or(bare).to_ascii_lowercase()
        })
        .filter(|host| host.ends_with(".googleapis.com"))
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

fn env_value<'a>(environment: &'a str, names: &[&str]) -> Option<&'a str> {
    names.iter().find_map(|wanted| {
        environment.split_whitespace().find_map(|token| {
            let (name, value) = token.split_once('=')?;
            (name == *wanted && !value.is_empty()).then_some(value)
        })
    })
}

fn no_proxy_matches(entry: &str, host: &str) -> bool {
    let entry = entry.trim();
    if entry.is_empty() {
        return false;
    }
    if entry == "*" {
        return true;
    }
    let entry = entry.to_ascii_lowercase();
    let (domain, port) = match entry.rsplit_once(':') {
        Some((domain, port)) if !domain.contains(':') => (domain, Some(port)),
        _ => (entry.as_str(), None),
    };
    if let Some(port) = port
        && port != "443"
    {
        return false;
    }
    let domain = domain.strip_prefix("*.").unwrap_or(domain);
    let domain = domain.strip_prefix('.').unwrap_or(domain);
    if domain.is_empty() {
        return false;
    }
    host == domain || host.ends_with(&format!(".{domain}"))
}

pub fn proxy_bypass(environment: &str, hosts: &ManagedHosts) -> Option<String> {
    let proxy = env_value(environment, &["HTTPS_PROXY", "https_proxy"])?;
    let no_proxy = env_value(environment, &["NO_PROXY", "no_proxy"]).unwrap_or("");
    let exempt = |host: &str| {
        no_proxy
            .split(',')
            .any(|entry| no_proxy_matches(entry, host))
    };
    let bypassing: Vec<String> = hosts
        .iter()
        .map(|h| h.as_str().to_owned())
        .filter(|h| !exempt(h))
        .collect();
    (!bypassing.is_empty()).then(|| {
        format!(
            "inherits proxy {proxy} without NO_PROXY for {}; it will bypass /etc/hosts (add NO_PROXY={} or launch Antigravity from the Dock)",
            bypassing.join(","),
            bypassing.join(",")
        )
    })
}

pub fn foreign_listeners(holders: &[String]) -> Vec<String> {
    holders
        .iter()
        .filter(|h| !h.starts_with("launchd ") && !h.starts_with("dev.agy-l"))
        .cloned()
        .collect()
}

pub fn orphan_cas(certs: &[KeychainCert], known: &BTreeSet<Digest>) -> Vec<Digest> {
    certs
        .iter()
        .filter(|c| c.label.starts_with("agy-local Root CA") && !known.contains(&c.sha256))
        .map(|c| c.sha256)
        .collect()
}

fn hosts_for(o: &Observation) -> ManagedHosts {
    match (&o.committed, &o.daemon) {
        (Ok(Some(config)), _) => config.hosts.clone(),
        (_, Ok(daemon)) => parse_hosts(&daemon.hosts).unwrap_or_default(),
        _ => ManagedHosts::default(),
    }
}

fn dns_check(hosts: &ManagedHosts) -> Check {
    let mut failures = Vec::new();
    for host in hosts.iter() {
        match SystemDns.lookup(host) {
            Ok(addresses) if resolves_to_loopback_pair(&addresses) => {}
            Ok(addresses) => failures.push(format!("{host} resolves to {addresses:?}")),
            Err(error) => failures.push(format!("{host}: {error}")),
        }
    }
    if failures.is_empty() {
        check("dns", Verdict::Ok, "managed hosts resolve to 127.0.0.1 and ::1")
    } else {
        check("dns", Verdict::Fail, failures.join("; "))
    }
}

fn chain_check(layout: &Layout, o: &Observation) -> Check {
    let Ok(Some(config)) = &o.committed else {
        return check("certificate-chain", Verdict::Skip, "no committed configuration");
    };
    let (leaf, ca) = (layout.leaf_cert(config.tls.id), layout.ca_cert(config.tls.id));
    match SystemKeychain::system().verify_chain(&leaf, &ca, config.hosts.primary()) {
        Ok(()) => check("certificate-chain", Verdict::Ok, format!("security verify-cert accepts leaf {}", config.tls.id)),
        Err(error) => check("certificate-chain", Verdict::Fail, error.to_string()),
    }
}

pub fn evaluate_upstream(summary: &UpstreamSummary, reprobed: bool) -> Check {
    let attempts: Vec<String> = summary
        .attempts
        .iter()
        .map(|a| {
            format!(
                "{} {} {}ms{}",
                a.route,
                a.result,
                a.ms,
                a.detail.as_ref().map(|d| format!(" ({d})")).unwrap_or_default()
            )
        })
        .collect();
    let freshness = if reprobed {
        "re-probed"
    } else {
        "last probe; run `sudo agy-local doctor` to re-probe"
    };
    let verdict = if summary.route.is_some() && !summary.pac_ignored {
        Verdict::Ok
    } else {
        Verdict::Warn
    };
    let mut detail = format!(
        "{} [{freshness}] attempts: {}",
        describe_upstream(summary),
        if attempts.is_empty() {
            "none".to_owned()
        } else {
            attempts.join("; ")
        }
    );
    if summary.pac_ignored {
        detail.push_str("; PAC auto-proxy is enabled but agy-local does not evaluate PAC scripts (pass --upstream-proxy <URL> if a proxy is required)");
    }
    check("upstream", verdict, detail)
}

fn upstream_check(layout: &Layout, o: &Observation) -> (Check, Option<UpstreamSummary>) {
    let reprobed = privilege::is_root();
    let probed = if reprobed {
        ControlClient::new(layout.socket.clone()).reprobe().map_err(|e| e.to_string())
    } else {
        o.daemon
            .as_ref()
            .map(|d| d.upstream.clone())
            .map_err(Clone::clone)
    };
    let summary = match probed {
        Ok(summary) => summary,
        Err(error) => return (check("upstream", Verdict::Skip, format!("daemon not reachable: {error}")), None),
    };
    (evaluate_upstream(&summary, reprobed), Some(summary))
}

pub const SHELL_NOTE: &str = "session NO_PROXY is set; restart your terminal or export NO_PROXY in this shell";

fn exceptions_status(proxy: &SystemProxy, hosts: &ManagedHosts) -> String {
    let missing: Vec<&str> = hosts.iter().map(Hostname::as_str).filter(|host| !proxy.bypasses(host)).collect();
    if missing.is_empty() {
        format!("{} bypasses every managed host", proxy.describe())
    } else {
        format!("{} does not bypass {}", proxy.describe(), missing.join(", "))
    }
}

pub fn evaluate_proxy_bypass(
    net: &NetSnapshot,
    hosts: &ManagedHosts,
    session: &Result<NoProxyEnv, String>,
    shell: Option<&NoProxyEnv>,
) -> Check {
    if net.system_proxies.is_empty() {
        return check("proxy-bypass", Verdict::Ok, "no system proxy enabled");
    }
    let active = net.system_proxies.iter().map(SystemProxy::describe).collect::<Vec<_>>().join(", ");
    let exceptions = net
        .system_proxies
        .iter()
        .map(|proxy| exceptions_status(proxy, hosts))
        .collect::<Vec<_>>()
        .join("; ");
    let missing = match session {
        Err(reason) => {
            return check(
                "proxy-bypass",
                Verdict::Warn,
                format!(
                    "system proxy {active} is active and the login-session NO_PROXY cannot be read ({reason}); agy ignores macOS ExceptionsList and requires NO_PROXY; ExceptionsList per scope: {exceptions}"
                ),
            );
        }
        Ok(env) => uncovered(env, hosts),
    };
    if missing.is_empty() {
        let mut detail = format!(
            "login-session NO_PROXY covers {} while system proxy {active} is active; ExceptionsList per scope: {exceptions}",
            hosts.to_strings().join(", ")
        );
        if shell.is_some_and(|shell| !uncovered(shell, hosts).is_empty()) {
            detail.push_str("; ");
            detail.push_str(SHELL_NOTE);
        }
        return check("proxy-bypass", Verdict::Ok, detail);
    }
    check(
        "proxy-bypass",
        Verdict::Warn,
        format!(
            "system proxy {active} is active and the login-session NO_PROXY does not list {}; agy ignores macOS ExceptionsList and requires NO_PROXY, so it sends them to the proxy instead of agy-local; rerun `sudo agy-local start`; ExceptionsList per scope: {exceptions}",
            missing.join(", ")
        ),
    )
}

fn shell_no_proxy() -> NoProxyEnv {
    let read = |variable: NoProxyVar| std::env::var(variable.name()).unwrap_or_default();
    NoProxyEnv {
        upper: read(NoProxyVar::Upper),
        lower: read(NoProxyVar::Lower),
    }
}

fn proxy_bypass_check(hosts: &ManagedHosts) -> Check {
    let session = NoProxyEnv::read(&SystemSessionEnv::of_caller()).map_err(|error| error.to_string());
    let shell = (!privilege::is_root()).then(shell_no_proxy);
    evaluate_proxy_bypass(&SystemNet.snapshot(hosts.primary().as_str()), hosts, &session, shell.as_ref())
}

pub fn is_antigravity_process(command: &str) -> bool {
    command.contains("language_server")
        || (command.contains("--cloud_code_endpoint")
            && command
                .split_whitespace()
                .any(|token| token.rsplit('/').next() == Some("agy")))
}

fn language_server_check(hosts: &ManagedHosts) -> Check {
    let processes: Vec<_> = SystemProcesses
        .find("")
        .into_iter()
        .filter(|process| is_antigravity_process(&process.command))
        .collect();
    if processes.is_empty() {
        return check("language-server", Verdict::Skip, "no Antigravity language_server or agy process is running");
    }
    let mut warnings = Vec::new();
    for process in &processes {
        for host in endpoint_hosts(&process.command) {
            if !hosts.contains(&host) {
                warnings.push(format!("pid {} talks to {host}, which agy-local does not manage (add --host {host})", process.pid));
            }
        }
        if let Some(environment) = SystemProcesses.environment(process.pid)
            && let Some(problem) = proxy_bypass(&environment, hosts)
        {
            warnings.push(format!("pid {} {problem}", process.pid));
        }
    }
    if warnings.is_empty() {
        check("language-server", Verdict::Ok, format!("{} process(es) use managed endpoints", processes.len()))
    } else {
        check("language-server", Verdict::Warn, warnings.join("; "))
    }
}

fn legacy_check(o: &Observation, hosts: &ManagedHosts) -> Check {
    let expected = legacy::legacy_ca_sha256();
    let mut found = Vec::new();
    if let Ok(doc) = &o.hosts {
        let lines = doc.legacy_lines(hosts);
        if !lines.is_empty() {
            found.push(format!("{} legacy 192.168.31.22 hosts line(s)", lines.len()));
        }
    }
    if let Ok(certs) = &o.keychain {
        if certs.iter().any(|c| c.sha256 == expected) {
            found.push(format!("{} in System Keychain", legacy::LEGACY_CA_NAME));
        }
        for cert in certs.iter().filter(|c| c.label == legacy::LEGACY_CA_NAME && c.sha256 != expected) {
            found.push(format!("{} with unexpected SHA-256 {} (pass --legacy-ca-sha256 to remove)", legacy::LEGACY_CA_NAME, cert.sha256.to_hex_upper()));
        }
    }
    match legacy::classify_file(fs::read(legacy::LEGACY_CA_FILE).ok().as_deref(), &expected) {
        LegacyFile::Absent => {}
        LegacyFile::Matching => found.push(legacy::LEGACY_CA_FILE.to_owned()),
        LegacyFile::Foreign(sha) => found.push(format!("{} with unexpected SHA-256 {}", legacy::LEGACY_CA_FILE, sha.to_hex_upper())),
        LegacyFile::Unparseable => found.push(format!("{} (not a certificate)", legacy::LEGACY_CA_FILE)),
    }
    if found.is_empty() {
        check("legacy", Verdict::Ok, "no legacy Hermes objects found")
    } else {
        check("legacy", Verdict::Warn, format!("{}; run `agy-local purge-legacy` once agy-local is stable", found.join("; ")))
    }
}

fn orphan_check(layout: &Layout, o: &Observation) -> Check {
    let Ok(certs) = &o.keychain else {
        return check("orphan-cas", Verdict::Skip, "System Keychain listing failed");
    };
    let ledger: Option<OwnedLedger> = fs::read(layout.owned()).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let known: BTreeSet<Digest> = match &ledger {
        Some(ledger) => ledger.cas.iter().map(|c| c.sha256).collect(),
        None => o
            .committed
            .as_ref()
            .ok()
            .and_then(|c| c.as_ref())
            .map(|c| c.tls.ca_sha256)
            .into_iter()
            .collect(),
    };
    let orphans = orphan_cas(certs, &known);
    if orphans.is_empty() {
        return check("orphan-cas", Verdict::Ok, "every agy-local Root CA in the System Keychain is accounted for");
    }
    let commands: Vec<String> = orphans
        .iter()
        .map(|sha| format!("sudo /usr/bin/security delete-certificate -Z {} /Library/Keychains/System.keychain", sha.to_hex_upper()))
        .collect();
    let basis = if ledger.is_some() { "owned.json" } else { "state.json (owned.json needs root)" };
    check("orphan-cas", Verdict::Warn, format!("{} CA(s) not in {basis}; remove by hand with: {}", orphans.len(), commands.join(" && ")))
}

fn port_check() -> Check {
    let holders = SystemProcesses.listeners(443);
    let foreign = foreign_listeners(&holders);
    if foreign.is_empty() {
        check("port-443", Verdict::Ok, "no other listeners on :443 are visible")
    } else {
        check("port-443", Verdict::Warn, format!("other listeners: {}", foreign.join(", ")))
    }
}

pub fn doctor_exit(assessment: &Assessment, checks: &[Check]) -> Exit {
    let healthy = assessment.state == "active"
        && !checks
            .iter()
            .any(|c| matches!(c.verdict, Verdict::Warn | Verdict::Fail));
    if healthy {
        Exit::OK
    } else {
        Exit::DEGRADED
    }
}

fn doctor(args: OutputArgs) -> Exit {
    let layout = Layout::system();
    let observation = observe_readonly(&layout);
    let assessment = assess(&observation);
    let hosts = hosts_for(&observation);
    let (upstream, probed) = upstream_check(&layout, &observation);
    let checks = vec![
        dns_check(&hosts),
        chain_check(&layout, &observation),
        upstream,
        proxy_bypass_check(&hosts),
        language_server_check(&hosts),
        legacy_check(&observation, &hosts),
        orphan_check(&layout, &observation),
        port_check(),
    ];
    let exit = doctor_exit(&assessment, &checks);
    if args.json {
        let mut value = status_value(&observation, &assessment);
        value["checks"] = serde_json::to_value(&checks).unwrap_or(Value::Null);
        value["upstream_probe"] = serde_json::to_value(&probed).unwrap_or(Value::Null);
        value["exit"] = Value::from(exit.name());
        emit_json(&value);
    } else {
        print_status(&observation, &assessment);
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "checks:");
        for c in &checks {
            let mark = match c.verdict {
                Verdict::Ok => "ok  ",
                Verdict::Warn => "warn",
                Verdict::Fail => "FAIL",
                Verdict::Skip => "skip",
            };
            let _ = writeln!(out, "  [{mark}] {:<18} {}", c.name, c.detail);
        }
    }
    exit
}

pub fn committed_hosts(state: io::Result<Vec<u8>>) -> Result<Option<ManagedHosts>, String> {
    match state {
        Ok(bytes) => ServingConfig::from_json(&bytes).map(|config| Some(config.hosts)).map_err(|e| e.to_string()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn apply_env(args: ApplyEnvArgs) -> Exit {
    let env = SystemSessionEnv::of_caller();
    let result = if args.clear.is_empty() {
        let layout = Layout::system();
        committed_hosts(fs::read(layout.state())).and_then(|hosts| match hosts {
            Some(hosts) => {
                let names: Vec<&str> = hosts.iter().map(Hostname::as_str).collect();
                session_env::apply_hosts(&env, &names).map(drop).map_err(|e| e.to_string())
            }
            None => Ok(()),
        })
    } else {
        let names: Vec<&str> = args.clear.iter().map(String::as_str).collect();
        session_env::clear_hosts(&env, &names).map_err(|e| e.to_string())
    };
    match result {
        Ok(()) => Exit::OK,
        Err(message) => {
            say(&format!("apply-env: {message}"));
            Exit::INTERNAL
        }
    }
}

fn payload(args: PayloadArgs) -> Exit {
    let mut out = io::stdout().lock();
    match out.write_all(args.tier.builtin_body()).and_then(|()| out.flush()) {
        Ok(()) => Exit::OK,
        Err(_) => Exit::INTERNAL,
    }
}

pub fn dispatch(command: Command) -> Exit {
    match command {
        Command::Start(args) => start(args),
        Command::Stop(args) => stop(args),
        Command::Uninstall(args) => uninstall(args),
        Command::PurgeLegacy(args) => purge_legacy(args),
        Command::Status(args) => status(args),
        Command::Doctor(args) => doctor(args),
        Command::Payload(args) => payload(args),
        Command::Version => {
            println!("agy-local {}", crate::version());
            Exit::OK
        }
        Command::Serve => Exit(u8::try_from(crate::daemon::serve()).unwrap_or(1)),
        Command::ApplyEnv(args) => apply_env(args),
    }
}

pub fn run() -> ExitCode {
    let cli = Cli::parse();
    ExitCode::from(dispatch(cli.command).0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Generation, TlsRef};
    use crate::ipc::{Counters, TlsStatus};
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("agy-local").chain(args.iter().copied()))
    }

    #[test]
    fn clap_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn start_defaults_declare_the_full_desired_state() {
        let Command::Start(args) = parse(&["start"]).unwrap().command else { panic!() };
        assert_eq!(args.tier, Tier::Ultra);
        assert_eq!(args.upstream_proxy, "auto");
        assert!(!args.elevated.no_sudo && !args.elevated.json && !args.purge_legacy);
        let desired = desired(&args, None).unwrap();
        assert_eq!(desired.hosts, ManagedHosts::default());
        assert_eq!(desired.upstream, UpstreamPolicy::Auto { caller_proxy: None });
        assert_eq!(desired.payload.expected_paid_tier_id(), "g1-ultra-tier");
    }

    #[test]
    fn start_flags_and_hidden_caller_proxy_parse() {
        let cli = parse(&[
            "start", "--tier", "pro", "--host", "cloudcode-pa.googleapis.com", "--host", "daily-cloudcode-pa.googleapis.com",
            "--upstream-proxy", "socks5h://127.0.0.1:7891", "--disable-conflicting-hosts", "--purge-legacy", "--no-sudo", "--json",
            "--caller-proxy", "http://127.0.0.1:7890",
        ])
        .unwrap();
        let Command::Start(args) = cli.command else { panic!() };
        let proxy = caller_proxy(&args.elevated).unwrap();
        assert_eq!(proxy.as_ref().map(ProxyUrl::authority).as_deref(), Some("127.0.0.1:7890"));
        let desired = desired(&args, proxy).unwrap();
        assert_eq!(desired.hosts.len(), 2);
        assert_eq!(desired.upstream.mode(), "proxy");
        assert!(desired.disable_conflicting_hosts);
        assert_eq!(desired.payload.tier(), Tier::Pro);
    }

    #[test]
    fn invalid_start_input_is_a_usage_error() {
        let start = |args: &[&str]| {
            let Command::Start(args) = parse(args).unwrap().command else { panic!() };
            desired(&args, None)
        };
        assert!(start(&["start", "--host", "Daily.example.com"]).unwrap_err().contains("lowercase"));
        assert!(start(&["start", "--host", "127.0.0.1"]).is_err());
        assert!(start(&["start", "--upstream-proxy", "ftp://x:1"]).is_err());
        assert!(start(&["start", "--upstream-proxy", "http://u:p%zz@proxy.lan:1"]).unwrap_err().contains("credentials"));
        assert!(!start(&["start", "--upstream-proxy", "http://u:s3cret%zz@proxy.lan:1"]).unwrap_err().contains("s3cret"));
        assert!(start(&["start", "--upstream-proxy", "http://::1:7890"]).unwrap_err().contains("invalid host"));
        assert!(start(&["start", "--upstream-proxy", "http://daily-cloudcode-pa.googleapis.com:80"]).unwrap_err().contains("managed host"));
        assert!(start(&["start", "--payload", "/nonexistent/agy-local.json"]).is_err());
        assert_eq!(parse(&["start", "--tier", "free"]).unwrap_err().exit_code(), 2);
        assert_eq!(parse(&["bogus"]).unwrap_err().exit_code(), 2);
    }

    #[test]
    fn custom_payload_file_sets_expected_tier_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("real.json");
        fs::write(&path, br#"{"currentTier":{"id":"standard-tier"},"paidTier":{"id":"g1-ultra-tier","name":"Google AI Ultra"}}"#).unwrap();
        let Command::Start(args) = parse(&["start", "--payload", path.to_str().unwrap()]).unwrap().command else { panic!() };
        let desired = desired(&args, None).unwrap();
        assert_eq!(desired.payload.label(), "custom");
        assert_eq!(desired.payload.expected_paid_tier_id(), "g1-ultra-tier");
    }

    #[test]
    fn other_commands_parse() {
        assert!(matches!(parse(&["stop", "--no-sudo", "--json"]).unwrap().command, Command::Stop(ElevatedArgs { no_sudo: true, json: true, .. })));
        assert!(matches!(parse(&["uninstall", "--purge-legacy"]).unwrap().command, Command::Uninstall(UninstallArgs { purge_legacy: true, .. })));
        let Command::PurgeLegacy(purge) = parse(&["purge-legacy", "--legacy-ca-sha256", "AB"]).unwrap().command else { panic!() };
        assert_eq!(purge.legacy_ca_sha256.as_deref(), Some("AB"));
        assert!(matches!(parse(&["status", "--json"]).unwrap().command, Command::Status(OutputArgs { json: true })));
        assert!(matches!(parse(&["doctor"]).unwrap().command, Command::Doctor(OutputArgs { json: false })));
        assert!(matches!(parse(&["payload", "--tier", "pro"]).unwrap().command, Command::Payload(PayloadArgs { tier: Tier::Pro })));
        assert!(matches!(parse(&["serve"]).unwrap().command, Command::Serve));
        assert!(!Cli::command().render_help().to_string().contains("serve"));
        let Command::ApplyEnv(apply) = parse(&["apply-env"]).unwrap().command else { panic!() };
        assert!(apply.clear.is_empty());
        let Command::ApplyEnv(clear) = parse(&["apply-env", "--clear", DAILY, OTHER, "--clear", "x.example.com"]).unwrap().command else { panic!() };
        assert_eq!(clear.clear, [DAILY, OTHER, "x.example.com"]);
        assert!(parse(&["apply-env", "--clear"]).is_err());
        assert!(!Cli::command().render_help().to_string().contains("apply-env"));
        assert_eq!(parse(&["--version"]).unwrap_err().exit_code(), 0);
    }

    #[test]
    fn exit_codes_match_the_contract() {
        let names: Vec<(u8, &str)> = (0..=11).map(|c| (c, Exit(c).name())).collect();
        assert_eq!(
            names.iter().map(|(_, n)| *n).collect::<Vec<_>>(),
            ["ok", "internal", "usage", "privilege", "conflict", "trust_denied", "daemon_unhealthy", "verify_failed", "busy", "rollback_incomplete", "not_active", "degraded"]
        );
        assert_eq!(exit_for(&EngineError::System(SysError::TrustDenied("denied".into()))), Exit::TRUST_DENIED);
        assert_eq!(
            exit_for(&EngineError::System(SysError::PortInUse { address: "127.0.0.1:443".into(), holders: vec![] })),
            Exit::CONFLICT
        );
        assert_eq!(exit_for(&EngineError::System(SysError::Concurrent)), Exit::INTERNAL);
    }

    fn config(generation: u64, not_after: OffsetDateTime) -> ServingConfig {
        ServingConfig {
            generation: Generation::new(generation),
            payload: Payload::builtin(Tier::Pro),
            hosts: ManagedHosts::default(),
            upstream: UpstreamPolicy::default(),
            tls: TlsRef {
                id: CaId::from_bytes([1, 2, 3, 4]),
                ca_sha256: Digest::of(b"ca"),
                leaf_sha256: Digest::of(b"leaf"),
                not_after,
            },
            committed_at: not_after,
        }
    }

    fn daemon(generation: u64, routed: bool) -> DaemonStatus {
        DaemonStatus {
            version: "1.0.0".into(),
            pid: 812,
            instance: "9f2c41d07a3be611".into(),
            started_at: OffsetDateTime::UNIX_EPOCH,
            state: "serving".into(),
            generation: Generation::new(generation),
            tier: Tier::Pro,
            expected_paid_tier_id: "g1-pro-tier".into(),
            payload_sha256: Payload::builtin(Tier::Pro).sha256(),
            tls: TlsStatus {
                id: CaId::from_bytes([1, 2, 3, 4]),
                leaf_sha256: Digest::of(b"leaf"),
                not_after: OffsetDateTime::UNIX_EPOCH,
            },
            hosts: vec!["daily-cloudcode-pa.googleapis.com".into()],
            listeners: vec!["127.0.0.1:443".into(), "[::1]:443".into()],
            upstream: UpstreamSummary {
                network: if routed { "direct-v4" } else { "offline" }.into(),
                route: routed.then(|| "direct".into()),
                probed_at: Some(OffsetDateTime::UNIX_EPOCH),
                ..UpstreamSummary::default()
            },
            counters: Counters::default(),
        }
    }

    const ACTIVE_HOSTS: &str = "127.0.0.1 localhost\n# BEGIN agy-local managed block\n127.0.0.1 daily-cloudcode-pa.googleapis.com\n::1 daily-cloudcode-pa.googleapis.com\n# END agy-local managed block\n";

    fn observation(daemon_status: Result<DaemonStatus, String>, hosts: &str, trusted: bool) -> Observation {
        let now = OffsetDateTime::now_utc();
        Observation {
            daemon: daemon_status,
            committed: Ok(Some(config(4, now + time::Duration::days(300)))),
            hosts: HostsDocument::parse(hosts.as_bytes()).map_err(|e| e.to_string()),
            keychain: Ok(if trusted {
                vec![KeychainCert {
                    sha256: Digest::of(b"ca"),
                    label: "agy-local Root CA 01020304".into(),
                }]
            } else {
                vec![]
            }),
            now,
        }
    }

    #[test]
    fn status_assessment_distinguishes_active_degraded_and_stopped() {
        let healthy = assess(&observation(Ok(daemon(4, true)), ACTIVE_HOSTS, true));
        assert_eq!((healthy.state, healthy.exit()), ("active", Exit::OK), "{:?}", healthy.issues);

        let drifted = assess(&observation(Ok(daemon(3, true)), "127.0.0.1 localhost\n", false));
        assert_eq!(drifted.exit(), Exit::DEGRADED);
        assert_eq!(drifted.issues.len(), 3, "{:?}", drifted.issues);

        let offline = assess(&observation(Ok(daemon(4, false)), ACTIVE_HOSTS, true));
        assert_eq!(offline.exit(), Exit::DEGRADED);
        assert!(offline.issues[0].contains("502"));

        let stopped = assess(&observation(Err("daemon control socket unavailable".into()), ACTIVE_HOSTS, true));
        assert_eq!(stopped.exit(), Exit::NOT_ACTIVE);
        assert!(stopped.issues.iter().any(|i| i.contains("loopback")));

        let half = ACTIVE_HOSTS.replace("::1 daily-cloudcode-pa.googleapis.com\n", "");
        let missing_v6 = assess(&observation(Ok(daemon(4, true)), &half, true));
        assert_eq!(missing_v6.exit(), Exit::DEGRADED);
        assert!(missing_v6.issues[0].contains("both 127.0.0.1 and ::1"), "{:?}", missing_v6.issues);
        let half_stopped = assess(&observation(Err("down".into()), &half, true));
        assert!(half_stopped.issues.iter().any(|i| i.contains("loopback")));

        let mut expiring = observation(Ok(daemon(4, true)), ACTIVE_HOSTS, true);
        expiring.committed = Ok(Some(config(4, expiring.now + time::Duration::days(10))));
        assert!(assess(&expiring).issues[0].contains("rotate"));
    }

    #[test]
    fn language_server_endpoints_and_proxy_environment_are_inspected() {
        let command = "/Applications/Antigravity.app/Contents/Resources/bin/language_server_macos_arm --cloud_code_endpoint=https://cloudcode-pa.googleapis.com/ --api_server_url https://daily-cloudcode-pa.googleapis.com:443 --x 1";
        assert_eq!(endpoint_hosts(command), ["cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com"]);
        assert!(endpoint_hosts("/usr/bin/true").is_empty());
        let hosts = ManagedHosts::default();
        assert!(proxy_bypass("language_server HTTPS_PROXY=http://127.0.0.1:7890 HOME=/Users/x", &hosts).unwrap().contains("NO_PROXY=daily-cloudcode-pa.googleapis.com"));
        assert!(proxy_bypass("language_server https_proxy=http://127.0.0.1:7890 HOME=/Users/x", &hosts).is_some());
        assert!(proxy_bypass("language_server ALL_PROXY=socks5://127.0.0.1:7891 HOME=/Users/x", &hosts).is_none());
        assert!(proxy_bypass("language_server all_proxy=socks5://127.0.0.1:7891 HOME=/Users/x", &hosts).is_none());
        assert!(proxy_bypass("language_server HTTPS_PROXY=http://127.0.0.1:7890 NO_PROXY=localhost,.googleapis.com", &hosts).is_none());
        assert!(proxy_bypass("language_server HTTPS_PROXY=http://127.0.0.1:7890 NO_PROXY=localhost,*", &hosts).is_none());
        assert!(proxy_bypass("language_server HTTPS_PROXY=http://127.0.0.1:7890 NO_PROXY=*,localhost", &hosts).is_none());
        assert!(proxy_bypass("language_server HTTPS_PROXY=http://127.0.0.1:7890 NO_PROXY=*.GOOGLEAPIS.COM", &hosts).is_none());
        assert!(proxy_bypass("language_server HTTPS_PROXY=http://127.0.0.1:7890 NO_PROXY=daily-cloudcode-pa.googleapis.com:443", &hosts).is_none());
        assert!(proxy_bypass("language_server HTTPS_PROXY=http://127.0.0.1:7890 NO_PROXY=DAILY-CLOUDCODE-PA.GOOGLEAPIS.COM:443", &hosts).is_none());
        assert!(proxy_bypass("language_server HTTPS_PROXY=http://127.0.0.1:7890 NO_PROXY=daily-cloudcode-pa.googleapis.com:8443", &hosts).is_some());
        assert!(proxy_bypass("language_server HTTPS_PROXY=http://127.0.0.1:7890 NO_PROXY=.", &hosts).is_some());
        assert!(proxy_bypass("language_server all_proxy=socks5://127.0.0.1:7891 no_proxy=*", &hosts).is_none());
        assert!(proxy_bypass("language_server HOME=/Users/x", &hosts).is_none());
    }

    #[test]
    fn antigravity_processes_include_agy_cli_workers_with_endpoints() {
        assert!(is_antigravity_process("/Applications/Antigravity.app/Contents/Resources/bin/language_server_macos_arm --cloud_code_endpoint=https://daily-cloudcode-pa.googleapis.com"));
        assert!(is_antigravity_process("/usr/local/bin/agy --cloud_code_endpoint=https://daily-cloudcode-pa.googleapis.com worker"));
        assert!(is_antigravity_process("node /opt/homebrew/lib/node_modules/agy/bin/agy --cloud_code_endpoint https://cloudcode-pa.googleapis.com"));
        assert!(!is_antigravity_process("/usr/local/bin/agy chat"));
        assert!(!is_antigravity_process("/usr/local/bin/agy-local doctor --cloud_code_endpoint"));
        assert!(!is_antigravity_process("/usr/bin/vim notes-about-agy --cloud_code_endpoint"));
    }

    fn system_proxy(url: &str, scope: Option<&str>, exceptions: &[&str]) -> SystemProxy {
        SystemProxy {
            url: ProxyUrl::parse(url).unwrap(),
            scope: scope.map(str::to_owned),
            exceptions: exceptions.iter().map(|e| (*e).to_owned()).collect(),
        }
    }

    fn no_proxy(upper: &str, lower: &str) -> NoProxyEnv {
        NoProxyEnv {
            upper: upper.to_owned(),
            lower: lower.to_owned(),
        }
    }

    const DAILY: &str = "daily-cloudcode-pa.googleapis.com";
    const OTHER: &str = "cloudcode-pa.example.com";

    fn two_hosts() -> ManagedHosts {
        ManagedHosts::new(vec![Hostname::parse(DAILY).unwrap(), Hostname::parse(OTHER).unwrap()]).unwrap()
    }

    fn shadowrocket_net() -> NetSnapshot {
        NetSnapshot {
            system_proxies: vec![
                system_proxy("http://127.0.0.1:1082", Some("utun10"), &["captive.apple.com"]),
                system_proxy("http://127.0.0.1:7890", None, &["*.local", "169.254/16", DAILY]),
            ],
            ..NetSnapshot::default()
        }
    }

    fn assert_mentions(check: &Check, needles: &[&str]) {
        for needle in needles {
            assert!(check.detail.contains(needle), "{needle}: {}", check.detail);
        }
    }

    #[test]
    fn proxy_bypass_check_is_ok_without_any_system_proxy() {
        let hosts = two_hosts();
        for session in [Ok(NoProxyEnv::default()), Err("no GUI login session".to_owned())] {
            let direct = evaluate_proxy_bypass(&NetSnapshot::default(), &hosts, &session, None);
            assert_eq!((direct.name, direct.verdict, direct.detail.as_str()), ("proxy-bypass", Verdict::Ok, "no system proxy enabled"));
        }
    }

    #[test]
    fn proxy_bypass_check_warns_until_login_session_no_proxy_lists_every_host() {
        let hosts = two_hosts();
        let net = shadowrocket_net();
        let missing = evaluate_proxy_bypass(&net, &hosts, &Ok(NoProxyEnv::default()), None);
        assert_eq!(missing.verdict, Verdict::Warn);
        assert_mentions(
            &missing,
            &[
                "http://127.0.0.1:1082 (utun10), http://127.0.0.1:7890 is active",
                "does not list daily-cloudcode-pa.googleapis.com, cloudcode-pa.example.com",
                "agy ignores macOS ExceptionsList and requires NO_PROXY",
                "sudo agy-local start",
                "http://127.0.0.1:1082 (utun10) does not bypass daily-cloudcode-pa.googleapis.com, cloudcode-pa.example.com",
                "http://127.0.0.1:7890 does not bypass cloudcode-pa.example.com",
            ],
        );

        let partial = evaluate_proxy_bypass(&net, &hosts, &Ok(no_proxy(&format!("localhost,{DAILY}"), "")), None);
        assert_eq!(partial.verdict, Verdict::Warn);
        assert_mentions(&partial, &["does not list cloudcode-pa.example.com;"]);

        let stale_lower = evaluate_proxy_bypass(&net, &hosts, &Ok(no_proxy(&format!("{DAILY},.example.com"), "localhost")), None);
        assert_eq!(stale_lower.verdict, Verdict::Warn);

        let unreadable = evaluate_proxy_bypass(&net, &hosts, &Err(session_env::NO_SESSION.to_owned()), None);
        assert_eq!(unreadable.verdict, Verdict::Warn);
        assert_mentions(&unreadable, &["cannot be read", "SUDO_UID", "requires NO_PROXY"]);

        let active = Assessment {
            state: "active",
            issues: Vec::new(),
        };
        assert_eq!(doctor_exit(&active, &[missing, partial, unreadable]), Exit::DEGRADED);
    }

    #[test]
    fn exceptions_on_every_scope_never_substitute_for_session_no_proxy() {
        let hosts = two_hosts();
        let excepted = NetSnapshot {
            system_proxies: vec![
                system_proxy("http://127.0.0.1:1082", Some("utun10"), &["*.googleapis.com", "*.example.com"]),
                system_proxy("http://127.0.0.1:7890", None, &["*"]),
            ],
            ..NetSnapshot::default()
        };
        let check = evaluate_proxy_bypass(&excepted, &hosts, &Ok(NoProxyEnv::default()), None);
        assert_eq!(check.verdict, Verdict::Warn);
        assert_mentions(
            &check,
            &[
                "http://127.0.0.1:1082 (utun10) bypasses every managed host",
                "http://127.0.0.1:7890 bypasses every managed host",
            ],
        );
    }

    #[test]
    fn covered_session_is_ok_and_notes_a_shell_that_has_not_picked_it_up() {
        let hosts = two_hosts();
        let net = shadowrocket_net();
        let session = Ok(no_proxy(&format!("localhost,{DAILY},.example.com"), ""));
        let covered = evaluate_proxy_bypass(&net, &hosts, &session, None);
        assert_eq!(covered.verdict, Verdict::Ok);
        assert_mentions(
            &covered,
            &[
                "login-session NO_PROXY covers daily-cloudcode-pa.googleapis.com, cloudcode-pa.example.com",
                "http://127.0.0.1:1082 (utun10) does not bypass daily-cloudcode-pa.googleapis.com",
            ],
        );
        assert!(!covered.detail.contains(SHELL_NOTE), "{}", covered.detail);

        let stale_shell = evaluate_proxy_bypass(&net, &hosts, &session, Some(&no_proxy("localhost", "")));
        assert_eq!(stale_shell.verdict, Verdict::Ok);
        assert!(stale_shell.detail.ends_with(SHELL_NOTE), "{}", stale_shell.detail);

        let fresh_shell = evaluate_proxy_bypass(&net, &hosts, &session, Some(&no_proxy("", "*")));
        assert!(!fresh_shell.detail.contains(SHELL_NOTE), "{}", fresh_shell.detail);

        let both = evaluate_proxy_bypass(&net, &hosts, &Ok(no_proxy(&format!("{DAILY},{OTHER}"), &format!("{OTHER},{DAILY}"))), None);
        assert_eq!(both.verdict, Verdict::Ok);

        let active = Assessment {
            state: "active",
            issues: Vec::new(),
        };
        assert_eq!(doctor_exit(&active, &[covered, stale_shell]), Exit::OK);
    }

    #[test]
    fn no_proxy_coverage_requires_every_set_variable_to_match() {
        assert!(!no_proxy_covers(&NoProxyEnv::default(), DAILY));
        assert!(no_proxy_covers(&no_proxy(DAILY, ""), DAILY));
        assert!(no_proxy_covers(&no_proxy("", ".googleapis.com"), DAILY));
        assert!(no_proxy_covers(&no_proxy(&format!(" localhost , {}:443", DAILY.to_uppercase()), ""), DAILY));
        assert!(!no_proxy_covers(&no_proxy(DAILY, "localhost"), DAILY));
        assert!(!no_proxy_covers(&no_proxy(&format!("{DAILY}:8443"), ""), DAILY));
    }

    #[test]
    fn start_notice_explains_the_login_session_and_the_current_shell() {
        let hosts = ManagedHosts::default();
        let notice = session_env_notice(&hosts, true, false, true).unwrap();
        assert!(notice.contains("macOS login session"), "{notice}");
        assert!(notice.contains("restart your terminal or Antigravity"), "{notice}");
        assert!(
            notice.ends_with(r#"export NO_PROXY="${NO_PROXY:+$NO_PROXY,}daily-cloudcode-pa.googleapis.com""#),
            "{notice}"
        );
        assert!(session_env_notice(&two_hosts(), false, true, true).unwrap().ends_with(&format!("{DAILY},{OTHER}\"")));
        assert_eq!(session_env_notice(&hosts, false, false, true), None);
        assert_eq!(session_env_notice(&hosts, true, true, false), None);
    }

    #[test]
    fn apply_env_reads_committed_hosts_and_tolerates_a_missing_state_file() {
        assert_eq!(committed_hosts(Err(io::Error::from(io::ErrorKind::NotFound))), Ok(None));
        assert!(committed_hosts(Err(io::Error::from(io::ErrorKind::PermissionDenied))).is_err());
        assert!(committed_hosts(Ok(b"{}".to_vec())).is_err());
        let mut state = config(4, OffsetDateTime::now_utc());
        state.hosts = two_hosts();
        assert_eq!(committed_hosts(Ok(state.to_json())), Ok(Some(two_hosts())));
    }

    #[test]
    fn doctor_warns_on_pac_and_exits_degraded_never_not_active() {
        let pac_ok_route = UpstreamSummary {
            network: "direct-v4".into(),
            route: Some("direct".into()),
            peer: Some("142.250.4.95:443".into()),
            alpn: Some("h2".into()),
            pac_ignored: true,
            probed_at: Some(OffsetDateTime::UNIX_EPOCH),
            ..UpstreamSummary::default()
        };
        let pac_check = evaluate_upstream(&pac_ok_route, true);
        assert_eq!(pac_check.verdict, Verdict::Warn);
        assert!(pac_check.detail.contains("--upstream-proxy"), "{}", pac_check.detail);

        let clean_route = UpstreamSummary {
            pac_ignored: false,
            ..pac_ok_route
        };
        let ok_check = evaluate_upstream(&clean_route, false);
        assert_eq!(ok_check.verdict, Verdict::Ok);
        assert!(!ok_check.detail.contains("--upstream-proxy"), "{}", ok_check.detail);

        let active = Assessment {
            state: "active",
            issues: Vec::new(),
        };
        let not_active = Assessment {
            state: "not_active",
            issues: vec!["daemon is not reachable".into()],
        };
        let degraded = Assessment {
            state: "degraded",
            issues: vec!["drift".into()],
        };
        assert_eq!(doctor_exit(&active, std::slice::from_ref(&ok_check)), Exit::OK);
        assert_eq!(doctor_exit(&active, &[pac_check]), Exit::DEGRADED);
        assert_eq!(doctor_exit(&degraded, std::slice::from_ref(&ok_check)), Exit::DEGRADED);
        assert_eq!(doctor_exit(&not_active, &[ok_check]), Exit::DEGRADED);
        assert_eq!(not_active.exit(), Exit::NOT_ACTIVE);
    }

    #[test]
    fn caller_proxy_file_parses_and_unlinks_and_strip_removes_hidden_flags() {
        let proxy = ProxyUrl::parse("http://alice:Sup3rSecret@127.0.0.1:7890").unwrap();
        let file = privilege::write_caller_proxy_file(&proxy).unwrap();
        let path = file.path().to_path_buf();
        let cli = parse(&["start", "--caller-proxy-file", path.to_str().unwrap()]).unwrap();
        let Command::Start(args) = cli.command else { panic!() };
        let parsed = caller_proxy(&args.elevated).unwrap().unwrap();
        assert_eq!(parsed, proxy);
        assert!(!path.exists());

        let stripped = strip_caller_proxy_args(
            &[
                "start",
                "--tier",
                "pro",
                "--caller-proxy",
                "http://a:b@127.0.0.1:1",
                "--caller-proxy-file=/tmp/x",
                "--caller-proxy-file",
                "/tmp/y",
                "--json",
            ]
            .map(OsString::from),
        );
        assert_eq!(
            stripped,
            ["start", "--tier", "pro", "--json"].map(OsString::from).to_vec()
        );
    }

    #[test]
    fn listeners_and_orphans_are_filtered() {
        let holders = vec![
            "launchd (pid 1) on 127.0.0.1:443".to_owned(),
            "dev.agy-l (pid 812) on [::1]:443".to_owned(),
            "nginx (pid 4242) on 127.0.0.1:443".to_owned(),
        ];
        assert_eq!(foreign_listeners(&holders), ["nginx (pid 4242) on 127.0.0.1:443"]);
        let certs = vec![
            KeychainCert { sha256: Digest::of(b"a"), label: "agy-local Root CA 01020304".into() },
            KeychainCert { sha256: Digest::of(b"b"), label: "agy-local Root CA 0a0b0c0d".into() },
            KeychainCert { sha256: Digest::of(b"c"), label: "Quantumult X CA".into() },
        ];
        let known: BTreeSet<Digest> = [Digest::of(b"a")].into_iter().collect();
        assert_eq!(orphan_cas(&certs, &known), vec![Digest::of(b"b")]);
    }

    #[test]
    fn response_values_are_parsed_when_json() {
        assert_eq!(response_value(Some(br#"{"a":1}"#)), json!({"a": 1}));
        assert_eq!(response_value(Some(b"plain")), json!("plain"));
        assert_eq!(response_value(None), Value::Null);
    }
}
