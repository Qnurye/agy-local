mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};

use agy_local::domain::{
    CaState, Hostname, ManagedHosts, Payload, PurgeLegacy, Target, Tier, TxnCommand,
};
use agy_local::reconcile::{EngineError, FailureKind, PlanError, observe, plan};
use agy_local::system::FileMode;
use agy_local::{legacy, pki};
use common::*;

fn legacy_world() -> World {
    World::absent(&format!("{MACOS_HOSTS}{LEGACY_LINE}\n"))
}

fn planned(world: &World, target: &Target) -> Vec<&'static str> {
    let quiet = |_: &str| {};
    let machine = world.machine(&quiet);
    let observed = observe(&machine, None).unwrap();
    plan(&observed, target, now()).unwrap().names()
}

fn failed(result: Result<agy_local::reconcile::Outcome, EngineError>) -> (String, FailureKind, Vec<String>) {
    match result {
        Err(EngineError::Failed { error, residue, .. }) => (error.step.to_owned(), error.kind, residue),
        other => panic!("expected a rolled back failure, got {other:?}"),
    }
}

const COLD_START: [&str; 15] = [
    "preflight-ports",
    "ensure-dirs",
    "install-helper",
    "issue-pki",
    "trust-ca",
    "verify-chain",
    "write-committed",
    "install-plist",
    "bootstrap",
    "wait-healthy",
    "probe-loopback",
    "write-hosts",
    "flush-dns",
    "await-dns",
    "verify",
];

#[test]
fn cold_start_from_absent_follows_s1_to_s10() {
    let world = legacy_world();
    let target = Target::Active(Box::new(desired(Tier::Ultra)));
    assert_eq!(planned(&world, &target), COLD_START);

    let outcome = world.start(Tier::Ultra);
    assert_eq!(outcome.report.executed, COLD_START);
    assert_eq!(outcome.report.response.as_deref(), Some(Tier::Ultra.builtin_body()));
    assert_eq!(outcome.generation.unwrap().get(), 1);
    assert!(outcome.legacy.present());

    let daemon = world.daemon().unwrap();
    assert_eq!(daemon.config.generation.get(), 1);
    assert_eq!(daemon.config.tier(), Tier::Ultra);
    let hosts = world.hosts_text();
    assert!(hosts.contains(&format!("#agy-local-disabled# {LEGACY_LINE}\n")));
    assert!(hosts.contains("# BEGIN agy-local managed block\n127.0.0.1\tdaily-cloudcode-pa.googleapis.com\n::1\tdaily-cloudcode-pa.googleapis.com\n# END agy-local managed block\n"));
    let ledger = world.ledger();
    assert_eq!(ledger.cas.len(), 1);
    assert_eq!(ledger.cas[0].state, CaState::Trusted);
    assert_eq!(world.state().trust_prompts, 1);
    assert_eq!(world.file(&world.layout.helper).unwrap(), BUILD_A);
    assert!(!world.layout.txn().exists() && world.file(&world.layout.txn()).is_none());
    let committed = world.committed().unwrap();
    assert_eq!(
        world.state().files[&world.layout.leaf_key(committed.tls.id)].1,
        FileMode::LEAF_KEY
    );
}

#[test]
fn every_cold_start_step_failure_restores_the_absent_fingerprint() {
    let table: [(&str, &str, FailureKind); 14] = [
        ("ports", "preflight-ports", FailureKind::Internal),
        ("mkdir:tls", "ensure-dirs", FailureKind::Internal),
        ("write:dev.agy-local.daemon", "install-helper", FailureKind::Internal),
        ("write:ca-*", "issue-pki", FailureKind::Internal),
        ("trust", "trust-ca", FailureKind::Internal),
        ("verify-chain", "verify-chain", FailureKind::VerifyFailed),
        ("write:state.json", "write-committed", FailureKind::Internal),
        ("write:dev.agy-local.daemon.plist", "install-plist", FailureKind::DaemonUnhealthy),
        ("bootstrap", "bootstrap", FailureKind::DaemonUnhealthy),
        ("daemon-start", "wait-healthy", FailureKind::DaemonUnhealthy),
        ("curl-resolve", "probe-loopback", FailureKind::VerifyFailed),
        ("hosts-replace", "write-hosts", FailureKind::Internal),
        ("flush", "flush-dns", FailureKind::Internal),
        ("curl-real", "verify", FailureKind::VerifyFailed),
    ];
    for (op, step, kind) in table {
        let world = legacy_world();
        let before = world.fingerprint();
        world.fail(op);
        let (failed_step, failed_kind, residue) =
            failed(world.converge(&start_request(desired(Tier::Pro))));
        assert_eq!(failed_step, step, "{op}");
        assert_eq!(failed_kind, kind, "{op}");
        assert!(residue.is_empty(), "{op}: {residue:?}");
        assert_eq!(world.fingerprint(), before, "{op}");
        assert!(world.daemon().is_none(), "{op}");
    }
}

#[test]
fn failure_to_record_the_transaction_changes_nothing() {
    let world = legacy_world();
    let before = world.fingerprint();
    world.fail("write:txn.json");
    assert!(matches!(
        world.converge(&start_request(desired(Tier::Ultra))),
        Err(EngineError::System(_))
    ));
    assert_eq!(world.fingerprint(), before);
}

#[test]
fn trust_denial_and_port_conflict_have_dedicated_kinds() {
    let world = legacy_world();
    let before = world.fingerprint();
    world.fail("trust-denied");
    let (step, kind, _) = failed(world.converge(&start_request(desired(Tier::Ultra))));
    assert_eq!((step.as_str(), kind), ("trust-ca", FailureKind::TrustDenied));
    assert_eq!(world.fingerprint(), before);

    world.state().port_busy = true;
    let (step, kind, _) = failed(world.converge(&start_request(desired(Tier::Ultra))));
    assert_eq!((step.as_str(), kind), ("preflight-ports", FailureKind::Conflict));
    assert_eq!(world.fingerprint(), before);
    assert!(!world.ops().iter().any(|op| op == "trust" && world.state().trust_prompts > 0));
}

#[test]
fn repeated_start_only_reverifies_and_keeps_generation() {
    let world = legacy_world();
    world.start(Tier::Pro);
    let pid = world.daemon().unwrap().pid;
    let target = Target::Active(Box::new(desired(Tier::Pro)));
    assert_eq!(planned(&world, &target), ["flush-dns", "await-dns", "verify"]);
    let outcome = world.start(Tier::Pro);
    assert_eq!(outcome.generation.unwrap().get(), 1);
    assert_eq!(outcome.report.response.as_deref(), Some(Tier::Pro.builtin_body()));
    assert_eq!(world.daemon().unwrap().pid, pid);
    assert_eq!(world.state().trust_prompts, 1);
    assert_eq!(world.ledger().cas.len(), 1);
}

#[test]
fn hot_switch_reloads_the_same_daemon() {
    let world = legacy_world();
    world.start(Tier::Ultra);
    let before = world.daemon().unwrap();
    let target = Target::Active(Box::new(desired(Tier::Pro)));
    assert_eq!(
        planned(&world, &target),
        ["write-committed", "reload", "probe-loopback", "flush-dns", "await-dns", "verify"]
    );
    let outcome = world.start(Tier::Pro);
    let after = world.daemon().unwrap();
    assert_eq!((after.pid, after.instance.as_str()), (before.pid, before.instance.as_str()));
    assert_eq!(after.config.generation.get(), 2);
    assert_eq!(after.config.tier(), Tier::Pro);
    assert_eq!(outcome.report.response.as_deref(), Some(Tier::Pro.builtin_body()));
    world.start(Tier::Ultra);
    assert_eq!(world.daemon().unwrap().config.generation.get(), 3);
    assert_eq!(world.daemon().unwrap().pid, before.pid);
}

#[test]
fn failed_switch_retains_previous_generation_and_instance() {
    for op in ["reload", "write:state.json", "curl-resolve", "curl-real"] {
        let world = legacy_world();
        world.start(Tier::Ultra);
        let before = world.daemon().unwrap();
        let committed = world.committed().unwrap();
        world.fail(op);
        let (_, _, residue) = failed(world.converge(&start_request(desired(Tier::Pro))));
        assert!(residue.is_empty(), "{op}: {residue:?}");
        let after = world.daemon().unwrap();
        assert_eq!(after.pid, before.pid, "{op}");
        assert_eq!(after.instance, before.instance, "{op}");
        assert_eq!(after.config, committed, "{op}");
        assert_eq!(world.committed().unwrap(), committed, "{op}");
        let again = world.start(Tier::Ultra);
        assert_eq!(again.report.executed, ["flush-dns", "await-dns", "verify"], "{op}");
    }
}

#[test]
fn custom_payload_switch_uses_file_paid_tier() {
    let world = legacy_world();
    world.start(Tier::Ultra);
    let raw = br#"{"currentTier":{"id":"free-tier"},"paidTier":{"id":"g1-ultra-captured"}}"#.to_vec();
    let mut wanted = desired(Tier::Ultra);
    wanted.payload = Payload::from_file_bytes(raw.clone(), "/tmp/real.json".into(), Tier::Ultra).unwrap();
    let outcome = world.converge(&start_request(wanted)).unwrap();
    assert_eq!(outcome.report.response, Some(raw));
    assert_eq!(world.committed().unwrap().payload.expected_paid_tier_id(), "g1-ultra-captured");
}

#[test]
fn crash_after_trust_recovers_and_keeps_a_single_ledger_ca() {
    let world = legacy_world();
    let before = world.fingerprint();
    world.crash_at("verify-chain");
    let crashed = catch_unwind(AssertUnwindSafe(|| world.converge(&start_request(desired(Tier::Pro)))));
    assert!(crashed.is_err());
    assert!(world.file(&world.layout.txn()).is_some());
    let orphan = world.ledger().cas[0].sha256;
    assert!(world.state().keychain.contains_key(&orphan));

    let outcome = world.start(Tier::Pro);
    assert_eq!(outcome.recovered, Some(TxnCommand::Start));
    let ledger = world.ledger();
    assert_eq!(ledger.cas.len(), 1);
    assert_ne!(ledger.cas[0].sha256, orphan);
    assert!(!world.state().keychain.contains_key(&orphan));
    assert_eq!(world.state().keychain.len(), 1);
    assert!(world.file(&world.layout.txn()).is_none());

    world.converge(&request(TxnCommand::Uninstall, Target::Absent)).unwrap();
    assert_eq!(world.fingerprint(), before);
}

#[test]
fn crash_during_stop_is_rolled_forward_by_the_next_command() {
    let world = legacy_world();
    world.start(Tier::Ultra);
    world.crash_at("bootout");
    let crashed = catch_unwind(AssertUnwindSafe(|| world.converge(&request(TxnCommand::Stop, Target::Dormant))));
    assert!(crashed.is_err());
    assert!(world.state().loaded);

    let outcome = world.start(Tier::Ultra);
    assert_eq!(outcome.recovered, Some(TxnCommand::Stop));
    assert!(outcome.report.executed.contains(&"bootstrap"));
    assert_eq!(outcome.report.response.as_deref(), Some(Tier::Ultra.builtin_body()));
}

#[test]
fn stop_is_dormant_and_restart_needs_no_new_trust() {
    let world = legacy_world();
    let original_hosts = world.hosts_text();
    world.start(Tier::Pro);
    world.state().files.insert(
        world.layout.helper_prev.clone(),
        (b"stale".to_vec(), FileMode::EXECUTABLE),
    );
    let mut hosts = world.hosts_text();
    hosts.push_str("10.0.0.1 keep.local\n");
    world.state().hosts = hosts.into_bytes();

    let target = Target::Dormant;
    assert_eq!(
        planned(&world, &target),
        ["write-hosts", "flush-dns", "bootout", "remove-plist", "remove-helper-prev"]
    );
    world.converge(&request(TxnCommand::Stop, Target::Dormant)).unwrap();
    assert_eq!(world.hosts_text(), format!("{original_hosts}10.0.0.1 keep.local\n"));
    assert!(!world.state().loaded);
    assert!(world.file(&world.layout.plist).is_none());
    assert!(world.file(&world.layout.helper).is_some());
    assert!(world.committed().is_some());
    assert_eq!(world.ledger().cas.len(), 1);

    let committed = world.committed().unwrap();
    let outcome = world.start(Tier::Pro);
    assert_eq!(world.state().trust_prompts, 1);
    assert_eq!(outcome.generation, Some(committed.generation));
    assert!(!outcome.report.executed.contains(&"issue-pki"));
    assert!(outcome.report.executed.contains(&"bootstrap"));
}

#[test]
fn uninstall_returns_to_the_absent_fingerprint_and_restores_legacy_lines() {
    let world = legacy_world();
    let before = world.fingerprint();
    world.start(Tier::Ultra);
    world.converge(&request(TxnCommand::Start, Target::Active(Box::new(desired(Tier::Pro))))).unwrap();
    world.converge(&request(TxnCommand::Uninstall, Target::Absent)).unwrap();
    assert_eq!(world.fingerprint(), before);
    assert!(world.hosts_text().ends_with(&format!("{LEGACY_LINE}\n")));
    assert!(world.converge(&request(TxnCommand::Uninstall, Target::Absent)).unwrap().report.executed.is_empty());
}

#[test]
fn stop_and_uninstall_continue_forward_and_report_failures() {
    let world = legacy_world();
    world.start(Tier::Ultra);
    world.fail("hosts-replace");
    match world.converge(&request(TxnCommand::Uninstall, Target::Absent)) {
        Err(EngineError::Incomplete { errors, report, .. }) => {
            assert_eq!(errors.len(), 1);
            assert_eq!(errors[0].step, "write-hosts");
            assert!(report.executed.contains(&"remove-state-dir"));
        }
        other => panic!("expected incomplete uninstall, got {other:?}"),
    }
    assert!(!world.state().loaded);
    assert!(world.state().keychain.is_empty());
    world.converge(&request(TxnCommand::Uninstall, Target::Absent)).unwrap();
    assert!(!world.hosts_text().contains("agy-local managed block"));
}

#[test]
fn purge_legacy_removes_only_exact_fingerprints() {
    let world = legacy_world();
    let issued = pki::issue(agy_local::domain::CaId::random(), &ManagedHosts::default(), now()).unwrap();
    let foreign = pki::issue(agy_local::domain::CaId::random(), &ManagedHosts::default(), now()).unwrap();
    let legacy_sha = world.trust(legacy::LEGACY_CA_NAME, issued.ca_pem.as_bytes());
    let foreign_sha = world.trust(legacy::LEGACY_CA_NAME, foreign.ca_pem.as_bytes());
    world.put_file(&world.layout.legacy_ca_file, issued.ca_pem.as_bytes(), FileMode::PUBLIC);
    world.state().dirs.insert(world.layout.legacy_ca_file.parent().unwrap().to_path_buf());

    let mut purge = request(
        TxnCommand::PurgeLegacy,
        Target::PurgeLegacy(PurgeLegacy { legacy_ca_sha256: Some(legacy_sha) }),
    );
    purge.legacy_override = Some(legacy_sha);
    let outcome = world.converge(&purge).unwrap();
    assert_eq!(
        outcome.report.executed,
        ["purge-legacy-hosts", "flush-dns", "remove-legacy-ca", "remove-legacy-file"]
    );
    assert_eq!(outcome.legacy.foreign_named_cas, vec![foreign_sha]);
    assert_eq!(world.hosts_text(), MACOS_HOSTS);
    assert!(!world.state().keychain.contains_key(&legacy_sha));
    assert!(world.state().keychain.contains_key(&foreign_sha));
    assert!(world.file(&world.layout.legacy_ca_file).is_none());
    assert!(!world.state().dirs.contains(world.layout.legacy_ca_file.parent().unwrap()));
    assert!(!world.state().dirs.contains(&world.layout.state_dir), "purge on an absent machine leaves no state dir");

    let default = request(TxnCommand::PurgeLegacy, Target::PurgeLegacy(PurgeLegacy::default()));
    assert!(world.converge(&default).unwrap().report.executed.is_empty());
}

#[test]
fn purge_legacy_while_active_keeps_service_running() {
    let world = legacy_world();
    world.start(Tier::Ultra);
    world.converge(&request(TxnCommand::PurgeLegacy, Target::PurgeLegacy(PurgeLegacy::default()))).unwrap();
    assert!(!world.hosts_text().contains("192.168.31.22"));
    assert!(world.hosts_text().contains("# BEGIN agy-local managed block"));
    world.converge(&request(TxnCommand::Stop, Target::Dormant)).unwrap();
    assert_eq!(world.hosts_text(), MACOS_HOSTS);
}

#[test]
fn binary_upgrade_swaps_helper_and_failed_upgrade_restores_previous() {
    let world = legacy_world();
    world.start(Tier::Ultra);
    let pid = world.daemon().unwrap().pid;

    world.put_file(std::path::Path::new(SELF_EXE), b"agy-local build B broken", FileMode::EXECUTABLE);
    let (step, kind, residue) = failed(world.converge(&start_request(desired(Tier::Ultra))));
    assert_eq!((step.as_str(), kind), ("wait-healthy", FailureKind::DaemonUnhealthy));
    assert!(residue.is_empty(), "{residue:?}");
    assert_eq!(world.file(&world.layout.helper).unwrap(), BUILD_A);
    assert!(world.file(&world.layout.helper_prev).is_none());
    assert!(world.daemon().is_some_and(|d| d.config.generation.get() == 1));

    world.put_file(std::path::Path::new(SELF_EXE), b"agy-local build B", FileMode::EXECUTABLE);
    let target = Target::Active(Box::new(desired(Tier::Ultra)));
    assert_eq!(
        planned(&world, &target),
        ["install-helper", "kickstart", "wait-healthy", "probe-loopback", "flush-dns", "await-dns", "verify", "remove-helper-prev"]
    );
    let outcome = world.start(Tier::Ultra);
    assert_eq!(outcome.generation.unwrap().get(), 1);
    assert_eq!(world.file(&world.layout.helper).unwrap(), b"agy-local build B");
    assert!(world.file(&world.layout.helper_prev).is_none());
    assert_ne!(world.daemon().unwrap().pid, pid);
}

#[test]
fn hosts_conflicts_are_rejected_before_any_change() {
    let single = World::absent(&format!("{MACOS_HOSTS}10.9.9.9 daily-cloudcode-pa.googleapis.com\n"));
    let before = single.fingerprint();
    assert!(matches!(
        single.converge(&start_request(desired(Tier::Ultra))),
        Err(EngineError::Plan(PlanError::Hosts(_)))
    ));
    assert_eq!(single.fingerprint(), before);
    let mut allowed = desired(Tier::Ultra);
    allowed.disable_conflicting_hosts = true;
    single.converge(&start_request(allowed)).unwrap();
    assert!(single.hosts_text().contains("#agy-local-disabled# 10.9.9.9 daily-cloudcode-pa.googleapis.com\n"));

    let multi = World::absent(&format!("{MACOS_HOSTS}10.0.0.5 foo.local daily-cloudcode-pa.googleapis.com\n"));
    let mut forced = desired(Tier::Ultra);
    forced.disable_conflicting_hosts = true;
    assert!(matches!(
        multi.converge(&start_request(forced)),
        Err(EngineError::Plan(PlanError::Hosts(_)))
    ));

    let corrupt = World::absent(&format!("{MACOS_HOSTS}# BEGIN agy-local managed block\n"));
    assert!(matches!(
        corrupt.converge(&start_request(desired(Tier::Ultra))),
        Err(EngineError::Plan(PlanError::Hosts(_)))
    ));
}

#[test]
fn host_set_change_releases_old_block_first_and_reissues_pki() {
    let world = legacy_world();
    world.start(Tier::Ultra);
    let old_ca = world.ledger().cas[0].sha256;
    let mut wanted = desired(Tier::Ultra);
    wanted.hosts = ManagedHosts::new(vec![Hostname::parse("cloudcode-pa.googleapis.com").unwrap()]).unwrap();
    let names = planned(&world, &Target::Active(Box::new(wanted.clone())));
    assert_eq!(&names[..4], ["write-hosts", "flush-dns", "issue-pki", "trust-ca"]);
    assert!(names.ends_with(&["verify", "retire-ca", "prune-tls"]));
    world.converge(&start_request(wanted)).unwrap();
    let hosts = world.hosts_text();
    assert!(hosts.contains("127.0.0.1\tcloudcode-pa.googleapis.com\n"));
    assert!(!hosts.contains("\tdaily-cloudcode-pa"));
    assert!(hosts.contains(&format!("{LEGACY_LINE}\n")) && !hosts.contains("#agy-local-disabled#"));
    assert!(!world.state().keychain.contains_key(&old_ca));
    assert_eq!(world.ledger().cas.len(), 1);
    assert_eq!(world.state().files.keys().filter(|p| p.starts_with(&world.layout.tls_dir)).count(), 3);
}

#[test]
fn expiring_leaf_rotates_ca_and_retires_the_old_one() {
    let world = legacy_world();
    world.start(Tier::Ultra);
    let old = world.committed().unwrap();
    let mut later = start_request(desired(Tier::Ultra));
    later.now = now() + time::Duration::days(370);
    let outcome = world.converge(&later).unwrap();
    assert!(outcome.report.executed.contains(&"issue-pki"));
    assert!(outcome.report.executed.contains(&"retire-ca"));
    let new = world.committed().unwrap();
    assert_ne!(new.tls.ca_sha256, old.tls.ca_sha256);
    assert_eq!(new.generation.get(), 2);
    assert_eq!(world.state().keychain.len(), 1);
    assert_eq!(world.state().trust_prompts, 2);
    assert_eq!(world.daemon().unwrap().config.tls.id, new.tls.id);
}

#[test]
fn rollback_from_dormant_restores_dormant() {
    let world = legacy_world();
    world.start(Tier::Pro);
    world.converge(&request(TxnCommand::Stop, Target::Dormant)).unwrap();
    let dormant = world.fingerprint();
    world.fail("curl-real");
    failed(world.converge(&start_request(desired(Tier::Ultra))));
    assert_eq!(world.fingerprint(), dormant);
}

#[test]
fn daemon_crash_while_loaded_is_kickstarted() {
    let world = legacy_world();
    world.start(Tier::Ultra);
    world.state().daemon = None;
    let target = Target::Active(Box::new(desired(Tier::Ultra)));
    assert_eq!(
        planned(&world, &target),
        ["kickstart", "wait-healthy", "probe-loopback", "flush-dns", "await-dns", "verify"]
    );
    world.start(Tier::Ultra);
    assert!(world.daemon().is_some());
}
