#![cfg(feature = "fault-injection")]

mod common;

use agy_local::domain::{Target, Tier, TxnCommand};
use std::sync::{Mutex, MutexGuard};

use agy_local::reconcile::{EngineError, StepFailure};
use common::*;

static ENVIRONMENT: Mutex<()> = Mutex::new(());

fn exclusive() -> MutexGuard<'static, ()> {
    ENVIRONMENT.lock().unwrap_or_else(|e| e.into_inner())
}

fn inject(step: Option<&str>) {
    match step {
        Some(step) => unsafe { std::env::set_var("AGY_LOCAL_FAULT", step) },
        None => unsafe { std::env::remove_var("AGY_LOCAL_FAULT") },
    }
}

fn expect_injected(result: Result<agy_local::reconcile::Outcome, EngineError>, step: &str) {
    match result {
        Err(EngineError::Failed { error, residue, .. }) => {
            assert_eq!(error.step, step);
            assert!(matches!(error.failure, StepFailure::Injected));
            assert!(residue.is_empty(), "{step}: {residue:?}");
        }
        other => panic!("{step}: expected injected failure, got {other:?}"),
    }
}

#[test]
fn agy_local_fault_rolls_back_every_step_and_preserves_live_instances() {
    let _environment = exclusive();
    let cold_start = [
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
        "install-env-agent",
        "sync-session-env",
        "flush-dns",
        "await-dns",
        "verify",
    ];
    for step in cold_start {
        let world = World::absent(&format!("{MACOS_HOSTS}{LEGACY_LINE}\n"));
        let before = world.fingerprint();
        inject(Some(step));
        expect_injected(world.converge(&start_request(desired(Tier::Ultra))), step);
        inject(None);
        assert_eq!(world.fingerprint(), before, "{step}");
    }

    for step in ["write-committed", "reload", "probe-loopback", "verify"] {
        let world = World::absent(MACOS_HOSTS);
        world.start(Tier::Ultra);
        let live = world.daemon().unwrap();
        inject(Some(step));
        expect_injected(world.converge(&start_request(desired(Tier::Pro))), step);
        inject(None);
        let after = world.daemon().unwrap();
        assert_eq!((after.pid, &after.instance), (live.pid, &live.instance), "{step}");
        assert_eq!(after.config.tier(), Tier::Ultra, "{step}");
        assert_eq!(after.config.generation.get(), 1, "{step}");
    }

    let world = World::absent(MACOS_HOSTS);
    world.start(Tier::Pro);
    world.put_file(std::path::Path::new(SELF_EXE), b"agy-local build B", agy_local::system::FileMode::EXECUTABLE);
    inject(Some("kickstart"));
    expect_injected(world.converge(&start_request(desired(Tier::Pro))), "kickstart");
    inject(None);
    assert_eq!(world.file(&world.layout.helper).unwrap(), BUILD_A);

    inject(Some("bootout"));
    match world.converge(&request(TxnCommand::Stop, Target::Dormant)) {
        Err(EngineError::Incomplete { errors, .. }) => assert_eq!(errors[0].step, "bootout"),
        other => panic!("expected forward failure, got {other:?}"),
    }
    inject(None);
    assert!(world.converge(&request(TxnCommand::Stop, Target::Dormant)).is_ok());
    assert!(!world.state().loaded);
}

#[test]
fn injected_post_commit_cleanup_faults_never_roll_back() {
    let _environment = exclusive();
    for step in ["retire-ca", "prune-tls"] {
        let world = World::absent(MACOS_HOSTS);
        world.start(Tier::Ultra);
        let mut rotate = start_request(desired(Tier::Pro));
        rotate.now = now() + time::Duration::days(370);
        inject(Some(step));
        let outcome = world.converge(&rotate);
        inject(None);
        let outcome = outcome.unwrap_or_else(|e| panic!("{step}: {e}"));
        assert!(outcome.residue.iter().any(|note| note.contains(step)), "{step}: {:?}", outcome.residue);
        assert_eq!(world.committed().unwrap().generation.get(), 2, "{step}");
        assert_eq!(world.daemon().unwrap().config.tier(), Tier::Pro, "{step}");
    }
}

#[test]
fn injected_bypass_sync_faults_roll_back_start_and_stay_forward_on_stop() {
    let _environment = exclusive();
    let world = World::absent(MACOS_HOSTS);
    world.add_service("Wi-Fi", true, true, &MACOS_BYPASS);
    let before = world.fingerprint();
    inject(Some("sync-proxy-bypass"));
    expect_injected(world.converge(&start_request(desired(Tier::Ultra))), "sync-proxy-bypass");
    inject(None);
    assert_eq!(world.fingerprint(), before);

    world.start(Tier::Ultra);
    assert_eq!(world.bypass("Wi-Fi").len(), MACOS_BYPASS.len() + 1);
    inject(Some("sync-proxy-bypass"));
    let stop = world.converge(&request(TxnCommand::Stop, Target::Dormant));
    inject(None);
    match stop {
        Err(EngineError::Incomplete { errors, report, .. }) => {
            assert_eq!(errors[0].step, "sync-proxy-bypass");
            assert!(report.executed.contains(&"bootout"));
        }
        other => panic!("expected forward failure, got {other:?}"),
    }
    world.converge(&request(TxnCommand::Stop, Target::Dormant)).unwrap();
    assert_eq!(world.bypass("Wi-Fi"), MACOS_BYPASS);
}

#[test]
fn injected_session_env_faults_roll_back_start_and_stay_forward_on_stop() {
    let _environment = exclusive();
    for step in ["install-env-agent", "sync-session-env"] {
        let world = World::absent(MACOS_HOSTS);
        world.set_session("NO_PROXY", "localhost");
        let before = world.fingerprint();
        inject(Some(step));
        expect_injected(world.converge(&start_request(desired(Tier::Ultra))), step);
        inject(None);
        assert_eq!(world.fingerprint(), before, "{step}");
    }

    for step in ["remove-env-agent", "sync-session-env"] {
        let world = World::absent(MACOS_HOSTS);
        world.set_session("NO_PROXY", "localhost");
        world.start(Tier::Ultra);
        assert_eq!(world.session("NO_PROXY"), "localhost,daily-cloudcode-pa.googleapis.com");
        inject(Some(step));
        let stop = world.converge(&request(TxnCommand::Stop, Target::Dormant));
        inject(None);
        match stop {
            Err(EngineError::Incomplete { errors, report, .. }) => {
                assert_eq!(errors[0].step, step);
                assert!(report.executed.contains(&"bootout"), "{step}");
            }
            other => panic!("{step}: expected forward failure, got {other:?}"),
        }
        world.converge(&request(TxnCommand::Stop, Target::Dormant)).unwrap();
        assert_eq!(world.session("NO_PROXY"), "localhost", "{step}");
        assert!(world.file(&world.layout.env_agent).is_none(), "{step}");
    }
}
