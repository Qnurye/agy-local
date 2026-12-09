#![cfg(feature = "fault-injection")]

mod common;

use agy_local::domain::{Target, Tier, TxnCommand};
use agy_local::reconcile::{EngineError, StepFailure};
use common::*;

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
