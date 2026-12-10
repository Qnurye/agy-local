mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};

use agy_local::domain::{Hostname, ManagedHosts, NoProxyVar, OwnedNoProxy, Target, Tier, TxnCommand};
use agy_local::reconcile::{EngineError, FailureKind, observe, plan};
use agy_local::system::FileMode;
use agy_local::system::session_env::env_agent_plist;
use common::*;

const HOST: &str = "daily-cloudcode-pa.googleapis.com";
const NEW_HOST: &str = "cloudcode-pa.googleapis.com";
const UPPER: &str = "NO_PROXY";
const LOWER: &str = "no_proxy";

fn planned(world: &World, target: &Target) -> Vec<&'static str> {
    let quiet = |_: &str| {};
    let machine = world.machine(&quiet);
    let observed = observe(&machine, None).unwrap();
    plan(&observed, target, now()).unwrap().names()
}

fn owned(entries: &[(NoProxyVar, &str)]) -> Vec<OwnedNoProxy> {
    entries.iter().map(|(variable, host)| OwnedNoProxy::new(*variable, host)).collect()
}

fn new_host_desired() -> agy_local::domain::Desired {
    let mut wanted = desired(Tier::Ultra);
    wanted.hosts = ManagedHosts::new(vec![Hostname::parse(NEW_HOST).unwrap()]).unwrap();
    wanted
}

fn ultra() -> Target {
    Target::Active(Box::new(desired(Tier::Ultra)))
}

fn warned(warnings: &[String], needles: &[&str]) -> bool {
    warnings.iter().any(|warning| needles.iter().all(|needle| warning.contains(needle)))
}

#[test]
fn cold_start_installs_the_env_agent_and_appends_only_its_host_to_no_proxy() {
    let world = World::absent(MACOS_HOSTS);
    world.set_session(UPPER, "localhost, 127.0.0.1");
    let outcome = world.start(Tier::Ultra);
    let names = &outcome.report.executed;
    let at = names.iter().position(|name| *name == "write-hosts").unwrap();
    assert_eq!(names[at..at + 4], ["write-hosts", "install-env-agent", "sync-session-env", "flush-dns"]);
    assert!(outcome.report.warnings.is_empty(), "{:?}", outcome.report.warnings);

    assert_eq!(world.file(&world.layout.env_agent).unwrap(), env_agent_plist(&world.layout.helper));
    assert_eq!(world.file_mode(&world.layout.env_agent), Some(FileMode::PUBLIC));
    assert_eq!(world.session(UPPER), format!("localhost,127.0.0.1,{HOST}"));
    assert_eq!(world.session(LOWER), "");
    assert_eq!(world.ledger().no_proxy, owned(&[(NoProxyVar::Upper, HOST)]));

    assert_eq!(planned(&world, &ultra()), ["flush-dns", "await-dns", "verify"]);
    let again = world.start(Tier::Ultra);
    assert_eq!(again.report.executed, ["flush-dns", "await-dns", "verify"]);
    assert_eq!(world.session(UPPER), format!("localhost,127.0.0.1,{HOST}"));
}

#[test]
fn a_host_the_user_already_listed_is_never_claimed_or_removed() {
    let world = World::absent(MACOS_HOSTS);
    let mine = "DAILY-CLOUDCODE-PA.googleapis.com,localhost";
    world.set_session(UPPER, mine);
    let names = planned(&world, &ultra());
    assert!(names.contains(&"install-env-agent") && !names.contains(&"sync-session-env"), "{names:?}");
    world.start(Tier::Ultra);
    assert_eq!(world.session(UPPER), mine);
    assert!(world.ledger().no_proxy.is_empty());
    for (command, target) in [(TxnCommand::Stop, Target::Dormant), (TxnCommand::Uninstall, Target::Absent)] {
        world.converge(&request(command, target)).unwrap();
        assert_eq!(world.session(UPPER), mine, "{command:?}");
        assert!(world.file(&world.layout.env_agent).is_none(), "{command:?}");
    }
}

#[test]
fn a_non_empty_lowercase_no_proxy_is_merged_and_restored_alongside_no_proxy() {
    let world = World::absent(MACOS_HOSTS);
    world.set_session(LOWER, "localhost");
    world.start(Tier::Ultra);
    assert_eq!(world.session(UPPER), HOST);
    assert_eq!(world.session(LOWER), format!("localhost,{HOST}"));
    assert_eq!(
        world.ledger().no_proxy,
        owned(&[(NoProxyVar::Upper, HOST), (NoProxyVar::Lower, HOST)])
    );
    world.converge(&request(TxnCommand::Stop, Target::Dormant)).unwrap();
    assert!(!world.state().session.contains_key(UPPER));
    assert_eq!(world.session(LOWER), "localhost");
    assert!(world.ledger().no_proxy.is_empty());
}

#[test]
fn stop_and_uninstall_remove_only_owned_entries_and_keep_user_additions() {
    for (command, target) in [(TxnCommand::Stop, Target::Dormant), (TxnCommand::Uninstall, Target::Absent)] {
        let world = World::absent(MACOS_HOSTS);
        world.set_session(UPPER, "localhost");
        world.start(Tier::Ultra);
        world.set_session(UPPER, &format!("{},10.0.0.0/8", world.session(UPPER)));
        let names = planned(&world, &target);
        assert_eq!(names[2..4], ["remove-env-agent", "sync-session-env"], "{command:?}");
        let outcome = world.converge(&request(command, target)).unwrap();
        assert!(outcome.residue.is_empty(), "{command:?}: {:?}", outcome.residue);
        assert_eq!(world.session(UPPER), "localhost,10.0.0.0/8", "{command:?}");
        assert!(world.file(&world.layout.env_agent).is_none(), "{command:?}");
        assert!(world.ledger().no_proxy.is_empty(), "{command:?}");
    }
}

#[test]
fn uninstall_returns_the_login_session_to_the_absent_fingerprint() {
    let world = World::absent(MACOS_HOSTS);
    world.set_session(UPPER, "localhost");
    let before = world.fingerprint();
    world.start(Tier::Ultra);
    world.converge(&start_request(new_host_desired())).unwrap();
    world.converge(&request(TxnCommand::Uninstall, Target::Absent)).unwrap();
    assert_eq!(world.fingerprint(), before);
}

#[test]
fn failed_start_restores_the_session_and_removes_the_env_agent() {
    let table: [(&str, &str, FailureKind); 4] = [
        ("hosts-replace", "write-hosts", FailureKind::Internal),
        ("write:dev.agy-local.env.plist", "install-env-agent", FailureKind::Internal),
        ("flush", "flush-dns", FailureKind::Internal),
        ("curl-real", "verify", FailureKind::VerifyFailed),
    ];
    for (op, step, kind) in table {
        let world = World::absent(MACOS_HOSTS);
        world.set_session(UPPER, "localhost");
        let before = world.fingerprint();
        world.fail(op);
        match world.converge(&start_request(desired(Tier::Pro))) {
            Err(EngineError::Failed { error, residue, .. }) => {
                assert_eq!((error.step, error.kind), (step, kind), "{op}");
                assert!(residue.is_empty(), "{op}: {residue:?}");
            }
            other => panic!("{op}: expected rollback, got {other:?}"),
        }
        assert_eq!(world.fingerprint(), before, "{op}");
        assert!(world.ledger().no_proxy.is_empty(), "{op}");
    }
}

#[test]
fn host_set_change_moves_owned_entries_and_a_failed_switch_restores_them() {
    let world = World::absent(MACOS_HOSTS);
    world.set_session(UPPER, "localhost");
    world.start(Tier::Ultra);
    world.converge(&start_request(new_host_desired())).unwrap();
    assert_eq!(world.session(UPPER), format!("localhost,{NEW_HOST}"));
    assert_eq!(world.ledger().no_proxy, owned(&[(NoProxyVar::Upper, NEW_HOST)]));

    let switched = world.fingerprint();
    world.fail("curl-real");
    match world.converge(&start_request(desired(Tier::Ultra))) {
        Err(EngineError::Failed { error, residue, .. }) => {
            assert_eq!(error.step, "verify");
            assert!(residue.is_empty(), "{residue:?}");
        }
        other => panic!("expected rollback, got {other:?}"),
    }
    assert_eq!(world.fingerprint(), switched);
    assert_eq!(world.ledger().no_proxy, owned(&[(NoProxyVar::Upper, NEW_HOST)]));
}

#[test]
fn an_unreachable_login_session_warns_and_never_fails_start() {
    let world = World::absent(MACOS_HOSTS);
    world.without_session(true);
    let outcome = world.start(Tier::Ultra);
    assert!(outcome.report.executed.contains(&"install-env-agent"));
    assert!(outcome.report.executed.contains(&"verify"));
    assert!(
        warned(&outcome.report.warnings, &["NO_PROXY", "not updated", "SUDO_UID", "next GUI login"]),
        "{:?}",
        outcome.report.warnings
    );
    assert!(world.file(&world.layout.env_agent).is_some());
    assert!(world.ledger().no_proxy.is_empty());
    assert!(world.state().session.is_empty());

    let stop = world.converge(&request(TxnCommand::Stop, Target::Dormant)).unwrap();
    assert!(!stop.report.executed.contains(&"sync-session-env"));
    assert!(stop.report.executed.contains(&"remove-env-agent"));
}

#[test]
fn owned_entries_survive_an_unreachable_stop_and_clear_on_the_next_reachable_one() {
    let world = World::absent(MACOS_HOSTS);
    world.start(Tier::Ultra);
    world.without_session(true);
    let blind = world.converge(&request(TxnCommand::Stop, Target::Dormant)).unwrap();
    assert!(blind.residue.is_empty(), "{:?}", blind.residue);
    assert!(
        warned(&blind.report.warnings, &["NO_PROXY", "still lists", HOST, "logout"]),
        "{:?}",
        blind.report.warnings
    );
    assert!(world.file(&world.layout.env_agent).is_none());
    assert_eq!(world.session(UPPER), HOST);
    assert_eq!(world.ledger().no_proxy, owned(&[(NoProxyVar::Upper, HOST)]));

    world.without_session(false);
    assert_eq!(planned(&world, &Target::Dormant), ["sync-session-env"]);
    world.converge(&request(TxnCommand::Stop, Target::Dormant)).unwrap();
    assert!(world.state().session.is_empty());
    assert!(world.ledger().no_proxy.is_empty());
}

#[test]
fn a_rejected_setenv_is_a_warning_and_claims_nothing() {
    let world = World::absent(MACOS_HOSTS);
    world.set_session(UPPER, "localhost");
    world.fail("session-set:NO_PROXY");
    let outcome = world.start(Tier::Ultra);
    assert!(outcome.report.executed.contains(&"verify"));
    assert!(warned(&outcome.report.warnings, &["NO_PROXY", "not updated"]), "{:?}", outcome.report.warnings);
    assert_eq!(world.session(UPPER), "localhost");
    assert!(world.ledger().no_proxy.is_empty());
}

#[test]
fn a_failed_clear_is_reported_and_retried_by_the_next_stop() {
    let world = World::absent(MACOS_HOSTS);
    world.start(Tier::Ultra);
    world.fail("session-unset:NO_PROXY");
    match world.converge(&request(TxnCommand::Stop, Target::Dormant)) {
        Err(EngineError::Incomplete { errors, report, .. }) => {
            assert_eq!(errors.len(), 1);
            assert_eq!(errors[0].step, "sync-session-env");
            assert!(report.executed.contains(&"bootout"));
            assert!(report.executed.contains(&"remove-env-agent"));
        }
        other => panic!("expected incomplete stop, got {other:?}"),
    }
    assert_eq!(world.session(UPPER), HOST);
    assert_eq!(world.ledger().no_proxy, owned(&[(NoProxyVar::Upper, HOST)]));
    world.converge(&request(TxnCommand::Stop, Target::Dormant)).unwrap();
    assert!(world.state().session.is_empty());
    assert!(world.ledger().no_proxy.is_empty());
}

#[test]
fn crash_between_intent_and_setenv_recovers_without_duplicates() {
    let world = World::absent(MACOS_HOSTS);
    world.set_session(UPPER, "localhost");
    let before = world.fingerprint();
    world.crash_at("session-set:NO_PROXY");
    let crashed = catch_unwind(AssertUnwindSafe(|| world.converge(&start_request(desired(Tier::Ultra)))));
    assert!(crashed.is_err());
    assert_eq!(world.ledger().no_proxy, owned(&[(NoProxyVar::Upper, HOST)]));
    assert_eq!(world.session(UPPER), "localhost");

    let outcome = world.start(Tier::Ultra);
    assert_eq!(outcome.recovered, Some(TxnCommand::Start));
    assert_eq!(world.session(UPPER), format!("localhost,{HOST}"));
    assert_eq!(world.ledger().no_proxy, owned(&[(NoProxyVar::Upper, HOST)]));

    world.crash_at("curl-real");
    let crashed = catch_unwind(AssertUnwindSafe(|| world.converge(&start_request(new_host_desired()))));
    assert!(crashed.is_err());
    assert_eq!(world.session(UPPER), format!("localhost,{NEW_HOST}"));
    let stop = world.converge(&request(TxnCommand::Stop, Target::Dormant)).unwrap();
    assert_eq!(stop.recovered, Some(TxnCommand::Start));
    assert_eq!(world.session(UPPER), "localhost");
    world.converge(&request(TxnCommand::Uninstall, Target::Absent)).unwrap();
    assert_eq!(world.fingerprint(), before);
}

#[test]
fn an_install_from_before_the_env_agent_adopts_it_on_the_next_start() {
    let world = World::absent(MACOS_HOSTS);
    world.start(Tier::Ultra);
    world.state().files.remove(&world.layout.env_agent);
    world.state().session.clear();
    let mut ledger = world.ledger();
    ledger.no_proxy.clear();
    world.put_file(&world.layout.owned(), &serde_json::to_vec_pretty(&ledger).unwrap(), FileMode::PRIVATE);

    assert_eq!(
        planned(&world, &ultra()),
        ["install-env-agent", "sync-session-env", "flush-dns", "await-dns", "verify"]
    );
    world.start(Tier::Ultra);
    assert_eq!(world.session(UPPER), HOST);
    assert!(world.file(&world.layout.env_agent).is_some());

    world.put_file(&world.layout.env_agent, b"stale", FileMode::PUBLIC);
    assert_eq!(planned(&world, &ultra()), ["install-env-agent", "flush-dns", "await-dns", "verify"]);
}
