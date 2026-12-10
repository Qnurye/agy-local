use std::collections::BTreeSet;

use time::OffsetDateTime;

use super::observe::Observed;
use crate::domain::config::SCHEMA;
use crate::domain::{Digest, HostsView, Snapshot, TxnCommand, TxnFile, TxnGoal};
use crate::system::{FileMode, Machine, SysError};

pub fn capture(o: &Observed) -> Snapshot {
    let mut trusted_cas: Vec<Digest> = o
        .ledger
        .cas
        .iter()
        .map(|ca| ca.sha256)
        .filter(|sha| o.keychain.contains(sha))
        .collect();
    trusted_cas.sort();
    trusted_cas.dedup();
    let mut proxy_bypass = o.ledger.proxy_bypass.clone();
    proxy_bypass.sort();
    proxy_bypass.dedup();
    Snapshot {
        committed: o.committed.clone(),
        job_loaded: o.job_loaded,
        hosts: o
            .hosts
            .as_ref()
            .map(|doc| doc.view())
            .unwrap_or_else(|_| HostsView::released()),
        trusted_cas,
        helper_sha256: o.helper_sha256,
        proxy_bypass,
    }
}

pub fn differences(expected: &Snapshot, actual: &Snapshot) -> Vec<String> {
    let mut out = Vec::new();
    if expected.hosts != actual.hosts {
        out.push("/etc/hosts managed block or disabled lines differ from the snapshot".to_owned());
    }
    if expected.job_loaded != actual.job_loaded {
        out.push(format!(
            "launchd job loaded={} but snapshot expects {}",
            actual.job_loaded, expected.job_loaded
        ));
    }
    let drifted = expected.is_drifted();
    if !drifted && expected.committed != actual.committed {
        out.push("state.json differs from the snapshot".to_owned());
    }
    let serving_ca = actual
        .committed
        .as_ref()
        .filter(|_| drifted)
        .map(|config| config.tls.ca_sha256);
    let want: BTreeSet<_> = expected.trusted_cas.iter().chain(serving_ca.as_ref()).collect();
    let have: BTreeSet<_> = actual.trusted_cas.iter().collect();
    for extra in have.difference(&want) {
        out.push(format!(
            "System Keychain still trusts agy-local CA {}; remove with: sudo /usr/bin/security delete-certificate -Z {} /Library/Keychains/System.keychain",
            extra.to_hex_upper(),
            extra.to_hex_upper()
        ));
    }
    for missing in want.difference(&have) {
        out.push(format!("agy-local CA {} is no longer trusted", missing.to_hex_upper()));
    }
    if expected.helper_sha256 != actual.helper_sha256 {
        out.push("privileged helper binary differs from the snapshot".to_owned());
    }
    for extra in actual.proxy_bypass.iter().filter(|entry| !expected.proxy_bypass.contains(entry)) {
        out.push(format!(
            "{} is still in the {} proxy bypass list; remove it with: sudo networksetup -setproxybypassdomains '{}' <remaining domains>",
            extra.host, extra.service, extra.service
        ));
    }
    for missing in expected.proxy_bypass.iter().filter(|entry| !actual.proxy_bypass.contains(entry)) {
        out.push(format!("{} is no longer in the {} proxy bypass list", missing.host, missing.service));
    }
    out
}

pub fn begin(
    m: &Machine<'_>,
    from: Snapshot,
    command: TxnCommand,
    to: TxnGoal,
    now: OffsetDateTime,
) -> Result<TxnFile, SysError> {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).expect("operating system random source");
    let txn = TxnFile {
        schema: SCHEMA,
        id: hex::encode(nonce),
        pid: std::process::id(),
        command,
        policy: command.policy(),
        from,
        to,
        started_at: now,
    };
    m.files.ensure_dir(&m.layout.state_dir, FileMode::DIR)?;
    let mut bytes = serde_json::to_vec_pretty(&txn).expect("txn serializes");
    bytes.push(b'\n');
    m.files.write_atomic(&m.layout.txn(), &bytes, FileMode::PRIVATE)?;
    Ok(txn)
}

pub fn finish(m: &Machine<'_>) -> Result<(), SysError> {
    Ok(m.files.remove(&m.layout.txn())?)
}
