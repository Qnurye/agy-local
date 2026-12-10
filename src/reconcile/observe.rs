use std::collections::{BTreeMap, BTreeSet};

use crate::domain::{
    CaId, CaState, Digest, HostsDocument, HostsError, ManagedHosts, OwnedLedger, ServingConfig,
    TxnFile,
};
use crate::ipc::DaemonStatus;
use crate::legacy::{self, LegacyFindings};
use crate::pki::{self, CertInfo};
use crate::system::launchd::render_plist;
use crate::system::session_env::{NoProxyEnv, env_agent_plist};
use crate::system::{Layout, Machine, SysError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsOnDisk {
    pub id: CaId,
    pub leaf: CertInfo,
    pub ca_sha256: Digest,
    pub key_present: bool,
}

#[derive(Clone, Debug)]
pub struct Observed {
    pub self_sha256: Digest,
    pub helper_sha256: Option<Digest>,
    pub helper_prev: bool,
    pub state_dir: bool,
    pub log_dir: bool,
    pub dirs_ready: bool,
    pub plist_present: bool,
    pub plist_matches: bool,
    pub job_loaded: bool,
    pub daemon: Option<DaemonStatus>,
    pub state_file_present: bool,
    pub proxy_auth_present: bool,
    pub committed: Option<ServingConfig>,
    pub ledger: OwnedLedger,
    pub keychain: BTreeSet<Digest>,
    pub tls: Option<TlsOnDisk>,
    pub tls_ids: BTreeSet<CaId>,
    pub hosts: Result<HostsDocument, HostsError>,
    pub legacy_hosts: ManagedHosts,
    pub legacy: LegacyFindings,
    pub socket_present: bool,
    pub txn: Option<TxnFile>,
    pub bypass_lists: BTreeMap<String, Vec<String>>,
    pub env_agent_present: bool,
    pub env_agent_matches: bool,
    pub session_no_proxy: Result<NoProxyEnv, String>,
}

impl Observed {
    pub fn trusted(&self, sha256: &Digest) -> bool {
        self.ledger
            .find(sha256)
            .is_some_and(|ca| ca.state == CaState::Trusted)
            && self.keychain.contains(sha256)
    }
}

pub fn observe(m: &Machine<'_>, legacy_override: Option<Digest>) -> Result<Observed, SysError> {
    let layout = &m.layout;
    let files = m.files;
    let self_sha256 = files
        .sha256(&m.self_exe)?
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, m.self_exe.display().to_string()))?;
    let plist = files.read(&layout.plist)?;
    let job_loaded = m.launchd.is_loaded();
    let daemon = if job_loaded { m.daemon.status().ok() } else { None };
    let state_bytes = files.read(&layout.state())?;
    let auth_bytes = files.read(&layout.proxy_auth())?;
    let committed = state_bytes
        .as_deref()
        .and_then(|bytes| ServingConfig::from_storage(bytes, auth_bytes.as_deref()).ok());
    let ledger = files
        .read(&layout.owned())?
        .and_then(|bytes| serde_json::from_slice::<OwnedLedger>(&bytes).ok())
        .unwrap_or_default();
    let listing = m.keychain.list()?;
    let keychain: BTreeSet<Digest> = listing.iter().map(|c| c.sha256).collect();
    let tls = match &committed {
        Some(config) => tls_on_disk(m, config.tls.id)?,
        None => None,
    };
    let tls_ids = files
        .list(&layout.tls_dir)?
        .iter()
        .filter_map(|p| Layout::tls_id_of(p))
        .collect();
    let hosts = HostsDocument::parse(&m.hosts.read()?);
    let legacy_hosts = committed
        .as_ref()
        .map(|c| c.hosts.clone())
        .unwrap_or_default();
    let expected = legacy::expected_ca(legacy_override);
    let legacy = LegacyFindings {
        expected_ca_sha256: expected,
        hosts_lines: hosts
            .as_ref()
            .map(|doc| doc.legacy_lines(&legacy_hosts))
            .unwrap_or_default(),
        ca_in_keychain: keychain.contains(&expected),
        foreign_named_cas: listing
            .iter()
            .filter(|c| c.label == legacy::LEGACY_CA_NAME && c.sha256 != expected)
            .map(|c| c.sha256)
            .collect(),
        ca_file: legacy::classify_file(files.read(&layout.legacy_ca_file)?.as_deref(), &expected),
    };
    let txn = files
        .read(&layout.txn())?
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    let state_dir = files.exists(&layout.state_dir);
    let log_dir = files.exists(&layout.log_dir);
    let bypass_lists = m
        .proxy_bypass
        .list_services()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|service| {
            let domains = m.proxy_bypass.get_bypass(&service).ok()?;
            Some((service, domains))
        })
        .collect();
    let env_agent = files.read(&layout.env_agent)?;
    Ok(Observed {
        self_sha256,
        helper_sha256: files.sha256(&layout.helper)?,
        helper_prev: files.exists(&layout.helper_prev),
        dirs_ready: state_dir && log_dir && files.exists(&layout.tls_dir),
        state_dir,
        log_dir,
        plist_matches: plist.as_deref() == Some(render_plist(layout).as_slice()),
        plist_present: plist.is_some(),
        job_loaded,
        daemon,
        state_file_present: state_bytes.is_some() || auth_bytes.is_some(),
        proxy_auth_present: auth_bytes.is_some(),
        committed,
        ledger,
        keychain,
        tls,
        tls_ids,
        hosts,
        legacy_hosts,
        legacy,
        socket_present: files.exists(&layout.socket),
        txn,
        bypass_lists,
        env_agent_matches: env_agent.as_deref() == Some(env_agent_plist(&layout.helper).as_slice()),
        env_agent_present: env_agent.is_some(),
        session_no_proxy: NoProxyEnv::read(m.session_env).map_err(|error| error.to_string()),
    })
}

fn tls_on_disk(m: &Machine<'_>, id: CaId) -> Result<Option<TlsOnDisk>, SysError> {
    let layout = &m.layout;
    let (Some(leaf), Some(ca)) = (
        m.files.read(&layout.leaf_cert(id))?,
        m.files.read(&layout.ca_cert(id))?,
    ) else {
        return Ok(None);
    };
    let (Ok(leaf), Ok(ca_sha256)) = (pki::inspect(&leaf), pki::certificate_sha256(&ca)) else {
        return Ok(None);
    };
    Ok(Some(TlsOnDisk {
        id,
        leaf,
        ca_sha256,
        key_present: m.files.exists(&layout.leaf_key(id)),
    }))
}
