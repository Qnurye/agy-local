use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;

use super::host::ManagedHosts;
use super::hosts::HostsView;
use super::tier::{Payload, PayloadError, PayloadSource, Tier};
use super::Digest;

pub const SCHEMA: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Generation(u64);

impl Generation {
    pub const FIRST: Generation = Generation(1);

    pub fn new(value: u64) -> Self {
        Self(value)
    }

    pub fn get(self) -> u64 {
        self.0
    }

    pub fn next(self) -> Self {
        Self(self.0 + 1)
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CaId([u8; 4]);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("expected an 8-character hexadecimal certificate id")]
pub struct CaIdError;

impl CaId {
    pub fn random() -> Self {
        let mut bytes = [0u8; 4];
        getrandom::fill(&mut bytes).expect("operating system random source");
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 4]) -> Self {
        Self(bytes)
    }
}

impl FromStr for CaId {
    type Err = CaIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut out = [0u8; 4];
        if s.len() != 8 || s.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(CaIdError);
        }
        hex::decode_to_slice(s, &mut out).map_err(|_| CaIdError)?;
        Ok(Self(out))
    }
}

impl fmt::Display for CaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for CaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CaId({self})")
    }
}

impl Serialize for CaId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CaId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProxyScheme {
    Http,
    Socks5,
    Socks5h,
}

impl ProxyScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            ProxyScheme::Http => "http",
            ProxyScheme::Socks5 => "socks5",
            ProxyScheme::Socks5h => "socks5h",
        }
    }

    pub fn is_socks(self) -> bool {
        matches!(self, ProxyScheme::Socks5 | ProxyScheme::Socks5h)
    }

    fn default_port(self) -> u16 {
        match self {
            ProxyScheme::Http => 80,
            ProxyScheme::Socks5 | ProxyScheme::Socks5h => 1080,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ProxyUrl {
    scheme: ProxyScheme,
    host: String,
    port: u16,
    credentials: Option<(String, String)>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProxyUrlError {
    #[error("proxy URL {0:?} must start with http://, socks5:// or socks5h://")]
    Scheme(String),
    #[error("proxy URL {0:?} has an invalid host")]
    Host(String),
    #[error("proxy URL {0:?} has an invalid port")]
    Port(String),
    #[error("proxy URL {0:?} must not contain a path, query or fragment")]
    Path(String),
    #[error("proxy URL {0:?} has malformed credentials")]
    Credentials(String),
    #[error("proxy host {0} is a managed host and would loop back into agy-local")]
    ManagedHost(String),
}

impl ProxyUrl {
    pub fn parse(text: &str) -> Result<Self, ProxyUrlError> {
        let shown = redact_userinfo(text);
        let fail_scheme = || ProxyUrlError::Scheme(shown.clone());
        let (scheme, rest) = text.split_once("://").ok_or_else(fail_scheme)?;
        let scheme = match scheme.to_ascii_lowercase().as_str() {
            "http" => ProxyScheme::Http,
            "socks5" => ProxyScheme::Socks5,
            "socks5h" => ProxyScheme::Socks5h,
            _ => return Err(fail_scheme()),
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains(['/', '?', '#']) {
            return Err(ProxyUrlError::Path(shown));
        }
        let (credentials, host_port) = match rest.rsplit_once('@') {
            Some((auth, host_port)) => {
                let malformed = || ProxyUrlError::Credentials(shown.clone());
                let (user, pass) = auth
                    .split_once(':')
                    .filter(|(user, _)| !user.is_empty())
                    .ok_or_else(malformed)?;
                let user = percent_decode(user).ok_or_else(malformed)?;
                let pass = percent_decode(pass).ok_or_else(malformed)?;
                (Some((user, pass)), host_port)
            }
            None => (None, rest),
        };
        let (host, port) = split_host_port(host_port, &shown)?;
        let port = match port {
            Some(port) => port
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| ProxyUrlError::Port(shown.clone()))?,
            None => scheme.default_port(),
        };
        let valid_host = !host.is_empty()
            && (host.parse::<IpAddr>().is_ok()
                || host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'));
        if !valid_host {
            return Err(ProxyUrlError::Host(shown));
        }
        Ok(Self {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
            credentials,
        })
    }

    pub fn scheme(&self) -> ProxyScheme {
        self.scheme
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn credentials(&self) -> Option<(&str, &str)> {
        self.credentials
            .as_ref()
            .map(|(user, pass)| (user.as_str(), pass.as_str()))
    }

    pub fn with_credentials(&self, user: &str, pass: &str) -> Self {
        Self {
            scheme: self.scheme,
            host: self.host.clone(),
            port: self.port,
            credentials: Some((user.to_owned(), pass.to_owned())),
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }

    pub fn authority(&self) -> String {
        match self.ip() {
            Some(IpAddr::V6(v6)) => format!("[{v6}]:{}", self.port),
            _ => format!("{}:{}", self.host, self.port),
        }
    }

    pub fn redacted(&self) -> String {
        let auth = self
            .credentials
            .as_ref()
            .map(|(user, _)| format!("{}:***@", percent_encode(user)))
            .unwrap_or_default();
        format!("{}://{auth}{}", self.scheme.as_str(), self.authority())
    }

    pub fn ensure_not_managed(&self, hosts: &ManagedHosts) -> Result<(), ProxyUrlError> {
        if hosts.contains(&self.host) {
            return Err(ProxyUrlError::ManagedHost(self.host.clone()));
        }
        Ok(())
    }

    pub fn to_url(&self) -> String {
        let auth = self
            .credentials
            .as_ref()
            .map(|(user, pass)| format!("{}:{}@", percent_encode(user), percent_encode(pass)))
            .unwrap_or_default();
        format!("{}://{auth}{}", self.scheme.as_str(), self.authority())
    }
}

fn split_host_port<'a>(
    host_port: &'a str,
    shown: &str,
) -> Result<(&'a str, Option<&'a str>), ProxyUrlError> {
    let bad_host = || ProxyUrlError::Host(shown.to_owned());
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let (host, after) = bracketed.split_once(']').ok_or_else(bad_host)?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(bad_host());
        }
        return match after {
            "" => Ok((host, None)),
            _ => after
                .strip_prefix(':')
                .map(|port| (host, Some(port)))
                .ok_or_else(|| ProxyUrlError::Port(shown.to_owned())),
        };
    }
    match host_port.rsplit_once(':') {
        Some((host, _)) if host.contains(':') => Err(bad_host()),
        Some((host, port)) => Ok((host, Some(port))),
        None => Ok((host_port, None)),
    }
}

fn redact_userinfo(text: &str) -> String {
    let (prefix, rest) = match text.split_once("://") {
        Some((scheme, rest)) => (format!("{scheme}://"), rest),
        None => (String::new(), text),
    };
    match rest.rsplit_once('@') {
        Some((_, host)) => format!("{prefix}***@{host}"),
        None => text.to_owned(),
    }
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let mut byte = [0u8; 1];
            hex::decode_to_slice(bytes.get(index + 1..index + 3)?, &mut byte).ok()?;
            out.push(byte[0]);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

impl fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted())
    }
}

impl fmt::Debug for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProxyUrl({})", self.redacted())
    }
}

impl FromStr for ProxyUrl {
    type Err = ProxyUrlError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for ProxyUrl {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_url())
    }
}

impl<'de> Deserialize<'de> for ProxyUrl {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum UpstreamPolicy {
    Auto {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller_proxy: Option<ProxyUrl>,
    },
    Direct,
    Proxy {
        url: ProxyUrl,
    },
}

impl Default for UpstreamPolicy {
    fn default() -> Self {
        UpstreamPolicy::Auto { caller_proxy: None }
    }
}

impl UpstreamPolicy {
    pub fn parse(text: &str, caller_proxy: Option<ProxyUrl>) -> Result<Self, ProxyUrlError> {
        match text {
            "auto" => Ok(UpstreamPolicy::Auto { caller_proxy }),
            "direct" => Ok(UpstreamPolicy::Direct),
            url => Ok(UpstreamPolicy::Proxy {
                url: ProxyUrl::parse(url)?,
            }),
        }
    }

    pub fn ensure_not_managed(&self, hosts: &ManagedHosts) -> Result<(), ProxyUrlError> {
        match self {
            UpstreamPolicy::Auto {
                caller_proxy: Some(url),
            }
            | UpstreamPolicy::Proxy { url } => url.ensure_not_managed(hosts),
            _ => Ok(()),
        }
    }

    pub fn mode(&self) -> &'static str {
        match self {
            UpstreamPolicy::Auto { .. } => "auto",
            UpstreamPolicy::Direct => "direct",
            UpstreamPolicy::Proxy { .. } => "proxy",
        }
    }

    pub fn proxy_credentials(&self) -> Option<(&str, &str)> {
        match self {
            UpstreamPolicy::Auto {
                caller_proxy: Some(url),
            }
            | UpstreamPolicy::Proxy { url } => url.credentials(),
            _ => None,
        }
    }

    pub fn with_credentials(&self, username: &str, password: &str) -> Self {
        match self {
            UpstreamPolicy::Auto {
                caller_proxy: Some(url),
            } => UpstreamPolicy::Auto {
                caller_proxy: Some(url.with_credentials(username, password)),
            },
            UpstreamPolicy::Proxy { url } => UpstreamPolicy::Proxy {
                url: url.with_credentials(username, password),
            },
            other => other.clone(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyAuthFile {
    pub schema: u32,
    pub username: String,
    pub password: String,
}

impl fmt::Debug for ProxyAuthFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyAuthFile")
            .field("schema", &self.schema)
            .field("username", &self.username)
            .field("password", &"***")
            .finish()
    }
}

impl ProxyAuthFile {
    pub fn new(username: &str, password: &str) -> Self {
        Self {
            schema: SCHEMA,
            username: username.to_owned(),
            password: password.to_owned(),
        }
    }

    pub fn to_json(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).expect("proxy auth serializes");
        bytes.push(b'\n');
        bytes
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, StateFileError> {
        let auth: Self =
            serde_json::from_slice(bytes).map_err(|e| StateFileError::Malformed(e.to_string()))?;
        if auth.schema != SCHEMA {
            return Err(StateFileError::UnsupportedSchema(auth.schema));
        }
        if auth.username.is_empty() {
            return Err(StateFileError::Malformed(
                "proxy auth username is empty".into(),
            ));
        }
        Ok(auth)
    }
}

#[derive(Serialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
enum PublicUpstreamPolicy {
    Auto {
        #[serde(skip_serializing_if = "Option::is_none")]
        caller_proxy: Option<String>,
    },
    Direct,
    Proxy {
        url: String,
    },
}

impl From<&UpstreamPolicy> for PublicUpstreamPolicy {
    fn from(policy: &UpstreamPolicy) -> Self {
        match policy {
            UpstreamPolicy::Auto { caller_proxy } => PublicUpstreamPolicy::Auto {
                caller_proxy: caller_proxy.as_ref().map(ProxyUrl::redacted),
            },
            UpstreamPolicy::Direct => PublicUpstreamPolicy::Direct,
            UpstreamPolicy::Proxy { url } => PublicUpstreamPolicy::Proxy {
                url: url.redacted(),
            },
        }
    }
}

#[derive(Serialize)]
struct PublicStateFile<'a> {
    schema: u32,
    generation: Generation,
    tier: Tier,
    expected_paid_tier_id: &'a str,
    payload_source: &'a PayloadSource,
    payload_raw: &'a str,
    hosts: &'a ManagedHosts,
    upstream: PublicUpstreamPolicy,
    tls: &'a TlsRef,
    #[serde(with = "time::serde::rfc3339")]
    committed_at: OffsetDateTime,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsRef {
    pub id: CaId,
    pub ca_sha256: Digest,
    pub leaf_sha256: Digest,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StateFile", into = "StateFile")]
pub struct ServingConfig {
    pub generation: Generation,
    pub payload: Payload,
    pub hosts: ManagedHosts,
    pub upstream: UpstreamPolicy,
    pub tls: TlsRef,
    pub committed_at: OffsetDateTime,
}

impl ServingConfig {
    pub fn tier(&self) -> Tier {
        self.payload.tier()
    }

    pub fn serves(&self, desired: &Desired) -> bool {
        self.payload.same_content(&desired.payload)
            && self.hosts == desired.hosts
            && self.upstream == desired.upstream
    }

    pub fn to_json(&self) -> Vec<u8> {
        let public = PublicStateFile {
            schema: SCHEMA,
            generation: self.generation,
            tier: self.payload.tier(),
            expected_paid_tier_id: self.payload.expected_paid_tier_id(),
            payload_source: self.payload.source(),
            payload_raw: self.payload.body_str(),
            hosts: &self.hosts,
            upstream: PublicUpstreamPolicy::from(&self.upstream),
            tls: &self.tls,
            committed_at: self.committed_at,
        };
        let mut bytes = serde_json::to_vec_pretty(&public).expect("serving config serializes");
        bytes.push(b'\n');
        bytes
    }

    pub fn proxy_auth_json(&self) -> Option<Vec<u8>> {
        let (user, pass) = self.upstream.proxy_credentials()?;
        Some(ProxyAuthFile::new(user, pass).to_json())
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, StateFileError> {
        let file: StateFile =
            serde_json::from_slice(bytes).map_err(|e| StateFileError::Malformed(e.to_string()))?;
        Self::try_from(file)
    }

    pub fn from_storage(state_bytes: &[u8], auth_bytes: Option<&[u8]>) -> Result<Self, StateFileError> {
        let mut config = Self::from_json(state_bytes)?;
        if config.upstream.proxy_credentials().is_some() {
            let auth_bytes = auth_bytes.ok_or(StateFileError::MissingProxyAuth)?;
            let auth = ProxyAuthFile::from_json(auth_bytes)?;
            config.upstream = config.upstream.with_credentials(&auth.username, &auth.password);
        }
        Ok(config)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFile {
    pub schema: u32,
    pub generation: Generation,
    pub tier: Tier,
    pub expected_paid_tier_id: String,
    pub payload_source: PayloadSource,
    pub payload_raw: String,
    pub hosts: ManagedHosts,
    pub upstream: UpstreamPolicy,
    pub tls: TlsRef,
    #[serde(with = "time::serde::rfc3339")]
    pub committed_at: OffsetDateTime,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StateFileError {
    #[error("unsupported state schema {0}")]
    UnsupportedSchema(u32),
    #[error("malformed state file: {0}")]
    Malformed(String),
    #[error("proxy-auth.json is missing for authenticated upstream proxy")]
    MissingProxyAuth,
    #[error(transparent)]
    Payload(#[from] PayloadError),
}

impl TryFrom<StateFile> for ServingConfig {
    type Error = StateFileError;

    fn try_from(file: StateFile) -> Result<Self, Self::Error> {
        if file.schema != SCHEMA {
            return Err(StateFileError::UnsupportedSchema(file.schema));
        }
        let payload = Payload::restore(
            file.tier,
            file.payload_source,
            file.payload_raw,
            &file.expected_paid_tier_id,
        )?;
        Ok(ServingConfig {
            generation: file.generation,
            payload,
            hosts: file.hosts,
            upstream: file.upstream,
            tls: file.tls,
            committed_at: file.committed_at,
        })
    }
}

impl From<ServingConfig> for StateFile {
    fn from(config: ServingConfig) -> Self {
        StateFile {
            schema: SCHEMA,
            generation: config.generation,
            tier: config.payload.tier(),
            expected_paid_tier_id: config.payload.expected_paid_tier_id().to_owned(),
            payload_source: config.payload.source().clone(),
            payload_raw: config.payload.body_str().to_owned(),
            hosts: config.hosts,
            upstream: config.upstream,
            tls: config.tls,
            committed_at: config.committed_at,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Desired {
    pub payload: Payload,
    pub hosts: ManagedHosts,
    pub upstream: UpstreamPolicy,
    pub disable_conflicting_hosts: bool,
    pub fresh_ca: CaId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeLegacy {
    #[serde(alias = "legacy_ca_sha256", default = "crate::legacy::legacy_ca_sha256")]
    pub ca_sha256: Digest,
}

impl Default for PurgeLegacy {
    fn default() -> Self {
        Self {
            ca_sha256: crate::legacy::legacy_ca_sha256(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub committed: Option<ServingConfig>,
    pub job_loaded: bool,
    pub hosts: HostsView,
    pub trusted_cas: Vec<Digest>,
    pub helper_sha256: Option<Digest>,
    #[serde(default)]
    pub proxy_bypass: Vec<OwnedBypass>,
    #[serde(default)]
    pub env_agent: bool,
    #[serde(default)]
    pub no_proxy: Vec<OwnedNoProxy>,
}

impl Snapshot {
    pub fn is_absent(&self) -> bool {
        self.committed.is_none()
            && !self.job_loaded
            && self.hosts.block.is_none()
            && self.trusted_cas.is_empty()
            && self.helper_sha256.is_none()
            && self.proxy_bypass.is_empty()
            && !self.env_agent
            && self.no_proxy.is_empty()
    }

    pub fn is_drifted(&self) -> bool {
        self.committed.is_none() && self.job_loaded
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Absent,
    Dormant,
    Active(Box<Desired>),
    Restore(Box<Snapshot>),
    PurgeLegacy(PurgeLegacy),
}

impl Target {
    pub fn legacy_ca_sha256(&self) -> Option<Digest> {
        match self {
            Target::PurgeLegacy(purge) => Some(purge.ca_sha256),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TxnCommand {
    Start,
    Stop,
    Uninstall,
    PurgeLegacy,
}

impl TxnCommand {
    pub fn policy(self) -> Policy {
        match self {
            TxnCommand::Start => Policy::Rollback,
            TxnCommand::Stop | TxnCommand::Uninstall | TxnCommand::PurgeLegacy => Policy::Forward,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    Rollback,
    Forward,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum TxnGoal {
    Active { generation: Generation },
    Dormant,
    Absent,
    PurgeLegacy(PurgeLegacy),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxnFile {
    pub schema: u32,
    pub id: String,
    pub pid: u32,
    pub command: TxnCommand,
    pub policy: Policy,
    pub from: Snapshot,
    pub to: TxnGoal,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
}

impl TxnFile {
    pub fn recovery_target(&self) -> Target {
        match (self.policy, &self.to) {
            (Policy::Rollback, _) | (Policy::Forward, TxnGoal::Active { .. }) => {
                Target::Restore(Box::new(self.from.clone()))
            }
            (Policy::Forward, TxnGoal::Dormant) => Target::Dormant,
            (Policy::Forward, TxnGoal::Absent) => Target::Absent,
            (Policy::Forward, TxnGoal::PurgeLegacy(purge)) => Target::PurgeLegacy(purge.clone()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaState {
    Intent,
    Trusted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedCa {
    pub id: CaId,
    pub sha256: Digest,
    pub state: CaState,
    #[serde(with = "time::serde::rfc3339")]
    pub recorded_at: OffsetDateTime,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OwnedBypass {
    pub service: String,
    pub host: String,
}

impl OwnedBypass {
    pub fn new(service: &str, host: &str) -> Self {
        Self {
            service: service.to_owned(),
            host: host.to_owned(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NoProxyVar {
    #[serde(rename = "NO_PROXY")]
    Upper,
    #[serde(rename = "no_proxy")]
    Lower,
}

impl NoProxyVar {
    pub const ALL: [NoProxyVar; 2] = [NoProxyVar::Upper, NoProxyVar::Lower];

    pub fn name(self) -> &'static str {
        match self {
            NoProxyVar::Upper => "NO_PROXY",
            NoProxyVar::Lower => "no_proxy",
        }
    }
}

impl fmt::Display for NoProxyVar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OwnedNoProxy {
    pub variable: NoProxyVar,
    pub host: String,
}

impl OwnedNoProxy {
    pub fn new(variable: NoProxyVar, host: &str) -> Self {
        Self {
            variable,
            host: host.to_owned(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedLedger {
    pub schema: u32,
    pub cas: Vec<OwnedCa>,
    #[serde(default)]
    pub proxy_bypass: Vec<OwnedBypass>,
    #[serde(default)]
    pub no_proxy: Vec<OwnedNoProxy>,
}

impl Default for OwnedLedger {
    fn default() -> Self {
        Self {
            schema: SCHEMA,
            cas: Vec::new(),
            proxy_bypass: Vec::new(),
            no_proxy: Vec::new(),
        }
    }
}

impl OwnedLedger {
    pub fn record_intent(&mut self, id: CaId, sha256: Digest, now: OffsetDateTime) {
        if self.find(&sha256).is_none() {
            self.cas.push(OwnedCa {
                id,
                sha256,
                state: CaState::Intent,
                recorded_at: now,
            });
        }
    }

    pub fn mark_trusted(&mut self, sha256: &Digest) {
        if let Some(entry) = self.cas.iter_mut().find(|ca| &ca.sha256 == sha256) {
            entry.state = CaState::Trusted;
        }
    }

    pub fn remove(&mut self, sha256: &Digest) {
        self.cas.retain(|ca| &ca.sha256 != sha256);
    }

    pub fn find(&self, sha256: &Digest) -> Option<&OwnedCa> {
        self.cas.iter().find(|ca| &ca.sha256 == sha256)
    }

    pub fn claim_bypass(&mut self, entry: &OwnedBypass) {
        if !self.proxy_bypass.contains(entry) {
            self.proxy_bypass.push(entry.clone());
        }
    }

    pub fn release_bypass(&mut self, entry: &OwnedBypass) {
        self.proxy_bypass.retain(|owned| owned != entry);
    }

    pub fn claim_no_proxy(&mut self, entry: &OwnedNoProxy) {
        if !self.no_proxy.contains(entry) {
            self.no_proxy.push(entry.clone());
        }
    }

    pub fn release_no_proxy(&mut self, entry: &OwnedNoProxy) {
        self.no_proxy.retain(|owned| owned != entry);
    }

    pub fn is_empty(&self) -> bool {
        self.cas.is_empty() && self.proxy_bypass.is_empty() && self.no_proxy.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::host::Hostname;
    use time::macros::datetime;

    fn sample_config() -> ServingConfig {
        ServingConfig {
            generation: Generation::new(4),
            payload: Payload::builtin(Tier::Pro),
            hosts: ManagedHosts::default(),
            upstream: UpstreamPolicy::Auto {
                caller_proxy: Some(ProxyUrl::parse("http://127.0.0.1:7890").unwrap()),
            },
            tls: TlsRef {
                id: "3f9a1c2e".parse().unwrap(),
                ca_sha256: Digest::of(b"ca"),
                leaf_sha256: Digest::of(b"leaf"),
                not_after: datetime!(2028-01-10 03:00:00 UTC),
            },
            committed_at: datetime!(2026-12-09 12:00:00 UTC),
        }
    }

    #[test]
    fn state_file_matches_design_shape_and_roundtrips() {
        let config = sample_config();
        let json: serde_json::Value = serde_json::from_slice(&config.to_json()).unwrap();
        assert_eq!(json["schema"], 1);
        assert_eq!(json["generation"], 4);
        assert_eq!(json["tier"], "pro");
        assert_eq!(json["expected_paid_tier_id"], "g1-pro-tier");
        assert_eq!(json["payload_source"], serde_json::json!({"kind": "builtin"}));
        assert_eq!(
            json["payload_raw"].as_str().unwrap().as_bytes(),
            Tier::Pro.builtin_body()
        );
        assert_eq!(json["hosts"], serde_json::json!([crate::domain::host::DEFAULT_HOST]));
        assert_eq!(
            json["upstream"],
            serde_json::json!({"mode": "auto", "caller_proxy": "http://127.0.0.1:7890"})
        );
        assert_eq!(json["tls"]["id"], "3f9a1c2e");
        assert_eq!(json["tls"]["not_after"], "2028-01-10T03:00:00Z");
        assert_eq!(json["committed_at"], "2026-12-09T12:00:00Z");
        assert_eq!(ServingConfig::from_json(&config.to_json()).unwrap(), config);
    }

    #[test]
    fn state_file_rejects_tampered_payload_and_schema() {
        let config = sample_config();
        let mut json: serde_json::Value = serde_json::from_slice(&config.to_json()).unwrap();
        json["expected_paid_tier_id"] = "g1-ultra-tier".into();
        assert!(matches!(
            ServingConfig::from_json(json.to_string().as_bytes()),
            Err(StateFileError::Payload(PayloadError::PaidTierMismatch { .. }))
        ));
        json["schema"] = 2.into();
        assert!(ServingConfig::from_json(json.to_string().as_bytes()).is_err());
    }

    #[test]
    fn proxy_urls_parse_and_redact() {
        let url = ProxyUrl::parse("socks5h://user:p%40ss@Proxy.Example:1086/").unwrap();
        assert_eq!(url.scheme(), ProxyScheme::Socks5h);
        assert_eq!(url.host(), "proxy.example");
        assert_eq!(url.port(), 1086);
        assert_eq!(url.credentials(), Some(("user", "p@ss")));
        assert_eq!(url.redacted(), "socks5h://user:***@proxy.example:1086");
        assert_eq!(
            serde_json::to_string(&url).unwrap(),
            "\"socks5h://user:p%40ss@proxy.example:1086\""
        );
        let v6 = ProxyUrl::parse("http://[::1]:7890").unwrap();
        assert_eq!(v6.authority(), "[::1]:7890");
        assert_eq!(ProxyUrl::parse("socks5://10.0.0.1").unwrap().port(), 1080);
        assert_eq!(ProxyUrl::parse("http://proxy.lan").unwrap().port(), 80);
    }

    #[test]
    fn proxy_urls_reject_malformed_input() {
        for bad in [
            "ftp://x:1",
            "127.0.0.1:7890",
            "http://:80",
            "http://host:0",
            "http://host:99999",
            "http://host/path",
            "http://:pw@host:1",
            "http://[zz]:1",
            "http://bad_host:1",
            "http://::1:7890",
            "http://::1",
            "socks5://fe80::1:1080",
            "http://user:p%zzss@host:1",
            "http://user:p%4@host:1",
            "http://us%ffer:pw@host:1",
        ] {
            assert!(ProxyUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn proxy_credentials_are_percent_decoded_and_reencoded() {
        let url = ProxyUrl::parse("http://al%69ce:p%40ss%3Aw0rd%2F%25@127.0.0.1:7890").unwrap();
        assert_eq!(url.credentials(), Some(("alice", "p@ss:w0rd/%")));
        assert_eq!(url.to_url(), "http://alice:p%40ss%3Aw0rd%2F%25@127.0.0.1:7890");
        assert_eq!(ProxyUrl::parse(&url.to_url()).unwrap(), url);
        assert_eq!(url.redacted(), "http://alice:***@127.0.0.1:7890");
        assert_eq!(
            ProxyUrl::parse("http://[::1]:7890").unwrap().ip(),
            Some("::1".parse().unwrap())
        );
    }

    #[test]
    fn proxy_errors_never_echo_the_password() {
        for bad in [
            "http://alice:Sup3rSecret@host:0",
            "http://alice:Sup3r%zzSecret@host:1",
            "http://alice:Sup3rSecret@::1:7890",
            "ftp://alice:Sup3rSecret@host:1",
        ] {
            let message = ProxyUrl::parse(bad).unwrap_err().to_string();
            assert!(!message.contains("Sup3r"), "{message}");
            assert!(message.contains("***@"), "{message}");
        }
    }

    #[test]
    fn purge_target_keeps_the_override_digest_through_txn_json() {
        let custom = Digest::of(b"custom");
        let goal = TxnGoal::PurgeLegacy(PurgeLegacy { ca_sha256: custom });
        let json = serde_json::to_value(&goal).unwrap();
        assert_eq!(serde_json::from_value::<TxnGoal>(json).unwrap(), goal);
        let old = serde_json::json!({"kind": "purge-legacy", "legacy_ca_sha256": custom});
        assert_eq!(serde_json::from_value::<TxnGoal>(old).unwrap(), goal);
        let bare = serde_json::json!({"kind": "purge-legacy"});
        assert_eq!(
            serde_json::from_value::<TxnGoal>(bare).unwrap(),
            TxnGoal::PurgeLegacy(PurgeLegacy::default())
        );
        assert_eq!(PurgeLegacy::default().ca_sha256, crate::legacy::legacy_ca_sha256());
        assert_eq!(Target::PurgeLegacy(PurgeLegacy { ca_sha256: custom }).legacy_ca_sha256(), Some(custom));
        assert_eq!(Target::Dormant.legacy_ca_sha256(), None);
    }

    #[test]
    fn upstream_policy_parses_cli_values_and_guards_managed_hosts() {
        assert_eq!(
            UpstreamPolicy::parse("auto", None).unwrap(),
            UpstreamPolicy::Auto { caller_proxy: None }
        );
        assert_eq!(UpstreamPolicy::parse("direct", None).unwrap(), UpstreamPolicy::Direct);
        let fixed = UpstreamPolicy::parse("http://daily-cloudcode-pa.googleapis.com:8080", None)
            .unwrap();
        assert_eq!(
            fixed.ensure_not_managed(&ManagedHosts::default()),
            Err(ProxyUrlError::ManagedHost(
                "daily-cloudcode-pa.googleapis.com".into()
            ))
        );
        let hosts = ManagedHosts::new(vec![Hostname::parse("x.example.com").unwrap()]).unwrap();
        assert!(fixed.ensure_not_managed(&hosts).is_ok());
        assert_eq!(
            serde_json::to_value(UpstreamPolicy::Direct).unwrap(),
            serde_json::json!({"mode": "direct"})
        );
    }

    #[test]
    fn ca_id_and_generation_behave() {
        let id = CaId::random();
        assert_eq!(id.to_string().len(), 8);
        assert_eq!(id.to_string().parse::<CaId>().unwrap(), id);
        assert!("ABCDEF12".parse::<CaId>().is_err());
        assert!("abc".parse::<CaId>().is_err());
        assert_eq!(Generation::FIRST.next(), Generation::new(2));
    }

    #[test]
    fn ledger_tracks_intent_then_trust_and_removal() {
        let mut ledger = OwnedLedger::default();
        let sha = Digest::of(b"ca");
        let now = datetime!(2026-12-09 12:00:00 UTC);
        ledger.record_intent(CaId::from_bytes([1, 2, 3, 4]), sha, now);
        ledger.record_intent(CaId::from_bytes([1, 2, 3, 4]), sha, now);
        assert_eq!(ledger.cas.len(), 1);
        assert_eq!(ledger.find(&sha).unwrap().state, CaState::Intent);
        ledger.mark_trusted(&sha);
        assert_eq!(ledger.find(&sha).unwrap().state, CaState::Trusted);
        let json = serde_json::to_value(&ledger).unwrap();
        assert_eq!(json["cas"][0]["state"], "trusted");
        assert_eq!(json["cas"][0]["id"], "01020304");
        ledger.remove(&sha);
        assert!(ledger.is_empty());
    }

    #[test]
    fn txn_recovery_targets_follow_policy() {
        let from = Snapshot {
            committed: Some(sample_config()),
            job_loaded: true,
            hosts: HostsView::default(),
            trusted_cas: vec![Digest::of(b"ca")],
            helper_sha256: Some(Digest::of(b"helper")),
            proxy_bypass: vec![OwnedBypass::new("Wi-Fi", "daily-cloudcode-pa.googleapis.com")],
            env_agent: true,
            no_proxy: vec![OwnedNoProxy::new(NoProxyVar::Upper, "daily-cloudcode-pa.googleapis.com")],
        };
        let txn = |command: TxnCommand, to: TxnGoal| TxnFile {
            schema: SCHEMA,
            id: "t".into(),
            pid: 1,
            command,
            policy: command.policy(),
            from: from.clone(),
            to,
            started_at: datetime!(2026-12-09 12:00:00 UTC),
        };
        let start = txn(
            TxnCommand::Start,
            TxnGoal::Active {
                generation: Generation::new(5),
            },
        );
        assert_eq!(start.recovery_target(), Target::Restore(Box::new(from.clone())));
        assert_eq!(
            txn(TxnCommand::Stop, TxnGoal::Dormant).recovery_target(),
            Target::Dormant
        );
        assert_eq!(
            txn(TxnCommand::Uninstall, TxnGoal::Absent).recovery_target(),
            Target::Absent
        );
        let roundtrip: TxnFile =
            serde_json::from_slice(&serde_json::to_vec(&start).unwrap()).unwrap();
        assert_eq!(roundtrip, start);
        assert!(!from.is_absent());
        let absent = Snapshot {
            committed: None,
            job_loaded: false,
            hosts: HostsView::default(),
            trusted_cas: Vec::new(),
            helper_sha256: None,
            proxy_bypass: Vec::new(),
            env_agent: false,
            no_proxy: Vec::new(),
        };
        assert!(absent.is_absent());
        assert!(!Snapshot { proxy_bypass: from.proxy_bypass.clone(), ..absent.clone() }.is_absent());
        assert!(!Snapshot { env_agent: true, ..absent.clone() }.is_absent());
        assert!(!Snapshot { no_proxy: from.no_proxy.clone(), ..absent }.is_absent());
    }

    #[test]
    fn v1_owned_and_txn_files_without_proxy_bypass_or_no_proxy_still_load() {
        let mut ledger = OwnedLedger::default();
        ledger.record_intent(CaId::from_bytes([1, 2, 3, 4]), Digest::of(b"ca"), datetime!(2026-12-09 12:00:00 UTC));
        let mut v1 = serde_json::to_value(&ledger).unwrap();
        v1.as_object_mut().unwrap().remove("proxy_bypass");
        v1.as_object_mut().unwrap().remove("no_proxy");
        assert!(!v1.to_string().contains("proxy_bypass"));
        assert!(!v1.to_string().contains("no_proxy"));
        let loaded: OwnedLedger = serde_json::from_value(v1).unwrap();
        assert_eq!(loaded, ledger);
        assert!(loaded.proxy_bypass.is_empty());
        assert!(loaded.no_proxy.is_empty());

        let txn = TxnFile {
            schema: SCHEMA,
            id: "t".into(),
            pid: 1,
            command: TxnCommand::Start,
            policy: Policy::Rollback,
            from: Snapshot {
                committed: None,
                job_loaded: false,
                hosts: HostsView::default(),
                trusted_cas: Vec::new(),
                helper_sha256: None,
                proxy_bypass: Vec::new(),
                env_agent: false,
                no_proxy: Vec::new(),
            },
            to: TxnGoal::Active {
                generation: Generation::FIRST,
            },
            started_at: datetime!(2026-12-09 12:00:00 UTC),
        };
        let mut v1 = serde_json::to_value(&txn).unwrap();
        for field in ["proxy_bypass", "env_agent", "no_proxy"] {
            v1["from"].as_object_mut().unwrap().remove(field);
        }
        assert_eq!(serde_json::from_value::<TxnFile>(v1).unwrap(), txn);
    }

    #[test]
    fn ledger_claims_and_releases_no_proxy_entries_per_variable() {
        let mut ledger = OwnedLedger::default();
        let upper = OwnedNoProxy::new(NoProxyVar::Upper, "daily-cloudcode-pa.googleapis.com");
        let lower = OwnedNoProxy::new(NoProxyVar::Lower, "daily-cloudcode-pa.googleapis.com");
        ledger.claim_no_proxy(&upper);
        ledger.claim_no_proxy(&upper);
        ledger.claim_no_proxy(&lower);
        assert_eq!(ledger.no_proxy, [upper.clone(), lower.clone()]);
        assert!(!ledger.is_empty());
        let json = serde_json::to_value(&ledger).unwrap();
        assert_eq!(json["no_proxy"][0]["variable"], "NO_PROXY");
        assert_eq!(json["no_proxy"][1]["variable"], "no_proxy");
        assert_eq!(json["no_proxy"][0]["host"], "daily-cloudcode-pa.googleapis.com");
        assert_eq!(serde_json::from_value::<OwnedLedger>(json).unwrap(), ledger);
        ledger.release_no_proxy(&upper);
        assert_eq!(ledger.no_proxy, std::slice::from_ref(&lower));
        ledger.release_no_proxy(&lower);
        assert!(ledger.is_empty());
        assert_eq!(NoProxyVar::Lower.to_string(), "no_proxy");
    }

    #[test]
    fn ledger_claims_and_releases_exact_bypass_entries() {
        let mut ledger = OwnedLedger::default();
        let wifi = OwnedBypass::new("Wi-Fi", "daily-cloudcode-pa.googleapis.com");
        let ethernet = OwnedBypass::new("Ethernet", "daily-cloudcode-pa.googleapis.com");
        ledger.claim_bypass(&wifi);
        ledger.claim_bypass(&wifi);
        ledger.claim_bypass(&ethernet);
        assert_eq!(ledger.proxy_bypass, [wifi.clone(), ethernet.clone()]);
        assert!(!ledger.is_empty());
        let json = serde_json::to_value(&ledger).unwrap();
        assert_eq!(json["proxy_bypass"][0]["service"], "Wi-Fi");
        assert_eq!(json["proxy_bypass"][0]["host"], "daily-cloudcode-pa.googleapis.com");
        ledger.release_bypass(&wifi);
        assert_eq!(ledger.proxy_bypass, std::slice::from_ref(&ethernet));
        ledger.release_bypass(&ethernet);
        assert!(ledger.is_empty());
    }

    #[test]
    fn state_json_redacts_proxy_password_and_storage_merges_proxy_auth() {
        for upstream in [
            UpstreamPolicy::Proxy {
                url: ProxyUrl::parse("http://alice:Sup3r%40Secret@127.0.0.1:7890").unwrap(),
            },
            UpstreamPolicy::Auto {
                caller_proxy: Some(
                    ProxyUrl::parse("socks5h://bob:T0p%2FSecret@127.0.0.1:7891").unwrap(),
                ),
            },
        ] {
            let mut config = sample_config();
            config.upstream = upstream;
            let state_bytes = config.to_json();
            let state_text = std::str::from_utf8(&state_bytes).unwrap();
            assert!(!state_text.contains("Sup3r"), "{state_text}");
            assert!(!state_text.contains("T0p"), "{state_text}");
            assert!(state_text.contains("***@"), "{state_text}");
            let public_parsed = ServingConfig::from_json(&state_bytes).unwrap();
            assert_eq!(public_parsed.generation, config.generation);
            assert_eq!(
                ServingConfig::from_storage(&state_bytes, None),
                Err(StateFileError::MissingProxyAuth)
            );
            let auth_bytes = config.proxy_auth_json().unwrap();
            let auth_debug = format!("{:?}", ProxyAuthFile::from_json(&auth_bytes).unwrap());
            assert!(!auth_debug.contains("Sup3r") && !auth_debug.contains("T0p"));
            let merged = ServingConfig::from_storage(&state_bytes, Some(&auth_bytes)).unwrap();
            assert_eq!(merged, config);
        }

        let no_auth = sample_config();
        assert!(no_auth.proxy_auth_json().is_none());
        let stale_auth = ProxyAuthFile::new("alice", "stale").to_json();
        let loaded = ServingConfig::from_storage(&no_auth.to_json(), Some(&stale_auth)).unwrap();
        assert_eq!(loaded, no_auth);
    }
}
