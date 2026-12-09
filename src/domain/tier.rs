use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{Mode, OFlags};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Digest;

pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    #[default]
    Ultra,
    Pro,
}

impl Tier {
    pub const ALL: [Tier; 2] = [Tier::Ultra, Tier::Pro];

    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Ultra => "ultra",
            Tier::Pro => "pro",
        }
    }

    pub fn paid_tier_id(self) -> &'static str {
        match self {
            Tier::Ultra => "g1-ultra-tier",
            Tier::Pro => "g1-pro-tier",
        }
    }

    pub fn builtin_body(self) -> &'static [u8] {
        match self {
            Tier::Ultra => include_bytes!("../../payloads/ultra.json"),
            Tier::Pro => include_bytes!("../../payloads/pro.json"),
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum PayloadSource {
    Builtin,
    File { path: PathBuf, sha256: Digest },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PayloadError {
    #[error("cannot read payload file {path}: {message}")]
    Unreadable { path: PathBuf, message: String },
    #[error("payload is at least {size} bytes, above the {MAX_PAYLOAD_BYTES} byte limit")]
    TooLarge { size: usize },
    #[error("payload is not valid UTF-8")]
    NotUtf8,
    #[error("payload is not valid JSON: {0}")]
    InvalidJson(String),
    #[error("payload top level must be a JSON object")]
    NotObject,
    #[error("payload field {0} must be a non-empty string")]
    MissingField(&'static str),
    #[error("payload paidTier.id is {actual:?} but {expected:?} was expected")]
    PaidTierMismatch { expected: String, actual: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payload {
    tier: Tier,
    expected_paid_tier_id: Box<str>,
    body: Arc<[u8]>,
    sha256: Digest,
    source: PayloadSource,
}

impl Payload {
    pub fn builtin(tier: Tier) -> Self {
        let body = tier.builtin_body();
        Self {
            tier,
            expected_paid_tier_id: tier.paid_tier_id().into(),
            body: Arc::from(body),
            sha256: Digest::of(body),
            source: PayloadSource::Builtin,
        }
    }

    pub fn from_file(path: &Path, tier: Tier) -> Result<Self, PayloadError> {
        let unreadable = |error: std::io::Error| PayloadError::Unreadable {
            path: path.to_path_buf(),
            message: error.to_string(),
        };
        let file = open_without_blocking(path).map_err(unreadable)?;
        let metadata = file.metadata().map_err(unreadable)?;
        if metadata.is_file() && metadata.len() > MAX_PAYLOAD_BYTES as u64 {
            return Err(PayloadError::TooLarge {
                size: usize::try_from(metadata.len()).unwrap_or(usize::MAX),
            });
        }
        let mut bytes = Vec::new();
        file.take(MAX_PAYLOAD_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(unreadable)?;
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(PayloadError::TooLarge { size: bytes.len() });
        }
        let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        Self::from_file_bytes(bytes, canonical, tier)
    }

    pub fn from_file_bytes(bytes: Vec<u8>, path: PathBuf, tier: Tier) -> Result<Self, PayloadError> {
        let paid = validate(&bytes)?;
        let sha256 = Digest::of(&bytes);
        Ok(Self {
            tier,
            expected_paid_tier_id: paid.into(),
            body: Arc::from(bytes),
            sha256,
            source: PayloadSource::File { path, sha256 },
        })
    }

    pub fn restore(
        tier: Tier,
        source: PayloadSource,
        raw: String,
        expected_paid_tier_id: &str,
    ) -> Result<Self, PayloadError> {
        let bytes = raw.into_bytes();
        let paid = validate(&bytes)?;
        if paid != expected_paid_tier_id {
            return Err(PayloadError::PaidTierMismatch {
                expected: expected_paid_tier_id.to_owned(),
                actual: paid,
            });
        }
        let sha256 = Digest::of(&bytes);
        Ok(Self {
            tier,
            expected_paid_tier_id: paid.into(),
            body: Arc::from(bytes),
            sha256,
            source,
        })
    }

    pub fn tier(&self) -> Tier {
        self.tier
    }

    pub fn expected_paid_tier_id(&self) -> &str {
        &self.expected_paid_tier_id
    }

    pub fn body(&self) -> &Arc<[u8]> {
        &self.body
    }

    pub fn body_str(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap_or_default()
    }

    pub fn sha256(&self) -> Digest {
        self.sha256
    }

    pub fn source(&self) -> &PayloadSource {
        &self.source
    }

    pub fn label(&self) -> &'static str {
        match self.source {
            PayloadSource::Builtin => self.tier.as_str(),
            PayloadSource::File { .. } => "custom",
        }
    }

    pub fn same_content(&self, other: &Payload) -> bool {
        self.tier == other.tier
            && self.sha256 == other.sha256
            && self.expected_paid_tier_id == other.expected_paid_tier_id
    }
}

fn validate(bytes: &[u8]) -> Result<String, PayloadError> {
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(PayloadError::TooLarge { size: bytes.len() });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| PayloadError::NotUtf8)?;
    let value: Value =
        serde_json::from_str(text).map_err(|e| PayloadError::InvalidJson(e.to_string()))?;
    let object = value.as_object().ok_or(PayloadError::NotObject)?;
    nested_id(object.get("currentTier")).ok_or(PayloadError::MissingField("currentTier.id"))?;
    nested_id(object.get("paidTier"))
        .map(str::to_owned)
        .ok_or(PayloadError::MissingField("paidTier.id"))
}

fn nested_id(value: Option<&Value>) -> Option<&str> {
    value?
        .get("id")?
        .as_str()
        .filter(|id| !id.trim().is_empty())
}

fn open_without_blocking(path: &Path) -> std::io::Result<File> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let flags = rustix::fs::fcntl_getfl(&fd)?;
    rustix::fs::fcntl_setfl(&fd, flags - OFlags::NONBLOCK)?;
    Ok(File::from(fd))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(tier: Tier) -> serde_json::Map<String, Value> {
        serde_json::from_slice::<Value>(tier.builtin_body())
            .unwrap()
            .as_object()
            .unwrap()
            .clone()
    }

    #[test]
    fn builtin_payloads_differ_only_in_paid_tier() {
        let mut pro = parse(Tier::Pro);
        let mut ultra = parse(Tier::Ultra);
        assert_ne!(pro.remove("paidTier"), ultra.remove("paidTier"));
        assert_eq!(pro, ultra);
    }

    #[test]
    fn builtin_paid_tier_ids_match_constants() {
        for tier in Tier::ALL {
            let payload = Payload::builtin(tier);
            assert_eq!(validate(tier.builtin_body()).unwrap(), tier.paid_tier_id());
            assert_eq!(payload.expected_paid_tier_id(), tier.paid_tier_id());
            assert_eq!(payload.label(), tier.as_str());
        }
    }

    #[test]
    fn ultra_keeps_available_credits_and_drops_upgrade_fields() {
        let pro = parse(Tier::Pro);
        let ultra = parse(Tier::Ultra);
        assert_eq!(
            pro["paidTier"]["availableCredits"],
            ultra["paidTier"]["availableCredits"]
        );
        for field in [
            "upgradeSubscriptionUri",
            "upgradeSubscriptionText",
            "upgradeButtonText",
        ] {
            assert!(pro["paidTier"].get(field).is_some());
            assert!(ultra["paidTier"].get(field).is_none());
        }
    }

    #[test]
    fn file_payload_takes_expected_id_from_file_and_keeps_raw_bytes() {
        let raw = b"{ \"currentTier\": {\"id\":\"free-tier\"},\n  \"paidTier\": {\"id\": \"g1-ultra-real\"} }".to_vec();
        let payload =
            Payload::from_file_bytes(raw.clone(), PathBuf::from("/tmp/real.json"), Tier::Ultra)
                .unwrap();
        assert_eq!(payload.expected_paid_tier_id(), "g1-ultra-real");
        assert_eq!(&payload.body()[..], &raw[..]);
        assert_eq!(payload.label(), "custom");
        assert_eq!(
            payload.source(),
            &PayloadSource::File {
                path: PathBuf::from("/tmp/real.json"),
                sha256: Digest::of(&raw)
            }
        );
    }

    #[test]
    fn file_payload_rejects_invalid_shapes() {
        let check = |bytes: &[u8]| {
            Payload::from_file_bytes(bytes.to_vec(), PathBuf::from("/p"), Tier::Ultra).unwrap_err()
        };
        assert_eq!(check(b"[1]"), PayloadError::NotObject);
        assert_eq!(check(&[0xff, 0xfe]), PayloadError::NotUtf8);
        assert!(matches!(check(b"{"), PayloadError::InvalidJson(_)));
        assert_eq!(
            check(br#"{"paidTier":{"id":"x"}}"#),
            PayloadError::MissingField("currentTier.id")
        );
        assert_eq!(
            check(br#"{"currentTier":{"id":"x"},"paidTier":{"id":""}}"#),
            PayloadError::MissingField("paidTier.id")
        );
        assert_eq!(
            check(br#"{"currentTier":{"id":"x"},"paidTier":{"id":7}}"#),
            PayloadError::MissingField("paidTier.id")
        );
        let big = format!(
            "{{\"currentTier\":{{\"id\":\"x\"}},\"paidTier\":{{\"id\":\"y\"}},\"pad\":\"{}\"}}",
            "a".repeat(MAX_PAYLOAD_BYTES)
        );
        assert!(matches!(check(big.as_bytes()), PayloadError::TooLarge { .. }));
    }

    #[test]
    fn from_file_reads_and_validates_disk_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("payload.json");
        std::fs::write(&path, Tier::Pro.builtin_body()).unwrap();
        let payload = Payload::from_file(&path, Tier::Ultra).unwrap();
        assert_eq!(payload.expected_paid_tier_id(), "g1-pro-tier");
        let missing = Payload::from_file(&dir.path().join("nope.json"), Tier::Ultra).unwrap_err();
        assert!(matches!(missing, PayloadError::Unreadable { .. }));
    }

    fn within(limit: std::time::Duration, path: PathBuf) -> Result<Payload, PayloadError> {
        let (done, outcome) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(Payload::from_file(&path, Tier::Ultra));
        });
        outcome.recv_timeout(limit).expect("payload read must not block")
    }

    fn fifo(dir: &Path) -> PathBuf {
        let path = dir.join("payload.fifo");
        let status = std::process::Command::new("/usr/bin/mkfifo").arg(&path).status().unwrap();
        assert!(status.success());
        path
    }

    #[test]
    fn unbounded_character_devices_are_cut_off() {
        let error = within(std::time::Duration::from_secs(10), PathBuf::from("/dev/zero")).unwrap_err();
        assert_eq!(error, PayloadError::TooLarge { size: MAX_PAYLOAD_BYTES + 1 });
        assert!(error.to_string().contains("at least"));
    }

    #[test]
    fn oversized_fifo_streams_are_cut_off() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = fifo(dir.path());
        let (opened, ready) = std::sync::mpsc::channel();
        let writer_path = path.clone();
        let writer = std::thread::spawn(move || {
            let mut pipe = std::fs::OpenOptions::new().read(true).write(true).open(writer_path).unwrap();
            opened.send(()).unwrap();
            let _ = pipe.write_all(&vec![b' '; 70_000]);
        });
        ready.recv().unwrap();
        let error = within(std::time::Duration::from_secs(10), path).unwrap_err();
        assert_eq!(error, PayloadError::TooLarge { size: MAX_PAYLOAD_BYTES + 1 });
        writer.join().unwrap();
    }

    #[test]
    fn fifo_without_writer_fails_instead_of_hanging() {
        let dir = tempfile::tempdir().unwrap();
        let path = fifo(dir.path());
        assert!(within(std::time::Duration::from_secs(10), path).is_err());
    }

    #[test]
    fn restore_rejects_expected_id_drift() {
        let raw = String::from_utf8(Tier::Pro.builtin_body().to_vec()).unwrap();
        let restored =
            Payload::restore(Tier::Pro, PayloadSource::Builtin, raw.clone(), "g1-pro-tier").unwrap();
        assert_eq!(restored, Payload::builtin(Tier::Pro));
        assert!(matches!(
            Payload::restore(Tier::Pro, PayloadSource::Builtin, raw, "g1-ultra-tier"),
            Err(PayloadError::PaidTierMismatch { .. })
        ));
    }
}
