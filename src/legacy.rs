use serde::Serialize;

pub use crate::domain::hosts::LEGACY_HOSTS_IP;
use crate::domain::{Digest, HostsLine};
use crate::pki;

pub const LEGACY_PRISM_CA_SHA256: &str =
    "4644F8AA221BE593CD0111CFC4333D4A9D01F0D7378E762273B6AB5FDF64FEFD";
pub const LEGACY_CA_NAME: &str = "Prism Code Assist Mock Root CA";
pub const LEGACY_CA_DIR: &str = "/Library/Application Support/Prism Code Assist Mock";
pub const LEGACY_CA_FILE: &str = "/Library/Application Support/Prism Code Assist Mock/root.crt";

pub const SECURITY_NOTICE: &str = "legacy Hermes setup detected: its shared Prism Code Assist Mock Root CA has no name constraints; once agy-local is stable run `agy-local purge-legacy` to remove it";

pub fn legacy_ca_sha256() -> Digest {
    LEGACY_PRISM_CA_SHA256
        .parse()
        .expect("legacy fingerprint constant is valid hex")
}

pub fn expected_ca(override_sha256: Option<Digest>) -> Digest {
    override_sha256.unwrap_or_else(legacy_ca_sha256)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "sha256", rename_all = "snake_case")]
pub enum LegacyFile {
    Absent,
    Matching,
    Foreign(Digest),
    Unparseable,
}

pub fn classify_file(contents: Option<&[u8]>, expected: &Digest) -> LegacyFile {
    match contents.map(pki::certificate_sha256) {
        None => LegacyFile::Absent,
        Some(Ok(sha)) if &sha == expected => LegacyFile::Matching,
        Some(Ok(sha)) => LegacyFile::Foreign(sha),
        Some(Err(_)) => LegacyFile::Unparseable,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LegacyFindings {
    pub expected_ca_sha256: Digest,
    pub hosts_lines: Vec<HostsLine>,
    pub ca_in_keychain: bool,
    pub foreign_named_cas: Vec<Digest>,
    pub ca_file: LegacyFile,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LegacyAction {
    RemoveHostsLines,
    RemoveCa(Digest),
    RemoveFile,
}

impl LegacyFindings {
    pub fn present(&self) -> bool {
        !self.hosts_lines.is_empty()
            || self.ca_in_keychain
            || !self.foreign_named_cas.is_empty()
            || self.ca_file != LegacyFile::Absent
    }

    pub fn purge_actions(&self) -> Vec<LegacyAction> {
        let mut actions = Vec::new();
        if !self.hosts_lines.is_empty() {
            actions.push(LegacyAction::RemoveHostsLines);
        }
        if self.ca_in_keychain {
            actions.push(LegacyAction::RemoveCa(self.expected_ca_sha256));
        }
        if self.ca_file == LegacyFile::Matching {
            actions.push(LegacyAction::RemoveFile);
        }
        actions
    }

    pub fn residue(&self) -> Vec<String> {
        let mut notes: Vec<String> = self
            .foreign_named_cas
            .iter()
            .map(|sha| {
                format!(
                    "keychain holds a {LEGACY_CA_NAME:?} certificate with unexpected SHA-256 {}; rerun with --legacy-ca-sha256 {} to remove it",
                    sha.to_hex_upper(),
                    sha.to_hex_upper()
                )
            })
            .collect();
        match self.ca_file {
            LegacyFile::Foreign(sha) => notes.push(format!(
                "{LEGACY_CA_FILE} has unexpected SHA-256 {}; left in place",
                sha.to_hex_upper()
            )),
            LegacyFile::Unparseable => {
                notes.push(format!("{LEGACY_CA_FILE} is not a certificate; left in place"))
            }
            LegacyFile::Absent | LegacyFile::Matching => {}
        }
        notes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{CaId, ManagedHosts};

    fn findings() -> LegacyFindings {
        LegacyFindings {
            expected_ca_sha256: legacy_ca_sha256(),
            hosts_lines: Vec::new(),
            ca_in_keychain: false,
            foreign_named_cas: Vec::new(),
            ca_file: LegacyFile::Absent,
        }
    }

    #[test]
    fn constants_are_exact() {
        assert_eq!(LEGACY_HOSTS_IP, "192.168.31.22");
        assert_eq!(
            legacy_ca_sha256().to_hex_upper(),
            "4644F8AA221BE593CD0111CFC4333D4A9D01F0D7378E762273B6AB5FDF64FEFD"
        );
        assert_eq!(
            LEGACY_CA_FILE,
            "/Library/Application Support/Prism Code Assist Mock/root.crt"
        );
        assert!(LEGACY_CA_FILE.starts_with(LEGACY_CA_DIR));
        let custom = Digest::of(b"x");
        assert_eq!(expected_ca(Some(custom)), custom);
        assert_eq!(expected_ca(None), legacy_ca_sha256());
    }

    #[test]
    fn file_classification_matches_der_fingerprint() {
        let issued =
            pki::issue(CaId::random(), &ManagedHosts::default(), time::OffsetDateTime::now_utc())
                .unwrap();
        let sha = issued.tls.ca_sha256;
        assert_eq!(classify_file(None, &sha), LegacyFile::Absent);
        assert_eq!(classify_file(Some(issued.ca_pem.as_bytes()), &sha), LegacyFile::Matching);
        assert_eq!(classify_file(Some(&issued.ca_der), &sha), LegacyFile::Matching);
        assert_eq!(
            classify_file(Some(issued.ca_pem.as_bytes()), &legacy_ca_sha256()),
            LegacyFile::Foreign(sha)
        );
        assert_eq!(classify_file(Some(b"junk"), &sha), LegacyFile::Unparseable);
    }

    #[test]
    fn purge_actions_only_touch_exact_matches() {
        assert!(!findings().present());
        assert!(findings().purge_actions().is_empty());
        let full = LegacyFindings {
            hosts_lines: vec![HostsLine::new(
                "192.168.31.22 daily-cloudcode-pa.googleapis.com",
            )],
            ca_in_keychain: true,
            ca_file: LegacyFile::Matching,
            ..findings()
        };
        assert_eq!(
            full.purge_actions(),
            vec![
                LegacyAction::RemoveHostsLines,
                LegacyAction::RemoveCa(legacy_ca_sha256()),
                LegacyAction::RemoveFile
            ]
        );
        let foreign = Digest::of(b"other");
        let cautious = LegacyFindings {
            foreign_named_cas: vec![foreign],
            ca_file: LegacyFile::Foreign(foreign),
            ..findings()
        };
        assert!(cautious.present());
        assert!(cautious.purge_actions().is_empty());
        let residue = cautious.residue();
        assert_eq!(residue.len(), 2);
        assert!(residue[0].contains(&foreign.to_hex_upper()));
    }
}
