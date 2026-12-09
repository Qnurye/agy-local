use std::path::{Path, PathBuf};

use serde::Serialize;

use super::files::TempFile;
use super::{Keychain, SysError, describe_output, run, run_checked};
use crate::domain::{Digest, Hostname};

pub const SECURITY: &str = "/usr/bin/security";
pub const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";
pub const AUTHORIZATION_NOTICE: &str = "macOS will ask for administrator approval to trust the agy-local root CA in the System Keychain (SSL policy only)";

const DENIAL_MARKERS: [&str; 5] = [
    "no user interaction was possible",
    "authorization was denied",
    "user interaction is not allowed",
    "canceled",
    "cancelled",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeychainCert {
    pub sha256: Digest,
    pub label: String,
}

#[derive(Clone, Debug)]
pub struct SystemKeychain {
    keychain: PathBuf,
}

impl SystemKeychain {
    pub fn system() -> Self {
        Self {
            keychain: PathBuf::from(SYSTEM_KEYCHAIN),
        }
    }
}

pub fn parse_listing(text: &str) -> Vec<KeychainCert> {
    let mut certs: Vec<KeychainCert> = Vec::new();
    for line in text.lines() {
        if let Some(hex) = line.strip_prefix("SHA-256 hash:")
            && let Ok(sha256) = hex.trim().parse()
        {
            certs.push(KeychainCert {
                sha256,
                label: String::new(),
            });
        } else if let Some(value) = line.trim_start().strip_prefix("\"labl\"<blob>=")
            && let (Some(last), Some(text)) = (certs.last_mut(), quoted(value))
        {
            last.label = text;
        }
    }
    certs
}

fn quoted(value: &str) -> Option<String> {
    let inner = value.strip_prefix('"')?;
    let end = inner.rfind('"')?;
    Some(inner[..end].to_owned())
}

pub fn parse_pem_listing(text: &str) -> Vec<(Digest, String)> {
    let mut out = Vec::new();
    let mut current: Option<Digest> = None;
    let mut pem = String::new();
    let mut inside = false;
    for line in text.lines() {
        if let Some(hex) = line.strip_prefix("SHA-256 hash:") {
            current = hex.trim().parse().ok();
        } else if line.starts_with("-----BEGIN CERTIFICATE-----") {
            inside = true;
            pem.clear();
            pem.push_str(line);
            pem.push('\n');
        } else if inside {
            pem.push_str(line);
            pem.push('\n');
            if line.starts_with("-----END CERTIFICATE-----") {
                inside = false;
                if let Some(sha) = current.take() {
                    out.push((sha, pem.clone()));
                }
            }
        }
    }
    out
}

pub fn is_denial(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    DENIAL_MARKERS.iter().any(|marker| lower.contains(marker))
}

impl Keychain for SystemKeychain {
    fn list(&self) -> Result<Vec<KeychainCert>, SysError> {
        let output = run_checked(
            SECURITY,
            [
                "find-certificate".as_ref(),
                "-a".as_ref(),
                "-Z".as_ref(),
                self.keychain.as_os_str(),
            ],
        )?;
        Ok(parse_listing(&String::from_utf8_lossy(&output.stdout)))
    }

    fn export_pem(&self, sha256: &Digest) -> Result<Option<Vec<u8>>, SysError> {
        let output = run_checked(
            SECURITY,
            [
                "find-certificate".as_ref(),
                "-a".as_ref(),
                "-Z".as_ref(),
                "-p".as_ref(),
                self.keychain.as_os_str(),
            ],
        )?;
        Ok(parse_pem_listing(&String::from_utf8_lossy(&output.stdout))
            .into_iter()
            .find(|(sha, _)| sha == sha256)
            .map(|(_, pem)| pem.into_bytes()))
    }

    fn add_trusted_root(&self, ca_cert: &Path) -> Result<(), SysError> {
        let output = run(
            SECURITY,
            [
                "add-trusted-cert".as_ref(),
                "-d".as_ref(),
                "-r".as_ref(),
                "trustRoot".as_ref(),
                "-p".as_ref(),
                "ssl".as_ref(),
                "-k".as_ref(),
                self.keychain.as_os_str(),
                ca_cert.as_os_str(),
            ],
        )?;
        if output.status.success() {
            return Ok(());
        }
        let detail = describe_output(&output);
        if is_denial(&detail) {
            return Err(SysError::TrustDenied(detail));
        }
        Err(SysError::Command {
            program: "security add-trusted-cert".into(),
            detail,
        })
    }

    fn verify_chain(&self, leaf: &Path, ca: &Path, host: &Hostname) -> Result<(), SysError> {
        run_checked(
            SECURITY,
            [
                "verify-cert".as_ref(),
                "-c".as_ref(),
                leaf.as_os_str(),
                "-c".as_ref(),
                ca.as_os_str(),
                "-p".as_ref(),
                "ssl".as_ref(),
                "-n".as_ref(),
                host.as_str().as_ref(),
                "-L".as_ref(),
                "-q".as_ref(),
            ],
        )
        .map(|_| ())
    }

    fn remove(&self, sha256: &Digest, pem: &[u8]) -> Result<(), SysError> {
        let staged = TempFile::with_contents("agy-local-retire.crt", pem)?;
        let untrust = run(
            SECURITY,
            ["remove-trusted-cert".as_ref(), "-d".as_ref(), staged.path().as_os_str()],
        )?;
        if !untrust.status.success() {
            let detail = describe_output(&untrust);
            if !detail.to_ascii_lowercase().contains("could not be found") {
                return Err(SysError::Command {
                    program: "security remove-trusted-cert".into(),
                    detail,
                });
            }
        }
        run_checked(
            SECURITY,
            [
                "delete-certificate".as_ref(),
                "-Z".as_ref(),
                sha256.to_hex_upper().as_ref(),
                self.keychain.as_os_str(),
            ],
        )
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "SHA-256 hash: 010D660203BC16296A23EC665DB9D1EBB423028EBB4A187ADF389819679790ED\nSHA-1 hash: B1A95469DFD462A42C1228E887B4427720E06A21\nkeychain: \"/Library/Keychains/System.keychain\"\nattributes:\n    \"alis\"<blob>=\"com.apple.systemdefault\"\n    \"labl\"<blob>=\"com.apple.systemdefault\"\nSHA-256 hash: 4644F8AA221BE593CD0111CFC4333D4A9D01F0D7378E762273B6AB5FDF64FEFD\nSHA-1 hash: 00\nattributes:\n    \"labl\"<blob>=\"Prism Code Assist Mock Root CA\"\n    \"skid\"<blob>=<NULL>\nSHA-256 hash: E9D6A6DDAF9EDBAE143B35482E121DDA9142FAF658C84B0A4B399068029A1DC9\n    \"labl\"<blob>=<NULL>\n";

    #[test]
    fn listing_parses_fingerprints_and_labels() {
        let certs = parse_listing(LISTING);
        assert_eq!(certs.len(), 3);
        assert_eq!(certs[0].label, "com.apple.systemdefault");
        assert_eq!(certs[1].sha256, crate::legacy::legacy_ca_sha256());
        assert_eq!(certs[1].label, "Prism Code Assist Mock Root CA");
        assert_eq!(certs[2].label, "");
    }

    #[test]
    fn pem_listing_pairs_hash_with_certificate() {
        let text = "SHA-256 hash: 010D660203BC16296A23EC665DB9D1EBB423028EBB4A187ADF389819679790ED\nSHA-1 hash: B1\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\nSHA-256 hash: E9D6A6DDAF9EDBAE143B35482E121DDA9142FAF658C84B0A4B399068029A1DC9\n-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n";
        let pems = parse_pem_listing(text);
        assert_eq!(pems.len(), 2);
        assert_eq!(pems[1].1, "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n");
        assert_eq!(
            pems[0].0.to_hex_upper(),
            "010D660203BC16296A23EC665DB9D1EBB423028EBB4A187ADF389819679790ED"
        );
    }

    #[test]
    fn denial_detection_matches_security_messages() {
        assert!(is_denial("SecTrustSettingsSetTrustSettings: The authorization was denied since no user interaction was possible."));
        assert!(is_denial("User canceled the operation"));
        assert!(!is_denial("The specified item could not be found in the keychain."));
    }

    #[test]
    fn real_system_keychain_listing_is_readable() {
        let certs = SystemKeychain::system().list().unwrap();
        assert!(!certs.is_empty());
    }
}
