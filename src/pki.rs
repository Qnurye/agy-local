use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, KeyPair, KeyUsagePurpose, NameConstraints, PKCS_ECDSA_P256_SHA256,
    SerialNumber,
};
use time::{Duration, OffsetDateTime};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

use crate::domain::{CaId, Digest, ManagedHosts, TlsRef};

pub const CA_VALIDITY_DAYS: i64 = 398;
pub const LEAF_VALIDITY_DAYS: i64 = 397;
pub const RENEW_BEFORE_DAYS: i64 = 30;

#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    #[error("certificate generation failed: {0}")]
    Generate(#[from] rcgen::Error),
    #[error("certificate is not valid PEM or DER")]
    Encoding,
    #[error("certificate cannot be parsed: {0}")]
    Parse(String),
}

pub struct IssuedPki {
    pub ca_pem: String,
    pub ca_der: Vec<u8>,
    pub leaf_pem: String,
    pub leaf_der: Vec<u8>,
    pub leaf_key_pem: Zeroizing<String>,
    pub tls: TlsRef,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    pub sha256: Digest,
    pub dns_names: Vec<String>,
    pub not_after: OffsetDateTime,
}

impl CertInfo {
    pub fn covers(&self, hosts: &ManagedHosts) -> bool {
        self.dns_names.len() == hosts.len() && hosts.iter().all(|h| self.dns_names.iter().any(|n| h.matches(n)))
    }

    pub fn fresh_at(&self, now: OffsetDateTime) -> bool {
        self.not_after - now > Duration::days(RENEW_BEFORE_DAYS)
    }
}

pub fn issue(id: CaId, hosts: &ManagedHosts, now: OffsetDateTime) -> Result<IssuedPki, PkiError> {
    let names = hosts.to_strings();
    let (ca, mut leaves) = sign_chain(id, hosts, std::slice::from_ref(&names), now)?;
    let leaf = leaves.remove(0);
    let tls = TlsRef {
        id,
        ca_sha256: Digest::of(&ca.der),
        leaf_sha256: Digest::of(&leaf.der),
        not_after: leaf.not_after,
    };
    Ok(IssuedPki {
        ca_pem: ca.pem,
        ca_der: ca.der,
        leaf_pem: leaf.pem,
        leaf_der: leaf.der,
        leaf_key_pem: leaf.key_pem,
        tls,
    })
}

struct SignedCa {
    pem: String,
    der: Vec<u8>,
}

struct SignedLeaf {
    pem: String,
    der: Vec<u8>,
    key_pem: Zeroizing<String>,
    not_after: OffsetDateTime,
}

fn sign_chain(
    id: CaId,
    hosts: &ManagedHosts,
    leaf_names: &[Vec<String>],
    now: OffsetDateTime,
) -> Result<(SignedCa, Vec<SignedLeaf>), PkiError> {
    let ca_key = Zeroizing::new(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?);
    let mut ca_params = CertificateParams::default();
    ca_params.distinguished_name = name(&[
        (DnType::CommonName, format!("agy-local Root CA {id}")),
        (DnType::OrganizationName, "agy-local".to_owned()),
    ]);
    ca_params.serial_number = Some(random_serial());
    ca_params.not_before = now - Duration::hours(1);
    ca_params.not_after = now + Duration::days(CA_VALIDITY_DAYS);
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.name_constraints = Some(NameConstraints {
        permitted_subtrees: hosts
            .iter()
            .map(|h| GeneralSubtree::DnsName(h.as_str().to_owned()))
            .collect(),
        excluded_subtrees: Vec::new(),
    });
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let mut leaves = Vec::with_capacity(leaf_names.len());
    for names in leaf_names {
        let leaf_key = Zeroizing::new(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?);
        let mut params = CertificateParams::new(names.clone())?;
        params.distinguished_name = name(&[(DnType::CommonName, names[0].clone())]);
        params.serial_number = Some(random_serial());
        params.not_before = now - Duration::hours(1);
        params.not_after = now + Duration::days(LEAF_VALIDITY_DAYS);
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let not_after = params.not_after;
        let cert = params.signed_by(&*leaf_key, &ca_cert, &ca_key)?;
        leaves.push(SignedLeaf {
            pem: cert.pem(),
            der: cert.der().to_vec(),
            key_pem: Zeroizing::new(leaf_key.serialize_pem()),
            not_after,
        });
    }
    let ca = SignedCa {
        pem: ca_cert.pem(),
        der: ca_cert.der().to_vec(),
    };
    drop(ca_key);
    Ok((ca, leaves))
}

fn name(parts: &[(DnType, String)]) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    for (kind, value) in parts {
        dn.push(kind.clone(), value.as_str());
    }
    dn
}

fn random_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("operating system random source");
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    SerialNumber::from_slice(&bytes)
}

pub fn pem_to_der(input: &[u8]) -> Result<Vec<u8>, PkiError> {
    if input.trim_ascii_start().starts_with(b"-----BEGIN") {
        let (_, pem) = x509_parser::pem::parse_x509_pem(input).map_err(|_| PkiError::Encoding)?;
        return Ok(pem.contents);
    }
    X509Certificate::from_der(input).map_err(|_| PkiError::Encoding)?;
    Ok(input.to_vec())
}

pub fn certificate_sha256(input: &[u8]) -> Result<Digest, PkiError> {
    pem_to_der(input).map(|der| Digest::of(&der))
}

pub fn inspect(input: &[u8]) -> Result<CertInfo, PkiError> {
    let der = pem_to_der(input)?;
    let (_, cert) = X509Certificate::from_der(&der).map_err(|e| PkiError::Parse(e.to_string()))?;
    let dns_names = cert
        .subject_alternative_name()
        .map_err(|e| PkiError::Parse(e.to_string()))?
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|n| match n {
                    GeneralName::DNSName(name) => Some((*name).to_owned()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let not_after = OffsetDateTime::from_unix_timestamp(cert.validity().not_after.timestamp())
        .map_err(|e| PkiError::Parse(e.to_string()))?;
    Ok(CertInfo {
        sha256: Digest::of(&der),
        dns_names,
        not_after,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use super::*;
    use crate::domain::Hostname;
    use time::macros::datetime;

    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    fn security_verify(dir: &Path, leaf_pem: &str, ca_pem: &str, host: &str) -> (bool, String) {
        let leaf = dir.join(format!("leaf-{host}.crt"));
        let ca = dir.join("ca.crt");
        std::fs::write(&leaf, leaf_pem).unwrap();
        std::fs::write(&ca, ca_pem).unwrap();
        let output = Command::new("/usr/bin/security")
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .arg("verify-cert")
            .arg("-c")
            .arg(&leaf)
            .arg("-r")
            .arg(&ca)
            .args(["-p", "ssl", "-n", host, "-L"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).into_owned();
        (output.status.success(), text)
    }

    #[test]
    fn issued_chain_passes_macos_verification_and_constraints_reject_other_names() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = ManagedHosts::default();
        let names = vec![hosts.to_strings(), vec!["example.com".to_owned()]];
        let (ca, leaves) = sign_chain(CaId::random(), &hosts, &names, now()).unwrap();
        let (trusted, _) = security_verify(
            dir.path(),
            &leaves[0].pem,
            &ca.pem,
            "daily-cloudcode-pa.googleapis.com",
        );
        assert!(trusted);
        let (escaped, message) = security_verify(dir.path(), &leaves[1].pem, &ca.pem, "example.com");
        assert!(!escaped, "{message}");

        let widened = ManagedHosts::new(vec![
            Hostname::default_host(),
            Hostname::parse("example.com").unwrap(),
        ])
        .unwrap();
        let (ca, leaves) = sign_chain(CaId::random(), &widened, &names, now()).unwrap();
        let (permitted, message) = security_verify(dir.path(), &leaves[1].pem, &ca.pem, "example.com");
        assert!(permitted, "{message}");
    }

    #[test]
    fn issue_produces_constrained_ca_and_server_leaf() {
        let hosts = ManagedHosts::new(vec![
            Hostname::parse("daily-cloudcode-pa.googleapis.com").unwrap(),
            Hostname::parse("cloudcode-pa.googleapis.com").unwrap(),
        ])
        .unwrap();
        let id = CaId::from_bytes([0x3f, 0x9a, 0x1c, 0x2e]);
        let at = datetime!(2026-12-09 12:00:00 UTC);
        let issued = issue(id, &hosts, at).unwrap();

        let (_, ca) = X509Certificate::from_der(&issued.ca_der).unwrap();
        assert_eq!(
            ca.subject().to_string(),
            "CN=agy-local Root CA 3f9a1c2e, O=agy-local"
        );
        let bc = ca.basic_constraints().unwrap().unwrap();
        assert!(bc.critical);
        assert!(bc.value.ca);
        assert_eq!(bc.value.path_len_constraint, Some(0));
        let ku = ca.key_usage().unwrap().unwrap();
        assert!(ku.critical && ku.value.key_cert_sign() && ku.value.crl_sign());
        let nc = ca.name_constraints().unwrap().unwrap();
        assert!(nc.critical);
        let permitted: Vec<String> = nc
            .value
            .permitted_subtrees
            .as_ref()
            .unwrap()
            .iter()
            .map(|s| s.base.to_string())
            .collect();
        assert_eq!(
            permitted,
            vec![
                "DNSName(daily-cloudcode-pa.googleapis.com)",
                "DNSName(cloudcode-pa.googleapis.com)"
            ]
        );
        assert_eq!(
            ca.validity().not_after.timestamp(),
            (at + Duration::days(398)).unix_timestamp()
        );
        assert!(ca.raw_serial()[0] & 0x80 == 0 && ca.raw_serial().len() == 16);

        let (_, leaf) = X509Certificate::from_der(&issued.leaf_der).unwrap();
        assert_eq!(leaf.subject().to_string(), "CN=daily-cloudcode-pa.googleapis.com");
        assert!(!leaf.basic_constraints().unwrap().unwrap().value.ca);
        let leaf_ku = leaf.key_usage().unwrap().unwrap();
        assert!(leaf_ku.critical && leaf_ku.value.digital_signature());
        assert!(!leaf_ku.value.key_cert_sign());
        assert!(leaf.extended_key_usage().unwrap().unwrap().value.server_auth);
        assert_eq!(
            leaf.validity().not_before.timestamp(),
            (at - Duration::hours(1)).unix_timestamp()
        );

        let info = inspect(issued.leaf_pem.as_bytes()).unwrap();
        assert_eq!(info.sha256, issued.tls.leaf_sha256);
        assert_eq!(info.not_after, at + Duration::days(397));
        assert_eq!(info.not_after, issued.tls.not_after);
        assert!(info.covers(&hosts));
        assert!(!info.covers(&ManagedHosts::default()));
        assert!(info.fresh_at(at + Duration::days(366)));
        assert!(!info.fresh_at(at + Duration::days(368)));
        assert_eq!(
            certificate_sha256(issued.ca_pem.as_bytes()).unwrap(),
            issued.tls.ca_sha256
        );
        assert_eq!(certificate_sha256(&issued.ca_der).unwrap(), issued.tls.ca_sha256);
        assert_eq!(issued.tls.id, id);
        assert!(issued.leaf_key_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    }

    #[test]
    fn issue_never_emits_ca_private_key_material() {
        let issued = issue(CaId::random(), &ManagedHosts::default(), now()).unwrap();
        for text in [&issued.ca_pem, &issued.leaf_pem] {
            assert!(!text.contains("PRIVATE KEY"));
        }
        assert_eq!(issued.leaf_key_pem.matches("PRIVATE KEY-----").count(), 2);
    }

    #[test]
    fn inspect_rejects_garbage() {
        assert!(matches!(inspect(b"not a cert"), Err(PkiError::Encoding)));
        assert!(matches!(
            inspect(b"-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n"),
            Err(PkiError::Encoding | PkiError::Parse(_))
        ));
    }
}
