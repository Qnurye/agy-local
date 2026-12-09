use std::error::Error as StdError;
use std::io;
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, OtherError, SignatureScheme};

use crate::domain::Digest;

#[derive(Debug, thiserror::Error)]
#[error("upstream presented this daemon's own leaf certificate")]
pub struct LoopDetected;

#[derive(Debug)]
pub struct OwnLeaf(ArcSwap<Digest>);

impl OwnLeaf {
    pub fn new(sha256: Digest) -> Self {
        Self(ArcSwap::from_pointee(sha256))
    }

    pub fn get(&self) -> Digest {
        **self.0.load()
    }

    pub fn set(&self, sha256: Digest) {
        self.0.store(Arc::new(sha256));
    }
}

#[derive(Debug)]
pub struct LoopGuardVerifier {
    own_leaf: Arc<OwnLeaf>,
    inner: Arc<dyn ServerCertVerifier>,
}

impl LoopGuardVerifier {
    pub fn new(own_leaf: Arc<OwnLeaf>, inner: Arc<dyn ServerCertVerifier>) -> Self {
        Self { own_leaf, inner }
    }
}

pub fn platform_verifier(provider: Arc<CryptoProvider>) -> Arc<dyn ServerCertVerifier> {
    Arc::new(rustls_platform_verifier::Verifier::new().with_provider(provider))
}

pub fn loop_error() -> Error {
    Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(LoopDetected))))
}

fn names_loop(error: &(dyn StdError + 'static)) -> bool {
    if let Some(Error::InvalidCertificate(CertificateError::Other(other))) = error.downcast_ref::<Error>() {
        return other.0.downcast_ref::<LoopDetected>().is_some();
    }
    error.downcast_ref::<LoopDetected>().is_some()
}

pub fn is_own_leaf(error: &(dyn StdError + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(error) = current {
        if names_loop(error) {
            return true;
        }
        if let Some(io) = error.downcast_ref::<io::Error>()
            && let Some(inner) = io.get_ref()
            && is_own_leaf(inner)
        {
            return true;
        }
        current = error.source();
    }
    false
}

impl ServerCertVerifier for LoopGuardVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if Digest::of(end_entity.as_ref()) == self.own_leaf.get() {
            return Err(loop_error());
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_errors_are_found_through_io_wrapping() {
        let wrapped = io::Error::new(io::ErrorKind::InvalidData, loop_error());
        assert!(is_own_leaf(&wrapped));
        let other = io::Error::new(
            io::ErrorKind::InvalidData,
            Error::InvalidCertificate(CertificateError::UnknownIssuer),
        );
        assert!(!is_own_leaf(&other));
        assert!(!is_own_leaf(&io::Error::other("plain")));
    }

    #[test]
    fn own_leaf_tracks_reloads() {
        let pin = OwnLeaf::new(Digest::of(b"a"));
        assert_eq!(pin.get(), Digest::of(b"a"));
        pin.set(Digest::of(b"b"));
        assert_eq!(pin.get(), Digest::of(b"b"));
    }
}
