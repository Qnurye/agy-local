use std::fs;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::upstream::connect::{ALPN_H2, ALPN_HTTP11};
use super::upstream::crypto_provider;
use crate::domain::{Digest, Generation, ServingConfig};
use crate::ipc::ErrorCode;
use crate::system::Layout;

pub struct Live {
    pub config: ServingConfig,
    pub tls: Arc<ServerConfig>,
    pub leaf_sha256: Digest,
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("state.json is invalid: {0}")]
    State(String),
    #[error("state.json holds generation {found}, expected {expected}")]
    Generation { expected: Generation, found: Generation },
    #[error("TLS material cannot be loaded: {0}")]
    Tls(String),
}

impl LoadError {
    pub fn code(&self) -> ErrorCode {
        match self {
            LoadError::State(_) => ErrorCode::InvalidState,
            LoadError::Generation { .. } => ErrorCode::GenerationMismatch,
            LoadError::Tls(_) => ErrorCode::TlsLoadFailed,
        }
    }
}

pub fn server_config(leaf_pem: &[u8], key_pem: &[u8]) -> Result<(Arc<ServerConfig>, Digest), LoadError> {
    let tls = |e: &dyn std::fmt::Display| LoadError::Tls(e.to_string());
    let chain = CertificateDer::pem_slice_iter(leaf_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| tls(&e))?;
    let leaf = chain.first().ok_or_else(|| LoadError::Tls("leaf certificate file holds no certificate".into()))?;
    let leaf_sha256 = Digest::of(leaf.as_ref());
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| tls(&e))?;
    let mut config = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| tls(&e))?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| tls(&e))?;
    config.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];
    Ok((Arc::new(config), leaf_sha256))
}

pub fn load_live(layout: &Layout, expected: Option<Generation>) -> Result<Live, LoadError> {
    let bytes = fs::read(layout.state()).map_err(|e| LoadError::State(format!("{}: {e}", layout.state().display())))?;
    let auth_bytes = match fs::read(layout.proxy_auth()) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(LoadError::State(format!(
                "{}: {error}",
                layout.proxy_auth().display()
            )));
        }
    };
    let config = ServingConfig::from_storage(&bytes, auth_bytes.as_deref())
        .map_err(|e| LoadError::State(e.to_string()))?;
    if let Some(expected) = expected
        && config.generation != expected
    {
        return Err(LoadError::Generation {
            expected,
            found: config.generation,
        });
    }
    let read = |path: std::path::PathBuf| fs::read(&path).map_err(|e| LoadError::Tls(format!("{}: {e}", path.display())));
    let leaf = read(layout.leaf_cert(config.tls.id))?;
    let key = read(layout.leaf_key(config.tls.id))?;
    let (tls, leaf_sha256) = server_config(&leaf, &key)?;
    if leaf_sha256 != config.tls.leaf_sha256 {
        return Err(LoadError::Tls(format!(
            "leaf certificate {} does not match state.json ({})",
            leaf_sha256, config.tls.leaf_sha256
        )));
    }
    Ok(Live {
        config,
        tls,
        leaf_sha256,
    })
}
