pub mod config;
pub mod host;
pub mod hosts;
pub mod tier;

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};

pub use config::{
    CaId, CaState, Desired, Generation, NoProxyVar, OwnedBypass, OwnedCa, OwnedLedger, OwnedNoProxy,
    Policy, ProxyAuthFile, ProxyScheme, ProxyUrl, ProxyUrlError, PurgeLegacy, ServingConfig, Snapshot,
    StateFile, StateFileError, Target, TlsRef, TxnCommand, TxnFile, TxnGoal, UpstreamPolicy,
};
pub use host::{Hostname, HostnameError, ManagedHosts};
pub use hosts::{HostsDocument, HostsError, HostsLine, HostsView};
pub use tier::{Payload, PayloadError, PayloadSource, Tier};

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest([u8; 32]);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("expected a 64-character hexadecimal SHA-256 digest")]
pub struct DigestParseError;

impl Digest {
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn to_hex_upper(&self) -> String {
        hex::encode_upper(self.0)
    }
}

impl FromStr for Digest {
    type Err = DigestParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s.trim(), &mut out).map_err(|_| DigestParseError)?;
        Ok(Self(out))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", self.to_hex())
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_roundtrips_through_hex_in_both_cases() {
        let digest = Digest::of(b"agy-local");
        assert_eq!(digest.to_hex().parse::<Digest>().unwrap(), digest);
        assert_eq!(digest.to_hex_upper().parse::<Digest>().unwrap(), digest);
        assert_eq!("zz".parse::<Digest>(), Err(DigestParseError));
    }
}
