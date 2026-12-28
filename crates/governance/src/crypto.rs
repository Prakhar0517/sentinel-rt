//! HMAC-SHA256 over a canonical form, with a separate domain per message type.

use std::fmt;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const KEY_BYTES: usize = 32;

/// What a signature or digest is for. It is part of the signed bytes, so a
/// signature made for one purpose is useless for another.
#[derive(Clone, Copy)]
pub(crate) enum Domain {
    Authorization,
    Approval,
    Job,
}

impl Domain {
    fn tag(self) -> &'static [u8] {
        match self {
            Self::Authorization => b"sentinel-rt/authorization/v1\n",
            Self::Approval => b"sentinel-rt/approval/v1\n",
            Self::Job => b"sentinel-rt/job/v1\n",
        }
    }
}

/// Lower-case hex HMAC-SHA256.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Signature(String);

/// A 256-bit HMAC key, wiped from memory on drop.
///
/// HMAC is symmetric: whoever can verify can also sign. Keep the
/// authorization key away from agents and adapters.
pub struct SecretKey(Zeroizing<Vec<u8>>);

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("a key must be exactly {KEY_BYTES} bytes of hex ({} characters)", KEY_BYTES * 2)]
    Malformed,
    #[error("the operating system could not provide random bytes")]
    NoEntropy,
}

impl SecretKey {
    pub fn generate() -> Result<Self, KeyError> {
        let mut bytes = Zeroizing::new(vec![0; KEY_BYTES]);
        getrandom::fill(&mut bytes).map_err(|_| KeyError::NoEntropy)?;
        Ok(Self(bytes))
    }

    pub fn from_hex(s: &str) -> Result<Self, KeyError> {
        let bytes = Zeroizing::new(hex::decode(s.trim()).map_err(|_| KeyError::Malformed)?);
        if bytes.len() != KEY_BYTES {
            return Err(KeyError::Malformed);
        }
        Ok(Self(bytes))
    }

    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&*self.0))
    }

    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.0 == other.0
    }

    pub(crate) fn sign(&self, domain: Domain, message: &impl Serialize) -> Signature {
        Signature(hex::encode(self.mac(domain, message).finalize().into_bytes()))
    }

    pub(crate) fn verifies(
        &self,
        domain: Domain,
        message: &impl Serialize,
        sig: &Signature,
    ) -> bool {
        // `verify_slice` compares in constant time and rejects a wrong length.
        hex::decode(&sig.0).is_ok_and(|tag| self.mac(domain, message).verify_slice(&tag).is_ok())
    }

    #[allow(clippy::expect_used)] // HMAC accepts keys of any length.
    fn mac(&self, domain: Domain, message: &impl Serialize) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC takes any key length");
        mac.update(domain.tag());
        mac.update(&canonical(message));
        mac
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(redacted)")
    }
}

pub(crate) fn digest(domain: Domain, message: &impl Serialize) -> String {
    hex::encode(
        Sha256::new().chain_update(domain.tag()).chain_update(canonical(message)).finalize(),
    )
}

/// Compact JSON with fields in declaration order. Deterministic because every
/// signed type is a struct of strings, integers and ordered sets: no floats,
/// no maps, and timestamps have exactly one text form.
#[allow(clippy::expect_used)] // Only this crate's own plain structs are passed in.
fn canonical(message: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(message).expect("signed types always serialise")
}
