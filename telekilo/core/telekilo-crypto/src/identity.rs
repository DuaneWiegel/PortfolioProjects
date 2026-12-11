use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::kdf::{hkdf_sha256, tag_key_from_identity};
use crate::{CryptoError, Result};

pub const BINDING_LABEL: &[u8] = b"telekilo-bind-v1";
pub const IDENTITY_PUBLIC_LEN: usize = 128;
pub const IDENTITY_SECRET_LEN: usize = 64;

#[derive(Clone)]
pub struct IdentitySecret {
    signing: SigningKey,
    dh: StaticSecret,
}

impl core::fmt::Debug for IdentitySecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IdentitySecret(<redacted>)")
    }
}

impl IdentitySecret {
    pub fn generate() -> Self {
        let seed = crate::random_bytes::<32>();
        Self::from_seed(&seed)
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let mut dh_secret = [0u8; 32];
        hkdf_sha256(b"telekilo-identity-dh-v1", seed, b"dh", &mut dh_secret);
        let dh = StaticSecret::from(dh_secret);
        dh_secret.zeroize();
        Self { signing, dh }
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    pub fn dh_secret(&self) -> &StaticSecret {
        &self.dh
    }

    pub fn dh_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.dh.to_bytes())
    }

    pub fn public(&self) -> IdentityPublic {
        IdentityPublic::bind(self)
    }

    pub fn tag_key(&self) -> [u8; 32] {
        tag_key_from_identity(&self.dh.to_bytes())
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&self.signing.to_bytes());
        out[32..].copy_from_slice(&self.dh.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes[..32]);
        let mut dh = [0u8; 32];
        dh.copy_from_slice(&bytes[32..]);
        let out = Self {
            signing: SigningKey::from_bytes(&seed),
            dh: StaticSecret::from(dh),
        };
        seed.zeroize();
        dh.zeroize();
        out
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct IdentityPublic {
    pub signing: VerifyingKey,
    pub dh: PublicKey,
    pub binding: Signature,
}

impl core::fmt::Debug for IdentityPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "IdentityPublic({})", self.handle_hex())
    }
}

impl IdentityPublic {
    pub fn bind(secret: &IdentitySecret) -> Self {
        let signing = secret.signing.verifying_key();
        let dh = PublicKey::from(&secret.dh);
        let mut msg = Vec::with_capacity(BINDING_LABEL.len() + 64);
        msg.extend_from_slice(BINDING_LABEL);
        msg.extend_from_slice(dh.as_bytes());
        msg.extend_from_slice(signing.as_bytes());
        let binding = secret.signing.sign(&msg);
        Self { signing, dh, binding }
    }

    pub fn verify_binding(&self) -> bool {
        let mut msg = Vec::with_capacity(BINDING_LABEL.len() + 64);
        msg.extend_from_slice(BINDING_LABEL);
        msg.extend_from_slice(self.dh.as_bytes());
        msg.extend_from_slice(self.signing.as_bytes());
        self.signing.verify(&msg, &self.binding).is_ok()
    }

    pub fn to_bytes(&self) -> [u8; IDENTITY_PUBLIC_LEN] {
        let mut out = [0u8; IDENTITY_PUBLIC_LEN];
        out[..32].copy_from_slice(self.signing.as_bytes());
        out[32..64].copy_from_slice(self.dh.as_bytes());
        out[64..].copy_from_slice(&self.binding.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != IDENTITY_PUBLIC_LEN {
            return Err(CryptoError::InvalidLength);
        }
        let mut sign = [0u8; 32];
        sign.copy_from_slice(&bytes[..32]);
        let mut dh = [0u8; 32];
        dh.copy_from_slice(&bytes[32..64]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bytes[64..]);
        let signing = VerifyingKey::from_bytes(&sign).map_err(|_| CryptoError::InvalidKey)?;
        let out = Self {
            signing,
            dh: PublicKey::from(dh),
            binding: Signature::from_bytes(&sig),
        };
        if !out.verify_binding() {
            return Err(CryptoError::InvalidSignature);
        }
        Ok(out)
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"telekilo-fingerprint-v1");
        hasher.update(self.to_bytes());
        hasher.finalize().into()
    }

    pub fn handle(&self) -> [u8; 10] {
        let fp = self.fingerprint();
        let mut out = [0u8; 10];
        out.copy_from_slice(&fp[..10]);
        out
    }

    pub fn handle_hex(&self) -> String {
        hex::encode(self.handle())
    }

    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        self.signing.verify(message, signature).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_round_trip_and_tamper() {
        let id = IdentitySecret::generate();
        let public = id.public();
        assert!(public.verify_binding());
        let bytes = public.to_bytes();
        let parsed = IdentityPublic::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, public);
        let mut tampered = bytes;
        tampered[40] ^= 0xff;
        assert!(IdentityPublic::from_bytes(&tampered).is_err());
    }

    #[test]
    fn identity_secret_round_trip_is_stable() {
        let id = IdentitySecret::from_seed(&[42u8; 32]);
        let bytes = id.to_bytes();
        let again = IdentitySecret::from_bytes(&bytes);
        assert_eq!(again.public(), id.public());
        assert_eq!(id.tag_key(), again.tag_key());
    }

    #[test]
    fn handles_differ_between_identities() {
        let a = IdentitySecret::from_seed(&[1u8; 32]).public();
        let b = IdentitySecret::from_seed(&[2u8; 32]).public();
        assert_ne!(a.handle(), b.handle());
        assert_eq!(a.handle_hex().len(), 20);
    }
}
