use telekilo_crypto::prekey::PreKeyBundle;
use telekilo_crypto::{aead, IdentityPublic, IdentitySecret};

use crate::envelope::ProtocolError;

pub const INNER_VERSION: u8 = 1;
pub const INNER_OVERHEAD: usize = 1 + 128 + 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedInner {
    pub sender: IdentityPublic,
    pub bundle: Option<PreKeyBundle>,
    pub ratchet_wire: Vec<u8>,
}

impl SealedInner {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(INNER_OVERHEAD + self.ratchet_wire.len() + 280);
        out.push(INNER_VERSION);
        out.extend_from_slice(&self.sender.to_bytes());
        match &self.bundle {
            Some(b) => {
                let bytes = b.to_bytes();
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(&bytes);
            }
            None => out.extend_from_slice(&0u32.to_le_bytes()),
        }
        out.extend_from_slice(&(self.ratchet_wire.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.ratchet_wire);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < INNER_OVERHEAD {
            return Err(ProtocolError::Malformed);
        }
        if bytes[0] != INNER_VERSION {
            return Err(ProtocolError::UnsupportedVersion(bytes[0]));
        }
        let mut off = 1usize;
        let sender = IdentityPublic::from_bytes(&bytes[off..off + 128])
            .map_err(|_| ProtocolError::Malformed)?;
        off += 128;
        let bundle_len =
            u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if bytes.len() < off + bundle_len + 4 {
            return Err(ProtocolError::Malformed);
        }
        let bundle = if bundle_len == 0 {
            None
        } else {
            Some(PreKeyBundle::from_bytes(&bytes[off..off + bundle_len])?)
        };
        off += bundle_len;
        let wire_len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if bytes.len() != off + wire_len {
            return Err(ProtocolError::Malformed);
        }
        Ok(Self {
            sender,
            bundle,
            ratchet_wire: bytes[off..].to_vec(),
        })
    }
}

pub struct Sealed {
    pub body: Vec<u8>,
    pub envelope_key: [u8; 32],
}

fn wrap_key(secret: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32], ProtocolError> {
    let s = x25519_dalek::StaticSecret::from(*secret);
    let p = x25519_dalek::PublicKey::from(*public);
    let shared = s.diffie_hellman(&p);
    if !shared.was_contributory() {
        return Err(ProtocolError::Malformed);
    }
    let mut key = [0u8; 32];
    telekilo_crypto::hkdf_sha256(
        b"telekilo-sealed-v1",
        shared.as_bytes(),
        b"sealed-body",
        &mut key,
    );
    Ok(key)
}

pub fn seal(
    recipient: &IdentityPublic,
    inner: &SealedInner,
    expires_at: u64,
) -> Result<Sealed, ProtocolError> {
    let ephemeral = telekilo_crypto::random_bytes::<32>();
    let ephemeral_public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(ephemeral));
    let key = wrap_key(&ephemeral, recipient.dh.as_bytes())?;
    let mut ad = Vec::with_capacity(64);
    ad.extend_from_slice(b"telekilo-sealed-envelope-v1");
    ad.extend_from_slice(ephemeral_public.as_bytes());
    ad.extend_from_slice(recipient.dh.as_bytes());
    ad.extend_from_slice(&expires_at.to_le_bytes());
    let ct = aead::seal(&key, &ad, &inner.to_bytes())?;
    let mut body = Vec::with_capacity(32 + ct.len());
    body.extend_from_slice(ephemeral_public.as_bytes());
    body.extend_from_slice(&ct);
    Ok(Sealed {
        body,
        envelope_key: key,
    })
}

pub fn open(
    identity: &IdentitySecret,
    body: &[u8],
    expires_at: u64,
) -> Result<SealedInner, ProtocolError> {
    if body.len() < 32 + 24 + 16 {
        return Err(ProtocolError::Malformed);
    }
    let mut ephemeral = [0u8; 32];
    ephemeral.copy_from_slice(&body[..32]);
    let key = wrap_key(&identity.dh_secret_bytes(), &ephemeral)?;
    let own_public =
        x25519_dalek::PublicKey::from(identity.dh_secret()).to_bytes();
    let mut ad = Vec::with_capacity(64);
    ad.extend_from_slice(b"telekilo-sealed-envelope-v1");
    ad.extend_from_slice(&ephemeral);
    ad.extend_from_slice(&own_public);
    ad.extend_from_slice(&expires_at.to_le_bytes());
    let plain = aead::open(&key, &ad, &body[32..])?;
    SealedInner::from_bytes(&plain)
}

pub fn verify_bundle_signature(bundle: &PreKeyBundle) -> Result<(), ProtocolError> {
    bundle.verify().map_err(ProtocolError::from)
}
