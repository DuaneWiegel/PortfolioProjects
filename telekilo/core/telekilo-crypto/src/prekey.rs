use ed25519_dalek::{Signature, Signer};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::identity::{IdentityPublic, IdentitySecret, IDENTITY_PUBLIC_LEN};
use crate::kdf::{hkdf_sha256, X3DH_INFO};
use crate::{CryptoError, Result};

pub const SPK_LABEL: &[u8] = b"telekilo-signed-prekey-v1";
pub const BUNDLE_FIXED_LEN: usize = IDENTITY_PUBLIC_LEN + 32 + 64 + 1 + 32 + 16 + 4 + 8;
pub const PREKEY_MESSAGE_LEN: usize = IDENTITY_PUBLIC_LEN + 32 + 32 + 1 + 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreKeyBundle {
    pub identity: IdentityPublic,
    pub signed_prekey: PublicKey,
    pub spk_signature: Signature,
    pub one_time_prekey: Option<PublicKey>,
    pub delivery_tag: [u8; 16],
    pub tag_epoch: u32,
    pub published_at: u64,
}

impl PreKeyBundle {
    pub fn create(
        identity: &IdentitySecret,
        signed_prekey: &StaticSecret,
        one_time_prekey: Option<&PublicKey>,
        delivery_tag: [u8; 16],
        tag_epoch: u32,
        published_at: u64,
    ) -> Self {
        let spk_pub = PublicKey::from(signed_prekey);
        let mut msg = Vec::with_capacity(SPK_LABEL.len() + 32);
        msg.extend_from_slice(SPK_LABEL);
        msg.extend_from_slice(spk_pub.as_bytes());
        let spk_signature = identity.signing_key().sign(&msg);
        Self {
            identity: identity.public(),
            signed_prekey: spk_pub,
            spk_signature,
            one_time_prekey: one_time_prekey.copied(),
            delivery_tag,
            tag_epoch,
            published_at,
        }
    }

    pub fn verify(&self) -> Result<()> {
        if !self.identity.verify_binding() {
            return Err(CryptoError::InvalidSignature);
        }
        let mut msg = Vec::with_capacity(SPK_LABEL.len() + 32);
        msg.extend_from_slice(SPK_LABEL);
        msg.extend_from_slice(self.signed_prekey.as_bytes());
        if !self.identity.verify(&msg, &self.spk_signature) {
            return Err(CryptoError::InvalidSignature);
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BUNDLE_FIXED_LEN);
        out.extend_from_slice(&self.identity.to_bytes());
        out.extend_from_slice(self.signed_prekey.as_bytes());
        out.extend_from_slice(&self.spk_signature.to_bytes());
        match &self.one_time_prekey {
            Some(opk) => {
                out.push(1);
                out.extend_from_slice(opk.as_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&[0u8; 32]);
            }
        }
        out.extend_from_slice(&self.delivery_tag);
        out.extend_from_slice(&self.tag_epoch.to_le_bytes());
        out.extend_from_slice(&self.published_at.to_le_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != BUNDLE_FIXED_LEN {
            return Err(CryptoError::InvalidLength);
        }
        let identity = IdentityPublic::from_bytes(&bytes[..IDENTITY_PUBLIC_LEN])?;
        let mut off = IDENTITY_PUBLIC_LEN;
        let mut spk = [0u8; 32];
        spk.copy_from_slice(&bytes[off..off + 32]);
        off += 32;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bytes[off..off + 64]);
        off += 64;
        let has_opk = bytes[off];
        off += 1;
        let mut opk = [0u8; 32];
        opk.copy_from_slice(&bytes[off..off + 32]);
        off += 32;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&bytes[off..off + 16]);
        off += 16;
        let mut epoch = [0u8; 4];
        epoch.copy_from_slice(&bytes[off..off + 4]);
        off += 4;
        let mut ts = [0u8; 8];
        ts.copy_from_slice(&bytes[off..off + 8]);
        let bundle = Self {
            identity,
            signed_prekey: PublicKey::from(spk),
            spk_signature: Signature::from_bytes(&sig),
            one_time_prekey: if has_opk == 1 { Some(PublicKey::from(opk)) } else { None },
            delivery_tag: tag,
            tag_epoch: u32::from_le_bytes(epoch),
            published_at: u64::from_le_bytes(ts),
        };
        bundle.verify()?;
        Ok(bundle)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreKeyMessage {
    pub sender_identity: IdentityPublic,
    pub sender_ephemeral: PublicKey,
    pub signed_prekey: PublicKey,
    pub one_time_prekey: Option<PublicKey>,
}

impl PreKeyMessage {
    pub fn to_bytes(&self) -> [u8; PREKEY_MESSAGE_LEN] {
        let mut out = [0u8; PREKEY_MESSAGE_LEN];
        out[..IDENTITY_PUBLIC_LEN].copy_from_slice(&self.sender_identity.to_bytes());
        let mut off = IDENTITY_PUBLIC_LEN;
        out[off..off + 32].copy_from_slice(self.sender_ephemeral.as_bytes());
        off += 32;
        out[off..off + 32].copy_from_slice(self.signed_prekey.as_bytes());
        off += 32;
        match &self.one_time_prekey {
            Some(opk) => {
                out[off] = 1;
                out[off + 1..off + 33].copy_from_slice(opk.as_bytes());
            }
            None => out[off] = 0,
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PREKEY_MESSAGE_LEN {
            return Err(CryptoError::InvalidLength);
        }
        let sender_identity = IdentityPublic::from_bytes(&bytes[..IDENTITY_PUBLIC_LEN])?;
        let mut off = IDENTITY_PUBLIC_LEN;
        let mut eph = [0u8; 32];
        eph.copy_from_slice(&bytes[off..off + 32]);
        off += 32;
        let mut spk = [0u8; 32];
        spk.copy_from_slice(&bytes[off..off + 32]);
        off += 32;
        let has_opk = bytes[off];
        let mut opk = [0u8; 32];
        opk.copy_from_slice(&bytes[off + 1..off + 33]);
        Ok(Self {
            sender_identity,
            sender_ephemeral: PublicKey::from(eph),
            signed_prekey: PublicKey::from(spk),
            one_time_prekey: if has_opk == 1 { Some(PublicKey::from(opk)) } else { None },
        })
    }
}

fn dh(secret: &StaticSecret, public: &PublicKey) -> Result<[u8; 32]> {
    let shared = secret.diffie_hellman(public);
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey);
    }
    Ok(*shared.as_bytes())
}

pub fn initiator_shared(
    identity: &IdentitySecret,
    bundle: &PreKeyBundle,
    ephemeral: &StaticSecret,
) -> Result<([u8; 32], PreKeyMessage)> {
    bundle.verify()?;
    let dh1 = dh(identity.dh_secret(), &bundle.signed_prekey)?;
    let dh2 = dh(ephemeral, &bundle.identity.dh)?;
    let dh3 = dh(ephemeral, &bundle.signed_prekey)?;
    let mut ikm = Vec::with_capacity(128);
    ikm.extend_from_slice(&dh1);
    ikm.extend_from_slice(&dh2);
    ikm.extend_from_slice(&dh3);
    if let Some(opk) = &bundle.one_time_prekey {
        let dh4 = dh(ephemeral, opk)?;
        ikm.extend_from_slice(&dh4);
    }
    let mut shared = [0u8; 32];
    hkdf_sha256(&[0u8; 32], &ikm, X3DH_INFO, &mut shared);
    let msg = PreKeyMessage {
        sender_identity: identity.public(),
        sender_ephemeral: PublicKey::from(ephemeral),
        signed_prekey: bundle.signed_prekey,
        one_time_prekey: bundle.one_time_prekey,
    };
    Ok((shared, msg))
}

pub fn responder_shared(
    identity: &IdentitySecret,
    signed_prekey: &StaticSecret,
    one_time_prekey: Option<&StaticSecret>,
    message: &PreKeyMessage,
) -> Result<[u8; 32]> {
    if PublicKey::from(signed_prekey) != message.signed_prekey {
        return Err(CryptoError::UnknownPreKey);
    }
    let dh1 = dh(signed_prekey, &message.sender_identity.dh)?;
    let dh2 = dh(identity.dh_secret(), &message.sender_ephemeral)?;
    let dh3 = dh(signed_prekey, &message.sender_ephemeral)?;
    let mut ikm = Vec::with_capacity(128);
    ikm.extend_from_slice(&dh1);
    ikm.extend_from_slice(&dh2);
    ikm.extend_from_slice(&dh3);
    if let Some(opk_pub) = &message.one_time_prekey {
        let opk = one_time_prekey.ok_or(CryptoError::UnknownPreKey)?;
        if PublicKey::from(opk) != *opk_pub {
            return Err(CryptoError::UnknownPreKey);
        }
        let dh4 = dh(opk, &message.sender_ephemeral)?;
        ikm.extend_from_slice(&dh4);
    }
    let mut shared = [0u8; 32];
    hkdf_sha256(&[0u8; 32], &ikm, X3DH_INFO, &mut shared);
    Ok(shared)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle_for(id: &IdentitySecret) -> (StaticSecret, PreKeyBundle) {
        let spk = StaticSecret::from([9u8; 32]);
        let opk = StaticSecret::from([5u8; 32]);
        let bundle = PreKeyBundle::create(
            id,
            &spk,
            Some(&PublicKey::from(&opk)),
            [3u8; 16],
            7,
            1_700_000_000,
        );
        (spk, bundle)
    }

    #[test]
    fn x3dh_both_sides_agree() {
        let alice = IdentitySecret::from_seed(&[1u8; 32]);
        let bob = IdentitySecret::from_seed(&[2u8; 32]);
        let (spk, bundle) = bundle_for(&bob);
        let opk_sec = StaticSecret::from([5u8; 32]);
        let eph = StaticSecret::from([4u8; 32]);
        let (alice_shared, msg) = initiator_shared(&alice, &bundle, &eph).unwrap();
        let bob_shared = responder_shared(&bob, &spk, Some(&opk_sec), &msg).unwrap();
        assert_eq!(alice_shared, bob_shared);
    }

    #[test]
    fn x3dh_rejects_wrong_one_time_prekey() {
        let alice = IdentitySecret::from_seed(&[1u8; 32]);
        let bob = IdentitySecret::from_seed(&[2u8; 32]);
        let (spk, bundle) = bundle_for(&bob);
        let eph = StaticSecret::from([4u8; 32]);
        let (_shared, msg) = initiator_shared(&alice, &bundle, &eph).unwrap();
        let wrong = StaticSecret::from([6u8; 32]);
        assert_eq!(
            responder_shared(&bob, &spk, Some(&wrong), &msg),
            Err(CryptoError::UnknownPreKey)
        );
    }

    #[test]
    fn bundle_and_prekey_message_serialize() {
        let bob = IdentitySecret::from_seed(&[2u8; 32]);
        let (_spk, bundle) = bundle_for(&bob);
        let bytes = bundle.to_bytes();
        assert_eq!(bytes.len(), BUNDLE_FIXED_LEN);
        assert_eq!(PreKeyBundle::from_bytes(&bytes).unwrap(), bundle);

        let alice = IdentitySecret::from_seed(&[1u8; 32]);
        let eph = StaticSecret::from([4u8; 32]);
        let (_s, msg) = initiator_shared(&alice, &bundle, &eph).unwrap();
        let mbytes = msg.to_bytes();
        assert_eq!(mbytes.len(), PREKEY_MESSAGE_LEN);
        assert_eq!(PreKeyMessage::from_bytes(&mbytes).unwrap(), msg);
    }

    #[test]
    fn tampered_bundle_signature_is_rejected() {
        let bob = IdentitySecret::from_seed(&[2u8; 32]);
        let (_spk, bundle) = bundle_for(&bob);
        let mut bytes = bundle.to_bytes();
        let spk_off = IDENTITY_PUBLIC_LEN;
        bytes[spk_off] ^= 0x01;
        assert_eq!(
            PreKeyBundle::from_bytes(&bytes),
            Err(CryptoError::InvalidSignature)
        );
    }
}
