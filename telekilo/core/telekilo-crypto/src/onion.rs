use x25519_dalek::{PublicKey, StaticSecret};

use crate::aead::{open, seal};
use crate::random_bytes;
use crate::{CryptoError, Result};

pub const HOP_ADDR_LEN: usize = 16;
pub const HOP_HEADER_LEN: usize = 32 + HOP_ADDR_LEN + 1;
pub const MAX_HOPS: usize = 5;

pub struct Hop {
    pub address: [u8; HOP_ADDR_LEN],
    pub public_key: [u8; 32],
}

fn layer_key(secret: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32]> {
    let s = StaticSecret::from(*secret);
    let p = PublicKey::from(*public);
    let shared = s.diffie_hellman(&p);
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey);
    }
    Ok(*shared.as_bytes())
}

pub fn wrap(payload: &[u8], hops: &[Hop]) -> Result<Vec<u8>> {
    if hops.is_empty() || hops.len() > MAX_HOPS {
        return Err(CryptoError::InvalidLength);
    }
    let mut current = Vec::with_capacity(payload.len() + 4);
    current.push(1u8);
    current.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    current.extend_from_slice(payload);

    for (index, hop) in hops.iter().enumerate().rev() {
        let secret = random_bytes::<32>();
        let ephemeral_public = PublicKey::from(&StaticSecret::from(secret)).to_bytes();
        let key = layer_key(&secret, &hop.public_key)?;
        let next_count = (hops.len() - 1 - index) as u8;
        let mut header = Vec::with_capacity(32 + HOP_ADDR_LEN + 1);
        header.extend_from_slice(&ephemeral_public);
        header.extend_from_slice(&hop.address);
        header.push(next_count);
        let mut ad = Vec::with_capacity(header.len() + 32);
        ad.extend_from_slice(&header);
        ad.extend_from_slice(&hop.public_key);
        let ct = seal(&key, &ad, &current)?;
        let mut layer = header;
        layer.extend_from_slice(&ct);
        current = layer;
    }
    Ok(current)
}

pub struct Unwrapped {
    pub payload: Vec<u8>,
    pub inner_hops: u8,
}

pub fn unwrap_layer(secret: &[u8; 32], public: &[u8; 32], blob: &[u8]) -> Result<Unwrapped> {
    if blob.len() < HOP_HEADER_LEN + 40 {
        return Err(CryptoError::InvalidLength);
    }
    let mut representative = [0u8; 32];
    representative.copy_from_slice(&blob[..32]);
    let mut address = [0u8; HOP_ADDR_LEN];
    address.copy_from_slice(&blob[32..32 + HOP_ADDR_LEN]);
    let inner_hops = blob[32 + HOP_ADDR_LEN];
    if inner_hops as usize >= MAX_HOPS {
        return Err(CryptoError::InvalidLength);
    }
    let mut ad = Vec::with_capacity(HOP_HEADER_LEN + 32);
    ad.extend_from_slice(&blob[..HOP_HEADER_LEN]);
    ad.extend_from_slice(public);
    let key = layer_key(secret, &representative)?;
    let payload = open(&key, &ad, &blob[HOP_HEADER_LEN..])?;
    Ok(Unwrapped { payload, inner_hops })
}

pub fn payload_body(blob: &[u8]) -> Result<&[u8]> {
    if blob.len() < 5 || blob[0] != 1 {
        return Err(CryptoError::InvalidVersion);
    }
    let mut len = [0u8; 4];
    len.copy_from_slice(&blob[1..5]);
    let len = u32::from_le_bytes(len) as usize;
    if blob.len() != 5 + len {
        return Err(CryptoError::InvalidLength);
    }
    Ok(&blob[5..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_hop_onion_round_trip() {
        let secrets: Vec<[u8; 32]> = (1..=3).map(|i| [i as u8; 32]).collect();
        let hops: Vec<Hop> = secrets
            .iter()
            .enumerate()
            .map(|(i, s)| Hop {
                address: [i as u8 + 10; HOP_ADDR_LEN],
                public_key: PublicKey::from(&StaticSecret::from(*s)).to_bytes(),
            })
            .collect();
        let payload = b"sealed message for the last hop";
        let mut blob = wrap(payload, &hops).unwrap();

        for (i, secret) in secrets.iter().enumerate() {
            let public = PublicKey::from(&StaticSecret::from(*secret)).to_bytes();
            let step = unwrap_layer(secret, &public, &blob).unwrap();
            if i + 1 == secrets.len() {
                assert_eq!(payload_body(&step.payload).unwrap(), payload);
            } else {
                assert_eq!(step.inner_hops as usize, secrets.len() - 1 - i);
                blob = step.payload;
            }
        }
    }

    #[test]
    fn wrong_hop_key_fails() {
        let secrets: Vec<[u8; 32]> = (1..=2).map(|i| [i as u8; 32]).collect();
        let hops: Vec<Hop> = secrets
            .iter()
            .map(|s| Hop {
                address: [7u8; HOP_ADDR_LEN],
                public_key: PublicKey::from(&StaticSecret::from(*s)).to_bytes(),
            })
            .collect();
        let blob = wrap(b"hi", &hops).unwrap();
        let wrong = [99u8; 32];
        let public = PublicKey::from(&StaticSecret::from(wrong)).to_bytes();
        assert!(unwrap_layer(&wrong, &public, &blob).is_err());
    }
}
