use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const RATCHET_INFO: &[u8] = b"telekilo-ratchet-v1";
pub const TAG_KEY_INFO: &[u8] = b"telekilo-tag-key-v1";
pub const X3DH_INFO: &[u8] = b"telekilo-x3dh-v1";

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out).expect("hkdf output length within bounds");
}

pub fn kdf_rk(root_key: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut out = [0u8; 64];
    hkdf_sha256(root_key, dh_out, RATCHET_INFO, &mut out);
    let mut new_root = [0u8; 32];
    let mut chain = [0u8; 32];
    new_root.copy_from_slice(&out[..32]);
    chain.copy_from_slice(&out[32..]);
    out.fill(0);
    (new_root, chain)
}

pub fn kdf_ck(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let message_key = hmac_sha256(chain_key, &[0x01]);
    let next_chain = hmac_sha256(chain_key, &[0x02]);
    (message_key, next_chain)
}

pub fn tag_key_from_identity(dh_secret: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf_sha256(&[0u8; 32], dh_secret, TAG_KEY_INFO, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_chain_is_deterministic_and_diverges() {
        let ck = [7u8; 32];
        let (m1, c1) = kdf_ck(&ck);
        let (m2, c2) = kdf_ck(&ck);
        assert_eq!(m1, m2);
        assert_eq!(c1, c2);
        assert_ne!(m1, c1);
        let (_, c3) = kdf_ck(&c1);
        assert_ne!(c1, c3);
    }

    #[test]
    fn kdf_rk_splits_output() {
        let (rk, ck) = kdf_rk(&[1u8; 32], &[2u8; 32]);
        assert_ne!(rk, ck);
        let (rk2, ck2) = kdf_rk(&[1u8; 32], &[2u8; 32]);
        assert_eq!(rk, rk2);
        assert_eq!(ck, ck2);
    }

    #[test]
    fn hkdf_matches_rfc5869_case_one() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0..=0x0cu8).collect();
        let info: Vec<u8> = (0xf0..=0xf9u8).collect();
        let mut okm = [0u8; 42];
        hkdf_sha256(&salt, &ikm, &info, &mut okm);
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }
}
