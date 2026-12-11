use sha2::{Digest, Sha256, Sha512};

use crate::identity::IdentityPublic;

pub const ITERATIONS: u32 = 5200;
pub const LABEL: &[u8] = b"telekilo-safety-number-v1";

pub fn fingerprint_of(id: &IdentityPublic) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"telekilo-safety-fingerprint-v1");
    hasher.update(id.to_bytes());
    hasher.finalize().into()
}

pub fn safety_number(a: &IdentityPublic, b: &IdentityPublic) -> String {
    let (first, second) = if a.to_bytes() <= b.to_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    let fp_first = fingerprint_of(first);
    let fp_second = fingerprint_of(second);

    let mut hasher = Sha512::new();
    hasher.update(LABEL);
    hasher.update(fp_first);
    hasher.update(fp_second);
    let mut digest: [u8; 64] = hasher.finalize().into();

    for _ in 0..ITERATIONS {
        let mut round = Sha512::new();
        round.update(digest);
        round.update(fp_first);
        digest = round.finalize().into();
    }

    let mut parts = Vec::with_capacity(12);
    for chunk in digest.chunks(5) {
        if chunk.len() < 5 {
            break;
        }
        let mut buf = [0u8; 8];
        buf[..5].copy_from_slice(chunk);
        let value = u64::from_le_bytes(buf) % 100_000;
        parts.push(format!("{value:05}"));
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentitySecret;

    #[test]
    fn safety_number_is_symmetric_and_stable() {
        let a = IdentitySecret::from_seed(&[7u8; 32]).public();
        let b = IdentitySecret::from_seed(&[8u8; 32]).public();
        let ab = safety_number(&a, &b);
        assert_eq!(ab, safety_number(&b, &a));
        assert_eq!(ab, safety_number(&a, &b));
        assert_eq!(ab.split(' ').count(), 12);
        assert!(ab
            .split(' ')
            .all(|p| p.len() == 5 && p.chars().all(|c| c.is_ascii_digit())));
    }

    #[test]
    fn different_pairs_differ() {
        let a = IdentitySecret::from_seed(&[1u8; 32]).public();
        let b = IdentitySecret::from_seed(&[2u8; 32]).public();
        let c = IdentitySecret::from_seed(&[3u8; 32]).public();
        assert_ne!(safety_number(&a, &b), safety_number(&a, &c));
    }
}
