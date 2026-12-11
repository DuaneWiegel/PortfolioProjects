use sha2::{Digest, Sha256};

pub const MAX_DIFFICULTY: u8 = 32;

pub fn stamp(seed: &[u8], difficulty: u8) -> u64 {
    let difficulty = difficulty.min(MAX_DIFFICULTY);
    let mut counter = 0u64;
    loop {
        if verify(seed, difficulty, counter) {
            return counter;
        }
        counter = counter.wrapping_add(1);
    }
}

pub fn verify(seed: &[u8], difficulty: u8, counter: u64) -> bool {
    if difficulty > MAX_DIFFICULTY {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"telekilo-pow-v1");
    hasher.update(seed);
    hasher.update(counter.to_le_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    leading_zero_bits(&digest) >= difficulty as u32
}

pub fn leading_zero_bits(bytes: &[u8; 32]) -> u32 {
    let mut count = 0u32;
    for byte in bytes {
        if *byte == 0 {
            count += 8;
        } else {
            count += byte.leading_zeros();
            break;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_verify_and_take_work() {
        let seed = b"envelope-id-abc";
        let counter = stamp(seed, 12);
        assert!(verify(seed, 12, counter));
        assert!(!verify(b"other-seed", 12, counter));
        assert!(counter < 1_000_000);
    }

    #[test]
    fn zero_difficulty_accepts_everything() {
        assert!(verify(b"x", 0, 0));
    }

    #[test]
    fn excessive_difficulty_is_refused() {
        assert!(!verify(b"x", 33, 0));
    }

    #[test]
    fn leading_zeros_are_counted() {
        let mut d = [0u8; 32];
        d[0] = 0x0f;
        assert_eq!(leading_zero_bits(&d), 4);
    }
}
