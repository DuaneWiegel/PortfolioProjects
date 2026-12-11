use crate::{CryptoError, Result};

pub const PAD_BUCKETS: [usize; 7] = [64, 256, 1024, 4096, 16_384, 65_536, 262_144];

pub fn bucket_for(len: usize) -> Result<usize> {
    for b in PAD_BUCKETS {
        if len + 4 <= b {
            return Ok(b);
        }
    }
    Err(CryptoError::MessageTooLarge)
}

pub fn pad(plaintext: &[u8]) -> Result<Vec<u8>> {
    let target = bucket_for(plaintext.len())?;
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
    out.extend_from_slice(plaintext);
    out.resize(target, 0u8);
    Ok(out)
}

pub fn unpad(padded: &[u8]) -> Result<Vec<u8>> {
    if padded.len() < 4 {
        return Err(CryptoError::InvalidLength);
    }
    let mut len = [0u8; 4];
    len.copy_from_slice(&padded[..4]);
    let len = u32::from_le_bytes(len) as usize;
    if len + 4 > padded.len() {
        return Err(CryptoError::InvalidLength);
    }
    Ok(padded[4..4 + len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_hides_length_in_buckets() {
        let a = pad(b"hi").unwrap();
        let b = pad(b"hello there friend, this is longer").unwrap();
        assert_eq!(a.len(), 64);
        assert_eq!(b.len(), 64);
        assert_eq!(unpad(&a).unwrap(), b"hi");
        assert_eq!(unpad(&b).unwrap(), b"hello there friend, this is longer");
    }

    #[test]
    fn oversize_is_rejected() {
        let big = vec![0u8; PAD_BUCKETS[PAD_BUCKETS.len() - 1]];
        assert_eq!(pad(&big), Err(CryptoError::MessageTooLarge));
    }

    #[test]
    fn corrupt_length_is_rejected() {
        let mut a = pad(b"hi").unwrap();
        a[0] = 0xff;
        assert_eq!(unpad(&a), Err(CryptoError::InvalidLength));
    }
}
