use crate::kdf::hmac_sha256;

pub const TAG_EPOCH_SECS: u64 = 300;
pub const TAG_LEN: usize = 16;
pub const TAG_WINDOW: u32 = 2;

pub fn epoch_for(unix_secs: u64) -> u32 {
    (unix_secs / TAG_EPOCH_SECS) as u32
}

pub fn tag_for_epoch(tag_key: &[u8; 32], epoch: u32) -> [u8; TAG_LEN] {
    let mut msg = Vec::with_capacity(24);
    msg.extend_from_slice(b"telekilo-tag-v1");
    msg.extend_from_slice(&epoch.to_le_bytes());
    let mac = hmac_sha256(tag_key, &msg);
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&mac[..TAG_LEN]);
    out
}

pub fn tags_near(tag_key: &[u8; 32], epoch: u32) -> Vec<([u8; TAG_LEN], u32)> {
    let mut out = Vec::with_capacity((TAG_WINDOW * 2 + 1) as usize);
    let start = epoch.saturating_sub(TAG_WINDOW);
    for e in start..=epoch + TAG_WINDOW {
        out.push((tag_for_epoch(tag_key, e), e));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_are_stable_and_epoch_scoped() {
        let key = [4u8; 32];
        assert_eq!(tag_for_epoch(&key, 10), tag_for_epoch(&key, 10));
        assert_ne!(tag_for_epoch(&key, 10), tag_for_epoch(&key, 11));
        assert_ne!(tag_for_epoch(&key, 10), tag_for_epoch(&[5u8; 32], 10));
    }

    #[test]
    fn epoch_buckets_by_five_minutes() {
        assert_eq!(epoch_for(0), 0);
        assert_eq!(epoch_for(299), 0);
        assert_eq!(epoch_for(300), 1);
    }

    #[test]
    fn window_covers_past_and_future() {
        let tags = tags_near(&[1u8; 32], 100);
        assert_eq!(tags.len(), 5);
        assert_eq!(tags[0].1, 98);
        assert_eq!(tags[4].1, 102);
    }
}
