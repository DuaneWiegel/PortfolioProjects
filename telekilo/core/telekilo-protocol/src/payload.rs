use crate::envelope::ProtocolError;

pub const PAYLOAD_VERSION: u8 = 1;
pub const MAX_PAYLOAD: usize = 64 * 1024;

pub const KIND_TEXT: u8 = 0;
pub const KIND_STICKER: u8 = 1;
pub const KIND_REACTION: u8 = 2;
pub const KIND_RECEIPT: u8 = 3;
pub const KIND_TYPING: u8 = 4;
pub const KIND_EDIT: u8 = 5;
pub const KIND_DELETE: u8 = 6;
pub const KIND_POLL: u8 = 7;
pub const KIND_VOICE: u8 = 8;
pub const KIND_ATTACHMENT: u8 = 9;
pub const KIND_VERIFY: u8 = 10;
pub const KIND_CONTROL: u8 = 11;

const FIELD_TEXT: u8 = 1;
const FIELD_STICKER: u8 = 2;
const FIELD_REPLY_TO: u8 = 3;
const FIELD_TARGET: u8 = 4;
const FIELD_TTL: u8 = 5;
const FIELD_REACTION: u8 = 6;
const FIELD_TS: u8 = 7;
const TYPE_BYTES: u8 = 1;
const TYPE_U32: u8 = 2;
const TYPE_U64: u8 = 3;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Payload {
    pub kind: u8,
    pub text: Option<String>,
    pub sticker: Option<String>,
    pub reply_to: Option<[u8; 16]>,
    pub target: Option<[u8; 16]>,
    pub ttl_secs: Option<u32>,
    pub reaction: Option<String>,
    pub client_ts: Option<u64>,
    pub extra: Vec<(u8, Vec<u8>)>,
}

impl Payload {
    pub fn text(kind: u8, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: Some(text.into()),
            ..Default::default()
        }
    }

    pub fn sticker(id: impl Into<String>) -> Self {
        Self {
            kind: KIND_STICKER,
            sticker: Some(id.into()),
            ..Default::default()
        }
    }

    pub fn reaction(target: [u8; 16], emoji: impl Into<String>) -> Self {
        Self {
            kind: KIND_REACTION,
            target: Some(target),
            reaction: Some(emoji.into()),
            ..Default::default()
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut fields: Vec<(u8, u8, Vec<u8>)> = Vec::new();
        if let Some(t) = &self.text {
            fields.push((FIELD_TEXT, TYPE_BYTES, t.as_bytes().to_vec()));
        }
        if let Some(s) = &self.sticker {
            fields.push((FIELD_STICKER, TYPE_BYTES, s.as_bytes().to_vec()));
        }
        if let Some(r) = &self.reply_to {
            fields.push((FIELD_REPLY_TO, TYPE_BYTES, r.to_vec()));
        }
        if let Some(t) = &self.target {
            fields.push((FIELD_TARGET, TYPE_BYTES, t.to_vec()));
        }
        if let Some(ttl) = self.ttl_secs {
            fields.push((FIELD_TTL, TYPE_U32, ttl.to_le_bytes().to_vec()));
        }
        if let Some(r) = &self.reaction {
            fields.push((FIELD_REACTION, TYPE_BYTES, r.as_bytes().to_vec()));
        }
        if let Some(ts) = self.client_ts {
            fields.push((FIELD_TS, TYPE_U64, ts.to_le_bytes().to_vec()));
        }
        for (id, value) in &self.extra {
            if *id < FIELD_TS + 1 {
                continue;
            }
            fields.push((*id, TYPE_BYTES, value.clone()));
        }

        let mut out = Vec::with_capacity(4 + fields.iter().map(|f| f.2.len() + 4).sum::<usize>());
        out.push(PAYLOAD_VERSION);
        out.push(self.kind);
        out.extend_from_slice(&(fields.len() as u16).to_le_bytes());
        for (id, ty, value) in fields {
            if value.len() > MAX_PAYLOAD {
                return Err(ProtocolError::TooLarge);
            }
            out.push(id);
            out.push(ty);
            out.extend_from_slice(&(value.len() as u16).to_le_bytes());
            out.extend_from_slice(&value);
        }
        if out.len() > MAX_PAYLOAD {
            return Err(ProtocolError::TooLarge);
        }
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < 4 || bytes.len() > MAX_PAYLOAD {
            return Err(ProtocolError::Malformed);
        }
        if bytes[0] != PAYLOAD_VERSION {
            return Err(ProtocolError::UnsupportedVersion(bytes[0]));
        }
        let kind = bytes[1];
        let count = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        let mut off = 4usize;
        let mut payload = Payload {
            kind,
            ..Default::default()
        };
        for _ in 0..count {
            if bytes.len() < off + 4 {
                return Err(ProtocolError::Malformed);
            }
            let id = bytes[off];
            let ty = bytes[off + 1];
            let len = u16::from_le_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
            off += 4;
            if bytes.len() < off + len {
                return Err(ProtocolError::Malformed);
            }
            let value = &bytes[off..off + len];
            off += len;
            match (id, ty) {
                (FIELD_TEXT, TYPE_BYTES) => {
                    payload.text = Some(utf8(value)?);
                }
                (FIELD_STICKER, TYPE_BYTES) => {
                    payload.sticker = Some(utf8(value)?);
                }
                (FIELD_REPLY_TO, TYPE_BYTES) if len == 16 => {
                    let mut v = [0u8; 16];
                    v.copy_from_slice(value);
                    payload.reply_to = Some(v);
                }
                (FIELD_TARGET, TYPE_BYTES) if len == 16 => {
                    let mut v = [0u8; 16];
                    v.copy_from_slice(value);
                    payload.target = Some(v);
                }
                (FIELD_TTL, TYPE_U32) if len == 4 => {
                    payload.ttl_secs = Some(u32::from_le_bytes(value.try_into().unwrap()));
                }
                (FIELD_REACTION, TYPE_BYTES) => {
                    payload.reaction = Some(utf8(value)?);
                }
                (FIELD_TS, TYPE_U64) if len == 8 => {
                    payload.client_ts = Some(u64::from_le_bytes(value.try_into().unwrap()));
                }
                (other, TYPE_BYTES) => payload.extra.push((other, value.to_vec())),
                _ => return Err(ProtocolError::Malformed),
            }
        }
        if off != bytes.len() {
            return Err(ProtocolError::Malformed);
        }
        Ok(payload)
    }

    pub fn summary(&self) -> String {
        match self.kind {
            KIND_TEXT => self.text.clone().unwrap_or_default(),
            KIND_STICKER => format!("[sticker {}]", self.sticker.clone().unwrap_or_default()),
            KIND_REACTION => format!("[reaction {}]", self.reaction.clone().unwrap_or_default()),
            KIND_RECEIPT => "[delivered]".to_string(),
            KIND_TYPING => "[typing]".to_string(),
            KIND_EDIT => format!("[edited] {}", self.text.clone().unwrap_or_default()),
            KIND_DELETE => "[deleted]".to_string(),
            KIND_POLL => format!("[poll] {}", self.text.clone().unwrap_or_default()),
            KIND_VOICE => "[voice note]".to_string(),
            KIND_ATTACHMENT => "[attachment]".to_string(),
            KIND_VERIFY => "[verification]".to_string(),
            _ => "[control]".to_string(),
        }
    }
}

fn utf8(bytes: &[u8]) -> Result<String, ProtocolError> {
    std::str::from_utf8(bytes)
        .map(|s| s.to_string())
        .map_err(|_| ProtocolError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_fields() {
        let payload = Payload {
            kind: KIND_TEXT,
            text: Some("hello ☕".into()),
            sticker: Some("cute/blob-wave".into()),
            reply_to: Some([3u8; 16]),
            target: Some([4u8; 16]),
            ttl_secs: Some(600),
            reaction: Some("💖".into()),
            client_ts: Some(1_700_000_000),
            extra: vec![(20, b"future-field".to_vec())],
        };
        let bytes = payload.to_bytes().unwrap();
        let parsed = Payload::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, payload);
    }

    #[test]
    fn rejects_truncated_and_trailing_data() {
        let payload = Payload::text(KIND_TEXT, "abcdef");
        let mut bytes = payload.to_bytes().unwrap();
        bytes.pop();
        assert_eq!(Payload::from_bytes(&bytes), Err(ProtocolError::Malformed));
        let mut extra = payload.to_bytes().unwrap();
        extra.push(0);
        assert_eq!(Payload::from_bytes(&extra), Err(ProtocolError::Malformed));
    }

    #[test]
    fn rejects_unknown_type() {
        let mut bytes = Payload::text(KIND_TEXT, "x").to_bytes().unwrap();
        bytes[5] = 9;
        assert_eq!(Payload::from_bytes(&bytes), Err(ProtocolError::Malformed));
    }

    #[test]
    fn summaries_are_human_readable() {
        assert_eq!(Payload::text(KIND_TEXT, "hi").summary(), "hi");
        assert!(Payload::sticker("cute/blob").summary().contains("sticker"));
    }
}
