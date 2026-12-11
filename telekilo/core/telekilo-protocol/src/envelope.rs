use telekilo_crypto::{pow, CryptoError};

pub const ENVELOPE_VERSION: u8 = 1;
pub const ENVELOPE_HEADER_LEN: usize = 1 + 1 + 16 + 16 + 8 + 1 + 8 + 4;
pub const MAX_BODY: usize = 1 << 18;

pub const KIND_SEALED: u8 = 0;
pub const KIND_RECEIPT: u8 = 1;
pub const KIND_CONTROL: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub version: u8,
    pub kind: u8,
    pub id: [u8; 16],
    pub tag: [u8; 16],
    pub expires_at: u64,
    pub difficulty: u8,
    pub counter: u64,
    pub body: Vec<u8>,
}

impl Envelope {
    pub fn new(kind: u8, tag: [u8; 16], body: Vec<u8>, expires_at: u64, difficulty: u8) -> Self {
        let id = telekilo_crypto::random_bytes::<16>();
        let mut envelope = Self {
            version: ENVELOPE_VERSION,
            kind,
            id,
            tag,
            expires_at,
            difficulty,
            counter: 0,
            body,
        };
        if difficulty > 0 {
            envelope.counter = pow::stamp(&envelope.pow_seed(), difficulty);
        }
        envelope
    }

    pub fn pow_seed(&self) -> Vec<u8> {
        let mut seed = Vec::with_capacity(33);
        seed.extend_from_slice(&self.id);
        seed.extend_from_slice(&self.tag);
        seed.push(self.kind);
        seed
    }

    pub fn verify_pow(&self) -> bool {
        pow::verify(&self.pow_seed(), self.difficulty, self.counter)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENVELOPE_HEADER_LEN + self.body.len());
        out.push(self.version);
        out.push(self.kind);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.tag);
        out.extend_from_slice(&self.expires_at.to_le_bytes());
        out.push(self.difficulty);
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.extend_from_slice(&(self.body.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < ENVELOPE_HEADER_LEN {
            return Err(ProtocolError::Malformed);
        }
        let mut off = 0usize;
        let version = bytes[off];
        off += 1;
        if version != ENVELOPE_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let kind = bytes[off];
        off += 1;
        if kind > KIND_CONTROL {
            return Err(ProtocolError::Malformed);
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&bytes[off..off + 16]);
        off += 16;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&bytes[off..off + 16]);
        off += 16;
        let expires_at = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let difficulty = bytes[off];
        off += 1;
        let counter = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let body_len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if body_len > MAX_BODY {
            return Err(ProtocolError::TooLarge);
        }
        if bytes.len() != off + body_len {
            return Err(ProtocolError::Malformed);
        }
        Ok(Self {
            version,
            kind,
            id,
            tag,
            expires_at,
            difficulty,
            counter,
            body: bytes[off..].to_vec(),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProtocolError {
    Malformed,
    TooLarge,
    UnsupportedVersion(u8),
    Crypto(CryptoError),
    Sticker(String),
}

impl core::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ProtocolError::Malformed => f.write_str("malformed frame"),
            ProtocolError::TooLarge => f.write_str("frame too large"),
            ProtocolError::UnsupportedVersion(v) => write!(f, "unsupported version {v}"),
            ProtocolError::Crypto(e) => write!(f, "crypto error: {e}"),
            ProtocolError::Sticker(s) => write!(f, "sticker error: {s}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<CryptoError> for ProtocolError {
    fn from(value: CryptoError) -> Self {
        ProtocolError::Crypto(value)
    }
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
