pub mod aead;
pub mod identity;
pub mod kdf;
pub mod onion;
pub mod pad;
pub mod pow;
pub mod prekey;
pub mod ratchet;
pub mod safety;
pub mod tag;

pub use aead::{open, seal, seal_with_nonce};
pub use identity::{IdentityPublic, IdentitySecret};
pub use kdf::{hkdf_sha256, hmac_sha256};
pub use pow::{stamp as pow_stamp, verify as pow_verify};
pub use prekey::{PreKeyBundle, PreKeyMessage};
pub use ratchet::{MessageWire, Session};
pub use tag::{tag_for_epoch, TAG_EPOCH_SECS};

pub const PROTOCOL_VERSION: u8 = 1;

#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    InvalidKey,
    InvalidSignature,
    InvalidLength,
    InvalidVersion,
    DecryptFailed,
    UnknownPreKey,
    TooManySkipped,
    Replay,
    MessageTooLarge,
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            CryptoError::InvalidKey => "invalid key",
            CryptoError::InvalidSignature => "invalid signature",
            CryptoError::InvalidLength => "invalid length",
            CryptoError::InvalidVersion => "unsupported protocol version",
            CryptoError::DecryptFailed => "authentication failed",
            CryptoError::UnknownPreKey => "unknown pre-key",
            CryptoError::TooManySkipped => "too many skipped message keys",
            CryptoError::Replay => "replayed message",
            CryptoError::MessageTooLarge => "message too large",
        };
        f.write_str(s)
    }
}

impl std::error::Error for CryptoError {}

pub type Result<T> = core::result::Result<T, CryptoError>;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).expect("os randomness unavailable");
    out
}
