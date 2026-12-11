pub mod envelope;
pub mod payload;
pub mod sealed;
pub mod sticker;

pub use envelope::{
    now_unix, Envelope, ProtocolError, ENVELOPE_VERSION, KIND_CONTROL, KIND_RECEIPT, KIND_SEALED,
    MAX_BODY,
};
pub use payload::{Payload, KIND_ATTACHMENT, KIND_DELETE, KIND_EDIT, KIND_POLL, KIND_REACTION,
    KIND_RECEIPT as PAYLOAD_RECEIPT, KIND_STICKER, KIND_TEXT, KIND_TYPING, KIND_VERIFY,
    KIND_VOICE};
pub use payload::KIND_CONTROL as PAYLOAD_CONTROL;
pub use sealed::{open as open_sealed, seal as seal_body, Sealed, SealedInner};
pub use sticker::{Sticker, StickerPack};

pub const PROTOCOL_NAME: &str = "telekilo/1";

pub fn feature_matrix() -> Vec<(&'static str, &'static str)> {
    vec![
        ("double_ratchet", "per-message forward secrecy and post-compromise recovery"),
        ("x3dh", "asynchronous session setup from signed pre-key bundles"),
        ("sealed_sender", "relay routes by rotating 16-byte tag, never by identity"),
        ("onion_paths", "optional multi-hop relay wrapping"),
        ("padding_buckets", "message length quantised into 7 buckets"),
        ("burnt_after_read", "per-conversation disappearing timers"),
        ("pow_anti_abuse", "hashcash stamps instead of phone numbers or captchas"),
        ("multi_device", "per-device ratchets with a sync channel"),
    ]
}
