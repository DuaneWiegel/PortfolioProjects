use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeatureConfig {
    pub disappearing_default_secs: u32,
    pub sticker_packs: Vec<String>,
    pub onion_hops: u8,
    pub pow_difficulty: u8,
    pub sealed_sender: bool,
    pub read_receipts: bool,
    pub typing_indicators: bool,
    pub presence: bool,
    pub multi_device_sync: bool,
    pub require_verified_contacts: bool,
    pub spam_filter: bool,
    pub screenshot_warning: bool,
    pub duress_pin_enabled: bool,
    pub burner_rotation_secs: u64,
    pub max_attachment_bytes: u64,
    pub voice_notes: bool,
    pub polls: bool,
    pub threads: bool,
    pub message_editing: bool,
    pub scheduled_send: bool,
    pub offline_queue: bool,
    pub auto_wipe_after_failures: u32,
    pub link_previews: bool,
    pub telemetry: bool,
}

impl Default for FeatureConfig {
    fn default() -> Self {
        Self {
            disappearing_default_secs: 86_400,
            sticker_packs: vec!["cute-critters".into(), "flirty-hearts".into(), "hype-animated".into()],
            onion_hops: 0,
            pow_difficulty: 12,
            sealed_sender: true,
            read_receipts: false,
            typing_indicators: false,
            presence: false,
            multi_device_sync: true,
            require_verified_contacts: false,
            spam_filter: true,
            screenshot_warning: true,
            duress_pin_enabled: true,
            burner_rotation_secs: 0,
            max_attachment_bytes: 25 * 1024 * 1024,
            voice_notes: true,
            polls: true,
            threads: true,
            message_editing: true,
            scheduled_send: true,
            offline_queue: true,
            auto_wipe_after_failures: 10,
            link_previews: false,
            telemetry: false,
        }
    }
}

pub struct FeatureInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub default_on: bool,
    pub note: &'static str,
}

pub fn catalogue() -> &'static [FeatureInfo] {
    &[
        FeatureInfo { id: "sealed_sender", name: "Sealed sender", default_on: true, note: "relay sees only a rotating 16-byte tag" },
        FeatureInfo { id: "disappearing_messages", name: "Disappearing messages", default_on: true, note: "per-chat TTL, swept on read and on a timer" },
        FeatureInfo { id: "onion_paths", name: "Multi-hop onion paths", default_on: false, note: "wrap each envelope in up to 5 relay layers" },
        FeatureInfo { id: "pow_anti_abuse", name: "Proof-of-work anti-abuse", default_on: true, note: "hashcash stamps replace phone numbers and captchas" },
        FeatureInfo { id: "multi_device_sync", name: "Multi-device sync", default_on: true, note: "one ratchet per device, fan-out on send" },
        FeatureInfo { id: "sender_keys", name: "Per-chat sender keys", default_on: true, note: "group fan-out without repeated handshakes" },
        FeatureInfo { id: "safety_numbers", name: "Safety numbers", default_on: true, note: "12x5 digit fingerprint, verify out of band" },
        FeatureInfo { id: "panic_wipe", name: "Panic wipe", default_on: true, note: "duress pin destroys identity, sessions and history" },
        FeatureInfo { id: "burner_identity", name: "Burner identity rotation", default_on: false, note: "rotate identity on a timer or on demand" },
        FeatureInfo { id: "sticker_packs", name: "Sticker packs", default_on: true, note: "static and animated SVG packs, no tracking pixels" },
        FeatureInfo { id: "reactions", name: "Reactions", default_on: true, note: "emoji reactions carried inside the ratchet" },
        FeatureInfo { id: "threads", name: "Threads", default_on: true, note: "reply chains rooted at any message id" },
        FeatureInfo { id: "polls", name: "Polls", default_on: true, note: "encrypted tallies, no server-side counters" },
        FeatureInfo { id: "voice_notes", name: "Voice notes", default_on: true, note: "chunked, encrypted, expiring audio blobs" },
        FeatureInfo { id: "attachments", name: "Chunked attachments", default_on: true, note: "AES-grade AEAD chunks with per-file keys" },
        FeatureInfo { id: "scheduled_send", name: "Scheduled send", default_on: true, note: "outbox holds messages until a chosen time" },
        FeatureInfo { id: "offline_queue", name: "Offline queue", default_on: true, note: "retries with jitter, survives restarts" },
        FeatureInfo { id: "message_editing", name: "Edit and delete", default_on: true, note: "revision history you can burn" },
        FeatureInfo { id: "screenshot_warning", name: "Screenshot warning", default_on: true, note: "flags likely screen capture on supported clients" },
        FeatureInfo { id: "spam_filter", name: "Spam and stranger filter", default_on: true, note: "unknown senders must pass pow and allowlist" },
        FeatureInfo { id: "presence_off", name: "Presence off by default", default_on: true, note: "no online-status metadata unless you opt in" },
        FeatureInfo { id: "read_receipts_optin", name: "Opt-in read receipts", default_on: false, note: "off unless both sides enable them" },
        FeatureInfo { id: "typing_optin", name: "Opt-in typing signals", default_on: false, note: "leaks timing, so it is off by default" },
        FeatureInfo { id: "local_vault", name: "Encrypted local vault", default_on: true, note: "Argon2id + XChaCha20-Poly1305 at rest" },
    ]
}

impl FeatureConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.telemetry {
            return Err("telekilo ships with telemetry permanently disabled");
        }
        if self.onion_hops > 5 {
            return Err("onion hops capped at 5");
        }
        if self.pow_difficulty > 24 {
            return Err("pow difficulty capped at 24 bits");
        }
        if self.disappearing_default_secs > 30 * 86_400 {
            return Err("disappearing timer capped at 30 days");
        }
        if self.sticker_packs.len() > 32 {
            return Err("too many sticker packs");
        }
        Ok(())
    }

    pub fn privacy_score(&self) -> u8 {
        let mut score = 40u16;
        if self.sealed_sender {
            score += 10;
        }
        if !self.read_receipts {
            score += 8;
        }
        if !self.typing_indicators {
            score += 6;
        }
        if !self.presence {
            score += 8;
        }
        if self.onion_hops > 0 {
            score += 8;
        }
        if self.pow_difficulty >= 12 {
            score += 6;
        }
        if self.disappearing_default_secs > 0 {
            score += 6;
        }
        if self.require_verified_contacts {
            score += 8;
        }
        score.min(100) as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_private() {
        let config = FeatureConfig::default();
        config.validate().unwrap();
        assert!(!config.presence);
        assert!(!config.read_receipts);
        assert!(!config.typing_indicators);
        assert!(!config.telemetry);
        assert!(!config.link_previews);
        assert!(config.privacy_score() >= 70);
    }

    #[test]
    fn telemetry_cannot_be_enabled() {
        let mut config = FeatureConfig::default();
        config.telemetry = true;
        assert!(config.validate().is_err());
    }

    #[test]
    fn limits_are_enforced() {
        let mut config = FeatureConfig::default();
        config.onion_hops = 9;
        assert!(config.validate().is_err());
        config.onion_hops = 3;
        config.pow_difficulty = 30;
        assert!(config.validate().is_err());
    }

    #[test]
    fn catalogue_has_at_least_twenty_features() {
        assert!(catalogue().len() >= 20);
        assert!(catalogue()
            .iter()
            .all(|f| !f.id.is_empty() && !f.name.is_empty()));
    }

    #[test]
    fn privacy_score_reacts_to_settings() {
        let mut config = FeatureConfig::default();
        let base = config.privacy_score();
        config.read_receipts = true;
        let with_receipts = config.privacy_score();
        assert!(with_receipts < base);
        config.onion_hops = 3;
        assert!(config.privacy_score() > with_receipts);
    }
}
