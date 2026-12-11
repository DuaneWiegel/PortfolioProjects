use serde::{Deserialize, Serialize};
use telekilo_protocol::now_unix;

use crate::features::FeatureConfig;

pub const STORE_VERSION: u32 = 1;
pub const SEEN_CAP: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OneTimePreKey {
    pub id: u32,
    pub secret: Vec<u8>,
    pub public: Vec<u8>,
    pub used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Contact {
    pub handle: String,
    pub identity: Vec<u8>,
    pub bundle: Option<Vec<u8>>,
    pub verified: bool,
    pub blocked: bool,
    pub alias: String,
    pub ttl_secs: u32,
    pub added_at: u64,
    pub last_seen_bundle: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredMessage {
    pub id: String,
    pub peer: String,
    pub outgoing: bool,
    pub payload: Vec<u8>,
    pub summary: String,
    pub ts: u64,
    pub expires_at: u64,
    pub thread: Option<String>,
    pub reply_to: Option<String>,
    pub state: String,
    pub envelope_id: String,
    pub revision: u32,
    pub edited: bool,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredSession {
    pub peer: String,
    pub state: Vec<u8>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboxItem {
    pub id: String,
    pub peer: String,
    pub payload: Vec<u8>,
    pub scheduled_for: u64,
    pub attempts: u32,
    pub envelope: Option<Vec<u8>>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredAttachment {
    pub id: String,
    pub peer: String,
    pub name: String,
    pub mime: String,
    pub total_len: u32,
    pub chunk_count: u32,
    pub chunk_size: u32,
    pub received: Vec<u32>,
    pub chunks: Vec<(u32, Vec<u8>)>,
    pub manifest: Vec<u8>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PollState {
    pub id: String,
    pub question: String,
    pub options: Vec<String>,
    pub votes: Vec<(String, u32)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Store {
    pub version: u32,
    pub device_id: Vec<u8>,
    pub identity: Vec<u8>,
    pub signed_prekey_secret: Vec<u8>,
    pub one_time_prekeys: Vec<OneTimePreKey>,
    pub contacts: Vec<Contact>,
    pub messages: Vec<StoredMessage>,
    pub sessions: Vec<StoredSession>,
    pub outbox: Vec<OutboxItem>,
    pub attachments: Vec<StoredAttachment>,
    pub polls: Vec<PollState>,
    pub seen: Vec<String>,
    pub features: FeatureConfig,
    pub created_at: u64,
    pub next_message_seq: u64,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            version: STORE_VERSION,
            device_id: Vec::new(),
            identity: Vec::new(),
            signed_prekey_secret: Vec::new(),
            one_time_prekeys: Vec::new(),
            contacts: Vec::new(),
            messages: Vec::new(),
            sessions: Vec::new(),
            outbox: Vec::new(),
            attachments: Vec::new(),
            polls: Vec::new(),
            seen: Vec::new(),
            features: FeatureConfig::default(),
            created_at: now_unix(),
            next_message_seq: 1,
        }
    }
}

impl Store {
    pub fn contact(&self, handle: &str) -> Option<&Contact> {
        self.contacts.iter().find(|c| c.handle == handle)
    }

    pub fn contact_mut(&mut self, handle: &str) -> Option<&mut Contact> {
        self.contacts.iter_mut().find(|c| c.handle == handle)
    }

    pub fn upsert_contact(&mut self, contact: Contact) {
        match self.contact_mut(&contact.handle) {
            Some(existing) => {
                let verified = existing.verified;
                let added_at = existing.added_at;
                *existing = contact;
                existing.verified = verified;
                existing.added_at = added_at;
            }
            None => self.contacts.push(contact),
        }
    }

    pub fn session(&self, peer: &str) -> Option<&StoredSession> {
        self.sessions.iter().find(|s| s.peer == peer)
    }

    pub fn set_session(&mut self, peer: &str, state: Vec<u8>) {
        let now = now_unix();
        match self.sessions.iter_mut().find(|s| s.peer == peer) {
            Some(s) => {
                s.state = state;
                s.updated_at = now;
            }
            None => self.sessions.push(StoredSession {
                peer: peer.to_string(),
                state,
                updated_at: now,
            }),
        }
    }

    pub fn message(&self, id: &str) -> Option<&StoredMessage> {
        self.messages.iter().find(|m| m.id == id)
    }

    pub fn message_mut(&mut self, id: &str) -> Option<&mut StoredMessage> {
        self.messages.iter_mut().find(|m| m.id == id)
    }

    pub fn next_id(&mut self) -> String {
        self.next_message_seq += 1;
        hex::encode(telekilo_crypto::random_bytes::<16>())
    }

    pub fn mark_seen(&mut self, key: &str) -> bool {
        if self.seen.iter().any(|s| s == key) {
            return false;
        }
        self.seen.push(key.to_string());
        if self.seen.len() > SEEN_CAP {
            let drop_count = self.seen.len() - SEEN_CAP;
            self.seen.drain(..drop_count);
        }
        true
    }

    pub fn purge_expired(&mut self, now: u64) -> usize {
        let before = self.messages.len();
        self.messages
            .retain(|m| m.expires_at == 0 || m.expires_at > now);
        before - self.messages.len()
    }

    pub fn conversation(&self, peer: &str) -> Vec<StoredMessage> {
        let mut messages: Vec<StoredMessage> = self
            .messages
            .iter()
            .filter(|m| m.peer == peer)
            .cloned()
            .collect();
        messages.sort_by_key(|m| m.ts);
        messages
    }

    pub fn unused_prekey(&self) -> Option<&OneTimePreKey> {
        self.one_time_prekeys.iter().find(|p| !p.used)
    }

    pub fn prekey_by_public(&self, public: &[u8]) -> Option<&OneTimePreKey> {
        self.one_time_prekeys.iter().find(|p| p.public == public)
    }

    pub fn consume_prekey(&mut self, id: u32) {
        if let Some(p) = self.one_time_prekeys.iter_mut().find(|p| p.id == id) {
            p.used = true;
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("store serialises")
    }

    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    pub fn due_outbox(&self, now: u64) -> Vec<OutboxItem> {
        self.outbox
            .iter()
            .filter(|o| o.scheduled_for <= now)
            .cloned()
            .collect()
    }

    pub fn outbox_push(&mut self, item: OutboxItem) {
        self.outbox.retain(|o| o.id != item.id);
        self.outbox.push(item);
    }

    pub fn outbox_remove(&mut self, id: &str) {
        self.outbox.retain(|o| o.id != id);
    }

    pub fn attachment_mut(&mut self, id: &str) -> Option<&mut StoredAttachment> {
        self.attachments.iter_mut().find(|a| a.id == id)
    }

    pub fn poll_mut(&mut self, id: &str) -> Option<&mut PollState> {
        self.polls.iter_mut().find(|p| p.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact(handle: &str) -> Contact {
        Contact {
            handle: handle.into(),
            identity: vec![1, 2, 3],
            bundle: None,
            verified: false,
            blocked: false,
            alias: String::new(),
            ttl_secs: 0,
            added_at: 0,
            last_seen_bundle: 0,
        }
    }

    fn message(id: &str, peer: &str, ts: u64, expires_at: u64) -> StoredMessage {
        StoredMessage {
            id: id.into(),
            peer: peer.into(),
            outgoing: true,
            payload: vec![],
            summary: id.into(),
            ts,
            expires_at,
            thread: None,
            reply_to: None,
            state: "sent".into(),
            envelope_id: String::new(),
            revision: 1,
            edited: false,
            deleted: false,
        }
    }

    #[test]
    fn store_round_trips_through_json() {
        let mut store = Store::default();
        store.upsert_contact(contact("abc"));
        store.messages.push(message("m1", "abc", 10, 0));
        store.set_session("abc", vec![9; 40]);
        let json = store.to_json();
        let parsed = Store::from_json(&json).unwrap();
        assert_eq!(parsed, store);
    }

    #[test]
    fn verification_survives_contact_update() {
        let mut store = Store::default();
        let mut c = contact("abc");
        c.verified = true;
        store.upsert_contact(c);
        store.upsert_contact(contact("abc"));
        assert!(store.contact("abc").unwrap().verified);
    }

    #[test]
    fn seen_dedupes_and_caps() {
        let mut store = Store::default();
        assert!(store.mark_seen("a"));
        assert!(!store.mark_seen("a"));
        for i in 0..(SEEN_CAP + 10) {
            store.mark_seen(&format!("k{i}"));
        }
        assert!(store.seen.len() <= SEEN_CAP);
    }

    #[test]
    fn purge_removes_only_expired() {
        let mut store = Store::default();
        store.messages.push(message("old", "a", 1, 5));
        store.messages.push(message("new", "a", 1, 0));
        assert_eq!(store.purge_expired(10), 1);
        assert!(store.message("new").is_some());
        assert!(store.message("old").is_none());
    }

    #[test]
    fn conversation_is_sorted_by_time() {
        let mut store = Store::default();
        store.messages.push(message("b", "a", 20, 0));
        store.messages.push(message("a", "a", 10, 0));
        let conv = store.conversation("a");
        assert_eq!(conv[0].id, "a");
        assert_eq!(conv[1].id, "b");
    }

    #[test]
    fn outbox_only_returns_due_items() {
        let mut store = Store::default();
        for (id, at) in [("later", 100u64), ("now", 1u64)] {
            store.outbox_push(OutboxItem {
                id: id.into(),
                peer: "p".into(),
                payload: vec![],
                scheduled_for: at,
                attempts: 0,
                envelope: None,
                created_at: 0,
            });
        }
        let due = store.due_outbox(50);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, "now");
    }
}
