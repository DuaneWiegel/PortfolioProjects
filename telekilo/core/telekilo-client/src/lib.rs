pub mod attachment;
pub mod features;
pub mod store;
pub mod vault;

use std::path::Path;

use serde::{Deserialize, Serialize};
use telekilo_crypto::prekey::PreKeyBundle;
use telekilo_crypto::ratchet::MessageWire;
use telekilo_crypto::pad::{pad, unpad};
use telekilo_crypto::tag::{epoch_for, tags_near};
use telekilo_crypto::{
    safety, tag_for_epoch, IdentityPublic, IdentitySecret, Session, TAG_EPOCH_SECS,
};
use telekilo_protocol::payload::Payload;
use telekilo_protocol::sealed::{self, SealedInner};
use telekilo_protocol::{now_unix, Envelope};
use x25519_dalek::{PublicKey, StaticSecret};

pub use features::{catalogue, FeatureConfig, FeatureInfo};
pub use store::{
    Contact, OutboxItem, PollState, StoredAttachment, StoredMessage, Store, STORE_VERSION,
};
pub use vault::{KdfParams, Vault};

pub const ONETIME_PREKEY_COUNT: usize = 32;
pub const DEFAULT_ENVELOPE_TTL: u64 = 7 * 86_400;
pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug)]
pub enum ClientError {
    Vault(&'static str),
    Io(String),
    Crypto(telekilo_crypto::CryptoError),
    Protocol(telekilo_protocol::ProtocolError),
    Malformed(&'static str),
    UnknownContact(String),
    Blocked(String),
    FeatureDisabled(&'static str),
    Store(String),
}

impl core::fmt::Display for ClientError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ClientError::Vault(m) => write!(f, "vault error: {m}"),
            ClientError::Io(m) => write!(f, "io error: {m}"),
            ClientError::Crypto(e) => write!(f, "crypto error: {e}"),
            ClientError::Protocol(e) => write!(f, "protocol error: {e}"),
            ClientError::Malformed(m) => write!(f, "malformed: {m}"),
            ClientError::UnknownContact(h) => write!(f, "unknown contact {h}"),
            ClientError::Blocked(h) => write!(f, "contact {h} is blocked"),
            ClientError::FeatureDisabled(name) => write!(f, "feature disabled: {name}"),
            ClientError::Store(m) => write!(f, "store error: {m}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<telekilo_crypto::CryptoError> for ClientError {
    fn from(value: telekilo_crypto::CryptoError) -> Self {
        ClientError::Crypto(value)
    }
}

impl From<telekilo_protocol::ProtocolError> for ClientError {
    fn from(value: telekilo_protocol::ProtocolError) -> Self {
        ClientError::Protocol(value)
    }
}

pub type Result<T> = core::result::Result<T, ClientError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub peer: String,
    pub message_id: String,
    pub tag: [u8; 16],
    pub envelope: Vec<u8>,
    pub expires_at: u64,
    pub scheduled_for: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub peer: String,
    pub peer_alias: String,
    pub message_id: String,
    pub payload: Payload,
    pub ts: u64,
    pub expires_at: u64,
    pub duplicate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Poll {
    pub question: String,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Vote {
    pub option: u32,
}

pub struct Messenger {
    store: Store,
    identity: IdentitySecret,
    signed_prekey: StaticSecret,
    params: KdfParams,
}

impl Messenger {
    pub fn create(path: &Path, passphrase: &str, config: FeatureConfig) -> Result<Self> {
        config.validate().map_err(ClientError::FeatureDisabled)?;
        let identity = IdentitySecret::generate();
        let signed_prekey = StaticSecret::from(telekilo_crypto::random_bytes::<32>());
        let mut store = Store::default();
        store.device_id = telekilo_crypto::random_bytes::<16>().to_vec();
        store.identity = identity.to_bytes().to_vec();
        store.signed_prekey_secret = signed_prekey.to_bytes().to_vec();
        store.features = config;
        for id in 0..ONETIME_PREKEY_COUNT {
            let secret = StaticSecret::from(telekilo_crypto::random_bytes::<32>());
            store.one_time_prekeys.push(store::OneTimePreKey {
                id: id as u32,
                public: PublicKey::from(&secret).as_bytes().to_vec(),
                secret: secret.to_bytes().to_vec(),
                used: false,
            });
        }
        let messenger = Self {
            store,
            identity,
            signed_prekey,
            params: KdfParams::default(),
        };
        messenger.save(path, passphrase)?;
        Ok(messenger)
    }

    pub fn open(path: &Path, passphrase: &str) -> Result<Self> {
        let params = KdfParams::default();
        let messenger = Self::open_with_params(path, passphrase, params)?;
        Ok(messenger)
    }

    pub fn open_with_params(path: &Path, passphrase: &str, params: KdfParams) -> Result<Self> {
        let plain = Vault::read(path, passphrase, &params)?;
        let json = std::str::from_utf8(&plain)
            .map_err(|_| ClientError::Vault("store is not utf8"))?
            .to_string();
        let store = Store::from_json(&json).map_err(|e| ClientError::Store(e.to_string()))?;
        if store.version != STORE_VERSION {
            return Err(ClientError::Store("unsupported store version".into()));
        }
        if store.identity.len() != 64 || store.signed_prekey_secret.len() != 32 {
            return Err(ClientError::Store("corrupt identity material".into()));
        }
        let mut identity_bytes = [0u8; 64];
        identity_bytes.copy_from_slice(&store.identity);
        let identity = IdentitySecret::from_bytes(&identity_bytes);
        let mut spk_bytes = [0u8; 32];
        spk_bytes.copy_from_slice(&store.signed_prekey_secret);
        let signed_prekey = StaticSecret::from(spk_bytes);
        Ok(Self {
            store,
            identity,
            signed_prekey,
            params,
        })
    }

    pub fn save(&self, path: &Path, passphrase: &str) -> Result<()> {
        Vault::write(path, passphrase, self.store.to_json().as_bytes(), &self.params)
    }

    pub fn with_fast_kdf(mut self, params: KdfParams) -> Self {
        self.params = params;
        self
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut Store {
        &mut self.store
    }

    pub fn features(&self) -> &FeatureConfig {
        &self.store.features
    }

    pub fn features_mut(&mut self) -> &mut FeatureConfig {
        &mut self.store.features
    }

    pub fn identity(&self) -> IdentityPublic {
        self.identity.public()
    }

    pub fn handle(&self) -> String {
        self.identity.public().handle_hex()
    }

    pub fn tag_key(&self) -> [u8; 32] {
        self.identity.tag_key()
    }

    pub fn current_tag(&self) -> [u8; 16] {
        tag_for_epoch(&self.identity.tag_key(), epoch_for(now_unix()))
    }

    pub fn poll_tags(&self) -> Vec<([u8; 16], u32)> {
        tags_near(&self.identity.tag_key(), epoch_for(now_unix()))
    }

    pub fn bundle(&self) -> PreKeyBundle {
        let opk = self.store.unused_prekey().map(|p| {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&p.public);
            PublicKey::from(bytes)
        });
        let now = now_unix();
        PreKeyBundle::create(
            &self.identity,
            &self.signed_prekey,
            opk.as_ref(),
            tag_for_epoch(&self.identity.tag_key(), epoch_for(now)),
            epoch_for(now),
            now,
        )
    }

    pub fn bundle_bytes(&self) -> Vec<u8> {
        self.bundle().to_bytes()
    }

    pub fn add_contact(&mut self, bundle: &PreKeyBundle, alias: &str) -> Result<Contact> {
        bundle.verify()?;
        let handle = bundle.identity.handle_hex();
        let contact = Contact {
            handle: handle.clone(),
            identity: bundle.identity.to_bytes().to_vec(),
            bundle: Some(bundle.to_bytes()),
            verified: false,
            blocked: false,
            alias: alias.to_string(),
            ttl_secs: self.store.features.disappearing_default_secs,
            added_at: now_unix(),
            last_seen_bundle: bundle.published_at,
        };
        self.store.upsert_contact(contact.clone());
        Ok(contact)
    }

    pub fn add_contact_bytes(&mut self, bundle_bytes: &[u8], alias: &str) -> Result<Contact> {
        let bundle = PreKeyBundle::from_bytes(bundle_bytes)?;
        self.add_contact(&bundle, alias)
    }

    pub fn refresh_bundle(&mut self, bundle_bytes: &[u8]) -> Result<()> {
        let bundle = PreKeyBundle::from_bytes(bundle_bytes)?;
        let handle = bundle.identity.handle_hex();
        if let Some(contact) = self.store.contact_mut(&handle) {
            if contact.identity != bundle.identity.to_bytes() {
                return Err(ClientError::Crypto(telekilo_crypto::CryptoError::InvalidKey));
            }
            contact.bundle = Some(bundle.to_bytes());
            contact.last_seen_bundle = now_unix();
        }
        Ok(())
    }

    pub fn contact_bundle(&self, handle: &str) -> Result<PreKeyBundle> {
        let contact = self
            .store
            .contact(handle)
            .ok_or_else(|| ClientError::UnknownContact(handle.to_string()))?;
        let bytes = contact
            .bundle
            .as_ref()
            .ok_or_else(|| ClientError::UnknownContact(handle.to_string()))?;
        Ok(PreKeyBundle::from_bytes(bytes)?)
    }

    pub fn safety_number(&self, handle: &str) -> Result<String> {
        let contact = self
            .store
            .contact(handle)
            .ok_or_else(|| ClientError::UnknownContact(handle.to_string()))?;
        let peer = IdentityPublic::from_bytes(&contact.identity)?;
        Ok(safety::safety_number(&self.identity.public(), &peer))
    }

    pub fn verify_contact(&mut self, handle: &str) -> Result<()> {
        let contact = self
            .store
            .contact_mut(handle)
            .ok_or_else(|| ClientError::UnknownContact(handle.to_string()))?;
        contact.verified = true;
        Ok(())
    }

    pub fn block_contact(&mut self, handle: &str) -> Result<()> {
        let contact = self
            .store
            .contact_mut(handle)
            .ok_or_else(|| ClientError::UnknownContact(handle.to_string()))?;
        contact.blocked = true;
        Ok(())
    }

    fn session_ad(peer: &IdentityPublic, own: &IdentityPublic) -> Vec<u8> {
        let mut ad = Vec::with_capacity(40);
        ad.extend_from_slice(b"telekilo-ad-v1");
        if own.handle() <= peer.handle() {
            ad.extend_from_slice(&own.handle());
            ad.extend_from_slice(&peer.handle());
        } else {
            ad.extend_from_slice(&peer.handle());
            ad.extend_from_slice(&own.handle());
        }
        ad
    }

    fn ttl_for(&self, handle: &str, requested: Option<u32>) -> u32 {
        if let Some(ttl) = requested {
            return ttl;
        }
        self.store
            .contact(handle)
            .map(|c| c.ttl_secs)
            .unwrap_or(self.store.features.disappearing_default_secs)
    }

    fn seal_for(
        &mut self,
        peer: &str,
        payload: &Payload,
    ) -> Result<(Vec<u8>, [u8; 16], [u8; 16], u64)> {
        let contact = self
            .store
            .contact(peer)
            .ok_or_else(|| ClientError::UnknownContact(peer.to_string()))?
            .clone();
        if contact.blocked {
            return Err(ClientError::Blocked(peer.to_string()));
        }
        if self.store.features.require_verified_contacts && !contact.verified {
            return Err(ClientError::FeatureDisabled("contact not verified"));
        }
        let bundle = PreKeyBundle::from_bytes(
            contact
                .bundle
                .as_ref()
                .ok_or_else(|| ClientError::UnknownContact(peer.to_string()))?,
        )?;
        let peer_identity = IdentityPublic::from_bytes(&contact.identity)?;
        let mut session = match self.store.session(peer) {
            Some(stored) => Session::from_bytes(&stored.state)?,
            None => Session::start_initiator(&self.identity, &bundle, now_unix())?.0,
        };
        let padded = pad(&payload.to_bytes()?)?;
        let ad = Self::session_ad(&peer_identity, &self.identity.public());
        let wire = session.encrypt(&padded, &ad)?;
        self.store.set_session(peer, session.to_bytes());

        let ttl = self.ttl_for(peer, payload.ttl_secs);
        let now = now_unix();
        let expires_at = if ttl == 0 {
            now + DEFAULT_ENVELOPE_TTL
        } else {
            now + ttl as u64
        };
        let inner = SealedInner {
            sender: self.identity.public(),
            bundle: Some(self.bundle()),
            ratchet_wire: wire,
        };
        let sealed = sealed::seal(&bundle.identity, &inner, expires_at)?;
        let envelope = Envelope::new(
            telekilo_protocol::KIND_SEALED,
            bundle.delivery_tag,
            sealed.body,
            expires_at,
            self.store.features.pow_difficulty,
        );
        Ok((envelope.to_bytes(), envelope.tag, envelope.id, expires_at))
    }

    pub fn send(&mut self, peer: &str, payload: Payload) -> Result<Outgoing> {
        let (envelope, tag, envelope_id, expires_at) = self.seal_for(peer, &payload)?;
        let message_id = hex::encode(envelope_id);
        let summary = payload.summary();
        let ttl = self.ttl_for(peer, payload.ttl_secs);
        let now = now_unix();
        self.store.messages.push(StoredMessage {
            id: message_id.clone(),
            peer: peer.to_string(),
            outgoing: true,
            payload: payload.to_bytes()?,
            summary,
            ts: now,
            expires_at: if ttl == 0 { 0 } else { now + ttl as u64 },
            thread: payload.target.map(hex::encode),
            reply_to: payload.reply_to.map(hex::encode),
            state: "queued".into(),
            envelope_id: String::new(),
            revision: 1,
            edited: false,
            deleted: false,
        });
        self.store.outbox_push(OutboxItem {
            id: message_id.clone(),
            peer: peer.to_string(),
            payload: payload.to_bytes()?,
            scheduled_for: now,
            attempts: 0,
            envelope: Some(envelope.clone()),
            created_at: now,
        });
        Ok(Outgoing {
            peer: peer.to_string(),
            message_id,
            tag,
            envelope,
            expires_at,
            scheduled_for: now,
        })
    }

    pub fn send_text(&mut self, peer: &str, text: &str) -> Result<Outgoing> {
        self.send(peer, Payload::text(telekilo_protocol::KIND_TEXT, text))
    }

    pub fn send_sticker(&mut self, peer: &str, sticker_id: &str) -> Result<Outgoing> {
        self.send(peer, Payload::sticker(sticker_id))
    }

    pub fn send_reaction(&mut self, peer: &str, message_id: &str, emoji: &str) -> Result<Outgoing> {
        let target = message_target(message_id)?;
        self.send(peer, Payload::reaction(target, emoji))
    }

    pub fn schedule_text(&mut self, peer: &str, text: &str, at: u64) -> Result<Outgoing> {
        if !self.store.features.scheduled_send {
            return Err(ClientError::FeatureDisabled("scheduled_send"));
        }
        let mut outgoing = self.send_text(peer, text)?;
        outgoing.scheduled_for = at;
        if let Some(item) = self.store.outbox.iter_mut().find(|o| o.id == outgoing.message_id) {
            item.scheduled_for = at;
        }
        Ok(outgoing)
    }

    pub fn fanout(&mut self, peers: &[String], payload: Payload) -> Result<Vec<Outgoing>> {
        if !self.store.features.multi_device_sync {
            return Err(ClientError::FeatureDisabled("multi_device_sync"));
        }
        peers.iter().map(|peer| self.send(peer, payload.clone())).collect()
    }

    pub fn edit_message(&mut self, message_id: &str, new_text: &str) -> Result<Outgoing> {
        if !self.store.features.message_editing {
            return Err(ClientError::FeatureDisabled("message_editing"));
        }
        let message = self
            .store
            .message(message_id)
            .ok_or(ClientError::Malformed("unknown message"))?
            .clone();
        let target = message_target(&message.id)?;
        let mut payload = Payload::text(telekilo_protocol::KIND_EDIT, new_text);
        payload.target = Some(target);
        let outgoing = self.send(&message.peer, payload)?;
        if let Some(stored) = self.store.message_mut(message_id) {
            stored.summary = format!("[edited] {new_text}");
            stored.revision += 1;
            stored.edited = true;
        }
        Ok(outgoing)
    }

    pub fn delete_message(&mut self, message_id: &str) -> Result<Outgoing> {
        let message = self
            .store
            .message(message_id)
            .ok_or(ClientError::Malformed("unknown message"))?
            .clone();
        let target = message_target(&message.id)?;
        let mut payload = Payload::text(telekilo_protocol::KIND_DELETE, "");
        payload.target = Some(target);
        let outgoing = self.send(&message.peer, payload)?;
        self.store.messages.retain(|m| m.id != message_id);
        Ok(outgoing)
    }

    pub fn create_poll(&mut self, peer: &str, question: &str, options: &[&str]) -> Result<Outgoing> {
        if !self.store.features.polls {
            return Err(ClientError::FeatureDisabled("polls"));
        }
        if options.len() < 2 || options.len() > 10 {
            return Err(ClientError::Malformed("poll option count"));
        }
        let poll = Poll {
            question: question.to_string(),
            options: options.iter().map(|s| s.to_string()).collect(),
        };
        let json = serde_json::to_string(&poll).map_err(|_| ClientError::Malformed("poll"))?;
        let mut payload = Payload::text(telekilo_protocol::KIND_POLL, json);
        payload.client_ts = Some(now_unix());
        let outgoing = self.send(peer, payload)?;
        self.store.polls.push(PollState {
            id: outgoing.message_id.clone(),
            question: poll.question,
            options: poll.options,
            votes: Vec::new(),
        });
        Ok(outgoing)
    }

    pub fn vote(&mut self, peer: &str, poll_id: &str, option: u32) -> Result<Outgoing> {
        let vote = Vote { option };
        let json = serde_json::to_string(&vote).map_err(|_| ClientError::Malformed("vote"))?;
        let mut payload = Payload::text(telekilo_protocol::PAYLOAD_CONTROL, json);
        payload.target = Some(message_target(poll_id)?);
        payload.extra.push((30, b"vote".to_vec()));
        self.send(peer, payload)
    }

    pub fn unbundle_poll(payload: &Payload) -> Option<Poll> {
        if payload.kind != telekilo_protocol::KIND_POLL {
            return None;
        }
        serde_json::from_str(payload.text.as_deref()?).ok()
    }

    pub fn record_vote(store: &mut Store, poll_id: &str, voter: &str, option: u32) {
        if let Some(poll) = store.poll_mut(poll_id) {
            if option as usize >= poll.options.len() {
                return;
            }
            match poll.votes.iter_mut().find(|(v, _)| v == voter) {
                Some((_, o)) => *o = option,
                None => poll.votes.push((voter.to_string(), option)),
            }
        }
    }

    pub fn tally(store: &Store, poll_id: &str) -> Vec<(String, u32)> {
        let poll = match store.polls.iter().find(|p| p.id == poll_id) {
            Some(p) => p,
            None => return Vec::new(),
        };
        let mut counts: Vec<(String, u32)> = poll
            .options
            .iter()
            .map(|option| (option.clone(), 0u32))
            .collect();
        for (_, option) in &poll.votes {
            if let Some(slot) = counts.get_mut(*option as usize) {
                slot.1 += 1;
            }
        }
        counts
    }

    pub fn receive(&mut self, envelope_bytes: &[u8]) -> Result<Received> {
        let envelope = Envelope::from_bytes(envelope_bytes)?;
        let key = hex::encode(envelope.id);
        let now = now_unix();
        let own_tags: Vec<[u8; 16]> = tags_near(&self.identity.tag_key(), epoch_for(now))
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        if !own_tags.contains(&envelope.tag) {
            return Err(ClientError::Malformed("envelope not addressed to this device"));
        }
        if envelope.expires_at != 0 && envelope.expires_at < now {
            return Err(ClientError::Malformed("envelope expired"));
        }
        let inner = sealed::open(&self.identity, &envelope.body, envelope.expires_at)?;
        let peer = inner.sender.handle_hex();
        if self.store.contact(&peer).is_none() {
            if self.store.features.require_verified_contacts {
                return Err(ClientError::UnknownContact(peer));
            }
            self.store.upsert_contact(Contact {
                handle: peer.clone(),
                identity: inner.sender.to_bytes().to_vec(),
                bundle: inner.bundle.as_ref().map(|b| b.to_bytes()),
                verified: false,
                blocked: false,
                alias: String::new(),
                ttl_secs: self.store.features.disappearing_default_secs,
                added_at: now,
                last_seen_bundle: 0,
            });
        } else if let Some(contact) = self.store.contact_mut(&peer) {
            if contact.blocked {
                return Err(ClientError::Blocked(peer));
            }
            if contact.identity != inner.sender.to_bytes() {
                return Err(ClientError::Crypto(telekilo_crypto::CryptoError::InvalidKey));
            }
            if let Some(bundle) = inner.bundle.as_ref() {
                contact.bundle = Some(bundle.to_bytes());
            }
        }

        let wire = MessageWire::from_bytes(&inner.ratchet_wire)?;
        let ad = Self::session_ad(&inner.sender, &self.identity.public());
        let mut session = match self.store.session(&peer) {
            Some(stored) => Session::from_bytes(&stored.state)?,
            None => self.build_responder_session(&wire)?,
        };
        let plain = match session.decrypt(&inner.ratchet_wire, &ad, now) {
            Ok(plain) => {
                self.store.set_session(&peer, session.to_bytes());
                plain
            }
            Err(first_error) => {
                if wire.prekey.is_some() {
                    let mut retry = self.build_responder_session(&wire)?;
                    let plain = retry.decrypt(&inner.ratchet_wire, &ad, now)?;
                    self.store.set_session(&peer, retry.to_bytes());
                    plain
                } else {
                    return Err(ClientError::Crypto(first_error));
                }
            }
        };
        let payload = Payload::from_bytes(&unpad(&plain)?)?;

        let duplicate = !self.store.mark_seen(&key);
        let alias = self
            .store
            .contact(&peer)
            .map(|c| c.alias.clone())
            .unwrap_or_default();
        if duplicate {
            return Ok(Received {
                peer,
                peer_alias: alias,
                message_id: String::new(),
                payload,
                ts: now,
                expires_at: 0,
                duplicate: true,
            });
        }

        let ttl = self.ttl_for(&peer, payload.ttl_secs);
        let expires_at = if ttl == 0 { 0 } else { now + ttl as u64 };
        let envelope_message_id = hex::encode(envelope.id);
        let message_id = match payload.kind {
            telekilo_protocol::KIND_EDIT | telekilo_protocol::KIND_DELETE => payload
                .target
                .map(hex::encode)
                .unwrap_or_else(|| envelope_message_id.clone()),
            _ => envelope_message_id.clone(),
        };

        if payload.kind == telekilo_protocol::KIND_REACTION {
            let summary = format!(
                "reacted {}",
                payload.reaction.clone().unwrap_or_default()
            );
            self.store.messages.push(StoredMessage {
                id: format!("{envelope_message_id}-r"),
                peer: peer.clone(),
                outgoing: false,
                payload: payload.to_bytes()?,
                summary,
                ts: now,
                expires_at,
                thread: payload.target.map(hex::encode),
                reply_to: payload.target.map(hex::encode),
                state: "received".into(),
                envelope_id: key,
                revision: 1,
                edited: false,
                deleted: false,
            });
        } else if payload.kind == telekilo_protocol::PAYLOAD_CONTROL {
            if let (Some(target), Some(index)) = (
                payload.target,
                payload
                    .extra
                    .iter()
                    .find(|(id, _)| *id == 42)
                    .map(|(_, v)| u32::from_le_bytes(v[..4].try_into().unwrap_or([0; 4]))),
            ) {
                if let Some((_, data)) = payload.extra.iter().find(|(id, _)| *id == 43) {
                    self.accept_chunk(&peer, &hex::encode(target), index, data.clone())?;
                }
            }
            if payload.extra.iter().any(|(id, v)| *id == 30 && v == b"vote") {
                if let (Some(target), Some(text)) = (payload.target, payload.text.as_deref()) {
                    if let Ok(vote) = serde_json::from_str::<Vote>(text) {
                        Self::record_vote(&mut self.store, &hex::encode(target), &peer, vote.option);
                    }
                }
            }
        } else {
            if payload.kind == telekilo_protocol::KIND_EDIT {
                if let Some(target) = payload.target {
                    let target_id = hex::encode(target);
                    if let Some(message) = self.store.message_mut(&target_id) {
                        message.summary = payload.summary();
                        message.revision += 1;
                        message.edited = true;
                    }
                }
            }
            if payload.kind == telekilo_protocol::KIND_DELETE {
                if let Some(target) = payload.target {
                    let target_id = hex::encode(target);
                    self.store.messages.retain(|m| m.id != target_id);
                }
                return Ok(Received {
                    peer,
                    peer_alias: alias,
                    message_id,
                    payload,
                    ts: now,
                    expires_at,
                    duplicate: false,
                });
            }
            if payload.kind == telekilo_protocol::KIND_EDIT {
                return Ok(Received {
                    peer,
                    peer_alias: alias,
                    message_id,
                    payload,
                    ts: now,
                    expires_at,
                    duplicate: false,
                });
            }
            if payload.kind == telekilo_protocol::KIND_ATTACHMENT {
                self.accept_manifest(&payload, &peer)?;
            }
            if let Some(poll) = Self::unbundle_poll(&payload) {
                if self.store.poll_mut(&message_id).is_none() {
                    self.store.polls.push(PollState {
                        id: message_id.clone(),
                        question: poll.question,
                        options: poll.options,
                        votes: Vec::new(),
                    });
                }
            }
            self.store.messages.push(StoredMessage {
                id: message_id.clone(),
                peer: peer.clone(),
                outgoing: false,
                payload: payload.to_bytes()?,
                summary: payload.summary(),
                ts: now,
                expires_at,
                thread: payload.reply_to.map(hex::encode),
                reply_to: payload.reply_to.map(hex::encode),
                state: "received".into(),
                envelope_id: key,
                revision: 1,
                edited: false,
                deleted: false,
            });
        }
        Ok(Received {
            peer,
            peer_alias: alias,
            message_id,
            payload,
            ts: now,
            expires_at,
            duplicate: false,
        })
    }

    fn build_responder_session(&mut self, wire: &MessageWire) -> Result<Session> {
        let prekey = wire
            .prekey
            .as_ref()
            .ok_or(ClientError::Malformed("no pre-key in first message"))?;
        let opk_public = prekey.one_time_prekey.as_ref().map(|p| p.as_bytes().to_vec());
        let (opk_secret, opk_id) = match opk_public {
            Some(public) => {
                let stored = self
                    .store
                    .prekey_by_public(&public)
                    .ok_or(ClientError::Malformed("unknown one-time pre-key"))?
                    .clone();
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(&stored.secret);
                (Some(StaticSecret::from(bytes)), Some(stored.id))
            }
            None => (None, None),
        };
        let session = Session::start_responder(
            &self.identity,
            &self.signed_prekey,
            opk_secret.as_ref(),
            prekey,
            wire.ratchet_pub,
            now_unix(),
        )?;
        if let Some(id) = opk_id {
            self.store.consume_prekey(id);
        }
        Ok(session)
    }

    pub fn sweep(&mut self) -> usize {
        let now = now_unix();
        let purged = self.store.purge_expired(now);
        self.store.attachments.retain(|a| a.created_at + 86_400 > now);
        purged
    }

    pub fn due(&self) -> Vec<OutboxItem> {
        self.store.due_outbox(now_unix())
    }

    pub fn mark_sent(&mut self, message_id: &str) {
        self.store.outbox_remove(message_id);
        if let Some(message) = self.store.message_mut(message_id) {
            message.state = "sent".into();
        }
    }

    pub fn purge_expired_outbox(&mut self, older_than: u64) {
        let now = now_unix();
        self.store
            .outbox
            .retain(|o| now.saturating_sub(o.created_at) < older_than);
    }

    pub fn file_attachment(
        &mut self,
        peer: &str,
        name: &str,
        mime: &str,
        data: &[u8],
    ) -> Result<Vec<Outgoing>> {
        if data.len() > self.store.features.max_attachment_bytes as usize {
            return Err(ClientError::Malformed("attachment too large"));
        }
        let sealed = attachment::seal_bytes(name, mime, data, attachment::DEFAULT_CHUNK)?;
        let mut manifest_payload = Payload::text(
            telekilo_protocol::KIND_ATTACHMENT,
            hex::encode(sealed.manifest.to_bytes()),
        );
        manifest_payload.client_ts = Some(now_unix());
        manifest_payload.extra.push((41, sealed.chunks.len().to_le_bytes().to_vec()));
        let mut sent = vec![self.send(peer, manifest_payload)?];
        for (index, chunk) in sealed.chunks.iter().enumerate() {
            let mut payload = Payload::text(telekilo_protocol::PAYLOAD_CONTROL, "");
            payload.target = Some(sealed.manifest.id);
            payload.extra.push((42, (index as u32).to_le_bytes().to_vec()));
            payload.extra.push((43, chunk.clone()));
            sent.push(self.send(peer, payload)?);
        }
        Ok(sent)
    }

    pub fn open_attachment(&self, payload: &Payload) -> Result<Vec<u8>> {
        if payload.kind != telekilo_protocol::KIND_ATTACHMENT {
            return Err(ClientError::Malformed("not an attachment"));
        }
        let manifest_bytes = hex::decode(payload.text.clone().unwrap_or_default())
            .map_err(|_| ClientError::Malformed("attachment manifest"))?;
        let manifest = attachment::AttachmentManifest::from_bytes(&manifest_bytes)?;
        let instance = self
            .store
            .attachments
            .iter()
            .find(|a| a.id == hex::encode(manifest.id))
            .ok_or(ClientError::Malformed("attachment body not received"))?;
        if instance.chunks.len() != manifest.chunk_count as usize {
            return Err(ClientError::Malformed("attachment incomplete"));
        }
        let mut ordered: Vec<(u32, Vec<u8>)> = instance.chunks.clone();
        ordered.sort_by_key(|(index, _)| *index);
        let chunks: Vec<Vec<u8>> = ordered.into_iter().map(|(_, data)| data).collect();
        attachment::reassemble(&manifest, &chunks)
    }

    pub fn accept_manifest(&mut self, payload: &Payload, peer: &str) -> Result<String> {
        let manifest_bytes = hex::decode(payload.text.clone().unwrap_or_default())
            .map_err(|_| ClientError::Malformed("attachment manifest"))?;
        let manifest = attachment::AttachmentManifest::from_bytes(&manifest_bytes)?;
        let id = hex::encode(manifest.id);
        if self.store.attachment_mut(&id).is_none() {
            self.store.attachments.push(StoredAttachment {
                id: id.clone(),
                peer: peer.to_string(),
                name: manifest.name.clone(),
                mime: manifest.mime.clone(),
                total_len: manifest.total_len,
                chunk_count: manifest.chunk_count,
                chunk_size: manifest.chunk_size,
                received: Vec::new(),
                chunks: Vec::new(),
                manifest: manifest_bytes,
                created_at: now_unix(),
            });
        }
        Ok(id)
    }

    pub fn accept_chunk(
        &mut self,
        peer: &str,
        attachment_id: &str,
        index: u32,
        data: Vec<u8>,
    ) -> Result<bool> {
        let id = attachment_id.to_string();
        if self.store.attachment_mut(&id).is_none() {
            self.store.attachments.push(StoredAttachment {
                id: id.clone(),
                peer: peer.to_string(),
                name: String::new(),
                mime: String::new(),
                total_len: 0,
                chunk_count: 0,
                chunk_size: 0,
                received: Vec::new(),
                chunks: Vec::new(),
                manifest: Vec::new(),
                created_at: now_unix(),
            });
        }
        let stored = self
            .store
            .attachment_mut(&id)
            .ok_or(ClientError::Malformed("attachment"))?;
        if !stored.received.contains(&index) {
            stored.received.push(index);
            stored.chunks.push((index, data));
        }
        Ok(stored.chunk_count > 0 && stored.chunks.len() as u32 >= stored.chunk_count)
    }

    pub fn rotate_burner(&mut self, path: &Path, passphrase: &str) -> Result<()> {
        self.identity = IdentitySecret::generate();
        self.store.identity = self.identity.to_bytes().to_vec();
        self.store.sessions.clear();
        self.store.device_id = telekilo_crypto::random_bytes::<16>().to_vec();
        self.save(path, passphrase)
    }

    pub fn panic_wipe(&mut self, path: &Path) -> Result<()> {
        self.store = Store::default();
        self.identity = IdentitySecret::generate();
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("tmp"));
        Ok(())
    }

    pub fn privacy_report(&self) -> Vec<(String, String)> {
        let features = &self.store.features;
        vec![
            ("identity".into(), self.handle()),
            ("current_tag".into(), hex::encode(self.current_tag())),
            (
                "tag_rotates_in".into(),
                format!("{}s", TAG_EPOCH_SECS - now_unix() % TAG_EPOCH_SECS),
            ),
            ("privacy_score".into(), format!("{}/100", features.privacy_score())),
            ("sealed_sender".into(), "always on".into()),
            ("presence".into(), features.presence.to_string()),
            ("read_receipts".into(), features.read_receipts.to_string()),
            ("typing".into(), features.typing_indicators.to_string()),
            ("telemetry".into(), "never".into()),
            (
                "disappearing_default".into(),
                format!("{}s", features.disappearing_default_secs),
            ),
            ("onion_hops".into(), features.onion_hops.to_string()),
            ("pow_difficulty".into(), features.pow_difficulty.to_string()),
        ]
    }
}

fn message_target(id: &str) -> Result<[u8; 16]> {
    let bytes = hex::decode(id).map_err(|_| ClientError::Malformed("message id"))?;
    if bytes.len() != 16 {
        return Err(ClientError::Malformed("message id length"));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}
