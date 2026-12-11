use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::aead::{open, seal};
use crate::identity::IdentitySecret;
use crate::kdf::{kdf_ck, kdf_rk};
use crate::prekey::{initiator_shared, responder_shared, PreKeyMessage, PREKEY_MESSAGE_LEN};
use crate::{random_bytes, CryptoError, Result, PROTOCOL_VERSION};

pub const MAX_SKIP: usize = 512;
pub const MAX_SKIPPED_AGE_SECS: u64 = 86_400;
pub const KIND_PREKEY: u8 = 0;
pub const KIND_NORMAL: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageWire {
    pub version: u8,
    pub prekey: Option<PreKeyMessage>,
    pub ratchet_pub: [u8; 32],
    pub pn: u32,
    pub n: u32,
    pub ciphertext: Vec<u8>,
}

impl MessageWire {
    pub fn kind(&self) -> u8 {
        if self.prekey.is_some() {
            KIND_PREKEY
        } else {
            KIND_NORMAL
        }
    }

    pub fn header_bytes(&self) -> Vec<u8> {
        let prekey_len = if self.prekey.is_some() { PREKEY_MESSAGE_LEN } else { 0 };
        let mut out = Vec::with_capacity(1 + 1 + prekey_len + 32 + 4 + 4);
        out.push(self.version);
        out.push(self.kind());
        if let Some(pk) = &self.prekey {
            out.extend_from_slice(&pk.to_bytes());
        }
        out.extend_from_slice(&self.ratchet_pub);
        out.extend_from_slice(&self.pn.to_le_bytes());
        out.extend_from_slice(&self.n.to_le_bytes());
        out
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.header_bytes();
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut off = 0usize;
        if bytes.len() < 2 {
            return Err(CryptoError::InvalidLength);
        }
        let version = bytes[off];
        if version != PROTOCOL_VERSION {
            return Err(CryptoError::InvalidVersion);
        }
        off += 1;
        let kind = bytes[off];
        off += 1;
        let prekey = match kind {
            KIND_PREKEY => {
                if bytes.len() < off + PREKEY_MESSAGE_LEN {
                    return Err(CryptoError::InvalidLength);
                }
                let pk = PreKeyMessage::from_bytes(&bytes[off..off + PREKEY_MESSAGE_LEN])?;
                off += PREKEY_MESSAGE_LEN;
                Some(pk)
            }
            KIND_NORMAL => None,
            _ => return Err(CryptoError::InvalidVersion),
        };
        if bytes.len() < off + 32 + 4 + 4 + 4 {
            return Err(CryptoError::InvalidLength);
        }
        let mut ratchet_pub = [0u8; 32];
        ratchet_pub.copy_from_slice(&bytes[off..off + 32]);
        off += 32;
        let mut pn = [0u8; 4];
        pn.copy_from_slice(&bytes[off..off + 4]);
        off += 4;
        let mut n = [0u8; 4];
        n.copy_from_slice(&bytes[off..off + 4]);
        off += 4;
        let mut ct_len = [0u8; 4];
        ct_len.copy_from_slice(&bytes[off..off + 4]);
        off += 4;
        let ct_len = u32::from_le_bytes(ct_len) as usize;
        if bytes.len() != off + ct_len {
            return Err(CryptoError::InvalidLength);
        }
        Ok(Self {
            version,
            prekey,
            ratchet_pub,
            pn: u32::from_le_bytes(pn),
            n: u32::from_le_bytes(n),
            ciphertext: bytes[off..].to_vec(),
        })
    }
}

#[derive(Clone)]
struct SkippedKey {
    dh: [u8; 32],
    n: u32,
    message_key: [u8; 32],
    created_at: u64,
}

#[derive(Clone)]
pub struct Session {
    root_key: [u8; 32],
    dh_self: [u8; 32],
    dh_remote: [u8; 32],
    chain_send: Option<[u8; 32]>,
    chain_recv: Option<[u8; 32]>,
    n_send: u32,
    n_recv: u32,
    pn: u32,
    skipped: Vec<SkippedKey>,
    pending_prekey: Option<PreKeyMessage>,
    established_at: u64,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.root_key.zeroize();
        self.dh_self.zeroize();
        if let Some(c) = self.chain_send.as_mut() {
            c.zeroize();
        }
        if let Some(c) = self.chain_recv.as_mut() {
            c.zeroize();
        }
        for sk in self.skipped.iter_mut() {
            sk.message_key.zeroize();
        }
    }
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Session(n_send={}, n_recv={}, skipped={}, prekey={})",
            self.n_send,
            self.n_recv,
            self.skipped.len(),
            self.pending_prekey.is_some()
        )
    }
}

fn dh(secret: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32]> {
    let s = StaticSecret::from(*secret);
    let p = PublicKey::from(*public);
    let shared = s.diffie_hellman(&p);
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey);
    }
    Ok(*shared.as_bytes())
}

impl Session {
    pub fn start_initiator(
        identity: &IdentitySecret,
        bundle: &crate::prekey::PreKeyBundle,
        now: u64,
    ) -> Result<(Self, PreKeyMessage)> {
        let ephemeral_bytes = random_bytes::<32>();
        let ephemeral = StaticSecret::from(ephemeral_bytes);
        let (shared, prekey_msg) = initiator_shared(identity, bundle, &ephemeral)?;
        let ratchet_bytes = random_bytes::<32>();
        let dh_out = dh(&ratchet_bytes, bundle.signed_prekey.as_bytes())?;
        let (root_key, chain_send) = kdf_rk(&shared, &dh_out);
        let session = Self {
            root_key,
            dh_self: ratchet_bytes,
            dh_remote: *bundle.signed_prekey.as_bytes(),
            chain_send: Some(chain_send),
            chain_recv: None,
            n_send: 0,
            n_recv: 0,
            pn: 0,
            skipped: Vec::new(),
            pending_prekey: Some(prekey_msg.clone()),
            established_at: now,
        };
        Ok((session, prekey_msg))
    }

    pub fn start_responder(
        identity: &IdentitySecret,
        signed_prekey: &StaticSecret,
        one_time_prekey: Option<&StaticSecret>,
        message: &PreKeyMessage,
        ratchet_pub: [u8; 32],
        now: u64,
    ) -> Result<Self> {
        let shared = responder_shared(identity, signed_prekey, one_time_prekey, message)?;
        let spk_bytes = signed_prekey.to_bytes();
        let dh_out = dh(&spk_bytes, &ratchet_pub)?;
        let (root_key, chain_recv) = kdf_rk(&shared, &dh_out);
        Ok(Self {
            root_key,
            dh_self: spk_bytes,
            dh_remote: ratchet_pub,
            chain_send: None,
            chain_recv: Some(chain_recv),
            n_send: 0,
            n_recv: 0,
            pn: 0,
            skipped: Vec::new(),
            pending_prekey: None,
            established_at: now,
        })
    }

    pub fn from_prekey_wire(
        identity: &IdentitySecret,
        signed_prekey: &StaticSecret,
        one_time_prekey: Option<&StaticSecret>,
        wire: &MessageWire,
        now: u64,
    ) -> Result<Self> {
        let prekey = wire.prekey.as_ref().ok_or(CryptoError::UnknownPreKey)?;
        Self::start_responder(
            identity,
            signed_prekey,
            one_time_prekey,
            prekey,
            wire.ratchet_pub,
            now,
        )
    }

    pub fn has_session(&self) -> bool {
        self.chain_recv.is_some() || self.chain_send.is_some()
    }

    pub fn is_initiator(&self) -> bool {
        self.pending_prekey.is_some()
    }

    pub fn pending_prekey(&self) -> Option<&PreKeyMessage> {
        self.pending_prekey.as_ref()
    }

    pub fn local_ratchet_public(&self) -> [u8; 32] {
        PublicKey::from(&StaticSecret::from(self.dh_self)).to_bytes()
    }

    pub fn remote_ratchet(&self) -> [u8; 32] {
        self.dh_remote
    }

    pub fn sending_index(&self) -> u32 {
        self.n_send
    }

    pub fn expire_skipped(&mut self, now: u64) {
        let cutoff = now.saturating_sub(MAX_SKIPPED_AGE_SECS);
        self.skipped.retain(|sk| sk.created_at >= cutoff);
    }

    fn skip_message_keys(&mut self, until: u32, now: u64) -> Result<()> {
        let chain = match self.chain_recv {
            Some(c) => c,
            None => return Ok(()),
        };
        let mut chain = chain;
        if self.n_recv + MAX_SKIP as u32 <= until {
            return Err(CryptoError::TooManySkipped);
        }
        while self.n_recv < until {
            let (mk, next) = kdf_ck(&chain);
            self.skipped.push(SkippedKey {
                dh: self.dh_remote,
                n: self.n_recv,
                message_key: mk,
                created_at: now,
            });
            chain = next;
            self.n_recv += 1;
        }
        if self.skipped.len() > MAX_SKIP * 2 {
            self.skipped.drain(..self.skipped.len() - MAX_SKIP);
        }
        self.chain_recv = Some(chain);
        Ok(())
    }

    fn dh_ratchet(&mut self, remote_pub: [u8; 32]) -> Result<()> {
        self.pn = self.n_send;
        self.n_send = 0;
        self.n_recv = 0;
        self.dh_remote = remote_pub;
        let dh_out = dh(&self.dh_self, &self.dh_remote)?;
        let (root, chain_recv) = kdf_rk(&self.root_key, &dh_out);
        self.root_key = root;
        self.chain_recv = Some(chain_recv);
        self.dh_self = random_bytes::<32>();
        let dh_out2 = dh(&self.dh_self, &self.dh_remote)?;
        let (root2, chain_send) = kdf_rk(&self.root_key, &dh_out2);
        self.root_key = root2;
        self.chain_send = Some(chain_send);
        Ok(())
    }

    fn take_skipped(&mut self, dh_pub: &[u8; 32], n: u32) -> Option<[u8; 32]> {
        let idx = self
            .skipped
            .iter()
            .position(|sk| sk.n == n && &sk.dh == dh_pub)?;
        let mut sk = self.skipped.remove(idx);
        let key = sk.message_key;
        sk.message_key.zeroize();
        Some(key)
    }

    pub fn encrypt(&mut self, plaintext: &[u8], ad: &[u8]) -> Result<Vec<u8>> {
        if self.chain_send.is_none() {
            self.dh_self = random_bytes::<32>();
            let dh_out = dh(&self.dh_self, &self.dh_remote)?;
            let (root, chain_send) = kdf_rk(&self.root_key, &dh_out);
            self.root_key = root;
            self.chain_send = Some(chain_send);
        }
        let chain = self.chain_send.ok_or(CryptoError::InvalidKey)?;
        let (message_key, next_chain) = kdf_ck(&chain);
        self.chain_send = Some(next_chain);
        let wire = MessageWire {
            version: PROTOCOL_VERSION,
            prekey: self.pending_prekey.clone(),
            ratchet_pub: PublicKey::from(&StaticSecret::from(self.dh_self)).to_bytes(),
            pn: self.pn,
            n: self.n_send,
            ciphertext: Vec::new(),
        };
        let header = wire.header_bytes();
        let mut ad_full = Vec::with_capacity(header.len() + ad.len());
        ad_full.extend_from_slice(&header);
        ad_full.extend_from_slice(ad);
        let ciphertext = seal(&message_key, &ad_full, plaintext)?;
        self.n_send += 1;
        Ok(MessageWire {
            ciphertext,
            ..wire
        }
        .to_bytes())
    }

    pub fn decrypt(&mut self, bytes: &[u8], ad: &[u8], now: u64) -> Result<Vec<u8>> {
        let wire = MessageWire::from_bytes(bytes)?;
        self.expire_skipped(now);
        let header = wire.header_bytes();
        let mut ad_full = Vec::with_capacity(header.len() + ad.len());
        ad_full.extend_from_slice(&header);
        ad_full.extend_from_slice(ad);

        if wire.ratchet_pub != self.dh_remote {
            self.skip_message_keys(wire.pn, now)?;
            self.dh_ratchet(wire.ratchet_pub)?;
        }
        self.pending_prekey = None;

        if let Some(key) = self.take_skipped(&wire.ratchet_pub, wire.n) {
            return open(&key, &ad_full, &wire.ciphertext);
        }
        if wire.n < self.n_recv {
            return Err(CryptoError::Replay);
        }
        self.skip_message_keys(wire.n, now)?;
        let chain = self.chain_recv.ok_or(CryptoError::DecryptFailed)?;
        let (message_key, next_chain) = kdf_ck(&chain);
        self.chain_recv = Some(next_chain);
        self.n_recv = wire.n + 1;
        open(&message_key, &ad_full, &wire.ciphertext)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(1u8);
        out.extend_from_slice(&self.root_key);
        out.extend_from_slice(&self.dh_self);
        out.extend_from_slice(&self.dh_remote);
        match self.chain_send {
            Some(c) => {
                out.push(1);
                out.extend_from_slice(&c);
            }
            None => out.push(0),
        }
        match self.chain_recv {
            Some(c) => {
                out.push(1);
                out.extend_from_slice(&c);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.n_send.to_le_bytes());
        out.extend_from_slice(&self.n_recv.to_le_bytes());
        out.extend_from_slice(&self.pn.to_le_bytes());
        out.extend_from_slice(&self.established_at.to_le_bytes());
        out.extend_from_slice(&(self.skipped.len() as u32).to_le_bytes());
        for sk in &self.skipped {
            out.extend_from_slice(&sk.dh);
            out.extend_from_slice(&sk.n.to_le_bytes());
            out.extend_from_slice(&sk.message_key);
            out.extend_from_slice(&sk.created_at.to_le_bytes());
        }
        match &self.pending_prekey {
            Some(pk) => {
                out.push(1);
                out.extend_from_slice(&pk.to_bytes());
            }
            None => out.push(0),
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut off = 0usize;
        let take = |n: usize, off: &mut usize| -> Result<&[u8]> {
            if bytes.len() < *off + n {
                return Err(CryptoError::InvalidLength);
            }
            let s = &bytes[*off..*off + n];
            *off += n;
            Ok(s)
        };
        if take(1, &mut off)?[0] != 1 {
            return Err(CryptoError::InvalidVersion);
        }
        let mut root_key = [0u8; 32];
        root_key.copy_from_slice(take(32, &mut off)?);
        let mut dh_self = [0u8; 32];
        dh_self.copy_from_slice(take(32, &mut off)?);
        let mut dh_remote = [0u8; 32];
        dh_remote.copy_from_slice(take(32, &mut off)?);
        let mut chain_send = None;
        if take(1, &mut off)?[0] == 1 {
            let mut c = [0u8; 32];
            c.copy_from_slice(take(32, &mut off)?);
            chain_send = Some(c);
        }
        let mut chain_recv = None;
        if take(1, &mut off)?[0] == 1 {
            let mut c = [0u8; 32];
            c.copy_from_slice(take(32, &mut off)?);
            chain_recv = Some(c);
        }
        let n_send = u32::from_le_bytes(take(4, &mut off)?.try_into().unwrap());
        let n_recv = u32::from_le_bytes(take(4, &mut off)?.try_into().unwrap());
        let pn = u32::from_le_bytes(take(4, &mut off)?.try_into().unwrap());
        let established_at = u64::from_le_bytes(take(8, &mut off)?.try_into().unwrap());
        let skipped_len = u32::from_le_bytes(take(4, &mut off)?.try_into().unwrap()) as usize;
        let mut skipped = Vec::with_capacity(skipped_len.min(MAX_SKIP * 2));
        for _ in 0..skipped_len {
            let mut dh = [0u8; 32];
            dh.copy_from_slice(take(32, &mut off)?);
            let n = u32::from_le_bytes(take(4, &mut off)?.try_into().unwrap());
            let mut message_key = [0u8; 32];
            message_key.copy_from_slice(take(32, &mut off)?);
            let created_at = u64::from_le_bytes(take(8, &mut off)?.try_into().unwrap());
            skipped.push(SkippedKey {
                dh,
                n,
                message_key,
                created_at,
            });
        }
        let pending_prekey = if take(1, &mut off)?[0] == 1 {
            Some(PreKeyMessage::from_bytes(take(PREKEY_MESSAGE_LEN, &mut off)?)?)
        } else {
            None
        };
        Ok(Self {
            root_key,
            dh_self,
            dh_remote,
            chain_send,
            chain_recv,
            n_send,
            n_recv,
            pn,
            skipped,
            pending_prekey,
            established_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prekey::PreKeyBundle;
    use x25519_dalek::PublicKey as XPublic;

    fn pair() -> (Session, Session, IdentitySecret) {
        let alice = IdentitySecret::from_seed(&[11u8; 32]);
        let bob = IdentitySecret::from_seed(&[22u8; 32]);
        let spk = StaticSecret::from([33u8; 32]);
        let opk = StaticSecret::from([44u8; 32]);
        let bundle = PreKeyBundle::create(
            &bob,
            &spk,
            Some(&XPublic::from(&opk)),
            [0u8; 16],
            0,
            0,
        );
        let (alice_s, prekey) = Session::start_initiator(&alice, &bundle, 0).unwrap();
        let bob_s = Session::start_responder(
            &bob,
            &spk,
            Some(&opk),
            &prekey,
            alice_s.local_ratchet_public(),
            0,
        )
        .unwrap();
        (alice_s, bob_s, bob)
    }

    #[test]
    fn conversation_both_directions() {
        let (mut alice, mut bob, _) = pair();
        let w = alice.encrypt(b"hi bob", b"ad").unwrap();
        assert_eq!(bob.decrypt(&w, b"ad", 0).unwrap(), b"hi bob");
        let w = bob.encrypt(b"hi alice", b"ad").unwrap();
        assert_eq!(alice.decrypt(&w, b"ad", 0).unwrap(), b"hi alice");
        for i in 0..10 {
            let text = format!("ping {i}");
            let w = alice.encrypt(text.as_bytes(), b"ad").unwrap();
            assert_eq!(bob.decrypt(&w, b"ad", 0).unwrap(), text.as_bytes());
            let w = bob.encrypt(text.as_bytes(), b"ad").unwrap();
            assert_eq!(alice.decrypt(&w, b"ad", 0).unwrap(), text.as_bytes());
        }
    }

    #[test]
    fn out_of_order_delivery_works() {
        let (mut alice, mut bob, _) = pair();
        let w1 = alice.encrypt(b"one", b"").unwrap();
        let w2 = alice.encrypt(b"two", b"").unwrap();
        let w3 = alice.encrypt(b"three", b"").unwrap();
        assert_eq!(bob.decrypt(&w3, b"", 0).unwrap(), b"three");
        assert_eq!(bob.decrypt(&w1, b"", 0).unwrap(), b"one");
        assert_eq!(bob.decrypt(&w2, b"", 0).unwrap(), b"two");
    }

    #[test]
    fn replayed_and_tampered_messages_are_rejected() {
        let (mut alice, mut bob, _) = pair();
        let w = alice.encrypt(b"once", b"").unwrap();
        assert_eq!(bob.decrypt(&w, b"", 0).unwrap(), b"once");
        assert_eq!(bob.decrypt(&w, b"", 0), Err(CryptoError::Replay));

        let w2 = alice.encrypt(b"tamper", b"").unwrap();
        let mut bad = w2.clone();
        let idx = bad.len() - 1;
        bad[idx] ^= 0x40;
        assert_eq!(bob.decrypt(&bad, b"", 0), Err(CryptoError::DecryptFailed));
    }

    #[test]
    fn wrong_associated_data_fails() {
        let (mut alice, mut bob, _) = pair();
        let w = alice.encrypt(b"secret", b"ad-a").unwrap();
        assert_eq!(bob.decrypt(&w, b"ad-b", 0), Err(CryptoError::DecryptFailed));
    }

    #[test]
    fn session_survives_serialization() {
        let (mut alice, mut bob, _) = pair();
        let w = alice.encrypt(b"before save", b"").unwrap();
        assert_eq!(bob.decrypt(&w, b"", 0).unwrap(), b"before save");
        let saved = alice.to_bytes();
        let mut restored = Session::from_bytes(&saved).unwrap();
        let w = restored.encrypt(b"after save", b"").unwrap();
        assert_eq!(bob.decrypt(&w, b"", 0).unwrap(), b"after save");
    }

    #[test]
    fn prekey_header_present_until_reply() {
        let (mut alice, mut bob, _) = pair();
        let w = alice.encrypt(b"hello", b"").unwrap();
        let parsed = MessageWire::from_bytes(&w).unwrap();
        assert!(parsed.prekey.is_some());
        assert_eq!(parsed.kind(), KIND_PREKEY);
        bob.decrypt(&w, b"", 0).unwrap();
        let reply = bob.encrypt(b"hey", b"").unwrap();
        let parsed_reply = MessageWire::from_bytes(&reply).unwrap();
        assert!(parsed_reply.prekey.is_none());
        alice.decrypt(&reply, b"", 0).unwrap();
        let w2 = alice.encrypt(b"second", b"").unwrap();
        assert!(MessageWire::from_bytes(&w2).unwrap().prekey.is_none());
    }

    #[test]
    fn max_skip_guard_triggers() {
        let (mut alice, mut bob, _) = pair();
        let mut last = Vec::new();
        for _ in 0..(MAX_SKIP + 5) {
            last = alice.encrypt(b"gap", b"").unwrap();
        }
        assert_eq!(bob.decrypt(&last, b"", 0), Err(CryptoError::TooManySkipped));
    }
}
