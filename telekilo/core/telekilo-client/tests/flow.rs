use telekilo_client::{FeatureConfig, KdfParams, Messenger};
use telekilo_protocol::payload::Payload;
use telekilo_protocol::KIND_TEXT;

fn fast() -> KdfParams {
    KdfParams::fast_for_tests()
}

fn pair() -> (tempfile::TempDir, Messenger, Messenger, String) {
    let dir = tempfile::tempdir().unwrap();
    let alice_path = dir.path().join("alice.tkv");
    let bob_path = dir.path().join("bob.tkv");
    let mut alice = Messenger::create(&alice_path, "pw", FeatureConfig::default())
        .unwrap()
        .with_fast_kdf(fast());
    let mut bob = Messenger::create(&bob_path, "pw", FeatureConfig::default())
        .unwrap()
        .with_fast_kdf(fast());
    let bob_handle = bob.handle();
    alice.add_contact_bytes(&bob.bundle_bytes(), "bob").unwrap();
    bob.add_contact_bytes(&alice.bundle_bytes(), "alice").unwrap();
    (dir, alice, bob, bob_handle)
}

#[test]
fn text_conversation_round_trip() {
    let (_dir, mut alice, mut bob, bob_handle) = pair();
    let outgoing = alice.send_text(&bob_handle, "hello bob").unwrap();
    let received = bob.receive(&outgoing.envelope).unwrap();
    assert_eq!(received.payload.text.as_deref(), Some("hello bob"));
    assert!(!received.duplicate);
    assert_eq!(received.peer, alice.handle());

    let reply = bob.send_text(&alice.handle(), "hey alice").unwrap();
    let received = alice.receive(&reply.envelope).unwrap();
    assert_eq!(received.payload.text.as_deref(), Some("hey alice"));

    for i in 0..5 {
        let text = format!("message {i}");
        let out = alice.send_text(&bob_handle, &text).unwrap();
        assert_eq!(bob.receive(&out.envelope).unwrap().payload.text.unwrap(), text);
    }
    assert_eq!(bob.store().conversation(&alice.handle()).len(), 7);
}

#[test]
fn first_contact_can_reply_without_out_of_band_bundle() {
    let dir = tempfile::tempdir().unwrap();
    let mut alice = Messenger::create(&dir.path().join("a.tkv"), "pw", FeatureConfig::default())
        .unwrap()
        .with_fast_kdf(fast());
    let mut bob = Messenger::create(&dir.path().join("b.tkv"), "pw", FeatureConfig::default())
        .unwrap()
        .with_fast_kdf(fast());
    alice.add_contact_bytes(&bob.bundle_bytes(), "bob").unwrap();
    let first = alice.send_text(&bob.handle(), "hi first").unwrap();
    let received = bob.receive(&first.envelope).unwrap();
    assert_eq!(received.payload.text.as_deref(), Some("hi first"));
    let reply = bob
        .send_text(&alice.handle(), "hi back")
        .expect("recipient of a first message must be able to reply");
    let reply_received = alice.receive(&reply.envelope).unwrap();
    assert_eq!(reply_received.payload.text.as_deref(), Some("hi back"));
}

#[test]
fn replayed_envelope_is_flagged_as_duplicate() {
    let (_dir, mut alice, mut bob, bob_handle) = pair();
    let outgoing = alice.send_text(&bob_handle, "once").unwrap();
    assert!(!bob.receive(&outgoing.envelope).unwrap().duplicate);
    assert!(bob.receive(&outgoing.envelope).unwrap().duplicate);
    assert_eq!(bob.store().conversation(&alice.handle()).len(), 1);
}

#[test]
fn envelope_for_other_recipient_is_rejected() {
    let (_dir, mut alice, mut bob, bob_handle) = pair();
    let mut carol = Messenger::create(
        &_dir.path().join("carol.tkv"),
        "pw",
        FeatureConfig::default(),
    )
    .unwrap();
    let outgoing = alice.send_text(&bob_handle, "for bob only").unwrap();
    assert!(carol.receive(&outgoing.envelope).is_err());
    assert!(bob.receive(&outgoing.envelope).is_ok());
}

#[test]
fn stickers_reactions_and_polls_flow() {
    let (_dir, mut alice, mut bob, bob_handle) = pair();
    let sticker = alice.send_sticker(&bob_handle, "cute-critters/blob-wave").unwrap();
    let received = bob.receive(&sticker.envelope).unwrap();
    assert_eq!(
        received.payload.sticker.as_deref(),
        Some("cute-critters/blob-wave")
    );

    let message = alice.send_text(&bob_handle, "react to me").unwrap();
    bob.receive(&message.envelope).unwrap();
    let reaction = bob.send_reaction(&alice.handle(), &message.message_id, "🔥").unwrap();
    let reaction_received = alice.receive(&reaction.envelope).unwrap();
    assert_eq!(reaction_received.payload.reaction.as_deref(), Some("🔥"));

    let poll = alice
        .create_poll(&bob_handle, "pizza tonight?", &["yes", "no"])
        .unwrap();
    let poll_received = bob.receive(&poll.envelope).unwrap();
    let poll_payload = poll_received.payload.clone();
    assert_eq!(poll_received.payload.kind, telekilo_protocol::KIND_POLL);
    assert_eq!(bob.store().polls.len(), 1);

    let vote = bob.vote(&alice.handle(), &poll_received.message_id, 1).unwrap();
    alice.receive(&vote.envelope).unwrap();
    let tally = Messenger::tally(alice.store(), &poll_received.message_id);
    assert_eq!(tally[1].1, 1);
    assert_eq!(tally[0].1, 0);

    let parsed = Messenger::unbundle_poll(&poll_payload).unwrap();
    assert_eq!(parsed.options.len(), 2);
}

#[test]
fn editing_and_deleting_messages_works() {
    let (_dir, mut alice, mut bob, bob_handle) = pair();
    let outgoing = alice.send_text(&bob_handle, "typo").unwrap();
    bob.receive(&outgoing.envelope).unwrap();
    let edit = alice.edit_message(&outgoing.message_id, "fixed").unwrap();
    bob.receive(&edit.envelope).unwrap();
    let stored = bob.store().message(&outgoing.message_id).unwrap();
    assert!(stored.edited);
    assert_eq!(stored.summary, "[edited] fixed");
    assert_eq!(stored.revision, 2);

    let delete = alice.delete_message(&outgoing.message_id).unwrap();
    bob.receive(&delete.envelope).unwrap();
    assert!(bob.store().message(&outgoing.message_id).is_none());
}

#[test]
fn attachments_are_chunked_and_reassembled() {
    let (_dir, mut alice, mut bob, bob_handle) = pair();
    let payload: Vec<u8> = (0..70_000u32).map(|i| (i % 253) as u8).collect();
    let outgoing = alice
        .file_attachment(&bob_handle, "photo.bin", "application/octet-stream", &payload)
        .unwrap();
    assert!(outgoing.len() > 2);
    for item in &outgoing {
        bob.receive(&item.envelope).unwrap();
    }
    let manifest_payload = Payload::from_bytes(
        &bob.store()
            .conversation(&alice.handle())
            .iter()
            .find(|m| m.payload.first() == Some(&1) && m.payload.get(1) == Some(&9))
            .map(|m| m.payload.clone())
            .expect("manifest message stored"),
    )
    .unwrap();
    let opened = bob.open_attachment(&manifest_payload).unwrap();
    assert_eq!(opened, payload);
}

#[test]
fn disappearing_messages_expire() {
    let (_dir, mut alice, mut bob, bob_handle) = pair();
    let mut payload = Payload::text(KIND_TEXT, "burn after reading");
    payload.ttl_secs = Some(1);
    let outgoing = alice.send(&bob_handle, payload).unwrap();
    let received = bob.receive(&outgoing.envelope).unwrap();
    assert!(received.expires_at > 0);
    let message_id = received.message_id.clone();
    assert!(bob.store().message(&message_id).is_some());
    bob.store_mut()
        .message_mut(&message_id)
        .unwrap()
        .expires_at = 1;
    assert_eq!(bob.sweep(), 1);
    assert!(bob.store().message(&message_id).is_none());
}

#[test]
fn safety_numbers_match_on_both_sides() {
    let (_dir, alice, mut bob, _bob_handle) = pair();
    let alice_number = alice.safety_number(&bob.handle()).unwrap();
    let bob_number = bob.safety_number(&alice.handle()).unwrap();
    assert_eq!(alice_number, bob_number);
    assert_eq!(alice_number.split(' ').count(), 12);
    bob.verify_contact(&alice.handle()).unwrap();
    assert!(bob.store().contact(&alice.handle()).unwrap().verified);
}

#[test]
fn blocked_contacts_cannot_be_messaged() {
    let (_dir, mut alice, mut bob, _bob_handle) = pair();
    alice.block_contact(&bob.handle()).unwrap();
    let error = alice.send_text(&bob.handle(), "hi").unwrap_err();
    assert!(error.to_string().contains("blocked"));
}

#[test]
fn scheduled_send_stays_in_outbox_until_due() {
    let (_dir, mut alice, mut _bob, bob_handle) = pair();
    let future = telekilo_protocol::now_unix() + 3600;
    let outgoing = alice.schedule_text(&bob_handle, "later", future).unwrap();
    assert!(alice.due().is_empty());
    assert_eq!(alice.store().outbox.len(), 1);
    assert!(outgoing.scheduled_for >= future);
}

#[test]
fn vault_persists_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.tkv");
    let mut alice = Messenger::create(&path, "pw", FeatureConfig::default())
        .unwrap()
        .with_fast_kdf(fast());
    let bob = Messenger::create(
        &dir.path().join("bob.tkv"),
        "pw",
        FeatureConfig::default(),
    )
    .unwrap();
    alice.add_contact_bytes(&bob.bundle_bytes(), "bob").unwrap();
    alice.send_text(&bob.handle(), "persist me").unwrap();
    let handle = alice.handle();
    alice.save(&path, "pw").unwrap();
    let reopened = Messenger::open_with_params(&path, "pw", fast()).unwrap();
    assert_eq!(reopened.handle(), handle);
    assert_eq!(reopened.store().conversation(&bob.handle()).len(), 1);
    assert!(Messenger::open_with_params(&path, "bad", fast()).is_err());
}

#[test]
fn multi_device_fanout_reaches_every_device() {
    let dir = tempfile::tempdir().unwrap();
    let mut alice = Messenger::create(
        &dir.path().join("a.tkv"),
        "pw",
        FeatureConfig::default(),
    )
    .unwrap()
    .with_fast_kdf(fast());
    let phone = Messenger::create(&dir.path().join("p.tkv"), "pw", FeatureConfig::default())
        .unwrap()
        .with_fast_kdf(fast());
    let tablet = Messenger::create(&dir.path().join("t.tkv"), "pw", FeatureConfig::default())
        .unwrap()
        .with_fast_kdf(fast());
    alice.add_contact_bytes(&phone.bundle_bytes(), "phone").unwrap();
    alice.add_contact_bytes(&tablet.bundle_bytes(), "tablet").unwrap();
    let sent = alice
        .fanout(
            &[phone.handle(), tablet.handle()],
            Payload::text(KIND_TEXT, "sync me"),
        )
        .unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].envelope, alice.store().outbox[0].envelope.clone().unwrap());
}

#[test]
fn panic_wipe_destroys_local_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.tkv");
    let mut alice = Messenger::create(&path, "pw", FeatureConfig::default())
        .unwrap()
        .with_fast_kdf(fast());
    let before = alice.handle();
    alice.panic_wipe(&path).unwrap();
    assert_ne!(alice.handle(), before);
    assert!(!path.exists());
    assert!(alice.store().messages.is_empty());
    assert!(alice.store().sessions.is_empty());
}

#[test]
fn burner_rotation_breaks_old_handle() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.tkv");
    let mut alice = Messenger::create(&path, "pw", FeatureConfig::default())
        .unwrap()
        .with_fast_kdf(fast());
    let before = alice.handle();
    alice.rotate_burner(&path, "pw").unwrap();
    assert_ne!(alice.handle(), before);
    assert!(path.exists());
    assert!(alice.store().sessions.is_empty());
}

#[test]
fn tampered_ciphertext_never_reaches_the_store() {
    let (_dir, mut alice, mut bob, bob_handle) = pair();
    let outgoing = alice.send_text(&bob_handle, "integrity matters").unwrap();
    let mut envelope =
        telekilo_protocol::Envelope::from_bytes(&outgoing.envelope).unwrap();
    let last = envelope.body.len() - 1;
    envelope.body[last] ^= 0x80;
    assert!(bob.receive(&envelope.to_bytes()).is_err());
    assert!(bob.store().conversation(&alice.handle()).is_empty());
}

#[test]
fn privacy_report_has_no_telemetry() {
    let (_dir, alice, _bob, _bob_handle) = pair();
    let report = alice.privacy_report();
    let telemetry = report.iter().find(|(k, _)| k == "telemetry").unwrap();
    assert_eq!(telemetry.1, "never");
    let sealed = report.iter().find(|(k, _)| k == "sealed_sender").unwrap();
    assert_eq!(sealed.1, "always on");
}
