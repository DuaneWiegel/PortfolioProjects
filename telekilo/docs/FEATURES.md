# Features

24 shipped features, with where each one lives and how it is verified.

| # | Feature | Where | Verification |
| --- | --- | --- | --- |
| 1 | Sealed sender (rotating 16-byte tag, ECIES to identity key) | `core/telekilo-protocol/src/sealed.rs` | vector + relay isolation tests |
| 2 | X3DH asynchronous handshake | `core/telekilo-crypto/src/prekey.rs` | unit tests, Rust/JS/C++ vectors |
| 3 | Double ratchet with per-message keys | `core/telekilo-crypto/src/ratchet.rs` | both-directions, out-of-order, replay, skip-bound tests |
| 4 | Disappearing messages (per-chat TTL) | client `ttl_for` + `sweep` | expiry test, web TTL control |
| 5 | Encrypted local vault | `vault.rs` (Argon2id), web PBKDF2 | wrong passphrase, tamper, permissions tests |
| 6 | Safety numbers (12×5 digits) | `safety.rs` | symmetric/stable tests, 3-language match |
| 7 | Panic wipe | client `panic_wipe`, web `panic` | destroys vault + identity test |
| 8 | Burner identity rotation | client `rotate_burner` | handle changes, sessions cleared |
| 9 | Sticker packs, static and animated | `stickers/generate.py`, web picker | 18-sticker validator, animation checks |
| 10 | Reactions | payload kind 2 | flow test + web hover bar |
| 11 | Threads and replies | payload fields 3/4 | reply-to stored on both sides |
| 12 | Polls with encrypted tallies | payload kind 7 + control votes | create/vote/tally flow test |
| 13 | Voice notes | web MediaRecorder → chunked attachment | manual path, shares attachment code |
| 14 | Chunked attachments with per-chunk keys | `attachment.rs` | 70 KB round trip, reorder detection |
| 15 | Message editing and delete-for-everyone | payload kinds 5/6 | revision bump + removal tests |
| 16 | Scheduled send | outbox `scheduled_for` | due/not-due test |
| 17 | Offline outbox with retry | client outbox + CLI `flush` | `due_outbox` test, e2e retry |
| 18 | Multi-device fan-out | `fanout`, per-contact ratchets | two-device fan-out test |
| 19 | Onion paths (up to 5 hops) | `onion.rs` + relay `/v1/hop` | two-hop delivery + tamper tests |
| 20 | Proof-of-work anti-abuse | `pow.rs`, relay gate | accepted/rejected stamps, difficulty floor |
| 21 | Padding buckets (7 sizes) | `pad.rs` | length hiding test |
| 22 | Spam/stranger filter and blocking | client `block_contact`, receive policy | blocked-contact test |
| 23 | Screenshot warning | web client heuristics | UI hook |
| 24 | No telemetry, presence off, receipts off, typing off by default | `FeatureConfig` | defaults test + config that refuses telemetry |

## Configuration surface

`FeatureConfig` (Rust) and `settings` (web) expose:

```
disappearing_default_secs   sticker_packs        onion_hops
pow_difficulty              sealed_sender        read_receipts
typing_indicators           presence             multi_device_sync
require_verified_contacts   spam_filter          screenshot_warning
duress_pin_enabled          burner_rotation_secs max_attachment_bytes
voice_notes                 polls                threads
message_editing             scheduled_send       offline_queue
auto_wipe_after_failures    link_previews        telemetry (locked off)
```

`privacy_score()` in the Rust client and `privacyScore()` in the web client both
start at 40 and add points for sealed sender, receipts off, typing off, presence
off, onion hops, PoW, a TTL, and verified contacts. The CLI prints the score and
the full catalogue with `telekilo privacy`.

## Feature catalogue at runtime

```sh
telekilo features
```

prints every feature id, its default and its one-line note, straight from
`telekilo_client::catalogue()` — the same list the web settings panel renders.
