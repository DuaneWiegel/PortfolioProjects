# Security model

## What Telekilo protects

| Asset | Protection |
| --- | --- |
| Message content | XChaCha20-Poly1305 under per-message keys from a double ratchet |
| Message integrity | AEAD tag over header + payload + both identity handles |
| Past messages after a key leaks | Forward secrecy: chain keys are one-way and ratchet keys are deleted |
| Future messages after a device compromise | Post-compromise recovery: each round trip introduces a new DH ratchet key |
| Sender and recipient identity from the relay | Sealed sender: relay routes by a rotating 16-byte tag and an ECIES-wrapped body |
| Message length | Plaintext is padded into 7 buckets (64 B … 256 KiB) before encryption |
| Local history | Argon2id (Rust) / PBKDF2-SHA-256 (web) + XChaCha20-Poly1305 vault, file mode 0600 |
| Abuse | Hashcash proof-of-work per envelope, per-tag rate limits, bounded queues |

## Threat model

### In scope

1. **Honest-but-curious relay.** The relay learns: a rotating 16-byte tag, an
   envelope id, an expiry, a size class, a hashcash stamp, the source IP that
   submitted it (not logged, but visible to the process), and the target tag.
   It learns nothing about content, sender handle, or recipient handle.
2. **Passive network observer.** Sees TLS-less HTTP between client and relay in
   the C++ and bridge cases, so an observer sees envelope bytes and timing.
   Deploy the relay behind TLS for anything real.
3. **Malicious peer.** Cannot forge another sender's identity (Ed25519 binding),
   cannot replay messages (per-envelope id, per-session counters, skipped-key
   set), cannot redirect a message to another device (tag check), cannot tamper
   with ciphertext or header (AEAD associated data).
4. **Stolen phone with a locked vault.** Attacker gets ciphertext only; guessing
   the passphrase costs an Argon2id or PBKDF2 evaluation per attempt.
5. **Relay compromise after delivery.** Message queues are memory-only and
   drained on fetch; nothing durable to steal.
6. **Metadata minimisation against the relay operator.** No accounts, no phone
   numbers, no contact upload, no presence by default, no read receipts by
   default, no typing indicators by default, no link previews, no telemetry
   (and the config refuses to enable telemetry).

### Out of scope

- **Global passive adversary correlating traffic.** Sealed sender hides
  identities from the relay, not the fact that two IPs exchanged envelopes. Use
  onion paths (`onion_hops`) and a network-level mix or Tor for that.
- **Compromised endpoint.** Malware on the device reads the decrypted store.
- **A malicious build.** The relay serves the web client; serve your own copy.
- **Group ratchets.** v1 fans out per device with independent ratchets. That is
  not a Sender Keys or MLS group ratchet.
- **Audio/video calls.** Not implemented.
- **Deniability.** Signatures exist; this is not a deniable protocol.
- **Post-quantum.** X25519 and Ed25519 are not PQ-safe.

## Known weaknesses, stated plainly

1. **No independent audit.** The primitives are standard (X25519, Ed25519,
   XChaCha20-Poly1305, HKDF-SHA-256) and cross-checked against Rust, JavaScript
   and C++ implementations byte for byte, but nobody external has reviewed this
   composition.
2. **Delivery tags rotate every 300 s.** Recipients poll a ±2 epoch window and
   republish their bundle every 240 s. A sender holding a bundle older than ~25
   minutes will address an epoch the recipient no longer polls; clients refresh
   the bundle before sending, so this only bites when the relay is unreachable
   for a long time.
3. **The relay sees the tag, and the tag is a stable 5-minute pseudonym.** It
   cannot be linked to a handle without the identity secret, but two messages to
   the same recipient in the same epoch share a tag.
4. **Bundles are not signed as a whole.** The identity binding and the signed
   pre-key are signed; one-time pre-keys are not, so a malicious relay could
   substitute an OPK and cause a failed handshake (a denial of service, not a
   compromise, because the OPK only contributes to the shared secret).
5. **One-time pre-keys are finite (32 per device).** Exhaustion degrades to
   handshakes without an OPK, which still bind the identity and signed pre-key.
6. **Bridge clients expose plaintext on a local link.** The J2ME and panel
   clients hand text to `telekilo-bridge` over a loopback TCP socket. The bridge
   refuses non-local peers, but a local process could connect and impersonate a
   device. Use it on a single-user host.
7. **The C++ and bridge clients use plain HTTP.** No TLS implementation is
   vendored. Put them behind a local TLS terminator if the relay is remote.
8. **Web vault uses PBKDF2-SHA-256, not Argon2id.** WebCrypto has no Argon2.
   210,000 iterations of PBKDF2 is weaker than 19 MiB Argon2id against GPU
   attackers. The passphrase is the only defence for browser-local history.
9. **Screenshot detection is heuristic.** It watches for the PrintScreen key and
   platform screenshot shortcuts; it cannot see OS-level capture APIs.
10. **Panic wipe deletes and overwrites the file path but cannot guarantee flash
    erasure.** SSDs and flash remap blocks.
11. **Proof-of-work is a speed bump, not Sybil resistance.** 24 bits is the
    enforced ceiling; a determined attacker with GPUs can still flood a tag.
12. **The relay stores bundles indefinitely in memory.** Bundle size is capped at
    1 KiB and count at 100k; there is no eviction beyond that cap, which is a
    memory-growth vector for a long-running relay.

## Cryptographic choices

| Purpose | Primitive | Why |
| --- | --- | --- |
| Key agreement | X25519 | ubiquitous, constant-time libraries in Rust, JS, C |
| Signatures | Ed25519 (RFC 8032, SHA-512) | fast verification, no malleability |
| AEAD | XChaCha20-Poly1305 (24-byte nonce) | random nonces are safe, no AES timing surface in JS |
| KDF | HKDF-SHA-256 | simple, well-reviewed, available everywhere |
| Hash | SHA-256 / SHA-512 | suite compatibility |
| Local KDF | Argon2id (19 MiB, t=2) / PBKDF2 (210k) | memory-hard where available |
| Anti-abuse | SHA-256 hashcash | no captcha, no phone number, no account |

Nonces are random 24-byte values per AEAD call and are authenticated as part of
the ciphertext blob (`nonce || ct || tag`). Message keys are never reused: each
AEAD call draws a fresh key from the chain.

## Verification story

- `core/telekilo-crypto` covers ratchet properties (both directions,
  out-of-order delivery, replay rejection, tamper rejection, associated-data
  mismatch, serialization round trips, skip bounds).
- `vectors/interop.json` and `.flat` are produced by Rust and checked against
  independent JavaScript (@noble) and C++ (Monocypher + hand-rolled SHA-2)
  implementations, including X3DH shared secrets, sealed bodies, delivery tags,
  safety numbers and padding.
- Live tests move real messages through a real relay between Rust, JavaScript,
  C++ and the embedded panel.
- Negative tests exist for: oversized frames, expired envelopes, bad
  proof-of-work, tampered ciphertext, tampered onion layers, wrong recipient
  tags, unknown bundles, replayed envelopes, and unauthenticated bundles.

Run them with `make verify`.

## Reporting

This is a portfolio project, not a production service. If you find a flaw, open
an issue with a reproducer and keep it public: there is no bug bounty and no
private channel.
