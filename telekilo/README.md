# Telekilo

A privacy-first messenger that runs everywhere, including hardware that has no
business running a messenger: 2006 BlackBerrys, POSIX panels, and a fridge-class
embedded client.

Everything in this folder is self-contained. Nothing outside `telekilo/` was
touched.

```
        +-----------+   +----------+   +-----------+   +-------------+
        | Rust CLI  |   | Web PWA  |   |  C++17    |   | J2ME / C    |
        | (core)    |   | (browser)|   | (portable)|   | (bridge)    |
        +-----+-----+   +----+-----+   +-----+-----+   +------+------+
              |              |               |                |
              |   X3DH + double ratchet + XChaCha20-Poly1305   |
              +--------------+-------+-------+----------------+
                                     |
                          sealed sender envelope
                        (rotating 16-byte delivery tag)
                                     |
                            +--------+---------+
                            | telekilo-relay   |  no accounts, no IP logs,
                            | memory-only      |  no telemetry, PoW gate
                            +------------------+
```

## What is actually here

| Piece | Language | Status |
| --- | --- | --- |
| Crypto core: X3DH, double ratchet, sealed sender, onion layers, PoW, padding, safety numbers | Rust | tested (32 unit tests) |
| Protocol framing: envelopes, TLV payloads, sticker manifests | Rust | tested |
| Client library: encrypted vault, sessions, TTL, polls, attachments, outbox, burner rotation, panic wipe | Rust | tested (17 flow tests) |
| Relay: tag routing, long-poll, WebSocket, rate limits, onion hops | Rust (axum) | tested (13 tests) |
| CLI: init, bundle, add, send, poll, listen, history, verify, panic, vectors | Rust | tested end-to-end |
| Bridge for constrained hardware | Rust | tested end-to-end |
| Web client: vault, chats, stickers, reactions, polls, voice, files, safety numbers, panic wipe | JavaScript (ESM, no build step for the app) | tested against Rust over a live relay |
| Portable client: X25519, Ed25519, XChaCha20-Poly1305, SHA-256/512, ratchet | C++17 + Monocypher | 21/21 vectors + live Rust conversation |
| Panel client: static buffers, 21 KB binary | C11 + Monocypher | tested against the bridge |
| BlackBerry client | Java ME / MIDP 2.0 | source only (needs a 2006 JDE) |
| Stickers: 3 packs, 18 SVGs, 16 animated | generated SVG | validated |

## Quickstart

```sh
cd telekilo
make core            # build relay, cli, bridge
make vectors         # regenerate cross-language test vectors

# terminal 1: relay, also serves the web client
make relay           # http://127.0.0.1:8080

# terminal 2 and 3
export TELEKILO_PASSPHRASE=hunter2-but-longer
telekilo --store a.tkv init
telekilo --store b.tkv init
telekilo --store a.tkv bundle --publish
telekilo --store b.tkv bundle --publish
telekilo --store a.tkv add --handle <b-handle> --alias bob
telekilo --store b.tkv add --handle <a-handle> --alias alice
telekilo --store a.tkv send --to <b-handle> --text "hello"
telekilo --store b.tkv poll
telekilo --store b.tkv send --to <a-handle> --sticker cute-critters/blob-wave
telekilo --store a.tkv poll
telekilo --store a.tkv verify --with <b-handle>
telekilo --store a.tkv privacy
```

Binary lives at `core/target/debug/telekilo`; add `-p` after `make release` for
optimised builds.

### Web client

```sh
make web             # vendor bundle + web/dist
make web-serve       # http://127.0.0.1:8000
```

Open two browsers (or one normal + one private window), create a vault in each,
publish both bundles, add each other's handle, and talk. Stickers, reactions,
polls, TTLs, safety numbers, file transfer and voice notes are all wired to the
same wire format the Rust client speaks.

### C++ client

```sh
make cpp
clients/cpp/build/kilo selftest vectors/interop.flat   # 21 cross-language checks
clients/cpp/build/kilo init /tmp/kilo-device
clients/cpp/build/kilo bundle /tmp/kilo-device --publish --relay http://127.0.0.1:8080
clients/cpp/build/kilo add /tmp/kilo-device --handle <peer> --relay http://127.0.0.1:8080
clients/cpp/build/kilo send /tmp/kilo-device --to <peer> --text hi --relay http://127.0.0.1:8080
clients/cpp/build/kilo poll /tmp/kilo-device --relay http://127.0.0.1:8080
```

### Embedded panel and BlackBerry

```sh
make panel
core/target/debug/telekilo-bridge --listen 127.0.0.1:7100 --relay http://127.0.0.1:8080
clients/embedded-c/kilo-panel --port 7100 --device kitchen
```

The BlackBerry MIDlet (`clients/blackberry-j2me`) speaks the same 5-line
protocol; see its README for the 2006 toolchain.

## Verify it yourself

```sh
make verify
```

Runs Rust unit/integration tests, the JS↔Rust vector and live-relay suite, the
C++↔Rust suite, the panel↔bridge suite, the CLI↔relay suite and the sticker
validator.

## Design in one page

- **Identity** is an Ed25519 signing key plus an X25519 DH key, bound together
  by a signature the peer verifies.
- **Sessions** use X3DH (identity key, signed pre-key, one-time pre-key) and
  then a double ratchet: new DH per round trip, per-message keys, skipped keys
  for out-of-order delivery, and replay rejection.
- **Every payload** is TLV-encoded, padded into one of seven buckets, encrypted
  with XChaCha20-Poly1305, and authenticated with the full header plus both
  identity handles as associated data.
- **Envelopes** carry a random 16-byte id, a rotating 16-byte delivery tag, an
  expiry, and a hashcash stamp. The relay can route but cannot name the
  recipient.
- **Sealed sender** wraps the ratchet message in an ECIES layer to the
  recipient's identity key, so the relay never learns the sender or recipient
  handle.
- **Optional onion paths** wrap an envelope in up to five relay layers.
- **Local state** is an Argon2id (Rust) or PBKDF2 (web) derived key encrypting a
  JSON store with XChaCha20-Poly1305, written 0600.

Byte layouts, KDF labels and ratchet transitions are specified in
[docs/PROTOCOL.md](docs/PROTOCOL.md). The threat model, including what this does
*not* protect against, is in [docs/SECURITY.md](docs/SECURITY.md).

## Features

24 shipped, configurable features are catalogued in
[docs/FEATURES.md](docs/FEATURES.md), including disappearing messages, sealed
sender, onion paths, multi-device fan-out, proof-of-work anti-abuse, sticker
packs (cute, flirty and animated), reactions, threads, polls, voice notes,
chunked attachments, scheduled send, offline outbox, message editing, burner
identity rotation, panic wipe, safety numbers and an encrypted vault.

## Platforms

[docs/PLATFORM_MATRIX.md](docs/PLATFORM_MATRIX.md) lists what runs where, and
what is honestly tested versus source-only.

## Stickers

[docs/STICKERS.md](docs/STICKERS.md) explains the pack format. All art here is
generated by `stickers/generate.py` under CC0.

## Limitations

- No third-party security audit. Do not trust this with a threat model that
  includes a state actor until someone audits it.
- The relay is memory-only: messages expire, and delivery depends on both sides
  re-publishing bundles as delivery tags rotate every five minutes.
- The BlackBerry and panel clients put plaintext on a local link to the bridge.
  That is a deliberate trade-off documented in their READMEs.
- The C++ client speaks plain HTTP to the relay; terminate TLS in front of it.
- v1 has no group ratchet (only per-device fan-out) and no audio/video calls.

## Layout

```
telekilo/
  core/                 Rust workspace: crypto, protocol, client, relay, cli, bridge
  web/                  browser client, vendored noble bundle, interop test
  clients/cpp/          portable C++17 client + vendored Monocypher
  clients/embedded-c/   static-buffer panel client
  clients/blackberry-j2me/  MIDP 2.0 MIDlet for 2006 hardware
  stickers/             generator + 3 packs
  vectors/              cross-language interop vectors (hex)
  tests/                e2e suites: relay, C++, fridge, stickers
  docs/                 protocol, security, platform matrix, features, stickers
```

## License

MIT for the code in this folder. Vendored Monocypher is dual BSD-2/CC0; see
`clients/cpp/third_party/LICENCE.md`. Vendored `@noble` bundles are MIT; see
`web/vendor/noble.sha256` for the exact bundle checksum.
