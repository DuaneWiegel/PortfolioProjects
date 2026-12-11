# Third-party notices

## Monocypher (vendored)

Files: `clients/cpp/third_party/` and `clients/embedded-c/third_party/monocypher/`
(X25519, Ed25519 with SHA-512, XChaCha20-Poly1305).

Dual licensed BSD-2-Clause / CC0-1.0. Full text in
`clients/cpp/third_party/LICENCE.md`.

## @noble/curves, @noble/ciphers, @noble/hashes

Bundled into `web/vendor/noble.js` by `web/scripts/build-vendor.mjs`, MIT
licensed. The exact bundle checksum is in `web/vendor/noble.sha256`; versions
are pinned in `web/package.json` and echoed into `web/dist/build-info.json`.

Rust crates (x25519-dalek, ed25519-dalek, chacha20poly1305, hkdf, sha2, hmac,
argon2, axum, tokio, clap, serde) are MIT or Apache-2.0; see `Cargo.lock` for the
resolved set.
