# Platform matrix

| Platform | Client | Crypto location | Tested here | Notes |
| --- | --- | --- | --- | --- |
| Linux / macOS / Windows | `telekilo` CLI (Rust) | on device | yes | Full ratchet, stickers, polls, attachments, TTL, outbox |
| Desktop and mobile browsers | `web` PWA (ESM + @noble) | on device | yes (Node harness, live relay) | Same wire format as Rust; vault in localStorage |
| Any POSIX with a C++17 compiler | `clients/cpp` | on device | yes (21 vectors + live conversation) | Plain HTTP to a relay; no TLS vendored |
| Linux panels, kiosks, fridges (256 KB flash, 32 KB RAM) | `clients/embedded-c` | bridge | yes (live conversation) | 21 KB binary, static buffers, no malloc in the message path |
| BlackBerry OS 4.1–5.0, MIDP 2.0, CLDC 1.1 (2006 8700) | `clients/blackberry-j2me` | bridge | source only | Needs BlackBerry JDE 4.1 or WTK 2.5; no ECC in CLDC 1.1 |
| Android / iOS | not shipped | — | no | Would need a native shell; the web client works in mobile browsers today |
| WASM | not shipped | — | no | The `wasm32` target and wasm-bindgen were unavailable in the build sandbox; the JS port covers browsers |
| ESP32 / FreeRTOS | not shipped | bridge | no | The panel client is POSIX; porting needs a socket shim |

## What "runs on a smart fridge" means here, precisely

- The panel client compiles to a 21 KB binary with `-Os`, uses fixed buffers
  (`LINE_MAX_BYTES` 512), never allocates during message flow, and needs one TCP
  socket.
- It speaks the bridge protocol and renders text. It does not speak the ratchet:
  the bridge holds keys.
- The bridge is the same Rust client library as the CLI, so the messages it sends
  are indistinguishable from CLI messages on the wire.
- Test: `python3 tests/e2e_fridge.py` drives relay → bridge → panel and back.
- A fridge with no TCP stack at all is out of scope. So is a fridge that cannot
  store 21 KB.

## What "runs on a 2006 BlackBerry" means here, precisely

- The MIDlet is written to CLDC 1.1 / MIDP 2.0 APIs only: `Connector`,
  `StreamConnection`, `RecordStore`, `List`, `TextBox`, `Form`, `StringItem`.
  No generics, no `String.isEmpty`, no `java.nio`.
- It compiles with the 2006 toolchain. That toolchain is not present in this
  sandbox, so the sources are unverified by a compiler here. The protocol is
  identical to the panel client's, and that protocol is exercised end-to-end.
- No stickers, no images, no ratchet: the hardware gets text.

## Language coverage

| Language | Role | Lines (approx) |
| --- | --- | --- |
| Rust | core crypto, protocol, client, relay, CLI, bridge | 5,600 |
| JavaScript | browser client, protocol port, vectors, tests | 2,300 |
| C++17 | portable client, primitives, ratchet, HTTP | 1,900 |
| C11 | embedded panel client | 280 |
| Java ME | BlackBerry MIDlet | 300 |
| Python | sticker generator, e2e harnesses, validators | 900 |
| Shell / Make | build and verify | 120 |
