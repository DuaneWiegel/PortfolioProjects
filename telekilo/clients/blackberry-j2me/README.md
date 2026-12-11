# Telekilo for BlackBerry (2006)

Target: BlackBerry OS 4.1+ / 8700-class hardware, MIDP 2.0 + CLDC 1.1, 32 MB RAM.

## Why a terminal instead of a ratchet on the phone

CLDC 1.1 has no elliptic curve support, 2006 BlackBerrys have no
hardware-backed keystore you can rely on, and the JVM has no constant-time
primitives. Implementing X25519 and XChaCha20-Poly1305 in Java ME would mean
shipping unaudited crypto on a device that cannot patch itself.

So the handset is a **display and input terminal**: it speaks a 5-line protocol
over a local socket to `telekilo-bridge`, which holds the ratchet and keys on
trusted hardware. Trade-off, stated plainly: plaintext crosses the local link
to the bridge. If that link is Bluetooth or a cable in your pocket, that is a
smaller attack surface than an unpatched 2006 browser stack, but it is a real
difference from the Rust, C++ and web clients, which never expose plaintext.

The same design powers the smart-fridge client in `clients/embedded-c`.

## Bridge protocol

```
device -> bridge   HELLO blackberry8700
bridge -> device   READY <20-char handle>
device -> bridge   SEND <20-char handle> <text>
bridge -> device   OK | ERR <reason>
bridge -> device   MSG <peer handle> <text>      (pushed)
device -> bridge   PING  ->  PONG
device -> bridge   BYE
```

`SEND` auto-fetches the peer's pre-key bundle from the relay if the bridge does
not have it yet, so a first outbound message works after `HELLO`.

## Build

These sources are written to CLDC 1.1 / MIDP 2.0 level (no generics, no
`String.isEmpty`, no `java.nio`), which is what the 2006 BlackBerry JDE accepts.

```sh
# BlackBerry JDE 4.1 (or JDE 4.5 targeting 4.1)
rapc import=Telekilo.rapc -d build src/TelekiloMidlet.java
# produces Telekilo.cod + .jar
```

The `.rapc` file needs:

```
MIDlet-Name: Telekilo
MIDlet-Version: 0.1.0
MIDlet-Vendor: Telekilo
MIDlet-1: Telekilo, , TelekiloMidlet
MicroEdition-Configuration: CLDC-1.1
MicroEdition-Profile: MIDP-2.0
```

Any J2ME WTK 2.5 install works too (`ktoolbar`, then `emulator -Xdevice:...`).

## What you get on the handset

- message list with the last 40 lines held in RMS
- compose screen with a 480-character limit
- the bridge handle survives restarts (RMS record 1)
- ASCII-only rendering, so no font or image dependencies
- no network access except to the bridge socket

## What you do not get

- no sticker rendering (the hardware has no SVG support; the web client owns that)
- no offline sending: the bridge must be reachable
- no ratchet state on the device, by design
