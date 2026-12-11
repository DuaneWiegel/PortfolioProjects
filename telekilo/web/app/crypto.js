import { ed25519, hkdf, hmac, randomBytes, sha256, sha512, x25519, xchacha20poly1305 } from '../vendor/noble.js';

export { ed25519, hkdf, hmac, randomBytes, sha256, sha512, x25519, xchacha20poly1305 };

export const PROTOCOL_VERSION = 1;
export const TAG_EPOCH_SECS = 300;
export const PAD_BUCKETS = [64, 256, 1024, 4096, 16384, 65536, 262144];
export const IDENTITY_PUBLIC_LEN = 128;
export const PREKEY_MESSAGE_LEN = 225;

const enc = new TextEncoder();

export const utf8 = (text) => enc.encode(text);
export const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
export const unhex = (text) => Uint8Array.from(text.match(/.{1,2}/g) ?? [], (pair) => parseInt(pair, 16));
export const concat = (...parts) => {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
export const u32 = (value) => {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, true);
  return out;
};
export const u64 = (value) => {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), true);
  return out;
};
export const readU32 = (bytes, offset) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(offset, true);
export const readU64 = (bytes, offset) => Number(new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(offset, true));
export const equal = (a, b) => a.length === b.length && a.every((byte, index) => byte === b[index]);
export const nowUnix = () => Math.floor(Date.now() / 1000);

export const hkdf32 = (salt, ikm, info) => hkdf(sha256, ikm, salt, info, 32);
export const hmacSha256 = (key, data) => hmac(sha256, key, data);

export function seal(key, ad, plaintext) {
  const nonce = randomBytes(24);
  return concat(nonce, xchacha20poly1305(key, nonce, ad).encrypt(plaintext));
}

export function open(key, ad, blob) {
  if (blob.length < 40) throw new Error('ciphertext too short');
  return xchacha20poly1305(key, blob.subarray(0, 24), ad).decrypt(blob.subarray(24));
}

export function aeadSealWithNonce(key, nonce, ad, plaintext) {
  return xchacha20poly1305(key, nonce, ad).encrypt(plaintext);
}

export function sealedWithNonce(key, nonce, ad, plaintext) {
  return concat(nonce, aeadSealWithNonce(key, nonce, ad, plaintext));
}

export function aeadOpenWithNonce(key, nonce, ad, ciphertext) {
  return xchacha20poly1305(key, nonce, ad).decrypt(ciphertext);
}

export function kdfRk(rootKey, dhOut) {
  const out = hkdf(sha256, dhOut, rootKey, utf8('telekilo-ratchet-v1'), 64);
  return [out.subarray(0, 32), out.subarray(32, 64)];
}

export function kdfCk(chainKey) {
  return [hmacSha256(chainKey, new Uint8Array([1])), hmacSha256(chainKey, new Uint8Array([2]))];
}

export function tagKeyFromIdentity(dhSecret) {
  return hkdf32(new Uint8Array(32), dhSecret, utf8('telekilo-tag-key-v1'));
}

export const epochFor = (unix) => Math.floor(unix / TAG_EPOCH_SECS) >>> 0;

export function tagForEpoch(tagKey, epoch) {
  const mac = hmacSha256(tagKey, concat(utf8('telekilo-tag-v1'), u32(epoch)));
  return mac.subarray(0, 16);
}

export function tagsNear(tagKey, epoch) {
  const out = [];
  const start = Math.max(0, epoch - 2);
  for (let e = start; e <= epoch + 2; e += 1) out.push([tagForEpoch(tagKey, e), e]);
  return out;
}

export function pad(plaintext) {
  const target = PAD_BUCKETS.find((bucket) => plaintext.length + 4 <= bucket);
  if (!target) throw new Error('message too large');
  const out = new Uint8Array(target);
  out.set(u32(plaintext.length), 0);
  out.set(plaintext, 4);
  return out;
}

export function unpad(padded) {
  const length = readU32(padded, 0);
  if (length + 4 > padded.length) throw new Error('bad padding');
  return padded.slice(4, 4 + length);
}

export function leadingZeroBits(bytes) {
  let count = 0;
  for (const byte of bytes) {
    if (byte === 0) {
      count += 8;
      continue;
    }
    count += Math.clz32(byte) - 24;
    break;
  }
  return count;
}

export function powSeed(envelope) {
  return concat(envelope.id, envelope.tag, new Uint8Array([envelope.kind]));
}

export function powVerify(envelope) {
  const digest = sha256(concat(utf8('telekilo-pow-v1'), powSeed(envelope), u64(envelope.counter)));
  return leadingZeroBits(digest) >= envelope.difficulty;
}

export function powStamp(seed, difficulty) {
  for (let counter = 0; counter < 2 ** 32; counter += 1) {
    const digest = sha256(concat(utf8('telekilo-pow-v1'), seed, u64(counter)));
    if (leadingZeroBits(digest) >= difficulty) return counter;
  }
  throw new Error('proof of work exhausted');
}

export class Identity {
  constructor(seed) {
    this.seed = seed ?? randomBytes(32);
    this.signPublic = ed25519.getPublicKey(this.seed);
    this.dhSecret = hkdf32(utf8('telekilo-identity-dh-v1'), this.seed, utf8('dh'));
    this.dhPublic = x25519.getPublicKey(this.dhSecret);
    this.binding = ed25519.sign(concat(utf8('telekilo-bind-v1'), this.dhPublic, this.signPublic), this.seed);
    this.publicBytes = concat(this.signPublic, this.dhPublic, this.binding);
    this.bytes = this.publicBytes;
    this.tagKey = tagKeyFromIdentity(this.dhSecret);
    this.handle = hex(sha256(concat(utf8('telekilo-fingerprint-v1'), this.publicBytes))).slice(0, 20);
  }

  static fromSeed(seedHex) {
    return new Identity(unhex(seedHex));
  }
}

export function identityFromPublicBytes(bytes) {
  if (bytes.length !== IDENTITY_PUBLIC_LEN) throw new Error('bad identity length');
  const signPublic = bytes.slice(0, 32);
  const dhPublic = bytes.slice(32, 64);
  const binding = bytes.slice(64, 128);
  const message = concat(utf8('telekilo-bind-v1'), dhPublic, signPublic);
  if (!ed25519.verify(binding, message, signPublic)) throw new Error('identity binding is invalid');
  return {
    signPublic,
    dhPublic,
    binding,
    bytes,
    handle: hex(sha256(concat(utf8('telekilo-fingerprint-v1'), bytes))).slice(0, 20),
  };
}

export function safetyNumber(a, b) {
  const [first, second] = hex(a.bytes) <= hex(b.bytes) ? [a, b] : [b, a];
  const fpFirst = sha256(concat(utf8('telekilo-safety-fingerprint-v1'), first.bytes));
  const fpSecond = sha256(concat(utf8('telekilo-safety-fingerprint-v1'), second.bytes));
  let digest = sha512(concat(utf8('telekilo-safety-number-v1'), fpFirst, fpSecond));
  for (let i = 0; i < 5200; i += 1) digest = sha512(concat(digest, fpFirst));
  const parts = [];
  for (let i = 0; i + 5 <= 60 && parts.length < 12; i += 5) {
    let value = 0n;
    for (let j = 4; j >= 0; j -= 1) value = (value << 8n) | BigInt(digest[i + j]);
    parts.push(String(value % 100000n).padStart(5, '0'));
  }
  return parts.join(' ');
}

export function createBundle(identity, signedPreKeySecret, oneTimePreKeySecret, now = nowUnix()) {
  const spkPublic = x25519.getPublicKey(signedPreKeySecret);
  const signature = ed25519.sign(concat(utf8('telekilo-signed-prekey-v1'), spkPublic), identity.seed);
  const epoch = epochFor(now);
  const bundle = {
    identity,
    signedPreKeyPublic: spkPublic,
    signature,
    oneTimePreKeyPublic: oneTimePreKeySecret ? x25519.getPublicKey(oneTimePreKeySecret) : null,
    deliveryTag: tagForEpoch(identity.tagKey, epoch),
    tagEpoch: epoch,
    publishedAt: now,
  };
  bundle.bytes = bundleToBytes(bundle);
  return bundle;
}

export function bundleToBytes(bundle) {
  return concat(
    bundle.identity.publicBytes,
    bundle.signedPreKeyPublic,
    bundle.signature,
    new Uint8Array([bundle.oneTimePreKeyPublic ? 1 : 0]),
    bundle.oneTimePreKeyPublic ?? new Uint8Array(32),
    bundle.deliveryTag,
    u32(bundle.tagEpoch),
    u64(bundle.publishedAt),
  );
}

export function bundleFromBytes(bytes) {
  if (bytes.length !== 285) throw new Error('bad bundle length');
  const identity = identityFromPublicBytes(bytes.slice(0, 128));
  const signedPreKeyPublic = bytes.slice(128, 160);
  const signature = bytes.slice(160, 224);
  const hasOpk = bytes[224] === 1;
  const oneTimePreKeyPublic = hasOpk ? bytes.slice(225, 257) : null;
  const deliveryTag = bytes.slice(257, 273);
  const tagEpoch = readU32(bytes, 273);
  const publishedAt = readU64(bytes, 277);
  const message = concat(utf8('telekilo-signed-prekey-v1'), signedPreKeyPublic);
  if (!ed25519.verify(signature, message, identity.signPublic)) {
    throw new Error('signed pre-key signature is invalid');
  }
  return {
    identity,
    signedPreKeyPublic,
    signature,
    oneTimePreKeyPublic,
    deliveryTag,
    tagEpoch,
    publishedAt,
    bytes,
  };
}

function dh(secret, publicKey) {
  const shared = x25519.getSharedSecret(secret, publicKey);
  if (shared.every((byte) => byte === 0)) throw new Error('degenerate diffie-hellman output');
  return shared;
}

export function preKeyMessageBytes(sender, ephemeralPublic, spkPublic, opkPublic) {
  return concat(
    sender.publicBytes,
    ephemeralPublic,
    spkPublic,
    new Uint8Array([opkPublic ? 1 : 0]),
    opkPublic ?? new Uint8Array(32),
  );
}

export function parsePreKeyMessage(bytes) {
  const sender = identityFromPublicBytes(bytes.slice(0, 128));
  const ephemeralPublic = bytes.slice(128, 160);
  const spkPublic = bytes.slice(160, 192);
  const opkPublic = bytes[192] === 1 ? bytes.slice(193, 225) : null;
  return { sender, identity: sender, ephemeralPublic, spkPublic, opkPublic };
}

export function x3dhInitiator(identity, bundle, ephemeralSecret) {
  const dh1 = dh(identity.dhSecret, bundle.signedPreKeyPublic);
  const dh2 = dh(ephemeralSecret, bundle.identity.dhPublic);
  const dh3 = dh(ephemeralSecret, bundle.signedPreKeyPublic);
  const parts = [dh1, dh2, dh3];
  if (bundle.oneTimePreKeyPublic) parts.push(dh(ephemeralSecret, bundle.oneTimePreKeyPublic));
  const shared = hkdf32(new Uint8Array(32), concat(...parts), utf8('telekilo-x3dh-v1'));
  const prekeyMessage = {
    identity: identity,
    ephemeralPublic: x25519.getPublicKey(ephemeralSecret),
    spkPublic: bundle.signedPreKeyPublic,
    opkPublic: bundle.oneTimePreKeyPublic,
    bytes: preKeyMessageBytes(
      identity,
      x25519.getPublicKey(ephemeralSecret),
      bundle.signedPreKeyPublic,
      bundle.oneTimePreKeyPublic,
    ),
  };
  return { shared, prekeyMessage };
}

export function x3dhResponder(identity, signedPreKeySecret, oneTimePreKeySecret, prekeyMessage) {
  const spkPublic = x25519.getPublicKey(signedPreKeySecret);
  if (!equal(spkPublic, prekeyMessage.spkPublic)) throw new Error('unknown signed pre-key');
  const dh1 = dh(signedPreKeySecret, prekeyMessage.identity.dhPublic);
  const dh2 = dh(identity.dhSecret, prekeyMessage.ephemeralPublic);
  const dh3 = dh(signedPreKeySecret, prekeyMessage.ephemeralPublic);
  const parts = [dh1, dh2, dh3];
  if (prekeyMessage.opkPublic) {
    if (!oneTimePreKeySecret) throw new Error('missing one-time pre-key');
    parts.push(dh(oneTimePreKeySecret, prekeyMessage.ephemeralPublic));
  }
  const shared = hkdf32(new Uint8Array(32), concat(...parts), utf8('telekilo-x3dh-v1'));
  return shared;
}

export class Session {
  constructor(state) {
    Object.assign(this, state);
    this.skipped = state.skipped ?? [];
  }

  static initiator(identity, bundle) {
    const ephemeralSecret = randomBytes(32);
    const { shared, prekeyMessage } = x3dhInitiator(identity, bundle, ephemeralSecret);
    const ratchetSecret = randomBytes(32);
    const ratchetPublic = x25519.getPublicKey(ratchetSecret);
    const [rootKey, chainSend] = kdfRk(shared, dh(ratchetSecret, bundle.signedPreKeyPublic));
    return new Session({
      rootKey,
      dhSelf: ratchetSecret,
      dhRemote: bundle.signedPreKeyPublic,
      chainSend,
      chainRecv: null,
      nSend: 0,
      nRecv: 0,
      pn: 0,
      skipped: [],
      pendingPrekey: prekeyMessage,
      establishedAt: nowUnix(),
    });
  }

  static responder(identity, signedPreKeySecret, oneTimePreKeySecret, prekeyMessage, ratchetPublic) {
    const shared = x3dhResponder(identity, signedPreKeySecret, oneTimePreKeySecret, prekeyMessage);
    const [rootKey, chainRecv] = kdfRk(shared, dh(signedPreKeySecret, ratchetPublic));
    return new Session({
      rootKey,
      dhSelf: signedPreKeySecret,
      dhRemote: ratchetPublic,
      chainSend: null,
      chainRecv,
      nSend: 0,
      nRecv: 0,
      pn: 0,
      skipped: [],
      pendingPrekey: null,
      establishedAt: nowUnix(),
    });
  }

  ratchetPublic() {
    return x25519.getPublicKey(this.dhSelf);
  }

  skipMessageKeys(until, now) {
    if (this.chainRecv == null) return;
    if (this.nRecv + 512 <= until) throw new Error('too many skipped messages');
    let chain = this.chainRecv;
    while (this.nRecv < until) {
      const [mk, next] = kdfCk(chain);
      this.skipped.push({ dh: this.dhRemote, n: this.nRecv, mk, createdAt: now });
      chain = next;
      this.nRecv += 1;
    }
    this.chainRecv = chain;
  }

  dhRatchet(remotePublic) {
    this.pn = this.nSend;
    this.nSend = 0;
    this.nRecv = 0;
    this.dhRemote = remotePublic;
    const [root1, chainRecv] = kdfRk(this.rootKey, dh(this.dhSelf, this.dhRemote));
    this.rootKey = root1;
    this.chainRecv = chainRecv;
    this.dhSelf = randomBytes(32);
    const [root2, chainSend] = kdfRk(this.rootKey, dh(this.dhSelf, this.dhRemote));
    this.rootKey = root2;
    this.chainSend = chainSend;
  }

  takeSkipped(dhPublic, index) {
    const position = this.skipped.findIndex((entry) => entry.n === index && equal(entry.dh, dhPublic));
    if (position < 0) return null;
    const [entry] = this.skipped.splice(position, 1);
    return entry.mk;
  }

  headerBytes(pn, n, ratchetPublic) {
    const prekey = this.pendingPrekey;
    const kind = prekey ? 0 : 1;
    return concat(
      new Uint8Array([PROTOCOL_VERSION, kind]),
      prekey ? prekey.bytes : new Uint8Array(0),
      ratchetPublic,
      u32(pn),
      u32(n),
    );
  }

  encrypt(plaintext, ad = new Uint8Array(0)) {
    if (this.chainSend == null) {
      this.dhSelf = randomBytes(32);
      const [rootKey, chainSend] = kdfRk(this.rootKey, dh(this.dhSelf, this.dhRemote));
      this.rootKey = rootKey;
      this.chainSend = chainSend;
    }
    const [messageKey, nextChain] = kdfCk(this.chainSend);
    this.chainSend = nextChain;
    const ratchetPublic = this.ratchetPublic();
    const header = this.headerBytes(this.pn, this.nSend, ratchetPublic);
    const ciphertext = seal(messageKey, concat(header, ad), plaintext);
    this.nSend += 1;
    return concat(header, u32(ciphertext.length), ciphertext);
  }

  decrypt(wireBytes, ad = new Uint8Array(0), now = nowUnix()) {
    const wire = parseMessageWire(wireBytes);
    const header = wire.headerBytes;
    const adFull = concat(header, ad);
    if (!equal(wire.ratchetPublic, this.dhRemote)) {
      this.skipMessageKeys(wire.pn, now);
      this.dhRatchet(wire.ratchetPublic);
    }
    this.pendingPrekey = null;
    const skippedKey = this.takeSkipped(wire.ratchetPublic, wire.n);
    if (skippedKey) return open(skippedKey, adFull, wire.ciphertext);
    if (wire.n < this.nRecv) throw new Error('replayed message');
    this.skipMessageKeys(wire.n, now);
    if (this.chainRecv == null) throw new Error('no receiving chain');
    const [messageKey, nextChain] = kdfCk(this.chainRecv);
    this.chainRecv = nextChain;
    this.nRecv = wire.n + 1;
    return open(messageKey, adFull, wire.ciphertext);
  }

  toJSON() {
    return {
      rootKey: hex(this.rootKey),
      dhSelf: hex(this.dhSelf),
      dhRemote: hex(this.dhRemote),
      chainSend: this.chainSend ? hex(this.chainSend) : null,
      chainRecv: this.chainRecv ? hex(this.chainRecv) : null,
      nSend: this.nSend,
      nRecv: this.nRecv,
      pn: this.pn,
      skipped: this.skipped.map((entry) => ({
        dh: hex(entry.dh),
        n: entry.n,
        mk: hex(entry.mk),
        createdAt: entry.createdAt,
      })),
      pendingPrekey: this.pendingPrekey
        ? {
            identity: hex(this.pendingPrekey.identity.publicBytes),
            ephemeralPublic: hex(this.pendingPrekey.ephemeralPublic),
            spkPublic: hex(this.pendingPrekey.spkPublic),
            opkPublic: this.pendingPrekey.opkPublic ? hex(this.pendingPrekey.opkPublic) : null,
            bytes: hex(this.pendingPrekey.bytes),
          }
        : null,
      establishedAt: this.establishedAt,
    };
  }

  static fromJSON(json, identityLookup) {
    const prekey = json.pendingPrekey;
    return new Session({
      rootKey: unhex(json.rootKey),
      dhSelf: unhex(json.dhSelf),
      dhRemote: unhex(json.dhRemote),
      chainSend: json.chainSend ? unhex(json.chainSend) : null,
      chainRecv: json.chainRecv ? unhex(json.chainRecv) : null,
      nSend: json.nSend,
      nRecv: json.nRecv,
      pn: json.pn,
      skipped: json.skipped.map((entry) => ({
        dh: unhex(entry.dh),
        n: entry.n,
        mk: unhex(entry.mk),
        createdAt: entry.createdAt,
      })),
      pendingPrekey: prekey
        ? {
            ...parsePreKeyMessage(unhex(prekey.bytes)),
            identity: identityLookup(prekey.identity),
            bytes: unhex(prekey.bytes),
          }
        : null,
      establishedAt: json.establishedAt,
    });
  }
}

export function parseMessageWire(bytes) {
  if (bytes.length < 2) throw new Error('short wire');
  const version = bytes[0];
  if (version !== PROTOCOL_VERSION) throw new Error(`unsupported version ${version}`);
  const kind = bytes[1];
  let offset = 2;
  let prekey = null;
  if (kind === 0) {
    if (bytes.length < 2 + PREKEY_MESSAGE_LEN) throw new Error('short prekey wire');
    prekey = parsePreKeyMessage(bytes.slice(2, 2 + PREKEY_MESSAGE_LEN));
    offset += PREKEY_MESSAGE_LEN;
  }
  if (bytes.length < offset + 44) throw new Error('short header');
  const ratchetPublic = bytes.slice(offset, offset + 32);
  offset += 32;
  const pn = readU32(bytes, offset);
  offset += 4;
  const n = readU32(bytes, offset);
  offset += 4;
  const headerEnd = offset;
  const cipherLength = readU32(bytes, offset);
  offset += 4;
  if (bytes.length !== offset + cipherLength) throw new Error('bad ciphertext length');
  return {
    version,
    kind,
    prekey,
    ratchetPublic,
    pn,
    n,
    ciphertext: bytes.slice(offset),
    headerBytes: bytes.slice(0, headerEnd),
  };
}

export function sessionAd(a, b) {
  const first = a.handle <= b.handle ? a : b;
  const second = a.handle <= b.handle ? b : a;
  return concat(utf8('telekilo-ad-v1'), unhex(first.handle), unhex(second.handle));
}

function sealedKey(secret, publicKey) {
  return hkdf32(utf8('telekilo-sealed-v1'), dh(secret, publicKey), utf8('sealed-body'));
}

export function sealBody(recipient, inner, expiresAt) {
  const ephemeralSecret = randomBytes(32);
  const ephemeralPublic = x25519.getPublicKey(ephemeralSecret);
  const key = sealedKey(ephemeralSecret, recipient.dhPublic);
  const ad = concat(utf8('telekilo-sealed-envelope-v1'), ephemeralPublic, recipient.dhPublic, u64(expiresAt));
  return { body: concat(ephemeralPublic, seal(key, ad, inner)), key };
}

export function openBody(identity, body, expiresAt) {
  if (body.length < 72) throw new Error('short sealed body');
  const ephemeralPublic = body.slice(0, 32);
  const key = sealedKey(identity.dhSecret, ephemeralPublic);
  const ad = concat(utf8('telekilo-sealed-envelope-v1'), ephemeralPublic, identity.dhPublic, u64(expiresAt));
  return open(key, ad, body.slice(32));
}

export function sealedInnerBytes(sender, ratchetWire, bundleBytes = null) {
  return concat(
    new Uint8Array([1]),
    sender.publicBytes,
    u32(bundleBytes ? bundleBytes.length : 0),
    bundleBytes ?? new Uint8Array(0),
    u32(ratchetWire.length),
    ratchetWire,
  );
}

export function parseSealedInner(bytes) {
  if (bytes[0] !== 1) throw new Error('bad inner version');
  let offset = 1;
  const sender = identityFromPublicBytes(bytes.slice(offset, offset + 128));
  offset += 128;
  const bundleLength = readU32(bytes, offset);
  offset += 4;
  const bundle = bundleLength ? bundleFromBytes(bytes.slice(offset, offset + bundleLength)) : null;
  offset += bundleLength;
  const wireLength = readU32(bytes, offset);
  offset += 4;
  if (bytes.length !== offset + wireLength) throw new Error('bad inner wire length');
  return { sender, bundle, ratchetWire: bytes.slice(offset) };
}

export function envelopeBytes(envelope) {
  return concat(
    new Uint8Array([1, envelope.kind]),
    envelope.id,
    envelope.tag,
    u64(envelope.expiresAt),
    new Uint8Array([envelope.difficulty]),
    u64(envelope.counter),
    u32(envelope.body.length),
    envelope.body,
  );
}

export function createEnvelope(kind, tag, body, expiresAt, difficulty = 0) {
  const envelope = {
    version: 1,
    kind,
    id: randomBytes(16),
    tag,
    expiresAt,
    difficulty,
    counter: 0,
    body,
  };
  if (difficulty > 0) envelope.counter = powStamp(powSeed(envelope), difficulty);
  return envelope;
}

export function parseEnvelope(bytes) {
  if (bytes.length < 55) throw new Error('short envelope');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const kind = bytes[1];
  const id = bytes.slice(2, 18);
  const tag = bytes.slice(18, 34);
  const expiresAt = Number(view.getBigUint64(34, true));
  const difficulty = bytes[42];
  const counter = Number(view.getBigUint64(43, true));
  const bodyLength = view.getUint32(51, true);
  if (bytes.length !== 55 + bodyLength) throw new Error('bad envelope length');
  return { version: bytes[0], kind, id, tag, expiresAt, difficulty, counter, body: bytes.slice(55) };
}

export function identityOrThrow(publicBytes) {
  return identityFromPublicBytes(publicBytes);
}

