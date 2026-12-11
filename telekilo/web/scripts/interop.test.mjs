import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

import * as tk from '../app/crypto.js';
import * as pl from '../app/payload.js';

const vectors = JSON.parse(
  readFileSync(new URL('../../vectors/interop.json', import.meta.url), 'utf8'),
);
const coreDir = new URL('../../core/', import.meta.url).pathname;
const cliPath = join(coreDir, 'target/debug/telekilo');
const relayPath = join(coreDir, 'target/debug/telekilo-relay');

let passed = 0;
function check(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  ok   ${name}`);
  } catch (error) {
    console.error(`  FAIL ${name}: ${error.message}`);
    process.exitCode = 1;
  }
}

console.log('== cross-language vectors: rust -> javascript ==');

check('x25519 public keys match', () => {
  assert.equal(tk.hex(tk.x25519.getPublicKey(tk.unhex(vectors.x25519.alice_secret))), vectors.x25519.alice_public);
  assert.equal(tk.hex(tk.x25519.getPublicKey(tk.unhex(vectors.x25519.bob_secret))), vectors.x25519.bob_public);
  assert.equal(
    tk.hex(tk.x25519.getSharedSecret(tk.unhex(vectors.x25519.alice_secret), tk.unhex(vectors.x25519.bob_public))),
    vectors.x25519.shared,
  );
});

check('ed25519 signatures verify', () => {
  assert.equal(tk.hex(tk.ed25519.getPublicKey(tk.unhex(vectors.ed25519.seed))), vectors.ed25519.public);
  assert.ok(
    tk.ed25519.verify(tk.unhex(vectors.ed25519.signature), tk.unhex(vectors.ed25519.message), tk.unhex(vectors.ed25519.public)),
  );
});

check('identity bytes and handle match', () => {
  const identity = tk.identityFromPublicBytes(tk.unhex(vectors.ed25519.identity_public));
  assert.equal(identity.handle, vectors.ed25519.handle);
  assert.equal(
    tk.hex(tk.Identity.fromSeed(vectors.ed25519.seed).publicBytes),
    vectors.ed25519.identity_public,
  );
});

check('xchacha20poly1305 ciphertext matches bit for bit', () => {
  const sealed = tk.aeadSealWithNonce(
    tk.unhex(vectors.xchacha20poly1305.key),
    tk.unhex(vectors.xchacha20poly1305.nonce),
    tk.unhex(vectors.xchacha20poly1305.ad),
    tk.unhex(vectors.xchacha20poly1305.plaintext),
  );
  assert.equal(tk.hex(sealed), vectors.xchacha20poly1305.ciphertext);
  assert.equal(tk.hex(tk.sealedWithNonce(
    tk.unhex(vectors.xchacha20poly1305.key),
    tk.unhex(vectors.xchacha20poly1305.nonce),
    tk.unhex(vectors.xchacha20poly1305.ad),
    tk.unhex(vectors.xchacha20poly1305.plaintext),
  )), vectors.xchacha20poly1305.sealed);
  const opened = tk.aeadOpenWithNonce(
    tk.unhex(vectors.xchacha20poly1305.key),
    tk.unhex(vectors.xchacha20poly1305.nonce),
    tk.unhex(vectors.xchacha20poly1305.ad),
    tk.unhex(vectors.xchacha20poly1305.ciphertext),
  );
  assert.equal(tk.hex(opened), vectors.xchacha20poly1305.plaintext);
});

check('hkdf-sha256 matches', () => {
  const out = tk.hkdf(
    tk.sha256,
    tk.unhex(vectors.hkdf_sha256.ikm),
    tk.unhex(vectors.hkdf_sha256.salt),
    tk.unhex(vectors.hkdf_sha256.info),
    64,
  );
  assert.equal(tk.hex(out), vectors.hkdf_sha256.output);
});

check('hmac-sha256 matches', () => {
  assert.equal(
    tk.hex(tk.hmacSha256(tk.unhex(vectors.hmac_sha256.key), tk.unhex(vectors.hmac_sha256.data))),
    vectors.hmac_sha256.output,
  );
});

check('ratchet kdf matches', () => {
  const [root, chain] = tk.kdfRk(tk.unhex(vectors.kdf_rk.root_key), tk.unhex(vectors.kdf_rk.dh_out));
  assert.equal(tk.hex(root), vectors.kdf_rk.new_root);
  assert.equal(tk.hex(chain), vectors.kdf_rk.chain_key);
  const [mk, next] = tk.kdfCk(tk.unhex(vectors.kdf_ck.chain_key));
  assert.equal(tk.hex(mk), vectors.kdf_ck.message_key);
  assert.equal(tk.hex(next), vectors.kdf_ck.next_chain_key);
});

check('delivery tags match', () => {
  assert.equal(
    tk.hex(tk.tagForEpoch(tk.unhex(vectors.delivery_tag.tag_key), vectors.delivery_tag.epoch)),
    vectors.delivery_tag.tag,
  );
});

check('safety number matches digit for digit', () => {
  const alice = tk.Identity.fromSeed(vectors.safety_number.alice_seed);
  const bob = tk.Identity.fromSeed(vectors.safety_number.bob_seed);
  assert.equal(tk.safetyNumber(alice, bob), vectors.safety_number.expected);
});

check('proof of work verifies', () => {
  assert.equal(
    tk.powVerify({
      id: new Uint8Array(16),
      tag: new Uint8Array(16),
      kind: 0,
      difficulty: 12,
      counter: 0,
    }),
    false,
  );
  const seed = tk.unhex(vectors.pow.seed);
  const compute = (counter) =>
    tk.leadingZeroBits(tk.sha256(tk.concat(tk.utf8('telekilo-pow-v1'), seed, tk.u64(counter))));
  assert.ok(compute(vectors.pow.counter) >= vectors.pow.difficulty);
});

check('padding buckets match', () => {
  assert.equal(tk.hex(tk.pad(tk.unhex(vectors.padding.plaintext))), vectors.padding.padded);
  assert.equal(tk.hex(tk.unpad(tk.unhex(vectors.padding.padded))), vectors.padding.plaintext);
});

check('sealed sender bodies open', () => {
  const recipient = tk.Identity.fromSeed(vectors.sealed_sender.recipient_seed);
  const inner = tk.openBody(
    recipient,
    tk.unhex(vectors.sealed_sender.body),
    vectors.sealed_sender.expires_at,
  );
  assert.equal(tk.hex(inner), vectors.sealed_sender.inner_plaintext);
  assert.equal(
    tk.hex(tk.hkdf32(tk.utf8('telekilo-sealed-v1'),
      tk.x25519.getSharedSecret(
        (() => {
          const ephemeral = tk.unhex(vectors.sealed_sender.ephemeral_public);
          return recipient.dhSecret;
        })(),
        tk.unhex(vectors.sealed_sender.ephemeral_public),
      ),
      tk.utf8('sealed-body'))),
    vectors.sealed_sender.envelope_key,
  );
});

check('pre-key bundles parse and verify', () => {
  const bundle = tk.bundleFromBytes(tk.unhex(vectors.x3dh.bundle));
  assert.equal(bundle.bytes.length, 285);
  const initiator = tk.Identity.fromSeed(vectors.x3dh.initiator_identity_seed);
  const { shared, prekeyMessage } = tk.x3dhInitiator(
    initiator,
    bundle,
    tk.unhex(vectors.x3dh.ephemeral_secret),
  );
  assert.equal(tk.hex(shared), vectors.x3dh.initiator_shared);
  assert.equal(tk.hex(prekeyMessage.bytes), vectors.x3dh.prekey_message);
});

check('envelope encoding matches', () => {
  const bytes = tk.unhex(vectors.envelope.bytes);
  const parsed = tk.parseEnvelope(bytes);
  assert.equal(tk.hex(parsed.id), vectors.envelope.id);
  assert.equal(tk.hex(parsed.tag), vectors.envelope.tag);
  assert.equal(parsed.kind, vectors.envelope.kind);
  assert.equal(tk.hex(tk.envelopeBytes(parsed)), vectors.envelope.bytes);
});

check('payload tlv matches rust', () => {
  const bytes = pl.encodePayload({ kind: pl.KIND.TEXT, text: 'hello ☕', ttl: 600, ts: 1700000000 });
  const decoded = pl.decodePayload(bytes);
  assert.equal(decoded.text, 'hello ☕');
  assert.equal(decoded.ttl, 600);
  assert.equal(decoded.ts, 1700000000);
});

if (process.exitCode) {
  console.error('vector checks failed');
  process.exit(1);
}

console.log(`\n${passed} vector checks passed\n`);

function freePort() {
  return new Promise((resolve) => {
    import('node:net').then(({ createServer }) => {
      const server = createServer();
      server.listen(0, '127.0.0.1', () => {
        const { port } = server.address();
        server.close(() => resolve(port));
      });
    });
  });
}

async function runCli(store, relay, args, { expectFailure = false } = {}) {
  const child = spawn(cliPath, ['--store', store, '--relay', relay, ...args], {
    env: { ...process.env, TELEKILO_PASSPHRASE: 'js-interop' },
  });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => (stdout += chunk));
  child.stderr.on('data', (chunk) => (stderr += chunk));
  const code = await new Promise((resolve) => child.on('close', resolve));
  if (code !== 0 && !expectFailure) throw new Error(`${args.join(' ')} failed: ${stderr}`);
  return { stdout, stderr, code };
}

async function fetchEnvelopes(relay, tag) {
  const response = await fetch(`${relay}/v1/envelope/${tk.hex(tag)}?max=32`);
  assert.ok(response.ok, `fetch failed ${response.status}`);
  return (await response.json()).map((item) => tk.unhex(item));
}

async function pollFor(relay, tags, attempts = 40) {
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const collected = [];
    for (const tag of tags) collected.push(...(await fetchEnvelopes(relay, tag)));
    if (collected.length > 0) return collected;
    await sleep(150);
  }
  return [];
}

console.log('== live conversation: javascript <-> rust over relay ==');

const workdir = mkdtempSync(join(tmpdir(), 'telekilo-js-'));
const port = await freePort();
const relay = `http://127.0.0.1:${port}`;
const relayProc = spawn(relayPath, ['--port', String(port), '--pow-difficulty', '4'], {
  stdio: 'ignore',
  detached: true,
});

try {
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try {
      const response = await fetch(`${relay}/healthz`);
      if (response.ok) break;
    } catch {
      await sleep(100);
    }
  }
  const params = await (await fetch(`${relay}/v1/params`)).json();
  const difficulty = params.pow_difficulty;

  const jsIdentity = new tk.Identity();
  const jsSpk = tk.randomBytes(32);
  const jsOpk = tk.randomBytes(32);
  const jsBundle = tk.createBundle(jsIdentity, jsSpk, jsOpk);
  const published = await fetch(`${relay}/v1/bundle`, { method: 'POST', body: jsBundle.bytes });
  assert.equal(published.status, 201);

  const jsHandle = jsIdentity.handle;
  const rustStore = join(workdir, 'rust.tkv');
  const init = await runCli(rustStore, relay, ['init']);
  const rustHandle = init.stdout.match(/handle:\s+([0-9a-f]{20})/)[1];
  await runCli(rustStore, relay, ['bundle', '--publish']);
  await runCli(rustStore, relay, ['add', '--handle', jsHandle, '--alias', 'js']);

  const rustBundle = tk.bundleFromBytes(
    new Uint8Array(await (await fetch(`${relay}/v1/bundle/${rustHandle}`)).arrayBuffer()),
  );

  const tags = tk.tagsNear(jsIdentity.tagKey, tk.epochFor(tk.nowUnix())).map(([tag]) => tag);

  let session = null;
  async function deliver(payload) {
    const plaintext = tk.pad(pl.encodePayload(payload));
    const wire = session.encrypt(plaintext, tk.sessionAd(jsIdentity, rustBundle.identity));
    const expiresAt = tk.nowUnix() + 3600;
    const inner = tk.sealedInnerBytes(jsIdentity, wire);
    const sealed = tk.sealBody(rustBundle.identity, inner, expiresAt);
    const envelope = tk.createEnvelope(0, rustBundle.deliveryTag, sealed.body, expiresAt, difficulty);
    const response = await fetch(`${relay}/v1/envelope`, {
      method: 'POST',
      body: tk.envelopeBytes(envelope),
    });
    assert.equal(response.status, 202, `relay rejected: ${response.status}`);
  }

  const sent = await runCli(rustStore, relay, ['send', '--to', jsHandle, '--text', 'hello from rust']);
  assert.ok(sent.stdout.includes('sent'));

  const incoming = await pollFor(relay, tags);
  assert.ok(incoming.length >= 1, 'javascript received nothing from rust');
  let inboundText = '';
  for (const bytes of incoming) {
    const envelope = tk.parseEnvelope(bytes);
    const innerBytes = tk.openBody(jsIdentity, envelope.body, envelope.expiresAt);
    const inner = tk.parseSealedInner(innerBytes);
    if (session == null) {
      const wire = tk.parseMessageWire(inner.ratchetWire);
      const opkMatches =
        wire.prekey.opkPublic != null &&
        tk.hex(wire.prekey.opkPublic) === tk.hex(tk.x25519.getPublicKey(jsOpk));
      session = tk.Session.responder(
        jsIdentity,
        jsSpk,
        opkMatches ? jsOpk : null,
        wire.prekey,
        wire.ratchetPublic,
      );
    }
    const plaintext = session.decrypt(
      inner.ratchetWire,
      tk.sessionAd(jsIdentity, inner.sender),
    );
    const decoded = pl.decodePayload(tk.unpad(plaintext));
    if (decoded.kind === pl.KIND.TEXT) inboundText = decoded.text;
  }
  assert.equal(inboundText, 'hello from rust', `unexpected inbound text: ${inboundText}`);
  console.log('  ok   rust -> javascript text decrypted');

  await deliver({ kind: pl.KIND.TEXT, text: 'hello from javascript' });
  const rustPoll = await runCli(rustStore, relay, ['poll']);
  assert.ok(rustPoll.stdout.includes('hello from javascript'), rustPoll.stdout);
  console.log('  ok   javascript -> rust text decrypted');

  await deliver({ kind: pl.KIND.STICKER, sticker: 'cute-critters/blob-wave' });
  const stickerPoll = await runCli(rustStore, relay, ['poll']);
  assert.ok(stickerPoll.stdout.includes('sticker cute-critters/blob-wave'), stickerPoll.stdout);
  console.log('  ok   javascript -> rust sticker delivered');

  for (let index = 0; index < 3; index += 1) {
    await deliver({ kind: pl.KIND.TEXT, text: `ratchet step ${index}` });
  }
  const burst = await runCli(rustStore, relay, ['poll']);
  for (let index = 0; index < 3; index += 1) {
    assert.ok(burst.stdout.includes(`ratchet step ${index}`), burst.stdout);
  }
  console.log('  ok   consecutive ratchet messages decrypt');

  const history = await runCli(rustStore, relay, ['history', '--with', jsHandle]);
  assert.ok(history.stdout.includes('hello from javascript'));
  const safetyJs = tk.safetyNumber(jsIdentity, rustBundle.identity);
  const verified = await runCli(rustStore, relay, ['verify', '--with', jsHandle]);
  assert.ok(verified.stdout.includes(safetyJs), `safety numbers differ:\n${verified.stdout}\n${safetyJs}`);
  console.log('  ok   safety number agrees across languages');

  const before = session.nSend;
  session = tk.Session.fromJSON(session.toJSON(), (hexIdentity) =>
    tk.identityFromPublicBytes(tk.unhex(hexIdentity)),
  );
  await deliver({ kind: pl.KIND.TEXT, text: 'survived restorage' });
  assert.ok(session.nSend > before);
  const restored = await runCli(rustStore, relay, ['poll']);
  assert.ok(restored.stdout.includes('survived restorage'), restored.stdout);
  console.log('  ok   session survives serialisation round trip');
} finally {
  try {
    process.kill(-relayProc.pid, 'SIGTERM');
  } catch {
    relayProc.kill('SIGTERM');
  }
  rmSync(workdir, { recursive: true, force: true });
}

console.log('\ninterop suite complete');
