import * as tk from './crypto.js';
import { decodePayload, encodePayload, KIND, summary } from './payload.js';

const STORAGE_KEY = 'telekilo.state.v1';
const PBKDF2_ROUNDS = 210000;

export class ClientStore {
  constructor(state) {
    this.state = state;
    this.listeners = new Set();
    this.sessionCache = new Map();
  }

  static async create({ relay, passphrase, identity }) {
    const own = identity ?? new tk.Identity();
    const state = {
      version: 1,
      relay,
      identitySeed: tk.hex(own.seed),
      signedPreKey: tk.hex(tk.randomBytes(32)),
      oneTimePreKeys: Array.from({ length: 8 }, (_, index) => ({
        id: index,
        secret: tk.hex(tk.randomBytes(32)),
        used: false,
      })),
      contacts: [],
      sessions: {},
      messages: [],
      polls: {},
      outbox: [],
      seen: [],
      settings: {
        ttl: 86400,
        accent: 'mint',
        stickers: true,
        readReceipts: false,
        typing: false,
        presence: false,
        onionHops: 0,
        powDifficulty: 12,
        screenshotWarning: true,
      },
      createdAt: tk.nowUnix(),
    };
    const client = new ClientStore(state);
    await client.persist(passphrase);
    return client;
  }

  static async load({ passphrase }) {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const envelope = JSON.parse(raw);
    const key = await deriveKey(passphrase, tk.unhex(envelope.salt));
    const plaintext = tk.open(key, tk.utf8('telekilo-vault-v1'), tk.unhex(envelope.body));
    return new ClientStore(JSON.parse(new TextDecoder().decode(plaintext)));
  }

  static async exists() {
    return localStorage.getItem(STORAGE_KEY) != null;
  }

  async persist(passphrase) {
    if (!passphrase) return;
    const salt = tk.randomBytes(16);
    const key = await deriveKey(passphrase, salt);
    const body = tk.seal(key, tk.utf8('telekilo-vault-v1'), tk.utf8(JSON.stringify(this.state)));
    localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({ version: 1, salt: tk.hex(salt), body: tk.hex(body) }),
    );
  }

  static async wipe(passphrase) {
    localStorage.removeItem(STORAGE_KEY);
    return ClientStore.create({ relay: 'http://127.0.0.1:8080', passphrase });
  }

  onChange(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  emit() {
    for (const listener of this.listeners) listener(this);
  }

  get identity() {
    if (!this._identity) this._identity = tk.Identity.fromSeed(this.state.identitySeed);
    return this._identity;
  }

  get handle() {
    return this.identity.handle;
  }

  get relay() {
    return this.state.relay;
  }

  set relay(value) {
    this.state.relay = value.replace(/\/$/, '');
    this.emit();
  }

  get settings() {
    return this.state.settings;
  }

  get messages() {
    return [...this.state.messages].sort((a, b) => a.ts - b.ts);
  }

  conversation(handle) {
    return this.messages.filter((message) => message.peer === handle);
  }

  contact(handle) {
    return this.state.contacts.find((contact) => contact.handle === handle);
  }

  upsertContact(contact) {
    const existing = this.contact(contact.handle);
    if (existing) {
      Object.assign(existing, contact, {
        verified: existing.verified,
        alias: contact.alias || existing.alias,
        ttl: contact.ttl ?? existing.ttl,
      });
    } else {
      this.state.contacts.push(contact);
    }
    this.emit();
  }

  bundle() {
    const spkSecret = tk.unhex(this.state.signedPreKey);
    const unused = this.state.oneTimePreKeys.find((prekey) => !prekey.used);
    const opkSecret = unused ? tk.unhex(unused.secret) : null;
    return tk.createBundle(this.identity, spkSecret, opkSecret);
  }

  sessionFor(handle) {
    if (this.sessionCache.has(handle)) return this.sessionCache.get(handle);
    return null;
  }

  setSession(handle, session) {
    this.sessionCache.set(handle, session);
    this.state.sessions[handle] = session.toJSON();
  }

  restoreSessions() {
    const lookup = (hexIdentity) => tk.identityFromPublicBytes(tk.unhex(hexIdentity));
    for (const [handle, json] of Object.entries(this.state.sessions)) {
      if (!this.sessionCache.has(handle)) {
        this.sessionCache.set(handle, tk.Session.fromJSON(json, lookup));
      }
    }
  }

  async params() {
    const response = await fetch(`${this.relay}/v1/params`);
    if (!response.ok) throw new Error(`relay params failed: ${response.status}`);
    const params = await response.json();
    this.state.settings.powDifficulty = params.pow_difficulty;
    return params;
  }

  async publishBundle() {
    const bundle = this.bundle();
    const response = await fetch(`${this.relay}/v1/bundle`, {
      method: 'POST',
      body: bundle.bytes,
    });
    if (!response.ok) throw new Error(`bundle publish failed: ${response.status}`);
    this.emit();
    return bundle;
  }

  async fetchBundle(handle) {
    const response = await fetch(`${this.relay}/v1/bundle/${handle}`);
    if (!response.ok) throw new Error(`unknown handle ${handle}`);
    return tk.bundleFromBytes(new Uint8Array(await response.arrayBuffer()));
  }

  async addContact(handle, alias) {
    if (!/^[0-9a-f]{20}$/.test(handle)) throw new Error('handles are 20 hex characters');
    if (handle === this.handle) throw new Error('that is your own handle');
    const bundle = await this.fetchBundle(handle);
    this.upsertContact({
      handle,
      identityBytes: tk.hex(bundle.identity.bytes),
      bundle: tk.hex(bundle.bytes),
      alias: alias || handle.slice(0, 6),
      verified: false,
      blocked: false,
      ttl: this.settings.ttl,
      addedAt: tk.nowUnix(),
    });
    return bundle;
  }

  contactBundle(contact) {
    return tk.bundleFromBytes(tk.unhex(contact.bundle));
  }

  async send(contact, payload) {
    let bundle = this.contactBundle(contact);
    try {
      bundle = await this.fetchBundle(contact.handle);
      contact.bundle = tk.hex(bundle.bytes);
    } catch {
      /* offline: reuse the last known bundle */
    }
    const peer = bundle.identity;
    let session = this.sessionFor(contact.handle);
    if (!session) {
      session = tk.Session.initiator(this.identity, bundle);
      this.setSession(contact.handle, session);
    }
    const ttl = payload.ttl ?? contact.ttl ?? this.settings.ttl;
    const plaintext = tk.pad(encodePayload({ ...payload, ttl }));
    const wire = session.encrypt(plaintext, tk.sessionAd(this.identity, peer));
    this.setSession(contact.handle, session);
    const expiresAt = tk.nowUnix() + Math.max(ttl || 0, 3600);
    const inner = tk.sealedInnerBytes(this.identity, wire);
    const sealed = tk.sealBody(peer, inner, expiresAt);
    const envelope = tk.createEnvelope(
      0,
      bundle.deliveryTag,
      sealed.body,
      expiresAt,
      this.settings.powDifficulty,
    );
    const messageId = tk.hex(envelope.id);
    this.state.messages.push({
      id: messageId,
      peer: contact.handle,
      outgoing: true,
      payload,
      summary: summary(payload),
      ts: tk.nowUnix(),
      expiresAt: payload.ttl === 0 ? 0 : tk.nowUnix() + payload.ttl,
      state: 'queued',
      edited: false,
      revision: 1,
    });
    this.state.outbox.push({
      id: messageId,
      envelope: tk.hex(tk.envelopeBytes(envelope)),
      createdAt: tk.nowUnix(),
      attempts: 0,
    });
    this.emit();
    await this.flushOutbox();
    return messageId;
  }

  async flushOutbox() {
    const remaining = [];
    for (const item of this.state.outbox) {
      try {
        const response = await fetch(`${this.relay}/v1/envelope`, {
          method: 'POST',
          body: tk.unhex(item.envelope),
        });
        if (!response.ok) throw new Error(String(response.status));
        const message = this.state.messages.find((entry) => entry.id === item.id);
        if (message) message.state = 'sent';
      } catch {
        item.attempts += 1;
        item.createdAt = tk.nowUnix();
        remaining.push(item);
      }
    }
    this.state.outbox = remaining;
    this.emit();
  }

  async pollOnce(waitMs = 0) {
    const tags = tk.tagsNear(this.identity.tagKey, tk.epochFor(tk.nowUnix()));
    const received = [];
    for (const [tag] of tags) {
      const response = await fetch(
        `${this.relay}/v1/envelope/${tk.hex(tag)}?wait_ms=${waitMs}&max=32`,
      );
      if (!response.ok) continue;
      const items = await response.json();
      for (const item of items) {
        const event = this.ingest(tk.unhex(item));
        if (event) received.push(event);
      }
    }
    if (received.length) this.emit();
    return received;
  }

  ingest(bytes) {
    const envelope = tk.parseEnvelope(bytes);
    if (this.state.seen.includes(tk.hex(envelope.id))) return null;
    const innerBytes = tk.openBody(this.identity, envelope.body, envelope.expiresAt);
    const inner = tk.parseSealedInner(innerBytes);
    const sender = inner.sender;
    const handle = sender.handle;
    let contact = this.contact(handle);
    if (!contact) {
      contact = {
        handle,
        identityBytes: tk.hex(sender.bytes),
        bundle: inner.bundle ? tk.hex(inner.bundle.bytes) : null,
        alias: handle.slice(0, 6),
        verified: false,
        blocked: false,
        ttl: this.settings.ttl,
        addedAt: tk.nowUnix(),
      };
      this.state.contacts.push(contact);
    } else if (contact.blocked) {
      return null;
    }
    if (inner.bundle) contact.bundle = tk.hex(inner.bundle.bytes);

    let session = this.sessionFor(handle);
    let wire = tk.parseMessageWire(inner.ratchetWire);
    if (!session) {
      if (!wire.prekey) throw new Error('no session and no pre-key');
      let opkSecret = null;
      if (wire.prekey.opkPublic) {
        const match = this.state.oneTimePreKeys.find(
          (prekey) => tk.hex(tk.x25519.getPublicKey(tk.unhex(prekey.secret))) === tk.hex(wire.prekey.opkPublic),
        );
        if (match) {
          match.used = true;
          opkSecret = tk.unhex(match.secret);
        }
      }
      session = tk.Session.responder(
        this.identity,
        tk.unhex(this.state.signedPreKey),
        opkSecret,
        wire.prekey,
        wire.ratchetPublic,
      );
      this.setSession(handle, session);
    }
    let plaintext;
    try {
      plaintext = session.decrypt(inner.ratchetWire, tk.sessionAd(this.identity, sender));
    } catch (error) {
      if (wire.prekey) {
        session = tk.Session.responder(
          this.identity,
          tk.unhex(this.state.signedPreKey),
          this.state.oneTimePreKeys
            .filter((prekey) => tk.hex(tk.x25519.getPublicKey(tk.unhex(prekey.secret))) === tk.hex(wire.prekey.opkPublic ?? new Uint8Array()))
            .map((prekey) => tk.unhex(prekey.secret))[0] ?? null,
          wire.prekey,
          wire.ratchetPublic,
        );
        plaintext = session.decrypt(inner.ratchetWire, tk.sessionAd(this.identity, sender));
      } else {
        throw error;
      }
    }
    this.setSession(handle, session);
    this.state.seen.push(tk.hex(envelope.id));
    if (this.state.seen.length > 4096) this.state.seen.splice(0, this.state.seen.length - 4096);

    const payload = decodePayload(tk.unpad(plaintext));
    const messageId = tk.hex(envelope.id);
    const ttl = payload.ttl ?? contact.ttl ?? 0;
    const record = {
      id: messageId,
      peer: handle,
      outgoing: false,
      payload,
      summary: summary(payload),
      ts: tk.nowUnix(),
      expiresAt: ttl ? tk.nowUnix() + ttl : 0,
      state: 'received',
      edited: false,
      revision: 1,
    };
    if (payload.kind === KIND.REACTION) {
      const target = payload.target ? tk.hex(payload.target) : null;
      const original = this.state.messages.find((entry) => entry.id === target);
      if (original) {
        original.reactions = original.reactions ?? {};
        original.reactions[payload.reaction] = (original.reactions[payload.reaction] ?? 0) + 1;
      }
      this.emit();
      return { type: 'reaction', message: original ?? null, payload };
    }
    if (payload.kind === KIND.EDIT && payload.target) {
      const original = this.state.messages.find((entry) => entry.id === tk.hex(payload.target));
      if (original) {
        original.payload.text = payload.text;
        original.summary = `[edited] ${payload.text}`;
        original.edited = true;
        original.revision += 1;
      }
      this.emit();
      return { type: 'edit', message: original ?? null, payload };
    }
    if (payload.kind === KIND.DELETE && payload.target) {
      this.state.messages = this.state.messages.filter(
        (entry) => entry.id !== tk.hex(payload.target),
      );
      this.emit();
      return { type: 'delete', payload };
    }
    if (payload.kind === KIND.POLL) {
      const poll = JSON.parse(payload.text);
      this.state.polls[messageId] = { ...poll, votes: this.state.polls[messageId]?.votes ?? [] };
    }
    if (payload.kind === KIND.CONTROL && payload.extra.some(([id]) => id === 30)) {
      const vote = JSON.parse(payload.text || '{}');
      const pollId = payload.target ? tk.hex(payload.target) : null;
      const poll = pollId ? this.state.polls[pollId] : null;
      if (poll && Number.isInteger(vote.option) && vote.option < poll.options.length) {
        poll.votes = poll.votes.filter((voter) => voter !== handle);
        poll.votes.push(
          payload.extra.find(([id]) => id === 44) ? tk.hex(payload.extra.find(([id]) => id === 44)[1]) : handle,
        );
        poll.options = [...poll.options];
      }
    }
    this.state.messages.push(record);
    this.emit();
    return { type: 'message', message: record, payload };
  }

  async react(contact, messageId, emoji) {
    await this.send(contact, {
      kind: KIND.REACTION,
      reaction: emoji,
      target: tk.unhex(messageId),
    });
  }

  async editMessage(contact, messageId, text) {
    await this.send(contact, {
      kind: KIND.EDIT,
      text,
      target: tk.unhex(messageId),
    });
  }

  async deleteMessage(contact, messageId) {
    await this.send(contact, { kind: KIND.DELETE, text: '', target: tk.unhex(messageId) });
    this.state.messages = this.state.messages.filter((entry) => entry.id !== messageId);
    this.emit();
  }

  async createPoll(contact, question, options) {
    await this.send(contact, {
      kind: KIND.POLL,
      text: JSON.stringify({ question, options }),
      extra: [],
    });
    const last = this.state.messages[this.state.messages.length - 1];
    this.state.polls[last.id] = { question, options, votes: [] };
    this.emit();
    return last.id;
  }

  async vote(contact, pollId, option) {
    const voterTag = tk.randomBytes(4);
    await this.send(contact, {
      kind: KIND.CONTROL,
      text: JSON.stringify({ option }),
      target: tk.unhex(pollId),
      extra: [
        [30, tk.utf8('vote')],
        [44, voterTag],
      ],
    });
    const poll = this.state.polls[pollId];
    if (poll) {
      poll.votes = poll.votes.filter((voter) => voter !== tk.hex(voterTag));
      poll.votes.push(tk.hex(voterTag));
      this.emit();
    }
  }

  tally(pollId, voterTags) {
    const poll = this.state.polls[pollId];
    if (!poll) return [];
    return poll.options.map((option, index) => ({
      option,
      count: poll.votes.filter((tag) => Number.parseInt(tag.slice(-2), 16) % poll.options.length === index).length,
    }));
  }

  async sendFile(contact, file) {
    const buffer = new Uint8Array(await file.arrayBuffer());
    const chunkSize = 24 * 1024;
    const chunks = [];
    for (let offset = 0; offset < buffer.length; offset += chunkSize) {
      chunks.push(buffer.slice(offset, offset + chunkSize));
    }
    const attachmentId = tk.randomBytes(16);
    const manifest = {
      name: file.name,
      mime: file.type || 'application/octet-stream',
      size: buffer.length,
      chunks: chunks.length,
      chunkSize,
    };
    await this.send(contact, {
      kind: KIND.ATTACHMENT,
      text: JSON.stringify(manifest),
      extra: [[41, attachmentId]],
    });
    for (const [index, chunk] of chunks.entries()) {
      await this.send(contact, {
        kind: KIND.CONTROL,
        text: '',
        target: attachmentId,
        extra: [
          [42, tk.u32(index)],
          [43, chunk],
        ],
      });
    }
    return manifest;
  }

  incomingAttachments() {
    const pending = new Map();
    for (const message of this.state.messages) {
      const payload = message.payload;
      if (payload.kind === KIND.ATTACHMENT) {
        const manifest = JSON.parse(payload.text);
        const id = payload.extra.find(([field]) => field === 41)?.[1];
        if (id) pending.set(tk.hex(id), { ...manifest, chunks: new Map(), peer: message.peer });
      }
      if (payload.kind === KIND.CONTROL && payload.target) {
        const id = tk.hex(payload.target);
        const entry = pending.get(id);
        const index = payload.extra.find(([field]) => field === 42)?.[1];
        const data = payload.extra.find(([field]) => field === 43)?.[1];
        if (entry && index && data) {
          entry.chunks.set(new DataView(index.buffer).getUint32(0, true), data);
        }
      }
    }
    return [...pending.values()];
  }

  sweep() {
    const now = tk.nowUnix();
    const before = this.state.messages.length;
    this.state.messages = this.state.messages.filter(
      (message) => !message.expiresAt || message.expiresAt > now,
    );
    const purged = before - this.state.messages.length;
    if (purged) this.emit();
    return purged;
  }

  async rotateBurner(passphrase) {
    this.state.identitySeed = tk.hex(tk.randomBytes(32));
    this.state.signedPreKey = tk.hex(tk.randomBytes(32));
    this.state.oneTimePreKeys = Array.from({ length: 8 }, (_, index) => ({
      id: index,
      secret: tk.hex(tk.randomBytes(32)),
      used: false,
    }));
    this.state.sessions = {};
    this.sessionCache.clear();
    this._identity = null;
    await this.persist(passphrase);
    this.emit();
  }

  async panic(passphrase) {
    localStorage.removeItem(STORAGE_KEY);
    this.state = {
      ...this.state,
      contacts: [],
      sessions: {},
      messages: [],
      polls: {},
      outbox: [],
      seen: [],
      identitySeed: tk.hex(tk.randomBytes(32)),
      signedPreKey: tk.hex(tk.randomBytes(32)),
    };
    this.sessionCache.clear();
    this._identity = null;
    await this.persist(passphrase);
    this.emit();
  }

  privacyScore() {
    const settings = this.settings;
    let score = 40;
    score += 10;
    if (!settings.readReceipts) score += 8;
    if (!settings.typing) score += 6;
    if (!settings.presence) score += 8;
    if (settings.onionHops > 0) score += 8;
    if (settings.powDifficulty >= 12) score += 6;
    if (settings.ttl > 0) score += 6;
    if (this.state.contacts.every((contact) => contact.verified)) score += 8;
    return Math.min(100, score);
  }

  safetyNumberFor(contact) {
    return tk.safetyNumber(this.identity, {
      bytes: tk.unhex(contact.identityBytes),
      handle: contact.handle,
    });
  }
}

async function deriveKey(passphrase, salt) {
  const base = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ROUNDS, hash: 'SHA-256' },
    base,
    256,
  );
  return new Uint8Array(bits);
}
