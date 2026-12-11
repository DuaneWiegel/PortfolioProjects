import { ClientStore } from './client.js';
import { KIND } from './payload.js';

const $ = (selector) => document.querySelector(selector);
const el = (tag, props = {}, children = []) => {
  const node = document.createElement(tag);
  Object.assign(node, props);
  for (const child of children) node.append(child);
  return node;
};

const state = {
  client: null,
  passphrase: null,
  active: null,
  unread: new Map(),
  packs: [],
  activePack: null,
  recording: null,
  pollTimer: null,
  lastMessageCount: 0,
};

const FEATURES = [
  ['sealed_sender', 'Sealed sender', 'relay sees only a rotating tag'],
  ['disappearing', 'Disappearing messages', 'per-chat TTL, swept locally'],
  ['safety_numbers', 'Safety numbers', '12x5 digit fingerprint'],
  ['stickers', 'Sticker packs', 'static and animated SVG'],
  ['reactions', 'Reactions', 'emoji inside the ratchet'],
  ['threads', 'Threads', 'reply context per message'],
  ['polls', 'Polls', 'encrypted tallies, no server counters'],
  ['voice_notes', 'Voice notes', 'recorded locally, sent as chunks'],
  ['attachments', 'Attachments', 'chunked and sealed'],
  ['editing', 'Edit and delete', 'revision bumps, delete burns'],
  ['pow', 'Proof of work', 'hashcash instead of captchas'],
  ['screenshot_warning', 'Screenshot warning', 'heuristic local alert'],
  ['panic_wipe', 'Panic wipe', 'destroys vault and identity'],
  ['burner', 'Burner rotation', 'new identity on demand'],
  ['vault', 'Encrypted vault', 'PBKDF2 + XChaCha20-Poly1305'],
  ['no_telemetry', 'No telemetry', 'never ships analytics'],
];

function toast(message, warn = false) {
  const node = $('#toast');
  node.textContent = message;
  node.classList.toggle('warn', warn);
  node.classList.add('show');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => node.classList.remove('show'), 2600);
}

function openModal(id) {
  $(`#${id}`).hidden = false;
}

function closeModal(id) {
  $(`#${id}`).hidden = true;
}

function initials(alias) {
  return (alias || '??').slice(0, 2).toUpperCase();
}

async function boot() {
  if (await ClientStore.exists()) {
    $('#unlock').hidden = false;
  } else {
    $('#onboarding').hidden = false;
  }
  wireStaticHandlers();
  loadPacks();
  setInterval(tick, 1000);
}

function wireStaticHandlers() {
  const fileInput = el('input', { type: 'file', id: 'file-input', hidden: true });
  fileInput.addEventListener('change', async () => {
    if (fileInput.files?.length && state.active) {
      await sendFile(fileInput.files[0]);
      fileInput.value = '';
    }
  });
  document.body.append(fileInput);
  $('#onboard-submit').addEventListener('click', createVault);
  $('#unlock-submit').addEventListener('click', unlockVault);
  $('#unlock-wipe').addEventListener('click', async () => {
    localStorage.removeItem('telekilo.state.v1');
    location.reload();
  });
  $('#add-contact').addEventListener('submit', async (event) => {
    event.preventDefault();
    const handle = $('#contact-handle').value.trim().toLowerCase();
    const alias = $('#contact-alias').value.trim();
    try {
      const bundle = await state.client.addContact(handle, alias);
      toast(`added ${alias || handle} · safety number ready`);
      state.active = handle;
      await state.client.persist(state.passphrase);
      render();
      if (bundle) {
        const contact = state.client.contact(handle);
        toast(`safety number: ${state.client.safetyNumberFor(contact).slice(0, 17)}…`);
      }
    } catch (error) {
      toast(error.message, true);
    }
  });
  $('#composer').addEventListener('submit', sendCurrentText);
  $('#message-input').addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      sendCurrentText(event);
    }
  });
  $('#sticker-toggle').addEventListener('click', () => openModal('sticker-modal'));
  $('#file-toggle').addEventListener('click', () => $('#file-input').click());
  $('#voice-toggle').addEventListener('click', toggleRecording);
  $('#verify').addEventListener('click', showSafetyNumber);
  $('#confirm-verify').addEventListener('click', confirmVerify);
  $('#open-poll').addEventListener('click', () => openModal('poll-modal'));
  $('#poll-create').addEventListener('click', createPoll);
  $('#ttl-button').addEventListener('click', cycleTtl);
  $('#open-settings').addEventListener('click', openSettings);
  $('#save-settings').addEventListener('click', saveSettings);
  $('#rotate-burner').addEventListener('click', rotateBurner);
  $('#panic').addEventListener('click', panicWipe);
  $('#copy-handle').addEventListener('click', copyHandle);
  for (const button of document.querySelectorAll('[data-close]')) {
    button.addEventListener('click', () => button.closest('.modal-backdrop').hidden = true);
  }
  for (const backdrop of document.querySelectorAll('.modal-backdrop')) {
    backdrop.addEventListener('click', (event) => {
      if (event.target === backdrop && !backdrop.classList.contains('onboarding')) {
        backdrop.hidden = true;
      }
    });
  }
  document.addEventListener('keydown', (event) => {
    if (event.key === 'PrintScreen' || (event.metaKey && event.shiftKey && event.key === '3')) {
      if (state.client?.settings.screenshotWarning) {
        toast('screenshot detected — disappearing messages are still enforced', true);
      }
    }
  });
  window.addEventListener('blur', () => {
    if (state.client?.settings.screenshotWarning && state.active) {
      /* heuristic only: surface a quiet reminder, never block */
    }
  });
  const dropzone = $('#messages');
  document.addEventListener('dragover', (event) => event.preventDefault());
  document.addEventListener('drop', async (event) => {
    event.preventDefault();
    if (!state.client || !state.active) return;
    for (const file of event.dataTransfer.files) {
      await sendFile(file);
    }
  });
  dropzone.addEventListener('dragover', () => dropzone.classList.add('dragging'));
}

async function createVault() {
  const relay = $('#onboard-relay').value.trim();
  const passphrase = $('#onboard-passphrase').value;
  const confirm = $('#onboard-passphrase-confirm').value;
  const error = $('#onboard-error');
  if (passphrase.length < 8) {
    error.textContent = 'use at least 8 characters';
    return;
  }
  if (passphrase !== confirm) {
    error.textContent = 'passphrases do not match';
    return;
  }
  try {
    const client = await ClientStore.create({ relay, passphrase });
    if (!$('#onboard-disappear').checked) client.settings.ttl = 0;
    await client.params().catch(() => {});
    await client.publishBundle().catch((err) => toast(`relay offline: ${err.message}`, true));
    start(client, passphrase);
  } catch (err) {
    error.textContent = err.message;
  }
}

async function unlockVault() {
  const passphrase = $('#unlock-passphrase').value;
  try {
    const client = await ClientStore.load({ passphrase });
    if (!client) throw new Error('no vault found');
    client.restoreSessions();
    start(client, passphrase);
  } catch (err) {
    $('#unlock-error').textContent = 'wrong passphrase or corrupted vault';
  }
}

function start(client, passphrase) {
  state.client = client;
  state.passphrase = passphrase;
  $('#onboarding').hidden = true;
  $('#unlock').hidden = true;
  $('#app').hidden = false;
  document.documentElement.dataset.accent = client.settings.accent;
  client.onChange(() => render());
  client.params().catch(() => {});
  client.publishBundle().catch(() => {});
  const first = client.state.contacts[0];
  if (first) state.active = first.handle;
  render();
  startLoops();
}

function startLoops() {
  clearInterval(state.pollTimer);
  state.pollTimer = setInterval(async () => {
    if (!state.client) return;
    try {
      await state.client.flushOutbox();
      const events = await state.client.pollOnce(0);
      for (const event of events) {
        if (event.type === 'message' && event.message) {
          const handle = event.message.peer;
          if (handle !== state.active) {
            state.unread.set(handle, (state.unread.get(handle) ?? 0) + 1);
          }
          if (event.payload.kind === KIND.TEXT) {
            notify(event.message.peer, event.payload.text);
          }
        }
      }
      await state.client.persist(state.passphrase);
      render();
    } catch (error) {
      /* relay hiccups are expected; the outbox retries */
    }
  }, 2500);

  setInterval(async () => {
    if (!state.client) return;
    await state.client.publishBundle().catch(() => {});
  }, 240000);

  setInterval(() => {
    if (!state.client) return;
    const purged = state.client.sweep();
    if (purged) toast(`${purged} message(s) expired`);
  }, 10000);
}

function notify(handle, text) {
  if ('Notification' in window && Notification.permission === 'granted' && document.hidden) {
    new Notification(handle.slice(0, 6), { body: text });
  }
}

function tick() {
  if (!state.client) return;
  const remaining = 300 - (Math.floor(Date.now() / 1000) % 300);
  $('#tag-countdown').textContent = `${Math.floor(remaining / 60)}:${String(remaining % 60).padStart(2, '0')}`;
}

function render() {
  const client = state.client;
  if (!client) return;
  $('#own-handle').textContent = client.handle;
  $('#privacy-score').textContent = client.privacyScore();
  $('#relay-label').textContent = client.relay.replace(/^https?:\/\//, '');
  renderContacts();
  renderChat();
  renderSettingsSummary();
}

function renderContacts() {
  const client = state.client;
  const list = $('#contact-list');
  list.replaceChildren();
  for (const contact of client.state.contacts) {
    const messages = client.conversation(contact.handle);
    const last = messages[messages.length - 1];
    const unread = state.unread.get(contact.handle) ?? 0;
    const item = el('li', {}, [
      el('button', { className: `contact-item ${state.active === contact.handle ? 'active' : ''}`, type: 'button' }, [
        el('span', { className: 'avatar' }, [initials(contact.alias)]),
        el('span', { className: 'meta' }, [
          el('span', { className: 'name' }, [
            contact.alias || contact.handle.slice(0, 6),
            contact.verified ? el('span', { className: 'badge' }, ['verified']) : null,
          ]),
          el('span', { className: 'last' }, [last ? last.summary : 'no messages yet']),
        ]),
        unread ? el('span', { className: 'unread' }, [String(unread)]) : null,
      ]),
    ]);
    item.firstElementChild.addEventListener('click', () => {
      state.active = contact.handle;
      state.unread.delete(contact.handle);
      document.getElementById('app').classList.remove('mobile-sidebar');
      render();
    });
    list.append(item);
  }
  if (!client.state.contacts.length) {
    list.append(
      el('li', { className: 'muted' }, ['No contacts yet. Add a handle above or share yours.']),
    );
  }
}

function renderChat() {
  const client = state.client;
  const contact = state.active ? client.contact(state.active) : null;
  const messagesNode = $('#messages');
  $('#composer').hidden = !contact;
  $('#composer-hint').hidden = !contact;
  for (const id of ['verify', 'open-poll', 'ttl-button']) $(`#${id}`).hidden = !contact;
  if (!contact) {
    $('#chat-title').textContent = 'Select a conversation';
    $('#chat-subtitle').textContent = 'add a handle or hand yours out';
    messagesNode.replaceChildren(
      el('div', { className: 'empty' }, [
        el('strong', {}, ['Welcome to Telekilo']),
        el('span', {}, [
          'Share your handle, add theirs, and everything is sealed with X3DH plus a double ratchet. ',
          'Try a sticker. Disappearing messages are on by default.',
        ]),
      ]),
    );
    return;
  }
  $('#chat-title').textContent = contact.alias || contact.handle.slice(0, 8);
  const ttl = contact.ttl ?? client.settings.ttl;
  $('#chat-subtitle').textContent = ttl
    ? `sealed sender · disappears after ${formatTtl(ttl)}`
    : 'sealed sender · no disappearing timer';
  $('#verify').textContent = contact.verified ? 'verified ✓' : 'verify';
  $('#ttl-button').textContent = ttl ? `ttl ${formatTtl(ttl)}` : 'ttl off';

  const conversation = client.conversation(contact.handle);
  messagesNode.replaceChildren();
  if (!conversation.length) {
    messagesNode.append(
      el('div', { className: 'empty' }, [
        el('strong', {}, ['No messages yet']),
        el('span', {}, ['Send the first message. Nobody else can read it.']),
      ]),
    );
  }
  for (const message of conversation) {
    messagesNode.append(renderMessage(contact, message));
  }
  messagesNode.scrollTop = messagesNode.scrollHeight;
}

function renderMessage(contact, message) {
  const payload = message.payload;
  const bubble = el('div', { className: `bubble ${message.outgoing ? 'out' : ''}` });
  if (payload.kind === KIND.STICKER && payload.sticker) {
    const [pack, name] = payload.sticker.split('/');
    bubble.append(
      el('img', {
        className: 'sticker',
        src: `stickers/packs/${pack}/${name}.svg`,
        alt: payload.sticker,
        loading: 'lazy',
      }),
    );
  } else if (payload.kind === KIND.POLL) {
    bubble.append(renderPoll(message));
  } else if (payload.kind === KIND.ATTACHMENT) {
    const manifest = JSON.parse(payload.text);
    bubble.append(
      el('div', { className: 'text' }, [`📎 ${manifest.name} · ${formatBytes(manifest.size)}`]),
    );
  } else if (payload.kind === KIND.VOICE) {
    bubble.append(el('div', { className: 'text' }, ['🎙 voice note']));
  } else {
    bubble.append(el('div', { className: 'text' }, [payload.text ?? message.summary]));
  }

  const meta = el('div', { className: 'meta' }, [
    el('span', {}, [message.outgoing ? 'sent' : 'received']),
    message.edited ? el('span', {}, ['edited']) : null,
    message.expiresAt ? el('span', {}, [`⏳ ${formatTtl(Math.max(0, message.expiresAt - Math.floor(Date.now() / 1000)))}`]) : null,
  ]);
  bubble.append(meta);

  if (message.reactions && Object.keys(message.reactions).length) {
    const reactions = el('div', { className: 'reactions' });
    for (const [emoji, count] of Object.entries(message.reactions)) {
      reactions.append(el('span', {}, [`${emoji} ${count}`]));
    }
    bubble.append(reactions);
  }

  const actions = el('div', { className: 'actions' });
  for (const emoji of ['💖', '🔥', '😂', '👀']) {
    const button = el('button', { type: 'button', title: `react ${emoji}` }, [emoji]);
    button.addEventListener('click', async () => {
      await state.client.react(contact, message.id, emoji);
      message.reactions = message.reactions ?? {};
      message.reactions[emoji] = (message.reactions[emoji] ?? 0) + 1;
      render();
    });
    actions.append(button);
  }
  if (message.outgoing && payload.kind === KIND.TEXT) {
    const edit = el('button', { type: 'button', title: 'edit' }, ['✎']);
    edit.addEventListener('click', async () => {
      const next = prompt('edit message', payload.text ?? '');
      if (next && next !== payload.text) {
        await state.client.editMessage(contact, message.id, next);
        payload.text = next;
        message.summary = `[edited] ${next}`;
        render();
      }
    });
    const remove = el('button', { type: 'button', title: 'delete for everyone' }, ['🗑']);
    remove.addEventListener('click', async () => {
      await state.client.deleteMessage(contact, message.id);
      render();
    });
    actions.append(edit, remove);
  }
  bubble.append(actions);
  return bubble;
}

function renderPoll(message) {
  const poll = state.client.state.polls[message.id] ?? JSON.parse(message.payload.text);
  const container = el('div', { className: 'poll' }, [el('h3', {}, [poll.question])]);
  const total = Math.max(1, (poll.votes ?? []).length);
  poll.options.forEach((option, index) => {
    const votes = state.client.tally(message.id, poll.votes ?? [])[index]?.count ?? 0;
    const button = el('button', { className: 'poll-option', type: 'button' }, [
      el('span', {}, [option]),
      el('span', { className: 'muted' }, [String(votes)]),
    ]);
    const bar = el('div', { className: 'bar' });
    bar.style.width = `${Math.round((votes / total) * 100)}%`;
    button.append(bar);
    button.addEventListener('click', async () => {
      const contact = state.client.contact(message.peer);
      await state.client.vote(contact, message.id, index);
      toast('vote sealed and sent');
      render();
    });
    container.append(button);
  });
  return container;
}

async function sendCurrentText(event) {
  event?.preventDefault();
  const input = $('#message-input');
  const text = input.value.trim();
  if (!text || !state.active) return;
  const contact = state.client.contact(state.active);
  input.value = '';
  autoGrow(input);
  try {
    await state.client.send(contact, {
      kind: KIND.TEXT,
      text,
      ttl: contact.ttl ?? state.client.settings.ttl,
    });
    await state.client.persist(state.passphrase);
  } catch (error) {
    toast(error.message, true);
  }
}

function autoGrow(node) {
  node.style.height = 'auto';
  node.style.height = `${Math.min(node.scrollHeight, 140)}px`;
}

async function sendFile(file) {
  const contact = state.client.contact(state.active);
  toast(`sealing ${file.name}…`);
  try {
    await state.client.sendFile(contact, file);
    await state.client.persist(state.passphrase);
    toast('file sent in sealed chunks');
  } catch (error) {
    toast(error.message, true);
  }
}

async function toggleRecording() {
  if (state.recording) {
    state.recording.stop();
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia) {
    toast('voice recording is not available here', true);
    return;
  }
  const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
  const recorder = new MediaRecorder(stream);
  const chunks = [];
  recorder.ondataavailable = (event) => chunks.push(event.data);
  recorder.onstop = async () => {
    stream.getTracks().forEach((track) => track.stop());
    state.recording = null;
    $('#voice-toggle').textContent = '◉';
    const blob = new Blob(chunks, { type: recorder.mimeType });
    const file = new File([blob], `voice-${Date.now()}.webm`, { type: recorder.mimeType });
    await sendFile(file);
  };
  recorder.start();
  state.recording = recorder;
  $('#voice-toggle').textContent = '■';
  toast('recording… tap again to send');
}

function showSafetyNumber() {
  const contact = state.client.contact(state.active);
  if (!contact) return;
  $('#safety-number').textContent = state.client.safetyNumberFor(contact);
  openModal('safety-modal');
}

async function confirmVerify() {
  const contact = state.client.contact(state.active);
  contact.verified = true;
  await state.client.persist(state.passphrase);
  closeModal('safety-modal');
  toast('marked verified');
  render();
}

function cycleTtl() {
  const contact = state.client.contact(state.active);
  if (!contact) return;
  const options = [0, 300, 3600, 86400, 604800];
  const current = contact.ttl ?? state.client.settings.ttl;
  const next = options[(options.indexOf(current) + 1) % options.length];
  contact.ttl = next;
  toast(next ? `disappearing after ${formatTtl(next)}` : 'disappearing messages off');
  state.client.persist(state.passphrase);
  render();
}

async function createPoll() {
  const question = $('#poll-question').value.trim();
  const options = $('#poll-options').value
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);
  if (!question || options.length < 2) {
    toast('a poll needs a question and two options', true);
    return;
  }
  const contact = state.client.contact(state.active);
  await state.client.createPoll(contact, question, options.slice(0, 10));
  closeModal('poll-modal');
  toast('poll sent');
}

function openSettings() {
  const client = state.client;
  $('#settings-relay').value = client.relay;
  $('#settings-ttl').value = String(client.settings.ttl);
  $('#settings-accent').value = client.settings.accent;
  $('#settings-read-receipts').checked = client.settings.readReceipts;
  $('#settings-typing').checked = client.settings.typing;
  $('#settings-screenshot').checked = client.settings.screenshotWarning;
  $('#settings-stickers').checked = client.settings.stickers;
  const list = $('#feature-list');
  list.replaceChildren(
    ...FEATURES.map(([id, name, note]) =>
      el('div', {}, [el('span', {}, [name]), el('span', { className: 'mono' }, [note])]),
    ),
  );
  openModal('settings-modal');
}

async function saveSettings() {
  const client = state.client;
  client.relay = $('#settings-relay').value.trim();
  client.settings.ttl = Number($('#settings-ttl').value);
  client.settings.accent = $('#settings-accent').value;
  client.settings.readReceipts = $('#settings-read-receipts').checked;
  client.settings.typing = $('#settings-typing').checked;
  client.settings.screenshotWarning = $('#settings-screenshot').checked;
  client.settings.stickers = $('#settings-stickers').checked;
  document.documentElement.dataset.accent = client.settings.accent;
  document.title = 'Telekilo';
  await client.params().catch(() => {});
  await client.persist(state.passphrase);
  closeModal('settings-modal');
  toast('settings saved');
  render();
}

async function rotateBurner() {
  await state.client.rotateBurner(state.passphrase);
  await state.client.publishBundle().catch(() => {});
  toast('new burner identity generated');
  state.active = null;
  render();
}

async function panicWipe() {
  if (!confirm('Panic wipe destroys the vault, identity, sessions and history. Continue?')) return;
  await state.client.panic(state.passphrase);
  state.active = null;
  state.unread.clear();
  render();
  toast('wiped. you are someone else now.', true);
}

async function copyHandle() {
  await navigator.clipboard.writeText(state.client.handle);
  toast('handle copied');
}

async function loadPacks() {
  try {
    const catalog = await (await fetch('stickers/catalog.json')).json();
    state.packs = [];
    for (const entry of catalog.packs) {
      const manifest = await (await fetch(`stickers/packs/${entry.id}/pack.json`)).json();
      state.packs.push(manifest);
    }
    state.activePack = state.packs[0]?.id;
    renderStickerPacks();
  } catch {
    state.packs = [];
  }
}

function renderStickerPacks() {
  const tabs = $('#sticker-packs');
  tabs.replaceChildren();
  for (const pack of state.packs) {
    const button = el('button', { type: 'button', className: pack.id === state.activePack ? 'active' : '' }, [pack.name]);
    button.addEventListener('click', () => {
      state.activePack = pack.id;
      renderStickerPacks();
    });
    tabs.append(button);
  }
  const grid = $('#sticker-grid');
  grid.replaceChildren();
  const pack = state.packs.find((entry) => entry.id === state.activePack);
  for (const sticker of pack?.stickers ?? []) {
    const button = el('button', { type: 'button', title: sticker.name }, [
      el('img', {
        src: `stickers/packs/${pack.id}/${sticker.file}`,
        alt: sticker.alt,
        loading: 'lazy',
      }),
    ]);
    button.addEventListener('click', async () => {
      if (!state.active) {
        toast('pick a conversation first', true);
        return;
      }
      const contact = state.client.contact(state.active);
      await state.client.send(contact, {
        kind: KIND.STICKER,
        sticker: `${pack.id}/${sticker.id}`,
        ttl: contact.ttl ?? state.client.settings.ttl,
      });
      await state.client.persist(state.passphrase);
      closeModal('sticker-modal');
      render();
    });
    grid.append(button);
  }
}

function renderSettingsSummary() {
  const client = state.client;
  if (!client) return;
  $('#panic').textContent = client.settings.ttl ? 'panic wipe' : 'panic wipe';
}

function formatTtl(seconds) {
  if (seconds >= 86400) return `${Math.round(seconds / 86400)}d`;
  if (seconds >= 3600) return `${Math.round(seconds / 3600)}h`;
  if (seconds >= 60) return `${Math.round(seconds / 60)}m`;
  return `${seconds}s`;
}

function formatBytes(bytes) {
  if (bytes > 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  if (bytes > 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

boot();
