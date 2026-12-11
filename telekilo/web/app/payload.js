import { concat, readU32, readU64, u32, u64, utf8 } from './crypto.js';

export const KIND = {
  TEXT: 0,
  STICKER: 1,
  REACTION: 2,
  RECEIPT: 3,
  TYPING: 4,
  EDIT: 5,
  DELETE: 6,
  POLL: 7,
  VOICE: 8,
  ATTACHMENT: 9,
  VERIFY: 10,
  CONTROL: 11,
};

const FIELD = { TEXT: 1, STICKER: 2, REPLY_TO: 3, TARGET: 4, TTL: 5, REACTION: 6, TS: 7 };
const TYPE_BYTES = 1;
const TYPE_U32 = 2;
const TYPE_U64 = 3;

export function encodePayload(payload) {
  const fields = [];
  if (payload.text != null) fields.push([FIELD.TEXT, TYPE_BYTES, utf8(payload.text)]);
  if (payload.sticker != null) fields.push([FIELD.STICKER, TYPE_BYTES, utf8(payload.sticker)]);
  if (payload.replyTo != null) fields.push([FIELD.REPLY_TO, TYPE_BYTES, payload.replyTo]);
  if (payload.target != null) fields.push([FIELD.TARGET, TYPE_BYTES, payload.target]);
  if (payload.ttl != null) fields.push([FIELD.TTL, TYPE_U32, u32(payload.ttl)]);
  if (payload.reaction != null) fields.push([FIELD.REACTION, TYPE_BYTES, utf8(payload.reaction)]);
  if (payload.ts != null) fields.push([FIELD.TS, TYPE_U64, u64(payload.ts)]);
  for (const [id, value] of payload.extra ?? []) {
    if (id < 8) continue;
    fields.push([id, TYPE_BYTES, value]);
  }
  const parts = [new Uint8Array([1, payload.kind ?? KIND.TEXT, fields.length & 0xff, (fields.length >> 8) & 0xff])];
  for (const [id, type, value] of fields) {
    parts.push(new Uint8Array([id, type]), new Uint8Array([value.length & 0xff, (value.length >> 8) & 0xff]), value);
  }
  return concat(...parts);
}

export function decodePayload(bytes) {
  if (bytes.length < 4) throw new Error('short payload');
  if (bytes[0] !== 1) throw new Error('bad payload version');
  const kind = bytes[1];
  const count = bytes[2] | (bytes[3] << 8);
  let offset = 4;
  const payload = { kind, extra: [] };
  const decoder = new TextDecoder();
  for (let index = 0; index < count; index += 1) {
    const id = bytes[offset];
    const type = bytes[offset + 1];
    const length = bytes[offset + 2] | (bytes[offset + 3] << 8);
    offset += 4;
    const value = bytes.slice(offset, offset + length);
    offset += length;
    if (id === FIELD.TEXT && type === TYPE_BYTES) payload.text = decoder.decode(value);
    else if (id === FIELD.STICKER && type === TYPE_BYTES) payload.sticker = decoder.decode(value);
    else if (id === FIELD.REPLY_TO && type === TYPE_BYTES && length === 16) payload.replyTo = value;
    else if (id === FIELD.TARGET && type === TYPE_BYTES && length === 16) payload.target = value;
    else if (id === FIELD.TTL && type === TYPE_U32) payload.ttl = readU32(value, 0);
    else if (id === FIELD.REACTION && type === TYPE_BYTES) payload.reaction = decoder.decode(value);
    else if (id === FIELD.TS && type === TYPE_U64) payload.ts = readU64(value, 0);
    else if (type === TYPE_BYTES) payload.extra.push([id, value]);
    else throw new Error(`unknown payload field type ${type}`);
  }
  if (offset !== bytes.length) throw new Error('payload has trailing bytes');
  return payload;
}

export function summary(payload) {
  switch (payload.kind) {
    case KIND.TEXT:
      return payload.text ?? '';
    case KIND.STICKER:
      return `[sticker ${payload.sticker ?? ''}]`;
    case KIND.REACTION:
      return `[reaction ${payload.reaction ?? ''}]`;
    case KIND.RECEIPT:
      return '[delivered]';
    case KIND.TYPING:
      return '[typing]';
    case KIND.EDIT:
      return `[edited] ${payload.text ?? ''}`;
    case KIND.DELETE:
      return '[deleted]';
    case KIND.POLL:
      return `[poll] ${payload.text ?? ''}`;
    case KIND.VOICE:
      return '[voice note]';
    case KIND.ATTACHMENT:
      return '[attachment]';
    case KIND.VERIFY:
      return '[verification]';
    default:
      return '[control]';
  }
}
