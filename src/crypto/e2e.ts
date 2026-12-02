import nacl from 'tweetnacl';
import { decodeBase64, decodeUTF8, encodeBase64, encodeUTF8 } from 'tweetnacl-util';
import { randomBytes } from './prng';

/**
 * Wire format (everything the relay sees is the outer envelope; it learns only the mailbox id,
 * an ephemeral public key and ciphertext length, which is padded to 256-byte buckets):
 *
 *   outer = box(ephemeralSK -> recipientBoxPK)  { sbk, n1, inner }
 *   inner = box(senderBoxSK -> recipientBoxPK)  { mid, ts, body }
 *
 * - Ephemeral outer key hides the sender's identity from the relay and gives sender-side
 *   forward secrecy (the ephemeral secret is discarded immediately).
 * - Inner box authenticates the sender; inbound from anyone who isn't a known contact is dropped.
 * - NOTE: this is not a Double Ratchet. A compromise of the RECIPIENT's long-term box key exposes
 *   past captured ciphertext. For full forward/post-compromise secrecy swap this module for libsignal.
 */

export interface Identity {
  signPk: Uint8Array;
  signSk: Uint8Array;
  boxPk: Uint8Array;
  boxSk: Uint8Array;
}

export interface ContactCard {
  v: 1;
  name: string;
  sign: string; // b64 ed25519 public key == mailbox id
  box: string; // b64 curve25519 public key
}

export const MAX_BODY_CHARS = 4000;
export const MAX_SKEW_MS = 7 * 24 * 3600_000;
const PAD = 256;

export function generateIdentity(): Identity {
  const s = nacl.sign.keyPair();
  const b = nacl.box.keyPair();
  return { signPk: s.publicKey, signSk: s.secretKey, boxPk: b.publicKey, boxSk: b.secretKey };
}

export const mailboxId = (signPk: Uint8Array) => encodeBase64(signPk);

export function makeCard(id: Identity, name: string): string {
  const card: ContactCard = { v: 1, name, sign: encodeBase64(id.signPk), box: encodeBase64(id.boxPk) };
  return 'hellogf:' + encodeBase64(decodeUTF8(JSON.stringify(card)));
}

export function parseCard(text: string): ContactCard {
  const t = text.trim();
  if (!t.startsWith('hellogf:')) throw new Error('Not a contact card');
  const card = JSON.parse(encodeUTF8(decodeBase64(t.slice(8)))) as ContactCard;
  if (
    card.v !== 1 ||
    typeof card.name !== 'string' ||
    card.name.length > 64 ||
    decodeBase64(card.sign).length !== nacl.sign.publicKeyLength ||
    decodeBase64(card.box).length !== nacl.box.publicKeyLength
  ) {
    throw new Error('Invalid contact card');
  }
  return card;
}

/** Short fingerprint users compare out-of-band to detect a swapped key (MITM). */
export function safetyNumber(a: Uint8Array, b: Uint8Array): string {
  const [x, y] = compare(a, b) <= 0 ? [a, b] : [b, a];
  const h = nacl.hash(concat(x, y));
  let out = '';
  for (let i = 0; i < 6; i++) {
    out += String((h[i * 2] << 8) | h[i * 2 + 1]).padStart(5, '0').slice(-5) + (i < 5 ? ' ' : '');
  }
  return out;
}

export interface Payload {
  mid: string;
  ts: number;
  body: string;
}

function pad(json: string): Uint8Array {
  const raw = decodeUTF8(json);
  const len = Math.ceil((raw.length + 1) / PAD) * PAD;
  const out = new Uint8Array(len).fill(0x20); // JSON-legal whitespace padding
  out.set(raw);
  return out;
}

export function seal(
  me: Identity,
  recipientBoxPk: Uint8Array,
  recipientMailbox: string,
  body: string,
): { envelope: string; mid: string; ts: number } {
  if (body.length === 0 || body.length > MAX_BODY_CHARS) throw new Error('Bad message length');
  const mid = encodeBase64(randomBytes(16));
  const ts = Date.now();

  const n1 = randomBytes(nacl.box.nonceLength);
  const inner = nacl.box(pad(JSON.stringify({ mid, ts, body } satisfies Payload)), n1, recipientBoxPk, me.boxSk);

  const eph = nacl.box.keyPair();
  const n2 = randomBytes(nacl.box.nonceLength);
  const outerPlain = pad(
    JSON.stringify({ sbk: encodeBase64(me.boxPk), n1: encodeBase64(n1), inner: encodeBase64(inner) }),
  );
  const c = nacl.box(outerPlain, n2, recipientBoxPk, eph.secretKey);
  eph.secretKey.fill(0);

  const envelope = JSON.stringify({
    v: 1,
    to: recipientMailbox,
    epk: encodeBase64(eph.publicKey),
    n: encodeBase64(n2),
    c: encodeBase64(c),
  });
  return { envelope, mid, ts };
}

export interface Opened {
  senderBoxPk: Uint8Array;
  payload: Payload;
}

/**
 * `isKnownSender` is called with the sender's box key BEFORE the inner box is opened.
 * Returns null for anything malformed, unauthenticated, from an unknown sender, or out of time window.
 */
export function open(
  me: Identity,
  envelope: string,
  isKnownSender: (boxPk: Uint8Array) => boolean,
): Opened | null {
  try {
    const e = JSON.parse(envelope) as { v: number; epk: string; n: string; c: string };
    if (e.v !== 1) return null;
    const outerPlain = nacl.box.open(decodeBase64(e.c), decodeBase64(e.n), decodeBase64(e.epk), me.boxSk);
    if (!outerPlain) return null;
    const o = JSON.parse(encodeUTF8(outerPlain)) as { sbk: string; n1: string; inner: string };
    const senderBoxPk = decodeBase64(o.sbk);
    if (senderBoxPk.length !== nacl.box.publicKeyLength || !isKnownSender(senderBoxPk)) return null;

    const innerPlain = nacl.box.open(decodeBase64(o.inner), decodeBase64(o.n1), senderBoxPk, me.boxSk);
    if (!innerPlain) return null;
    const p = JSON.parse(encodeUTF8(innerPlain)) as Payload;
    if (
      typeof p.mid !== 'string' ||
      typeof p.body !== 'string' ||
      p.body.length === 0 ||
      p.body.length > MAX_BODY_CHARS ||
      typeof p.ts !== 'number' ||
      Math.abs(Date.now() - p.ts) > MAX_SKEW_MS
    ) {
      return null;
    }
    return { senderBoxPk, payload: p };
  } catch {
    return null;
  }
}

/** Relay auth: sign the server's challenge. */
export function signChallenge(me: Identity, nonceB64: string): string {
  const msg = decodeUTF8('hellogf-relay-v1:' + nonceB64);
  return encodeBase64(nacl.sign.detached(msg, me.signSk));
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const o = new Uint8Array(a.length + b.length);
  o.set(a);
  o.set(b, a.length);
  return o;
}
function compare(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
}
