import { scryptAsync } from '@noble/hashes/scrypt.js';
import nacl from 'tweetnacl';
import { randomBytes } from './prng';

// scrypt cost. N=2^15 (32 MiB) is the OWASP-minimum-class setting that still
// finishes in a few seconds in Hermes. Stored with each blob so it can be raised later.
export const KDF_PARAMS = { N: 1 << 15, r: 8, p: 1, dkLen: 32 } as const;

export interface KdfParams {
  N: number;
  r: number;
  p: number;
}

export async function deriveKey(
  password: string,
  salt: Uint8Array,
  params: KdfParams = KDF_PARAMS,
): Promise<Uint8Array> {
  const pw = new TextEncoder().encode(password.normalize('NFKC'));
  try {
    return await scryptAsync(pw, salt, {
      N: params.N,
      r: params.r,
      p: params.p,
      dkLen: 32,
      asyncTick: 10,
      maxmem: 128 * params.N * params.r + 1024 * 1024,
    });
  } finally {
    pw.fill(0);
  }
}

export interface WrappedSecret {
  v: 1;
  salt: string; // b64
  nonce: string; // b64
  box: string; // b64 (secretbox: XSalsa20-Poly1305)
  N: number;
  r: number;
  p: number;
}

import { decodeBase64, encodeBase64 } from 'tweetnacl-util';

/** Encrypt `secret` under a key derived from `password`. */
export async function wrapSecret(secret: Uint8Array, password: string): Promise<WrappedSecret> {
  const salt = randomBytes(16);
  const key = await deriveKey(password, salt);
  const nonce = randomBytes(nacl.secretbox.nonceLength);
  const box = nacl.secretbox(secret, nonce, key);
  key.fill(0);
  return {
    v: 1,
    salt: encodeBase64(salt),
    nonce: encodeBase64(nonce),
    box: encodeBase64(box),
    ...{ N: KDF_PARAMS.N, r: KDF_PARAMS.r, p: KDF_PARAMS.p },
  };
}

/** Returns null on wrong password / tampering (authenticated encryption — no oracle). */
export async function unwrapSecret(w: WrappedSecret, password: string): Promise<Uint8Array | null> {
  const key = await deriveKey(password, decodeBase64(w.salt), w);
  const out = nacl.secretbox.open(decodeBase64(w.box), decodeBase64(w.nonce), key);
  key.fill(0);
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
