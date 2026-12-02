import * as SecureStore from 'expo-secure-store';
import { decodeBase64, encodeBase64 } from 'tweetnacl-util';
import { constantTimeEqual, deriveKey, unwrapSecret, wrapSecret, WrappedSecret } from '../crypto/kdf';
import { randomBytes } from '../crypto/prng';

/**
 * Key hierarchy
 *   app password --scrypt--> KEK --secretbox--> DB key (32 random bytes) --SQLCipher--> chat.db
 * The wrapped DB key sits in SecureStore (Android Keystore-backed), so an attacker needs BOTH the
 * device keystore AND the password. Wiping the wrapped key = crypto-shredding the database.
 */
const K_VAULT = 'vault.v1';
const K_UNINSTALL = 'uninstall.v1';
const K_LOCK_APP = 'lock.app.v1';
const K_LOCK_UNINSTALL = 'lock.uninstall.v1';

const MAX_APP_FAILURES = 10; // then the vault self-destructs
const MAX_UNINSTALL_FAILURES = 5; // then uninstall attempts are locked out longer, not wiped

const SS_OPTS: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

interface LockState {
  fails: number;
  until: number; // epoch ms
}

async function getJson<T>(k: string): Promise<T | null> {
  const raw = await SecureStore.getItemAsync(k, SS_OPTS);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}
const setJson = (k: string, v: unknown) => SecureStore.setItemAsync(k, JSON.stringify(v), SS_OPTS);

async function readLock(k: string): Promise<LockState> {
  return (await getJson<LockState>(k)) ?? { fails: 0, until: 0 };
}

/** 0 for the first 2 tries, then 30s, 1m, 2m, 4m ... capped at 1h. */
export function backoffMs(fails: number): number {
  if (fails < 3) return 0;
  return Math.min(30_000 * 2 ** (fails - 3), 3_600_000);
}

export class LockedOutError extends Error {
  constructor(public readonly retryAfterMs: number) {
    super('locked-out');
  }
}
export class WipedError extends Error {
  constructor() {
    super('vault-wiped');
  }
}

export async function isSetup(): Promise<boolean> {
  return (await SecureStore.getItemAsync(K_VAULT, SS_OPTS)) != null;
}

export function validatePasswordStrength(pw: string): string | null {
  if (pw.length < 10) return 'Use at least 10 characters.';
  if (new Set(pw).size < 5) return 'Too repetitive.';
  if (/^(password|12345|qwerty)/i.test(pw)) return 'Too common.';
  return null;
}

export async function setup(appPassword: string): Promise<void> {
  const a = validatePasswordStrength(appPassword);
  if (a) throw new Error(a);
  const dbKey = randomBytes(32);
  const wrapped = await wrapSecret(dbKey, appPassword);
  dbKey.fill(0);
  await setJson(K_LOCK_APP, { fails: 0, until: 0 });
  await setJson(K_VAULT, wrapped); // written last: its presence means "setup complete"
}

export async function hasUninstallPassword(): Promise<boolean> {
  return (await SecureStore.getItemAsync(K_UNINSTALL, SS_OPTS)) != null;
}

/**
 * Creates the uninstall password. Required before uninstall protection can be turned on.
 * Refuses a password equal to the unlock password (checked by trying to unwrap the vault).
 */
export async function setUninstallPassword(uninstallPassword: string): Promise<void> {
  const u = validatePasswordStrength(uninstallPassword);
  if (u) throw new Error(u);
  const wrapped = await getJson<WrappedSecret>(K_VAULT);
  if (wrapped) {
    const k = await unwrapSecret(wrapped, uninstallPassword);
    if (k) {
      k.fill(0);
      throw new Error('Uninstall password must differ from the unlock password.');
    }
  }
  const salt = randomBytes(16);
  const hash = await deriveKey(uninstallPassword, salt);
  await setJson(K_LOCK_UNINSTALL, { fails: 0, until: 0 });
  await setJson(K_UNINSTALL, { v: 1, salt: encodeBase64(salt), hash: encodeBase64(hash) });
  hash.fill(0);
}

/** Returns the raw 32-byte DB key, or null on wrong password. Throws on lockout / wipe. */
export async function unlock(password: string): Promise<Uint8Array | null> {
  const wrapped = await getJson<WrappedSecret>(K_VAULT);
  if (!wrapped) throw new WipedError();

  const lock = await readLock(K_LOCK_APP);
  const now = Date.now();
  if (lock.until > now) throw new LockedOutError(lock.until - now);

  const key = await unwrapSecret(wrapped, password);
  if (key) {
    await setJson(K_LOCK_APP, { fails: 0, until: 0 });
    return key;
  }

  const fails = lock.fails + 1;
  if (fails >= MAX_APP_FAILURES) {
    await wipeVault();
    throw new WipedError();
  }
  await setJson(K_LOCK_APP, { fails, until: Date.now() + backoffMs(fails) });
  return null;
}

export function remainingAttempts(fails: number): number {
  return Math.max(0, MAX_APP_FAILURES - fails);
}
export async function failedAttempts(): Promise<number> {
  return (await readLock(K_LOCK_APP)).fails;
}

/** Verifies the uninstall password. Persisted backoff so it can't be brute-forced by relaunching. */
export async function verifyUninstallPassword(password: string): Promise<boolean> {
  const rec = await getJson<{ salt: string; hash: string }>(K_UNINSTALL);
  if (!rec) return false;

  const lock = await readLock(K_LOCK_UNINSTALL);
  const now = Date.now();
  if (lock.until > now) throw new LockedOutError(lock.until - now);

  const h = await deriveKey(password, decodeBase64(rec.salt));
  const ok = constantTimeEqual(h, decodeBase64(rec.hash));
  h.fill(0);

  if (ok) {
    await setJson(K_LOCK_UNINSTALL, { fails: 0, until: 0 });
    return true;
  }
  const fails = lock.fails + 1;
  const extra = fails >= MAX_UNINSTALL_FAILURES ? 15 * 60_000 : 0;
  await setJson(K_LOCK_UNINSTALL, { fails, until: Date.now() + Math.max(backoffMs(fails), extra) });
  return false;
}

export async function wipeVault(): Promise<void> {
  await Promise.allSettled([
    SecureStore.deleteItemAsync(K_VAULT, SS_OPTS),
    SecureStore.deleteItemAsync(K_UNINSTALL, SS_OPTS),
    SecureStore.deleteItemAsync(K_LOCK_APP, SS_OPTS),
    SecureStore.deleteItemAsync(K_LOCK_UNINSTALL, SS_OPTS),
  ]);
}

export const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
