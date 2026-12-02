import * as SQLite from 'expo-sqlite';
import { decodeBase64, encodeBase64 } from 'tweetnacl-util';
import { generateIdentity, Identity } from '../crypto/e2e';
import { toHex } from '../security/vault';

export const DB_NAME = 'chat.db';

export interface Contact {
  id: string; // mailbox id = b64 sign pk
  name: string;
  boxPk: string; // b64
  unread: number;
}

export interface Message {
  id: string;
  contactId: string;
  outgoing: boolean;
  body: string;
  ts: number;
  expiresAt: number | null;
  status: 0 | 1; // 0 pending, 1 sent/delivered-to-relay
}

let db: SQLite.SQLiteDatabase | null = null;

function need(): SQLite.SQLiteDatabase {
  if (!db) throw new Error('Database locked');
  return db;
}

/**
 * Opens the SQLCipher database with the raw 32-byte key. Returns false if the key is wrong.
 * Nothing is read from message tables here: opening the DB loads NO history.
 */
export async function openDb(key: Uint8Array): Promise<boolean> {
  const conn = await SQLite.openDatabaseAsync(DB_NAME);
  try {
    await conn.execAsync(`PRAGMA key = "x'${toHex(key)}'";`);
    await conn.getFirstAsync('SELECT count(*) AS n FROM sqlite_master'); // throws if key wrong
    await conn.execAsync(`
      PRAGMA secure_delete = ON;
      PRAGMA foreign_keys = ON;
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS identity(
        id INTEGER PRIMARY KEY CHECK (id = 1),
        sign_pk TEXT NOT NULL, sign_sk TEXT NOT NULL, box_pk TEXT NOT NULL, box_sk TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS contacts(
        id TEXT PRIMARY KEY, name TEXT NOT NULL, box_pk TEXT NOT NULL UNIQUE, added_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS messages(
        id TEXT PRIMARY KEY,
        contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
        outgoing INTEGER NOT NULL, body TEXT NOT NULL, ts INTEGER NOT NULL,
        expires_at INTEGER, status INTEGER NOT NULL DEFAULT 1, read INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS idx_msg_chat ON messages(contact_id, ts DESC);
      CREATE INDEX IF NOT EXISTS idx_msg_exp ON messages(expires_at) WHERE expires_at IS NOT NULL;
      CREATE TABLE IF NOT EXISTS seen(mid TEXT PRIMARY KEY, ts INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS outbox(
        id TEXT PRIMARY KEY, to_mailbox TEXT NOT NULL, envelope TEXT NOT NULL, ts INTEGER NOT NULL
      );
    `);
  } catch {
    await conn.closeAsync().catch(() => {});
    return false;
  }
  db = conn;
  await purgeExpired();
  return true;
}

export async function closeDb(): Promise<void> {
  const d = db;
  db = null;
  await d?.closeAsync().catch(() => {});
}

export async function destroyDb(): Promise<void> {
  await closeDb();
  await SQLite.deleteDatabaseAsync(DB_NAME).catch(() => {});
}

// ---------- identity ----------
export async function getOrCreateIdentity(): Promise<Identity> {
  const d = need();
  let r = await d.getFirstAsync<{ sign_pk: string; sign_sk: string; box_pk: string; box_sk: string }>(
    'SELECT * FROM identity WHERE id = 1',
  );
  if (!r) {
    const id = generateIdentity();
    r = {
      sign_pk: encodeBase64(id.signPk),
      sign_sk: encodeBase64(id.signSk),
      box_pk: encodeBase64(id.boxPk),
      box_sk: encodeBase64(id.boxSk),
    };
    await d.runAsync('INSERT INTO identity VALUES (1, ?, ?, ?, ?)', [r.sign_pk, r.sign_sk, r.box_pk, r.box_sk]);
  }
  return {
    signPk: decodeBase64(r.sign_pk),
    signSk: decodeBase64(r.sign_sk),
    boxPk: decodeBase64(r.box_pk),
    boxSk: decodeBase64(r.box_sk),
  };
}

// ---------- contacts ----------
/** Contact list with unread COUNTS only. No message content is read. */
export async function listContacts(): Promise<Contact[]> {
  const rows = await need().getAllAsync<{ id: string; name: string; box_pk: string; unread: number }>(
    `SELECT c.id, c.name, c.box_pk,
            (SELECT count(*) FROM messages m WHERE m.contact_id = c.id AND m.outgoing = 0 AND m.read = 0) AS unread
     FROM contacts c ORDER BY c.name COLLATE NOCASE`,
  );
  return rows.map((r) => ({ id: r.id, name: r.name, boxPk: r.box_pk, unread: r.unread }));
}

export async function addContact(id: string, name: string, boxPk: string): Promise<void> {
  await need().runAsync('INSERT OR REPLACE INTO contacts VALUES (?, ?, ?, ?)', [id, name, boxPk, Date.now()]);
}

export async function deleteContact(id: string): Promise<void> {
  await need().runAsync('DELETE FROM contacts WHERE id = ?', [id]); // cascades to messages
}

export async function findContactByBoxPk(boxPk: string): Promise<Contact | null> {
  const r = await need().getFirstAsync<{ id: string; name: string; box_pk: string }>(
    'SELECT id, name, box_pk FROM contacts WHERE box_pk = ?',
    [boxPk],
  );
  return r ? { id: r.id, name: r.name, boxPk: r.box_pk, unread: 0 } : null;
}

// ---------- messages ----------
/** Returns false if this message id was already processed (replay / duplicate). */
export async function markSeen(mid: string): Promise<boolean> {
  const res = await need().runAsync('INSERT OR IGNORE INTO seen VALUES (?, ?)', [mid, Date.now()]);
  return res.changes > 0;
}

export async function insertMessage(m: Message, read: boolean): Promise<void> {
  await need().runAsync('INSERT OR IGNORE INTO messages VALUES (?, ?, ?, ?, ?, ?, ?, ?)', [
    m.id,
    m.contactId,
    m.outgoing ? 1 : 0,
    m.body,
    m.ts,
    m.expiresAt,
    m.status,
    read ? 1 : 0,
  ]);
}

export async function markChatRead(contactId: string): Promise<void> {
  await need().runAsync('UPDATE messages SET read = 1 WHERE contact_id = ? AND read = 0', [contactId]);
}

export async function queueOutbox(id: string, toMailbox: string, envelope: string): Promise<void> {
  await need().runAsync('INSERT OR REPLACE INTO outbox VALUES (?, ?, ?, ?)', [id, toMailbox, envelope, Date.now()]);
}

/** Relay accepted the envelope: drop it from the outbox and mark the message sent. */
export async function setSent(id: string): Promise<void> {
  const d = need();
  await d.runAsync('DELETE FROM outbox WHERE id = ?', [id]);
  await d.runAsync('UPDATE messages SET status = 1 WHERE id = ?', [id]);
}

export async function pendingOutbox(): Promise<{ id: string; toMailbox: string; envelope: string }[]> {
  return need().getAllAsync(`SELECT id, to_mailbox AS toMailbox, envelope FROM outbox ORDER BY ts`);
}

/**
 * EXPLICIT history load. Only called when the user taps "Show earlier messages" (after re-auth).
 * `before` is the timestamp of the oldest message already on screen.
 */
export async function loadEarlier(contactId: string, before: number, limit = 30): Promise<Message[]> {
  const rows = await need().getAllAsync<{
    id: string; contact_id: string; outgoing: number; body: string; ts: number; expires_at: number | null; status: number;
  }>(
    `SELECT id, contact_id, outgoing, body, ts, expires_at, status FROM messages
     WHERE contact_id = ? AND ts < ? AND (expires_at IS NULL OR expires_at > ?)
     ORDER BY ts DESC LIMIT ?`,
    [contactId, before, Date.now(), limit],
  );
  return rows.reverse().map((r) => ({
    id: r.id, contactId: r.contact_id, outgoing: !!r.outgoing, body: r.body, ts: r.ts,
    expiresAt: r.expires_at, status: r.status as 0 | 1,
  }));
}

export async function purgeExpired(): Promise<void> {
  const d = need();
  const now = Date.now();
  await d.runAsync('DELETE FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?', [now]);
  await d.runAsync('DELETE FROM seen WHERE ts < ?', [now - 15 * 24 * 3600_000]);
}

export async function clearChat(contactId: string): Promise<void> {
  const d = need();
  await d.runAsync('DELETE FROM messages WHERE contact_id = ?', [contactId]);
  await d.execAsync('PRAGMA wal_checkpoint(TRUNCATE);');
}
