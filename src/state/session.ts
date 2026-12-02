import Constants from 'expo-constants';
import * as SecureStore from 'expo-secure-store';
import { AppState } from 'react-native';
import { useSyncExternalStore } from 'react';
import { encodeBase64, decodeBase64 } from 'tweetnacl-util';
import * as db from '../db/database';
import { Identity, mailboxId, open, seal } from '../crypto/e2e';
import { RelayClient, RelayState } from '../net/relay';
import * as vault from '../security/vault';
import { getPushToken } from '../net/push';

/**
 * In-memory ONLY view-model. It starts empty on every unlock, so no previous messages are loaded.
 * Only messages that arrive / are sent during the current unlocked session live here.
 */
interface State {
  unlocked: boolean;
  relay: RelayState;
  contacts: db.Contact[];
  chats: Record<string, db.Message[]>;
  openChat: string | null;
  ttlMs: number | null; // disappearing-message timer
}

const AUTO_LOCK_MS = 15_000;
const TTL_KEY = 'settings.ttl';

let state: State = { unlocked: false, relay: 'offline', contacts: [], chats: {}, openChat: null, ttlMs: null };
const subs = new Set<() => void>();
const set = (p: Partial<State>) => {
  state = { ...state, ...p };
  subs.forEach((f) => f());
};
export const useSession = () =>
  useSyncExternalStore(
    (f) => (subs.add(f), () => void subs.delete(f)),
    () => state,
  );

let identity: Identity | null = null;
let relay: RelayClient | null = null;
let bgTimer: ReturnType<typeof setTimeout> | null = null;
let sweep: ReturnType<typeof setInterval> | null = null;

export const myIdentity = () => identity;

export async function unlockWithKey(key: Uint8Array): Promise<boolean> {
  if (!(await db.openDb(key))) return false;
  identity = await db.getOrCreateIdentity();
  const ttlRaw = await SecureStore.getItemAsync(TTL_KEY);
  set({ unlocked: true, contacts: await db.listContacts(), chats: {}, ttlMs: ttlRaw ? Number(ttlRaw) : null });
  void startRelay();
  sweep = setInterval(() => {
    db.purgeExpired().catch(() => {});
    const now = Date.now();
    const chats: State['chats'] = {};
    for (const [k, v] of Object.entries(state.chats)) chats[k] = v.filter((m) => !m.expiresAt || m.expiresAt > now);
    set({ chats });
  }, 30_000);
  return true;
}

export async function lock(): Promise<void> {
  if (sweep) clearInterval(sweep);
  sweep = null;
  relay?.close();
  relay = null;
  // Drop every decrypted byte from the JS heap before closing the DB.
  identity?.signSk.fill(0);
  identity?.boxSk.fill(0);
  identity = null;
  set({ unlocked: false, contacts: [], chats: {}, openChat: null, relay: 'offline' });
  await db.closeDb();
}

export async function wipeEverything(): Promise<void> {
  await lock();
  await db.destroyDb();
  await vault.wipeVault();
  await SecureStore.deleteItemAsync(TTL_KEY).catch(() => {});
}

const RELAY_KEY = 'settings.relay';

export async function getRelayUrl(): Promise<string> {
  return (await SecureStore.getItemAsync(RELAY_KEY)) ?? String(Constants.expoConfig?.extra?.relayUrl ?? '');
}

/** Lets the relay address (your Render URL) be set in-app, so no rebuild is needed. */
export async function setRelayUrl(url: string): Promise<void> {
  const u = url.trim();
  if (!/^wss:\/\/[a-z0-9.-]+(:\d+)?\/?$/i.test(u) && !(__DEV__ && /^ws:\/\//i.test(u))) {
    throw new Error('Use a wss:// address, e.g. wss://hellogf-relay.onrender.com');
  }
  await SecureStore.setItemAsync(RELAY_KEY, u);
  if (identity) {
    relay?.close();
    await startRelay();
  }
}

async function startRelay(): Promise<void> {
  const url = await getRelayUrl();
  try {
    relay = new RelayClient(url, identity!, {
    onEnvelope: handleEnvelope,
    onState: (s) => set({ relay: s }),
    onReady: () => {
      void flushOutbox();
      void getPushToken().then((t) => relay?.registerPush(t));
    },
    });
    relay.connect();
  } catch {
    relay = null; // invalid / placeholder URL: stay offline, messages queue in the outbox
    set({ relay: 'offline' });
  }
}

async function handleEnvelope(envelope: string): Promise<void> {
  if (!identity) throw new Error('locked'); // not acked => redelivered after next unlock
  const contacts = await db.listContacts();
  const known = new Set(contacts.map((c) => c.boxPk));
  const opened = open(identity, envelope, (pk) => known.has(encodeBase64(pk)));
  if (!opened) return; // forged / unknown sender / garbage: ack & drop silently
  const c = await db.findContactByBoxPk(encodeBase64(opened.senderBoxPk));
  if (!c) return;
  if (!(await db.markSeen(opened.payload.mid))) return; // replay

  const isOpen = state.openChat === c.id;
  const now = Date.now();
  const msg: db.Message = {
    id: opened.payload.mid,
    contactId: c.id,
    outgoing: false,
    body: opened.payload.body,
    ts: opened.payload.ts,
    expiresAt: state.ttlMs ? now + state.ttlMs : null,
    status: 1,
  };
  await db.insertMessage(msg, isOpen);
  set({
    chats: { ...state.chats, [c.id]: [...(state.chats[c.id] ?? []), msg] },
    contacts: await db.listContacts(),
  });
}

export async function sendMessage(contactId: string, body: string): Promise<void> {
  if (!identity) throw new Error('locked');
  const c = state.contacts.find((x) => x.id === contactId);
  if (!c) throw new Error('unknown contact');
  const { envelope, mid, ts } = seal(identity, decodeBase64(c.boxPk), c.id, body);
  const msg: db.Message = {
    id: mid, contactId, outgoing: true, body, ts,
    expiresAt: state.ttlMs ? ts + state.ttlMs : null, status: 0,
  };
  await db.insertMessage(msg, true);
  await db.queueOutbox(mid, c.id, envelope);
  set({ chats: { ...state.chats, [contactId]: [...(state.chats[contactId] ?? []), msg] } });
  await flushOutbox();
}

async function flushOutbox(): Promise<void> {
  if (!relay) return;
  for (const o of await db.pendingOutbox()) {
    if (!(await relay.send(o.id, o.toMailbox, o.envelope))) break;
    await db.setSent(o.id);
    set({
      chats: Object.fromEntries(
        Object.entries(state.chats).map(([k, v]) => [k, v.map((m) => (m.id === o.id ? { ...m, status: 1 as const } : m))]),
      ),
    });
  }
}

export async function openChat(id: string | null): Promise<void> {
  set({ openChat: id });
  if (id) {
    await db.markChatRead(id);
    set({ contacts: await db.listContacts() });
  }
}

/** Explicit history load. The UI must re-authenticate before calling this. */
export async function showEarlier(contactId: string): Promise<number> {
  const cur = state.chats[contactId] ?? [];
  const before = cur.length ? cur[0].ts : Date.now();
  const older = await db.loadEarlier(contactId, before);
  set({ chats: { ...state.chats, [contactId]: [...older, ...cur] } });
  return older.length;
}

export async function addContactFromCard(card: { name: string; sign: string; box: string }): Promise<void> {
  if (identity && card.sign === mailboxId(identity.signPk)) throw new Error('That is your own card.');
  await db.addContact(card.sign, card.name.trim().slice(0, 64), card.box);
  set({ contacts: await db.listContacts() });
}

export async function removeContact(id: string): Promise<void> {
  await db.deleteContact(id);
  const { [id]: _drop, ...rest } = state.chats;
  set({ chats: rest, contacts: await db.listContacts(), openChat: state.openChat === id ? null : state.openChat });
}

export async function setTtl(ms: number | null): Promise<void> {
  if (ms) await SecureStore.setItemAsync(TTL_KEY, String(ms));
  else await SecureStore.deleteItemAsync(TTL_KEY);
  set({ ttlMs: ms });
}

/** Auto-lock when the app leaves the foreground. */
AppState.addEventListener('change', (s) => {
  if (s === 'active') {
    if (bgTimer) clearTimeout(bgTimer);
    bgTimer = null;
  } else if (state.unlocked && !bgTimer) {
    bgTimer = setTimeout(() => {
      bgTimer = null;
      void lock();
    }, AUTO_LOCK_MS);
  }
});
