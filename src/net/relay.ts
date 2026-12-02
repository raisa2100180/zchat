import { Identity, mailboxId, signChallenge } from '../crypto/e2e';

export type RelayState = 'offline' | 'connecting' | 'online';

interface Handlers {
  /** Must resolve only after the envelope is durably handled; the relay deletes it on ack. */
  onEnvelope: (envelope: string) => Promise<void>;
  onState: (s: RelayState) => void;
  onReady: () => void;
}

/** Stateless-relay client: authenticates by signing a server challenge; relay only ever sees ciphertext. */
export class RelayClient {
  private ws: WebSocket | null = null;
  private closed = true;
  private retry = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private waiters = new Map<string, (ok: boolean) => void>();
  private ready = false;

  constructor(
    private url: string,
    private id: Identity,
    private h: Handlers,
  ) {
    if (!url.startsWith('wss://') && !(__DEV__ && url.startsWith('ws://'))) {
      throw new Error('Relay must use wss://');
    }
  }

  connect(): void {
    this.closed = false;
    this.open();
  }

  close(): void {
    this.closed = true;
    this.ready = false;
    if (this.timer) clearTimeout(this.timer);
    this.ws?.close();
    this.ws = null;
    this.waiters.forEach((w) => w(false));
    this.waiters.clear();
    this.h.onState('offline');
  }

  private open(): void {
    this.h.onState('connecting');
    // Wake a sleeping free-tier host: a plain HTTPS GET starts it; the WebSocket retries until it is up.
    try {
      const http = this.url.replace(/^wss:/, 'https:').replace(/^ws:/, 'http:').replace(/\/$/, '') + '/healthz';
      void fetch(http).catch(() => {});
    } catch {
      /* best effort */
    }
    const ws = new WebSocket(this.url);
    this.ws = ws;

    ws.onmessage = (ev) => {
      let m: { t: string; [k: string]: unknown };
      try {
        m = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      switch (m.t) {
        case 'challenge':
          ws.send(
            JSON.stringify({
              t: 'auth',
              pk: mailboxId(this.id.signPk),
              sig: signChallenge(this.id, String(m.nonce)),
            }),
          );
          break;
        case 'ready':
          this.ready = true;
          this.retry = 0;
          this.h.onState('online');
          this.h.onReady();
          break;
        case 'msg':
          this.h
            .onEnvelope(String(m.data))
            .then(() => ws.readyState === WebSocket.OPEN && ws.send(JSON.stringify({ t: 'ack', rid: m.rid })))
            .catch(() => {
              /* not acked -> relay redelivers after reconnect */
            });
          break;
        case 'sent':
        case 'err': {
          const w = this.waiters.get(String(m.id));
          if (w) {
            this.waiters.delete(String(m.id));
            w(m.t === 'sent');
          }
          break;
        }
      }
    };
    ws.onclose = () => {
      this.ready = false;
      this.h.onState('offline');
      if (this.closed) return;
      const delay = Math.min(1000 * 2 ** this.retry++, 30_000) + Math.random() * 500;
      this.timer = setTimeout(() => this.open(), delay);
    };
    ws.onerror = () => ws.close();
  }

  /** Tells the relay where to wake this device. Re-sent on every connect (the relay keeps it in memory only). */
  registerPush(token: string | null): void {
    const ws = this.ws;
    if (ws && this.ready && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ t: 'push', token }));
  }

  send(msgId: string, to: string, envelope: string): Promise<boolean> {
    const ws = this.ws;
    if (!ws || !this.ready || ws.readyState !== WebSocket.OPEN) return Promise.resolve(false);
    return new Promise((resolve) => {
      const t = setTimeout(() => {
        this.waiters.delete(msgId);
        resolve(false);
      }, 10_000);
      this.waiters.set(msgId, (ok) => {
        clearTimeout(t);
        resolve(ok);
      });
      ws.send(JSON.stringify({ t: 'send', id: msgId, to, data: envelope }));
    });
  }
}
