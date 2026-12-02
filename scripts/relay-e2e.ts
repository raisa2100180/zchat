import assert from 'node:assert/strict';
import WebSocket from 'ws';
import { encodeBase64 } from 'tweetnacl-util';
import { generateIdentity, mailboxId, open, seal, signChallenge, Identity } from '../src/crypto/e2e';

const URL = process.env.RELAY_URL ?? 'ws://localhost:8099';
function client(id: Identity, onMsg: (data: string) => void): Promise<WebSocket> {
  return new Promise((res) => {
    const ws = new WebSocket(URL);
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString());
      if (m.t === 'challenge') ws.send(JSON.stringify({ t: 'auth', pk: mailboxId(id.signPk), sig: signChallenge(id, m.nonce) }));
      if (m.t === 'ready') res(ws);
      if (m.t === 'msg') { onMsg(m.data); ws.send(JSON.stringify({ t: 'ack', rid: m.rid })); }
    });
  });
}
(async () => {
  const a = generateIdentity(), b = generateIdentity();
  const got: string[] = [];
  // 1. offline delivery: send BEFORE bob connects, relay must queue it
  const wa = await client(a, () => {});
  const { envelope } = seal(a, b.boxPk, mailboxId(b.signPk), 'queued hello');
  const sent = new Promise((r) => wa.once('message', (d) => r(JSON.parse(d.toString()).t)));
  wa.send(JSON.stringify({ t: 'send', id: 'm1', to: mailboxId(b.signPk), data: envelope }));
  assert.equal(await sent, 'sent');
  const wb = await client(b, (d) => got.push(d));
  await new Promise((r) => setTimeout(r, 400));
  assert.equal(got.length, 1);
  assert.equal(open(b, got[0], (pk) => encodeBase64(pk) === encodeBase64(a.boxPk))?.payload.body, 'queued hello');
  // 2. acked => deleted: reconnect gets nothing
  wb.close(); await new Promise((r) => setTimeout(r, 200));
  const again: string[] = [];
  await client(b, (d) => again.push(d)); await new Promise((r) => setTimeout(r, 400));
  assert.equal(again.length, 0);
  // 3. bad signature is rejected: never reaches 'ready', and the socket gets closed
  const res = await new Promise<{ ready: boolean; closed: boolean }>((r) => {
    let ready = false, closed = false;
    const ws = new WebSocket(URL);
    ws.on('message', (raw) => { const m = JSON.parse(raw.toString()); if (m.t === 'ready') ready = true; if (m.t === 'challenge') ws.send(JSON.stringify({ t: 'auth', pk: mailboxId(a.signPk), sig: signChallenge(b, m.nonce) })); });
    ws.on('close', () => { closed = true; });
    setTimeout(() => r({ ready, closed }), 8000);
  });
  assert.equal(res.ready, false);
  assert.equal(res.closed, true);
  console.log('RELAY E2E PASSED');
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
