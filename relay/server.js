// Stateless E2E relay. Holds ciphertext IN MEMORY ONLY until the recipient acks (or TTL expires).
// Never logs message contents, ids or mailbox ids. Run behind a TLS terminator (wss://).
//   npm i ws tweetnacl   &&   PORT=8080 node relay/server.js
const http = require('http');
const { WebSocketServer } = require('ws');
const nacl = require('tweetnacl');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 8080);
const MAX_ENVELOPE = 16 * 1024;
const MAX_QUEUE = 500; // per mailbox
const TTL_MS = 7 * 24 * 3600 * 1000;
const RATE_PER_SEC = 10;

const queues = new Map(); // mailbox(b64 signPk) -> Map<rid, {data, exp}>
const online = new Map(); // mailbox -> ws
const pushTokens = new Map(); // mailbox -> Expo push token (memory only; client re-registers on every connect)
const lastPush = new Map(); // mailbox -> ts of last push, to avoid spamming
const PUSH_COOLDOWN_MS = 30_000;
const validPushToken = (t) => typeof t === 'string' && t.length < 200 && /^Expo(nent)?PushToken\[[\w-]+\]$/.test(t);

// Wake an offline phone. The notification carries NO message content or sender: only a generic text.
function notifyOffline(mailbox) {
  const token = pushTokens.get(mailbox);
  if (!token || online.has(mailbox)) return;
  const now = Date.now();
  if (now - (lastPush.get(mailbox) ?? 0) < PUSH_COOLDOWN_MS) return;
  lastPush.set(mailbox, now);
  fetch('https://exp.host/--/api/v2/push/send', {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({ to: token, title: 'HelloGF', body: 'New message', sound: 'default', priority: 'high', channelId: 'messages' }),
  })
    .then((r) => r.json())
    .then((j) => { if (j?.data?.details?.error === 'DeviceNotRegistered') pushTokens.delete(mailbox); })
    .catch(() => {});
}

// Graceful close frame first (survives proxies), hard terminate shortly after.
function drop(ws) {
  try { ws.close(4401, "unauthorized"); } catch {}
  setTimeout(() => ws.terminate(), 1000);
}

const b64 = (s) => Buffer.from(s, 'base64');
const validMailbox = (s) => typeof s === 'string' && s.length === 44 && b64(s).length === 32;

function deliver(mailbox, rid, item) {
  const ws = online.get(mailbox);
  if (ws && ws.readyState === 1) ws.send(JSON.stringify({ t: 'msg', rid, data: item.data }));
}

// Plain HTTP only answers Render's health check; everything real happens over the WebSocket.
const server = http.createServer((req, res) => {
  const path = (req.url || '/').split('?')[0];
  if (path === '/healthz') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    return res.end('ok');
  }
  if (path === '/') {
    // No data is shown here: this relay holds only encrypted messages, in memory.
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
    return res.end('hellogf relay is running.\nIt passes end-to-end encrypted messages only and stores nothing.\nUse this address in the app as wss://' + (req.headers.host || '') + '\n');
  }
  res.writeHead(404, { 'content-type': 'text/plain' });
  res.end('');
});
const wss = new WebSocketServer({ server, maxPayload: MAX_ENVELOPE + 1024 });
server.listen(PORT, '0.0.0.0');

wss.on('connection', (ws) => {
  const nonce = crypto.randomBytes(24).toString('base64');
  let mailbox = null;
  let tokens = RATE_PER_SEC;
  const refill = setInterval(() => (tokens = RATE_PER_SEC), 1000);
  const authTimeout = setTimeout(() => !mailbox && drop(ws), 10_000);

  ws.send(JSON.stringify({ t: 'challenge', nonce }));

  ws.on('message', (raw) => {
    if (--tokens < 0) return drop(ws);
    let m;
    try { m = JSON.parse(raw.toString()); } catch { return; }

    if (!mailbox) {
      if (m.t !== 'auth' || !validMailbox(m.pk) || typeof m.sig !== 'string') return drop(ws);
      const ok = nacl.sign.detached.verify(
        Buffer.from('hellogf-relay-v1:' + nonce),
        b64(m.sig),
        b64(m.pk),
      );
      if (!ok) return drop(ws);
      mailbox = m.pk;
      clearTimeout(authTimeout);
      online.get(mailbox)?.terminate(); // one live session per mailbox
      online.set(mailbox, ws);
      ws.send(JSON.stringify({ t: 'ready' }));
      for (const [rid, item] of queues.get(mailbox) ?? []) deliver(mailbox, rid, item);
      return;
    }

    if (m.t === 'push') {
      if (validPushToken(m.token)) pushTokens.set(mailbox, m.token);
      else pushTokens.delete(mailbox);
      return;
    }

    if (m.t === 'send') {
      const id = String(m.id).slice(0, 64);
      if (!validMailbox(m.to) || typeof m.data !== 'string' || m.data.length > MAX_ENVELOPE) {
        return ws.send(JSON.stringify({ t: 'err', id }));
      }
      let q = queues.get(m.to);
      if (!q) queues.set(m.to, (q = new Map()));
      if (q.size >= MAX_QUEUE) return ws.send(JSON.stringify({ t: 'err', id }));
      const rid = crypto.randomBytes(12).toString('base64url');
      const item = { data: m.data, exp: Date.now() + TTL_MS };
      q.set(rid, item);
      deliver(m.to, rid, item);
      notifyOffline(m.to);
      ws.send(JSON.stringify({ t: 'sent', id }));
    } else if (m.t === 'ack') {
      const q = queues.get(mailbox);
      q?.delete(String(m.rid));
      if (q && q.size === 0) queues.delete(mailbox);
    }
  });

  ws.on('close', () => {
    clearInterval(refill);
    clearTimeout(authTimeout);
    if (mailbox && online.get(mailbox) === ws) online.delete(mailbox);
  });
  ws.on('error', () => ws.terminate());
});

setInterval(() => {
  const now = Date.now();
  for (const [mb, q] of queues) {
    for (const [rid, it] of q) if (it.exp <= now) q.delete(rid);
    if (q.size === 0) queues.delete(mb);
  }
}, 60_000);

console.log(`relay listening on :${PORT}`);
