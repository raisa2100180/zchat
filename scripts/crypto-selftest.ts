import assert from 'node:assert/strict';
import { generateIdentity, makeCard, mailboxId, open, parseCard, seal, safetyNumber, signChallenge } from '../src/crypto/e2e';
import { unwrapSecret, wrapSecret } from '../src/crypto/kdf';
import { backoffMs } from '../src/security/vault';
import { encodeBase64 } from 'tweetnacl-util';
import nacl from 'tweetnacl';

(async () => {
  const alice = generateIdentity(), bob = generateIdentity(), eve = generateIdentity();
  const known = (id: typeof alice) => (pk: Uint8Array) => encodeBase64(pk) === encodeBase64(id.boxPk);

  // round trip + sender authentication
  const { envelope } = seal(alice, bob.boxPk, mailboxId(bob.signPk), 'hello bob');
  const got = open(bob, envelope, known(alice));
  assert.equal(got?.payload.body, 'hello bob');
  // relay-visible envelope must not contain plaintext or sender key
  assert.ok(!envelope.includes('hello'));
  // wrong recipient / unknown sender / tamper
  assert.equal(open(eve, envelope, () => true), null);
  assert.equal(open(bob, envelope, () => false), null);
  const t = JSON.parse(envelope); t.c = t.c.slice(0, -4) + 'AAAA';
  assert.equal(open(bob, JSON.stringify(t), known(alice)), null);
  // impersonation: eve claims to be alice's key but can't forge inner box
  const forged = seal(eve, bob.boxPk, mailboxId(bob.signPk), 'i am alice');
  assert.equal(open(bob, forged.envelope, known(alice)), null);
  // padding buckets: short messages same size
  const a = seal(alice, bob.boxPk, 'x', 'a').envelope.length, b = seal(alice, bob.boxPk, 'x', 'bbbbbbbbbbbb').envelope.length;
  assert.equal(a, b);
  // forward secrecy of sender side: two envelopes use different ephemeral keys
  assert.notEqual(JSON.parse(seal(alice, bob.boxPk, 'x', 'a').envelope).epk, JSON.parse(seal(alice, bob.boxPk, 'x', 'a').envelope).epk);
  // card
  assert.equal(parseCard(makeCard(alice, 'Alice')).name, 'Alice');
  assert.throws(() => parseCard('hellogf:AAAA'));
  assert.equal(safetyNumber(alice.boxPk, bob.boxPk), safetyNumber(bob.boxPk, alice.boxPk));
  // relay challenge signature verifies
  const sig = signChallenge(alice, 'nonce');
  assert.ok(nacl.sign.detached.verify(new TextEncoder().encode('hellogf-relay-v1:nonce'), Buffer.from(sig, 'base64'), alice.signPk));

  // vault KDF wrap/unwrap
  const key = nacl.randomBytes(32);
  const t0 = Date.now();
  const w = await wrapSecret(key, 'correct horse battery');
  console.log('scrypt wrap ms:', Date.now() - t0);
  assert.deepEqual(await unwrapSecret(w, 'correct horse battery'), key);
  assert.equal(await unwrapSecret(w, 'wrong password!!'), null);
  // backoff
  assert.deepEqual([backoffMs(1), backoffMs(2), backoffMs(3), backoffMs(4), backoffMs(40)], [0, 0, 30000, 60000, 3600000]);
  console.log('ALL CRYPTO TESTS PASSED');
})().catch((e) => { console.error(e); process.exit(1); });
