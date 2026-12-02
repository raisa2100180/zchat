// Run: npx -y tsx --require ./scripts/crypto-selftest.cjs scripts/crypto-selftest.ts
const Module = require('module');
const nodeCrypto = require('crypto');
const orig = Module._load;
Module._load = function (req, ...a) {
  if (req === 'expo-crypto') return { getRandomBytes: (n) => new Uint8Array(nodeCrypto.randomBytes(n)) };
  if (req === 'expo-secure-store') return { WHEN_UNLOCKED_THIS_DEVICE_ONLY: 0 };
  return orig.call(this, req, ...a);
};
