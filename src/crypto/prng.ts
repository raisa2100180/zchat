import * as ExpoCrypto from 'expo-crypto';
import nacl from 'tweetnacl';

// React Native has no built-in secure PRNG that tweetnacl can find.
// Route it to the OS CSPRNG. Must run before ANY nacl call.
let installed = false;
export function installSecurePRNG(): void {
  if (installed) return;
  nacl.setPRNG((x: Uint8Array, n: number) => {
    const bytes = ExpoCrypto.getRandomBytes(n);
    for (let i = 0; i < n; i++) x[i] = bytes[i];
    bytes.fill(0);
  });
  installed = true;
}

export function randomBytes(n: number): Uint8Array {
  installSecurePRNG();
  return nacl.randomBytes(n);
}
