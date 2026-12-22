// Times Starknet L1 key derivation, signing and verification in the WASM build,
// from a mnemonic, as a wallet calls them. The numbers in
// docs/l1-signing-times.md come from this script and from the native example
// crates/kms/examples/l1_signing_times.rs.
//
//   wasm-pack build crates/wasm --target web --out-dir pkg --mode no-install
//   node tools/l1-signing-times.mjs
import { readFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';

const pkg = new URL('../crates/wasm/pkg/', import.meta.url);
const wasm = await import(new URL('krusty_kms_wasm.js', pkg));
wasm.initSync({ module: readFileSync(new URL('krusty_kms_wasm_bg.wasm', pkg)) });

// The BIP-39 test mnemonic: public, never a wallet.
const MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const TX_HASH = '0x' + '07'.repeat(32);
// The names `L1Scheme::name()` gives in crates/kms/src/l1_account/scheme.rs.
const NAMES = { 1: 'SLH-DSA-SHA2-128s', 2: 'SLH-BLAKE2s-128s', 3: 'SLH-BLAKE2s-128f', 4: 'SLH-DSA-SHA2-128f' };

// The median of `runs` timings of `call`, in milliseconds, and its last value.
function medianMs(runs, call) {
  const times = [];
  let last;
  for (let i = 0; i < runs; i++) {
    const start = performance.now();
    last = call();
    times.push(performance.now() - start);
  }
  times.sort((a, b) => a - b);
  return [times[Math.floor(runs / 2)], last];
}

console.log('| Scheme | Tag | Public key | Sign | Verify | Authorization |');
console.log('|---|---|---|---|---|---|');
for (const tag of [1, 2, 3, 4]) {
  const [keyMs] = medianMs(11, () => wasm.l1PublicKey(MNEMONIC, tag, 0));
  const [signMs, authorization] = medianMs(11, () =>
    wasm.authorizeL1Transaction(MNEMONIC, tag, 0, TX_HASH));
  const [verifyMs, valid] = medianMs(21, () => wasm.verifyL1Authorization(authorization, TX_HASH));
  if (valid !== true) throw new Error(`the authorization of tag ${tag} does not verify`);
  const bytes = (authorization.length - 2) / 2;
  console.log(`| ${NAMES[tag]} | ${tag} | ${keyMs.toFixed(1)} ms | ${signMs.toFixed(1)} ms | ${verifyMs.toFixed(2)} ms | ${bytes} bytes |`);
}
