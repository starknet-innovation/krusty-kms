// Shared by Node and the browser worker. Keep in sync with examples/l1_benchmark.rs.
const mnemonic = 'abandon '.repeat(11) + 'about';
const schemes = ['SLH-DSA-SHA2-128s', 'SLH-BLAKE2s-128s', 'SLH-BLAKE2s-128f', 'SLH-DSA-SHA2-128f'];

export function measure(kms, report) {
  for (const [i, scheme] of schemes.entries()) {
    const tag = i + 1;
    const bytes = tag <= 2 ? 7889 : 17121;
    const samples = [];
    for (let n = 0; n < 13; n++) {
      const hash = '0x' + n.toString(16).padStart(2, '0').repeat(32);
      const start = performance.now();
      const auth = kms.authorizeL1Transaction(mnemonic, null, tag, 0, hash);
      const elapsed = performance.now() - start;
      if (auth.length !== 2 + 2 * bytes || !kms.verifyL1Authorization(auth, hash)) {
        throw new Error('Verification failed for ' + scheme);
      }
      if (n >= 2) samples.push(Number(elapsed.toFixed(3)));
    }
    samples.sort((a, b) => a - b);
    report({ scheme, bytes, medianMs: samples[5], samplesMs: samples });
  }
}
