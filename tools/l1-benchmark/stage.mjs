// Serve only these public files, never a checkout or a user's home directory.
import { copyFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const folder = mkdtempSync(join(tmpdir(), 'krusty-l1-'));
for (const name of ['index.html', 'worker.mjs', 'measure.mjs',
                    'krusty_kms_wasm.js', 'krusty_kms_wasm_bg.wasm']) {
  const source = name.startsWith('krusty_') ? '../../crates/wasm/pkg/' + name : name;
  copyFileSync(new URL(source, import.meta.url), join(folder, name));
}
console.log(folder);
