import { readFileSync } from 'node:fs';
import * as kms from '../../crates/wasm/pkg/krusty_kms_wasm.js';
import { measure } from './measure.mjs';

const binary = new URL('../../crates/wasm/pkg/krusty_kms_wasm_bg.wasm', import.meta.url);
kms.initSync({ module: readFileSync(binary) });
console.log(JSON.stringify({ node: process.version, kms: kms.getVersion() }));
measure(kms, (result) => console.log(JSON.stringify(result)));
