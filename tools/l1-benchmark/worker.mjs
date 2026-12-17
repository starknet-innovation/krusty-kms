import * as kms from './krusty_kms_wasm.js';
import { measure } from './measure.mjs';

try {
  await kms.default();
  measure(kms, (result) => postMessage(result));
  postMessage({ done: true, version: kms.getVersion() });
} catch (error) {
  postMessage({ error: String(error) });
}
