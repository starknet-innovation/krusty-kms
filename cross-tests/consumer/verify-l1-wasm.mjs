// Exercise the actual packaged JS glue. All inputs are public test material.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  initSync, l1PublicKey, l1Address, l1DevnetEncodeDefinition, l1DevnetEncodeBody,
  l1DevnetTransactionHash,
  authorizeL1Transaction, verifyL1Authorization, l1DevnetEncodeTransaction,
} from '@starknetfoundation/krusty-kms-wasm';

const entry = import.meta.resolve('@starknetfoundation/krusty-kms-wasm');
const wasm = new URL('krusty_kms_wasm_bg.wasm', entry);
const { memory } = initSync({ module: readFileSync(wasm) });
const fixture = (key) => {
  const url = new URL('l1_' + key + '_vectors.json', import.meta.url);
  return JSON.parse(readFileSync(url));
};
const wallets = fixture('wallet');
const requests = fixture('request');
const transactions = fixture('devnet');
assert.deepEqual(wallets.map((row) => row.tag), [1, 2, 3, 4]);
assert.equal(transactions.length, 11);
assert.deepEqual(transactions.map((row) => row.name).sort(), Object.keys(requests).sort());
const bytes = (hex) => Buffer.from(hex.slice(2), 'hex');
const digest = (hex) => createHash('sha256').update(bytes(hex)).digest('hex');
const change = (hex) => hex.slice(0, -1) + (hex.endsWith('1') ? '0' : '1');
const { mnemonic, tx_hash } = wallets[2];
const hash = '0x' + tx_hash;
for (const wallet of wallets) {
  const { mnemonic, tag, account_index, passphrase } = wallet;
  const args = [mnemonic, passphrase, tag, account_index];
  const key = l1PublicKey(...args);
  assert.equal(key, '0x' + wallet.public_key);
  assert.equal(l1Address(tag, key), '0x' + wallet.address);
  const message = '0x' + wallet.tx_hash;
  const auth = authorizeL1Transaction(...args, message);
  assert.match(auth, /^0x[0-9a-f]+$/);
  assert.equal(auth.length, 2 + 2 * (tag < 3 ? 7889 : 17121));
  assert.equal(digest(auth), wallet.authorization_sha256);
  assert.equal(verifyL1Authorization(auth, message), true);
  assert.equal(verifyL1Authorization(change(auth), message), false);
  assert.equal(verifyL1Authorization(auth, change(message)), false);
  assert.equal(verifyL1Authorization(auth.slice(0, -2), message), false);
}

const definitions = fixture('definition');
assert.equal(definitions.length, 2);
for (const definition of definitions) {
  const encoded = l1DevnetEncodeDefinition(JSON.stringify(definition.request));
  assert.equal(encoded, '0x' + definition.encoded);
}

for (const vector of transactions) {
  const request = requests[vector.name];
  const body = l1DevnetEncodeBody(JSON.stringify(request));
  assert.equal(body, '0x' + vector.body);
  const id = l1DevnetTransactionHash(body);
  assert.equal(id, '0x' + vector.hash);
  const owner = request.signer_set === 'guardian' ? null :
    authorizeL1Transaction(mnemonic, null, 3, 0, id);
  const guardian = request.signer_set === 'owner' ? undefined :
    authorizeL1Transaction(mnemonic, undefined, vector.guardian_tag, 1, id);
  const signed = l1DevnetEncodeTransaction(body, owner, guardian);
  assert.equal(digest(signed), vector.signed_sha256);
  if (request.signer_set === 'both') {
    assert.throws(() => l1DevnetEncodeTransaction(body, owner, null));
    assert.throws(() => l1DevnetEncodeTransaction(body, owner, change(guardian)));
    assert.throws(() => l1DevnetEncodeTransaction(body, change(owner), guardian));
  }
  assert.throws(() => l1DevnetTransactionHash(body + '00'));
  assert.throws(() => l1DevnetEncodeTransaction(body, null, null));
  assert.throws(() => l1DevnetEncodeTransaction(
    body, owner && change(owner), guardian && change(guardian),
  ));
}

const badNumbers = [-1, 1.5, NaN, Infinity, -Infinity, 2 ** 32, '3', 3n, true, null, undefined, {}];
for (const tag of [...badNumbers, 0, 5, 255, 259]) {
  assert.throws(() => l1Address(tag, hash));
}
for (const index of [...badNumbers, 2 ** 31]) {
  assert.throws(() => l1PublicKey(mnemonic, null, 3, index));
}
for (const bad of [true, 0, {}, [], 3n, '\ud800', '\udc00', 'é'.repeat(2049), 'x'.repeat(4097)]) {
  assert.throws(() => l1PublicKey(mnemonic, bad, 3, 0));
  assert.throws(() => l1PublicKey(bad, undefined, 3, 0));
}
for (const bad of [null, undefined, [], {}, 0, hash.slice(2), hash + '00',
                   hash.slice(0, -1), '0x' + 'AB'.repeat(32), '0x' + 'zz'.repeat(32)]) {
  assert.throws(() => l1Address(3, bad));
  assert.throws(() => authorizeL1Transaction(mnemonic, null, 3, 0, bad));
}
assert.throws(() => l1DevnetEncodeBody('{"network":"1"}'));
assert.throws(() => l1DevnetEncodeDefinition('{}'));
assert.equal(verifyL1Authorization('0x', hash), false);
assert.throws(() => verifyL1Authorization('0xff', hash));
assert.throws(() => verifyL1Authorization('0x3', hash));
assert.throws(() => verifyL1Authorization('0xGG', hash));
const huge = 'x'.repeat(4 * 1024 * 1024);
const size = memory.buffer.byteLength;
assert.throws(() => verifyL1Authorization(huge, hash));
assert.throws(() => l1PublicKey(huge, undefined, 3, 0));
assert.throws(() => l1DevnetEncodeBody(huge));
assert.equal(memory.buffer.byteLength, size, 'oversized input grew WASM memory');

const sentinel = 'public sentinel passphrase 89341 🦀';
assert.throws(() => l1PublicKey('bad words', sentinel, 3, 0),
  (error) => !String(error).includes('bad words') && !String(error).includes(sentinel));
assert.equal(l1PublicKey(mnemonic, 'cafe\u0301🔐', 4, 2 ** 31 - 1), '0x' + wallets[3].public_key);
assert.equal(Buffer.from(memory.buffer).includes(Buffer.from(sentinel)), false);
console.log('L1 WASM matched all four wallets, two definitions and eleven public transactions.');
