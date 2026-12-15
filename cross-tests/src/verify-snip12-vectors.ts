/** Independently verify the Rust SNIP-12 fixtures with starknet.js. */

import { readFileSync } from "fs";
import { dirname, resolve } from "path";
import { fileURLToPath } from "url";
import { typedData, type TypedData } from "starknet-10";
import {
  typedData as currentTypedData,
  type TypedData as CurrentTypedData,
} from "starknet";

interface Vector {
  name: string;
  account_address: string;
  expected_hash: string;
  typed_data: TypedData;
}

interface Fixture {
  source: string;
  vectors: Vector[];
}

const fixturePath = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../crates/kms/tests/fixtures/snip12_typed_data_vectors.json"
);
const fixture: Fixture = JSON.parse(readFileSync(fixturePath, "utf8"));

let failures = 0;
for (const vector of fixture.vectors) {
  const actual = typedData.getMessageHash(vector.typed_data, vector.account_address);
  if (BigInt(actual) === BigInt(vector.expected_hash)) {
    console.log(`PASS ${vector.name}`);
  } else {
    console.error(
      `FAIL ${vector.name}: expected ${vector.expected_hash}, got ${actual}`
    );
    failures += 1;
  }
}

// These shapes differ in the pinned Rust encoder and are checked against the
// current starknet.js API independently of the Rust expected values.
const compatPath = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../crates/kms/tests/fixtures/snip12_starknet_js_10_8_vectors.json"
);
const compat: Fixture = JSON.parse(readFileSync(compatPath, "utf8"));
for (const vector of compat.vectors) {
  const actual = currentTypedData.getMessageHash(
    vector.typed_data as CurrentTypedData,
    vector.account_address
  );
  if (BigInt(actual) === BigInt(vector.expected_hash)) {
    console.log(`PASS ${vector.name}`);
  } else {
    console.error(
      `FAIL ${vector.name}: expected ${vector.expected_hash}, got ${actual}`
    );
    failures += 1;
  }
}

// Per-value felts for `encode_typed_data_value`. The path grammar is
// krusty's own (starknet.js takes `{ parent, key }`), so this walk follows
// each Rust path through the document's types and checks only the felt
// starknet.js encodes for the value it reaches.
interface ValueFixture {
  documents: Record<string, CurrentTypedData>;
  vectors: { revision: string; path: string[]; expected: string }[];
}
const valuePath = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../crates/kms/tests/fixtures/snip12_encode_value_starknet_js_vectors.json"
);
const values: ValueFixture = JSON.parse(readFileSync(valuePath, "utf8"));
for (const vector of values.vectors) {
  const document = values.documents[vector.revision];
  const types = document.types as Record<
    string,
    { name: string; type: string; contains?: string }[]
  >;
  let type = document.primaryType;
  let contains: string | undefined;
  let value: any = document.message;
  let context: { parent: string; key: string } | undefined;
  const path = [...vector.path];
  // Rust accepts only canonical decimal indexes; match it.
  const index = (segment: string) => {
    if (String(Number(segment)) !== segment) throw new Error(`bad index ${segment}`);
    return Number(segment);
  };
  while (path.length > 0) {
    const segment = path.shift()!;
    if (type.endsWith("*")) {
      [type, contains, context] = [type.slice(0, -1), undefined, undefined];
      value = value[index(segment)];
    } else if (type === "merkletree") {
      [type, contains, context] = [contains!, undefined, undefined];
      value = value[index(segment)];
    } else if (type === "enum") {
      const variant = types[contains!].find((v) => v.name === segment)!;
      const position = index(path.shift() ?? "");
      // Fixture tuples hold no nested tuples, so a flat split is enough.
      type = variant.type.slice(1, -1).split(",")[position];
      [contains, context] = [undefined, undefined];
      value = value[segment][position];
    } else {
      const field = types[type].find((f) => f.name === segment)!;
      context = { parent: type, key: segment };
      [type, contains] = [field.type, field.contains];
      value = value[segment];
    }
  }
  const [, actual] = currentTypedData.encodeValue(
    document.types,
    type,
    value,
    context,
    vector.revision as any
  );
  const name = `encodeValue rev${vector.revision} [${vector.path.join(".")}]`;
  if (BigInt(actual) === BigInt(vector.expected)) {
    console.log(`PASS ${name}`);
  } else {
    console.error(`FAIL ${name}: expected ${vector.expected}, got ${actual}`);
    failures += 1;
  }
}

if (failures > 0) {
  process.exitCode = 1;
}
