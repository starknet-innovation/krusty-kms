// Compile against wasm-pack's declarations. The browser and mobile call order is shared.
import {
  l1PublicKey, l1Address, l1DevnetEncodeDefinition, l1DevnetEncodeBody, l1DevnetTransactionHash,
  authorizeL1Transaction, verifyL1Authorization, l1DevnetEncodeTransaction,
} from '@starknetfoundation/krusty-kms-wasm';

export function sign(mnemonic: string, passphrase: string | null | undefined,
                     tag: number, index: number, request: string, definition: string) {
  const key: string = l1PublicKey(mnemonic, passphrase, tag, index);
  const implicit: string = l1Address(tag, key);
  const encoded: string = l1DevnetEncodeDefinition(definition);
  const body: string = l1DevnetEncodeBody(request);
  const hash: string = l1DevnetTransactionHash(body);
  const owner: string = authorizeL1Transaction(mnemonic, passphrase, tag, index, hash);
  const valid: boolean = verifyL1Authorization(owner, hash);
  const signed: string = l1DevnetEncodeTransaction(body, owner, null);
  return { implicit, encoded, valid, signed };
}

// @ts-expect-error no implicit string-to-number conversion
l1PublicKey('words', undefined, '1', 0);
// @ts-expect-error a body must be a canonical hex string
l1DevnetTransactionHash(new Uint8Array(32));
// @ts-expect-error passphrase must be a string or absent
authorizeL1Transaction('words', 0, 3, 0, 'hash');
