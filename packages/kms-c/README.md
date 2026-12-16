# @krusty-kms/kms-c

C ABI distribution package for the KMS core.

## Contents

- `include/kms.h`: Stable public ABI header.

## Starknet L1

ABI 3.1 adds eight functions for the public Starknet L1 development network.
See [the header](include/kms.h) for lengths, output queries and return codes,
and [the wallet guide](../../docs/l1-wallets.md) for the JSON schema, roles
and network checks. Use raw bytes for public keys, hashes, authorizations
and transactions. Length-delimited UTF-8 inputs can include zero bytes.
Clear mnemonic and passphrase memory after use. Require both `KMS_OK` and
`out_valid == 1` when verifying an authorization.
