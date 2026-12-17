# KrustyKms (Swift)

SwiftPM bindings over the `libkms` C ABI. `Kms` provides the existing account
and proof APIs and [Starknet L1 wallet methods](../../docs/l1-wallets.md).
Link native ABI 3.1 for L1. Use `[UInt8]` for raw bytes and `nil` for an
absent passphrase or role. Call signing outside the main actor.

```swift
let body = try Kms.l1DevnetEncodeBody(bodyJson: approvedRequest)
let hash = try Kms.l1DevnetTransactionHash(body: body)
let owner = try Kms.authorizeL1Transaction(
    mnemonic: words, passphrase: passphrase, tag: tag, accountIndex: index, hash: hash)
let transaction = try Kms.l1DevnetEncodeTransaction(body: body, owner: owner, guardian: nil)
```

The caller checks the network, account and signer policy before signing.
The binding wipes its UTF-8 buffers. Swift owns the original string and may
retain copies. Run `bash tools/check.sh swift` from the repository root on
macOS to link and test the wrapper against a fresh native library.
