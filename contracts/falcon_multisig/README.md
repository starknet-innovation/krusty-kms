# Native Falcon multisig

Experimental Starknet account using the unmodified OpenZeppelin Falcon-512
SHAKE hint verifier pinned in Scarb.toml. This follows the
[Argent multisig model](https://github.com/argentlabs/argent-contracts-starknet/blob/main/docs/multisig.md)
with a Krusty-specific signature format. It is independent of the existing
[OZ governance wallet](../oz_multisig/README.md). There is no Argent wire
compatibility, upgrade path, recovery module or session key support.

## Signing flow

1. Agree on an ordered list of 1–8 distinct owners and a threshold from 1 to
   the smaller of 3 and the owner count. Use 29-felt NTT keys from Krusty's
   Falcon512 scheme. Verify possession and independent custody out of band.
   Canonical encoding alone cannot establish that the keys are usable.
2. Build `krusty_kms::pq_account::multisig::FalconPolicy`. For deployment use
   `calldata()` and `address(class_hash, salt)` with DEPLOY_ACCOUNT v3 and
   revision zero. For an existing account read `get_policy()` at a trusted
   block. It returns revision, threshold and flat keys in index order.
3. Each owner independently reviews the complete operation and recomputes
   its hash, including chain, account, nonce, fees and calls when applicable.
   Use Krusty's v3 transaction hash helpers or the SRC9 v2 SNIP-12 message
   hash. Never sign a digest supplied by a coordinator without checking it.
4. Sign `policy.digest(account, revision, hash)` with `sign_pq_hash` and
   `PqScheme::Falcon512`. Signing requires the workspace's patched
   `pq-falcon` feature. Send only the zero-based owner index and signature
   to the coordinator. Any transport works. No signing secret is shared.
5. The coordinator calls `assemble(account, revision, hash, approvals)` with
   exactly the threshold of independent signatures and the original hash.
   Anyone can relay the resulting transaction. For a native invoke the
   account pays its own fees. For SRC9 the relayer pays. Simulate the
   complete signed transaction before submission, especially with three
   signatures. SHAKE rejection sampling makes validation cost variable.

## Policy and wire format

The constructor and `set_policy` both take
`[threshold, number_of_key_felts, ...flat_keys]`. To add, remove or replace
owners or adjust the quorum, submit the entire new policy as a single call
to the account itself, approved by the **current** quorum. Each successful
change increments the revision and invalidates outstanding approvals.
External multicalls are allowed. A lost quorum or an unusable replacement
policy can permanently lock the account.

The digest is Poseidon hash-many over
`['KrustyFalconV1', account, revision, poseidon_hash_many(policy_calldata), hash]`.
The signature is `[1, threshold, index, ...60_felts, ...]` with strictly
increasing indices. SRC6 message verification uses the same wrapping.
Applications must domain-separate messages and handle replay. SRC9 v2
uses OZ's caller, time and nonce checks.

## Reproduce

With Scarb 2.18.0 and snforge 0.64.0 on PATH, run from the workspace root

```sh
cargo test -p krusty-kms --features pq-falcon --test falcon_multisig
bash contracts/falcon_multisig/test.sh
```

The script generates public synthetic fixtures with the Rust example,
builds the release class and runs Cairo tests with a gas report. Never fund
the fixture account. The 3-of-5 regression checks one validation call
against 100M gas. This is a sample, not a worst-case bound. Scarb warns
about `get_execution_info_v3_syscall` on its experimental allowlist. Check
target network support before use. This code has not been audited.
