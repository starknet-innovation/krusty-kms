#!/usr/bin/env python3
"""Write `crates/kms/tests/fixtures/l1_transaction_vectors.json`.

A second implementation of the body of a Starknet L1 transaction: its
canonical encoding and its hash. It was written from the source of the
network's reference implementation, the `starknet-pq-ledger-core` crate, not
from Krusty's `l1_transaction`, so the two agree only if both read the
format the same way.

`crates/kms/src/l1_transaction/tests.rs` builds the same bodies by name and
holds Krusty's encoding and hash to these.

Usage:
  python3 tools/l1-transaction-vectors.py > crates/kms/tests/fixtures/l1_transaction_vectors.json
"""
import hashlib, json, struct

# The one token a transfer pays in.
STRK = 0

def H(tag, data):
    t = tag.encode()
    return hashlib.blake2s(struct.pack('<I', len(t)) + t + data).digest()

def u(n, width): return n.to_bytes(width, 'little')
def opt(v, enc): return b'\x00' if v is None else b'\x01' + enc(v)
def lst(items): return u(len(items), 1) + b''.join(items)
def hexb(x): return bytes.fromhex(x)

def public_key(k): return u(k[0], 1) + hexb(k[1])
def key(slots): return u(len(slots), 1) + b''.join(public_key(k) for k in slots)
def row(r): return u(int(r[0]), 1) + u(r[1], 1) + u(r[2], 1)

def policy(p):
    out = lst([key(k) for k in p['keys']])
    out += lst([row(r) for r in p['transfer_triplets']])
    out += lst([row(r) for r in p['change_config_triplets']])
    out += opt(p.get('guardian'), hexb)
    out += lst([hexb(w) for w in p.get('watchers', [])])
    out += opt(p.get('threshold_as_guardian'), lambda t: u(t, 1))
    out += opt(p.get('threshold_as_watcher'), lambda t: u(t, 1))
    out += u(p['delayed_fee_cap'], 16)
    return out

def body(b):
    # The version, then a byte of reserved flags.
    out = b'\x01\x00' + hexb(b['sender']) + u(b['nonce'], 8)
    out += u(b['price'], 16)
    a = b['action']
    if 'transfers' in a:
        out += b'\x00' + u(a['triplet'], 1) + u(STRK, 2)
        out += lst([hexb(r) + u(m, 16) for r, m in a['transfers']])
    elif 'policy' in a:
        out += b'\x01' + u(a['triplet'], 1) + policy(a['policy'])
    else:
        out += b'\x02' + u(a['alert'], 1)
    metadata = hexb(b.get('metadata', ''))
    return out + u(len(metadata), 2) + metadata

def tx_hash(chain_id, encoding):
    return H('SNPQ/TX/v0', chain_id.encode().ljust(32, b'\0') + encoding)

A = lambda i: (bytes([i]) * 32).hex()
# Scheme tags: 1 and 4 hash with SHA-256, 2 and 3 with BLAKE2s.
# Delay tags: 0 none, 3 two hours, 8 one week, 9 two weeks, 11 eight weeks.
base = dict(chain_id='SNL1_DEVNET', sender=A(0xaa), nonce=7, price=2_000_000_000)
one = {'transfers': [[A(1), 1_000_000_000_000_000_000]], 'triplet': 0}
single_key = dict(keys=[[[2, A(1)]]], transfer_triplets=[[False, 1, 0]],
    change_config_triplets=[[False, 1, 0]], threshold_as_guardian=1,
    delayed_fee_cap=10_000 * 10**18)
full = dict(
    keys=[[[1, A(i)], [2, A(0x40 + i)]] for i in range(1, 13)],
    transfer_triplets=[[False, 1, 0], [False, 12, 8], [True, 0, 1], [True, 1, 2], [True, 12, 3], [False, 2, 4]],
    change_config_triplets=[[False, 1, 11], [True, 0, 10], [True, 12, 9], [False, 12, 0], [True, 3, 5], [False, 3, 6]],
    guardian=A(0x20), watchers=[A(i) for i in range(0x10, 0x16)],
    threshold_as_guardian=6, threshold_as_watcher=12, delayed_fee_cap=2**128-1)
mixed = dict(
    keys=[[[2, A(3)], [4, A(1)]], [[3, A(0)]], [[4, A(9)], [3, A(8)]]],
    transfer_triplets=[[False, 2, 0]], change_config_triplets=[[False, 3, 7]],
    watchers=[A(0xaa)], threshold_as_watcher=1, delayed_fee_cap=1)
guardian_only = dict(keys=[[[1, A(1)]]], transfer_triplets=[[True, 0, 0]],
    change_config_triplets=[[True, 0, 0], [False, 1, 11]], guardian=A(0x20),
    delayed_fee_cap=0)
cases = {
  'one_transfer': {**base, 'action': one},
  'sixteen_transfers': {**base, 'chain_id': 'Z' * 32, 'nonce': 2**64-1, 'price': 2**128-1,
      'action': {'triplet': 5, 'transfers': [[A(i), 2**128 - i] for i in range(1, 17)]}},
  'single_key_policy': {**base, 'action': {'triplet': 0, 'policy': single_key}},
  'full_policy': {**base, 'action': {'triplet': 5, 'policy': full}},
  'mixed_scheme_policy': {**base, 'action': {'triplet': 1, 'policy': mixed}},
  'guardian_only_policy': {**base, 'action': {'triplet': 0, 'policy': guardian_only}},
  'alert_two_weeks': {**base, 'action': {'alert': 9}},
  'alert_two_hours': {**base, 'action': {'alert': 3}},
  'alert_clear': {**base, 'action': {'alert': 0}},
  'transfer_metadata': {**base, 'metadata': bytes(range(32)).hex(), 'action': one},
  'transfer_metadata_zeros': {**base, 'metadata': A(0), 'action': one},
  'alert_metadata': {**base, 'metadata': A(0x5a), 'action': {'alert': 5}},
  'full_policy_metadata': {**base, 'metadata': A(0x77), 'action': {'triplet': 5, 'policy': full}},
}
vectors = {}
for name, b in cases.items():
    enc = body(b)
    vectors[name] = {'chain_id': b['chain_id'], 'encoding': enc.hex(),
                     'tx_hash': tx_hash(b['chain_id'], enc).hex()}
print(json.dumps({
    '_source': 'tools/l1-transaction-vectors.py, an implementation apart from Krusty\'s, '
               'written from the source of the starknet-pq-ledger-core crate.',
    'vectors': vectors,
}, indent=2))
