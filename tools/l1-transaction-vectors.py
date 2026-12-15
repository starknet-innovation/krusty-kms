#!/usr/bin/env python3
"""Write `crates/kms/tests/fixtures/l1_transaction_vectors.json`.

A second implementation of the body of a Starknet L1 transaction (the
network's `action_v1` format): its canonical encoding and its hash. It was
written from the source of the network's reference implementation, the
`ledger_core` crate, not from Krusty's `l1_transaction`, so the two agree
only if both read the format the same way. It is not the reference's own
output: the reference pins no vector for this format.

`crates/kms/src/l1_transaction/tests.rs` builds the same bodies by name and
holds Krusty's encoding and hash to these.

Usage:
  python3 tools/l1-transaction-vectors.py > crates/kms/tests/fixtures/l1_transaction_vectors.json
"""
import hashlib, json, struct

def H(tag, data):
    t = tag.encode()
    return hashlib.blake2s(struct.pack('<I', len(t)) + t + data).digest()

def u(n, width): return n.to_bytes(width, 'little')
def opt(v, enc): return b'\x00' if v is None else b'\x01' + enc(v)
def lst(items): return u(len(items), 4) + b''.join(items)

def change(c):
    out = opt(c.get('key_hashes'), lambda l: lst([bytes.fromhex(x) for x in l]))
    out += opt(c.get('threshold'), lambda t: u(t, 1))
    out += opt(c.get('transfer_delay_seconds'), lambda s: u(s, 8))
    out += opt(c.get('owner_delay_seconds'), lambda s: u(s, 8))
    out += opt(c.get('recovery_delay'), lambda r: b'\x00' if r == 'never' else b'\x01' + u(r, 8))
    out += opt(c.get('watchtowers'), lambda l: lst([bytes.fromhex(x) for x in l]))
    g = c.get('guardian', 'keep')
    out += b'\x00' if g == 'keep' else b'\x01' if g == 'clear' else b'\x02' + bytes.fromhex(g)
    return out

def body(b):
    out = b'\x01' + u(b['network'], 8) + bytes.fromhex(b['sender']) + u(b['nonce'], 8)
    out += u(b['price'], 16) + u(b['priority'], 16)
    out += u({'owner': 0, 'both': 1, 'guardian': 2}[b['signer_set']], 1)
    a = b['action']
    if 'transfers' in a:
        out += b'\x00' + lst([bytes.fromhex(r) + u(m, 16) for r, m in a['transfers']])
    elif 'change' in a:
        out += b'\x01' + change(a['change'])
    else:
        out += b'\x02' + u(a['alert'], 1)
    return out + opt(b.get('metadata'), bytes.fromhex)

def addr(i): return bytes([i]) * 32
A = lambda i: addr(i).hex()
base = dict(network=1, sender=A(0xaa), nonce=7, price=2_000_000_000, priority=1_000_000_000, signer_set='owner')
cases = {
  'one_transfer': {**base, 'action': {'transfers': [[A(1), 1_000_000_000_000_000_000]]}},
  'sixteen_transfers_both': {**base, 'network': 2**64-1, 'nonce': 2**64-1, 'price': 2**128-1, 'priority': 2**128-1,
      'signer_set': 'both', 'action': {'transfers': [[A(i), 2**128 - i] for i in range(1, 17)]}},
  'change_nothing': {**base, 'action': {'change': {}}},
  'change_everything_both': {**base, 'signer_set': 'both', 'action': {'change': {
      'key_hashes': [A(1), A(2), A(3)], 'threshold': 2, 'transfer_delay_seconds': 180,
      'owner_delay_seconds': 86400, 'recovery_delay': 604800, 'watchtowers': [A(0x10), A(0x11)], 'guardian': A(0x20)}}},
  'change_full_lists': {**base, 'action': {'change': {
      'key_hashes': [A(i) for i in range(1, 9)], 'threshold': 255, 'transfer_delay_seconds': 2**64-1,
      'owner_delay_seconds': 2**64-2, 'recovery_delay': 2**64-3, 'watchtowers': [A(i) for i in range(0x11, 0x19)]}}},
  'change_clear_guardian': {**base, 'action': {'change': {'recovery_delay': 'never', 'guardian': 'clear'}}},
  'recovery': {**base, 'signer_set': 'guardian', 'action': {'change': {'key_hashes': [A(9)], 'threshold': 1}}},
  'alert_high': {**base, 'action': {'alert': 3}},
  'alert_none': {**base, 'action': {'alert': 0}},
  'transfer_metadata': {**base, 'metadata': bytes(range(32)).hex(),
      'action': {'transfers': [[A(1), 1_000_000_000_000_000_000]]}},
  'transfer_metadata_zeros': {**base, 'metadata': A(0),
      'action': {'transfers': [[A(1), 1_000_000_000_000_000_000]]}},
  'recovery_metadata': {**base, 'signer_set': 'guardian', 'metadata': A(0xff),
      'action': {'change': {'key_hashes': [A(9)], 'threshold': 1}}},
  'alert_metadata': {**base, 'metadata': A(0x5a), 'action': {'alert': 2}},
  'change_everything_both_metadata': {**base, 'signer_set': 'both', 'metadata': A(0x77), 'action': {'change': {
      'key_hashes': [A(1), A(2), A(3)], 'threshold': 2, 'transfer_delay_seconds': 180,
      'owner_delay_seconds': 86400, 'recovery_delay': 604800, 'watchtowers': [A(0x10), A(0x11)], 'guardian': A(0x20)}}},
}
vectors = {}
for name, b in cases.items():
    enc = body(b)
    vectors[name] = {'encoding': enc.hex(), 'tx_hash': H('SNPQ/TX/ACTION/v0', enc).hex()}
print(json.dumps({
    '_source': 'tools/l1-transaction-vectors.py, an implementation apart from Krusty\'s, '
               'written from the source of the ledger_core crate. Not the reference\'s own output.',
    'vectors': vectors,
}, indent=2))
