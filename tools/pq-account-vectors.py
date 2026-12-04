#!/usr/bin/env python3
"""Generate and check `crates/kms/tests/fixtures/pq_account_vectors.json`.

Independent of the Rust code: key derivation (BIP-39 seed, SLIP-0021 node,
keygen seeds) is recomputed here from the spec in `crates/kms/src/pq_account.rs`.

  generate  derive every vector's seeds and sign the SLH-DSA-BLAKE2s-128s ones
            with the Python reference in Bramble's `research/pq-accounts/scripts`
            (`slh_dsa_ref.py`). Falcon entries get their seeds; their public key
            and signature come from the Rust signer (`print_falcon_vectors`).
  check     re-derive every seed, re-sign SLH-DSA with the reference, and verify
            each Falcon signature with tprest/falcon.py's own SHAKE-256
            hash-to-point and NTT against the account contract's equation.

Usage:
  python3 tools/pq-account-vectors.py generate --slh-ref DIR
  python3 tools/pq-account-vectors.py check --slh-ref DIR --falcon-py DIR
"""

import argparse
import hashlib
import hmac
import json
import sys
import unicodedata
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent.parent / "crates/kms/tests/fixtures/pq_account_vectors.json"
MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

# (scheme, passphrase, account index, hash)
CASES = [
    ("slh", "", 0, 0x5A1E5),
    ("slh", "TREZOR", 1, 0x07A3B2C1D0E0F00112233445566778899AABBCCDDEEFF0011223344556677889),
    ("falcon", "", 0, 0x5A1E5),
    ("falcon", "TREZOR", 1, 0x07A3B2C1D0E0F00112233445566778899AABBCCDDEEFF0011223344556677889),
]

SLIP21_ROOT = b"Starknet post-quantum account"
LABELS = {"slh": b"SLH-DSA-BLAKE2s-128s", "falcon": b"Falcon-512"}
Q = 12289
SIG_BOUND = 34034726


def bip39_seed(mnemonic: str, passphrase: str) -> bytes:
    norm = lambda s: unicodedata.normalize("NFKD", s).encode()  # noqa: E731
    return hashlib.pbkdf2_hmac("sha512", norm(mnemonic), b"mnemonic" + norm(passphrase), 2048)


def slip21(seed: bytes, labels: list) -> bytes:
    node = hmac.new(b"Symmetric key seed", seed, hashlib.sha512).digest()
    for label in labels:
        node = hmac.new(node[:32], b"\x00" + label, hashlib.sha512).digest()
    return node[32:]


def seeds(scheme: str, passphrase: str, index: int) -> dict:
    k = slip21(bip39_seed(MNEMONIC, passphrase), [SLIP21_ROOT, LABELS[scheme], index.to_bytes(4, "big")])
    expand = lambda tag: hmac.new(k, tag, hashlib.sha512).digest()  # noqa: E731
    if scheme == "slh":
        return {"scheme_key": k.hex(), "keygen_seed": expand(b"SLH-DSA-BLAKE2s-128s keygen")[:48].hex()}
    return {
        "scheme_key": k.hex(),
        "keygen_seed": expand(b"Falcon-512 keygen")[:32].hex(),
        "signing_seed": expand(b"Falcon-512 signing")[:32].hex(),
    }


def node_felts(data: bytes) -> list:
    assert len(data) % 16 == 0
    return [hex(int.from_bytes(data[i : i + 16], "little")) for i in range(0, len(data), 16)]


def slh_sign(ref, keygen_seed: bytes, msg_hash: int) -> dict:
    slh = ref.Slh(ref.Blake2s())
    sk, pk = slh.keygen(keygen_seed[0:16], keygen_seed[16:32], keygen_seed[32:48])
    signature = slh.sign(msg_hash.to_bytes(32, "big"), sk)
    assert slh.verify(msg_hash.to_bytes(32, "big"), signature, pk)
    return {"public_key": node_felts(pk[0] + pk[1]), "signature": node_felts(signature)}


def unpack(felts: list) -> list:
    out = []
    for j, felt in enumerate(felts):
        last = j == 28
        for half, count in ((felt & ((1 << 128) - 1), 8 if last else 9), (felt >> 128, 0 if last else 9)):
            for _ in range(count):
                half, digit = divmod(half, Q)
                out.append(digit)
            assert half == 0, "non-canonical packing"
    assert len(out) == 512
    return out


def falcon_check(fpy, ntt, vector: dict) -> None:
    pk = [int(v, 16) for v in vector["public_key"]]
    sig = [int(v, 16) for v in vector["signature"]]
    assert len(pk) == 29 and len(sig) == 60
    h_ntt, s1, hint = unpack(pk), unpack(sig[:29]), unpack(sig[31:])
    salt = b"".join(v.to_bytes(20, "little") for v in sig[29:31])
    msg = int(vector["hash"], 16).to_bytes(32, "little")
    point = fpy.Falcon(512).__hash_to_point__(msg, salt)
    s1_ntt, hint_ntt = ntt(s1), ntt(hint)
    assert all(s1_ntt[i] * h_ntt[i] % Q == hint_ntt[i] for i in range(512)), "hint check"
    centered = lambda x: x - Q if x > (Q - 1) // 2 else x  # noqa: E731
    norm = sum(centered((point[i] - hint[i]) % Q) ** 2 + centered(s1[i]) ** 2 for i in range(512))
    assert norm <= SIG_BOUND, f"norm {norm}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("mode", choices=("generate", "check"))
    parser.add_argument("--slh-ref", type=Path, required=True, help="Bramble research/pq-accounts/scripts")
    parser.add_argument("--falcon-py", type=Path, help="tprest/falcon.py checkout (check mode)")
    args = parser.parse_args()
    sys.path.insert(0, str(args.slh_ref))
    import slh_dsa_ref as ref  # noqa: E402

    if args.mode == "generate":
        old = json.loads(FIXTURE.read_text()) if FIXTURE.exists() else {"falcon512": []}
        slh, falcon = [], []
        for scheme, passphrase, index, msg_hash in CASES:
            entry = {"mnemonic": MNEMONIC, "passphrase": passphrase, "account_index": index,
                     "hash": hex(msg_hash), **seeds(scheme, passphrase, index)}
            if scheme == "slh":
                print(f"signing SLH-DSA vector {len(slh)} (slow)...", file=sys.stderr)
                slh.append({**entry, **slh_sign(ref, bytes.fromhex(entry["keygen_seed"]), msg_hash)})
            else:
                kept = next((v for v in old["falcon512"] if v["keygen_seed"] == entry["keygen_seed"]
                             and v["hash"] == entry["hash"]), {})
                falcon.append({**entry, "public_key": kept.get("public_key"), "signature": kept.get("signature")})
        FIXTURE.write_text(json.dumps({
            "_source": "tools/pq-account-vectors.py; SLH-DSA from Bramble research/pq-accounts/scripts/slh_dsa_ref.py, "
                       "Falcon-512 from the Rust signer and verified with tprest/falcon.py",
            "slh_dsa_blake2s_128s": slh,
            "falcon512": falcon,
        }, indent=2) + "\n")
        print(f"wrote {FIXTURE}", file=sys.stderr)
        return

    data = json.loads(FIXTURE.read_text())
    for vector in data["slh_dsa_blake2s_128s"] + data["falcon512"]:
        scheme = "slh" if vector in data["slh_dsa_blake2s_128s"] else "falcon"
        derived = seeds(scheme, vector["passphrase"], vector["account_index"])
        assert all(vector[key] == value for key, value in derived.items()), "seed mismatch"
    for vector in data["slh_dsa_blake2s_128s"]:
        signed = slh_sign(ref, bytes.fromhex(vector["keygen_seed"]), int(vector["hash"], 16))
        assert signed["public_key"] == vector["public_key"] and signed["signature"] == vector["signature"]
    if args.falcon_py:
        sys.path.insert(0, str(args.falcon_py))
        import falcon as fpy  # noqa: E402
        from ntt import ntt  # noqa: E402
        for vector in data["falcon512"]:
            falcon_check(fpy, ntt, vector)
    print(f"ok: {len(data['slh_dsa_blake2s_128s'])} SLH-DSA, {len(data['falcon512'])} Falcon-512"
          + ("" if args.falcon_py else " (Falcon signatures not checked: no --falcon-py)"))


if __name__ == "__main__":
    main()
