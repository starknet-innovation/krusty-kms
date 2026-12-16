"""Regenerate the public SLH account and wallet fixtures without importing Krusty."""

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import tempfile
import unicodedata

FIXTURES = Path(__file__).resolve().parents[1] / "crates/kms/tests/fixtures"
MNEMONIC = "abandon " * 11 + "about"
SCHEMES = ("SLH-DSA-SHA2-128s", "SLH-BLAKE2s-128s", "SLH-BLAKE2s-128f", "SLH-DSA-SHA2-128f")


def derive(tag, index, passphrase):
    name = SCHEMES[tag - 1].encode()
    salt = b"mnemonic" + unicodedata.normalize("NFKD", passphrase).encode()
    seed = hashlib.pbkdf2_hmac("sha512", MNEMONIC.encode(), salt, 2048)
    node = hmac.digest(b"Symmetric key seed", seed, "sha512")
    for label in (b"Starknet L1 account", name, index.to_bytes(4, "big")):
        node = hmac.digest(node[:32], b"\x00" + label, "sha512")
    return hmac.digest(node[32:], name + b" keygen", "sha512")[:48]


def openssl_authorization(tag, seed, digest):
    # The public node at 669b40a supports tags 1 through 3. OpenSSL covers
    # both FIPS suites so we can check the overlap before using it for tag 4.
    def openssl(*args):
        return subprocess.check_output(["openssl", *args], timeout=30)

    with tempfile.TemporaryDirectory() as folder:
        key = Path(folder) / "test.pem"
        message = Path(folder) / "test.bin"
        message.write_bytes(digest)
        openssl(
            "genpkey",
            "-algorithm",
            SCHEMES[tag - 1],
            "-pkeyopt",
            "hexseed:" + seed.hex(),
            "-out",
            key,
        )
        public = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-32:]
        signature = openssl(
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            key,
            "-in",
            message,
            "-pkeyopt",
            "hexcontext-string:" + b"SNPQ/TX-AUTHORIZATION/v0".hex(),
            "-pkeyopt",
            "deterministic:1",
        )
        return bytes([tag]) + public + signature


def vector(oracle, tag, seed, digest, *, check_node=False):
    if tag != 4:
        data = subprocess.check_output([oracle], input=bytes([tag]) + seed + digest, timeout=30)
        authorization = data[32:]
    if tag == 4 or (tag == 1 and not check_node):
        standard = openssl_authorization(tag, seed, digest)
        if tag == 1 and standard != authorization:
            raise ValueError("OpenSSL and the public devnet disagree")
        authorization = standard
    address = hashlib.blake2s(b"\x0f\0\0\0SNPQ/ADDRESS/v0" + authorization[:33]).digest()
    if tag != 4 and address != data[:32]:
        raise ValueError("address differs from the devnet")
    if authorization[0] != tag or len(authorization) != (7889 if tag <= 2 else 17121):
        raise ValueError("unexpected authorization shape")
    return dict(
        tag=tag,
        tx_hash=digest.hex(),
        public_key=authorization[1:33].hex(),
        address=address.hex(),
        authorization_sha256=hashlib.sha256(authorization).hexdigest(),
    )


def wallet_requests(owner, guardian, actions):
    """Lossless wallet inputs for the public ledger_core example, in the same order."""
    base = dict(network=str(0x0807060504030201), sender=owner, nonce="0",
                price=str((1 << 64) + 1), priority="2", signer_set="owner")

    def hashes(start, stop):
        return ["0x" + bytes([v] * 32).hex() for v in range(start, stop)]

    transfers = [dict(recipient=addr, amount=str((1 << 100) + i))
                 for i, addr in enumerate(hashes(1, 17), start=1)]
    change = dict(key_hashes=hashes(1, 9), threshold=2, transfer_delay_seconds=180,
                  owner_delay_seconds=300, recovery_delay_seconds=3600,
                  watchtowers=hashes(10, 18), guardian=guardian)
    full = dict(change, key_hashes=sorted(hashes(1, 8) + [owner]), threshold=1)
    minimal = dict(key_hashes=[owner], threshold=1, transfer_delay_seconds=0,
                   owner_delay_seconds=0, recovery_delay_seconds=None, watchtowers=[], guardian=None)
    senders = {case["name"]: "0x" + case["address"] for case in actions if "address" in case}
    first = dict(base, action={"transfers": transfers[:1]})
    rows = dict(
        transfer=first,
        declared=dict(base, sender=senders["declared"], network=str(2**64 - 1), signer_set="both",
                      declaration=dict(definition=full, salt="0x" + "a5" * 32),
                      action={"transfers": transfers}),
        minimal=dict(first, sender=senders["minimal"],
                     declaration=dict(definition=minimal, salt="0x" + "00" * 32)),
    )
    clear = dict(watchtowers=[], recovery_delay_seconds=None, guardian=None)
    recover = dict(key_hashes=["0x" + "ab" * 32], threshold=1)
    for name, role, payload in [("set", "owner", change), ("clear", "both", clear),
                                ("recover", "guardian", recover), ("cancel", "owner", {})]:
        rows[name] = dict(base, nonce=str(1 << 63), signer_set=role,
                          action={"change_definition": payload})
    for level in range(4):
        rows[f"alert_{level}"] = dict(base, action={"alert": level})
    if list(rows) != [a["name"] for a in actions]:
        raise ValueError("wallet requests and ledger cases differ")
    return rows


def cases(oracle, transactions, check_node):
    tags = range(1, 4 if check_node else 5)
    raw = []
    for seed_start, hash_start in [(3, 7), (0xA5, 0x11)]:
        seed = bytes((seed_start + i * 7) % 256 for i in range(48))
        digest = bytes((hash_start + i * 13) % 256 for i in range(32))
        for tag in tags:
            row = vector(oracle, tag, seed, digest, check_node=check_node)
            raw.append(dict(seed=seed.hex(), **row))
    wallets = []
    for tag in tags:
        # Exercise normalization and UTF-16 surrogate pairs in every managed client.
        index, password = (0x7FFFFFFF, "café🔐") if tag == 4 else (0, "")
        seed = derive(tag, index, password)
        wallets.append(
            dict(
                mnemonic=MNEMONIC,
                passphrase=password,
                account_index=index,
                **vector(oracle, tag, seed, bytes([0x11]) * 32, check_node=check_node),
            )
        )
    seeds = b"".join(derive(3, index, "") for index in (0, 1))
    actions = json.loads(subprocess.check_output([transactions], input=seeds, timeout=30))
    guardian = vector(oracle, 3, seeds[48:], bytes(32))["address"]
    requests = wallet_requests("0x" + wallets[2]["address"], "0x" + guardian, actions)
    return dict(account=raw, wallet=wallets, transaction=actions, request=requests)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("oracle", help="path to the ledger_core l1_vectors example")
    parser.add_argument("transactions", help="path to the ledger_core l1_transactions example")
    parser.add_argument("--check-node", action="store_true",
                        help="compare only the public node cases, without writing or using OpenSSL")
    args = parser.parse_args()
    for name, rows in cases(args.oracle, args.transactions, args.check_node).items():
        path = FIXTURES / f"l1_{name}_vectors.json"
        if args.check_node:
            expected = json.loads(path.read_text(encoding="utf-8"))
            if name in ("account", "wallet"):
                expected = [row for row in expected if row["tag"] != 4]
            if expected != rows:
                raise ValueError(f"{path.name} disagrees with public ledger_core")
            print(f"{path.name} matched {len(rows)} public node cases")
        else:
            path.write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
