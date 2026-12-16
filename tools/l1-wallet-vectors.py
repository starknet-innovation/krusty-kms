"""Regenerate the public SLH account and wallet fixtures without importing Krusty."""

import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import sys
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


def vector(oracle, tag, seed, digest):
    if tag != 4:
        data = subprocess.check_output([oracle], input=bytes([tag]) + seed + digest, timeout=30)
        authorization = data[32:]
    if tag in (1, 4):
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


def main(oracle, transactions):
    raw = []
    for seed_start, hash_start in [(3, 7), (0xA5, 0x11)]:
        seed = bytes((seed_start + i * 7) % 256 for i in range(48))
        digest = bytes((hash_start + i * 13) % 256 for i in range(32))
        for tag in range(1, 5):
            raw.append(dict(seed=seed.hex(), **vector(oracle, tag, seed, digest)))
    wallets = []
    for tag in range(1, 5):
        # Exercise normalization and UTF-16 surrogate pairs in every managed client.
        index, password = (0x7FFFFFFF, "café🔐") if tag == 4 else (0, "")
        seed = derive(tag, index, password)
        wallets.append(
            dict(
                mnemonic=MNEMONIC,
                passphrase=password,
                account_index=index,
                **vector(oracle, tag, seed, bytes([0x11]) * 32),
            )
        )
    seeds = b"".join(derive(3, index, "") for index in (0, 1))
    actions = json.loads(subprocess.check_output([transactions], input=seeds, timeout=30))
    for name, rows in [("l1_account", raw), ("l1_wallet", wallets), ("l1_transaction", actions)]:
        path = FIXTURES / f"{name}_vectors.json"
        path.write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:])
