#!/usr/bin/env python3
"""Extract `crates/kms/tests/fixtures/slh_dsa_sha2_128{s,f}_acvp_vectors.json`.

Reads NIST's ACVP sample vectors for SLH-DSA (FIPS 205) and keeps the cases
of one parameter set, SLH-DSA-SHA2-128s or SLH-DSA-SHA2-128f, that the
Starknet L1 signer's engine can be held to:

  key_gen  every case: `slh_keygen_internal` from SK.seed, SK.prf, PK.seed.
  sig_gen  every deterministic case of the internal interface
           (`slh_sign_internal` with opt_rand = PK.seed). The signature is
           stored as its SHA-256.
  sig_ver  one case per outcome NIST lists for the internal interface, the
           one with the shortest message, with the full signature.

The source files are `internalProjection.json` of `SLH-DSA-keyGen-FIPS205`,
`SLH-DSA-sigGen-FIPS205` and `SLH-DSA-sigVer-FIPS205` under
`gen-val/json-files` of https://github.com/usnistgov/ACVP-Server. Put the
three in one directory, named `keyGen.json`, `sigGen.json` and `sigVer.json`.

Usage:
  python3 tools/l1-acvp-vectors.py DIR COMMIT SLH-DSA-SHA2-128s > crates/kms/tests/fixtures/slh_dsa_sha2_128s_acvp_vectors.json
  python3 tools/l1-acvp-vectors.py DIR COMMIT SLH-DSA-SHA2-128f > crates/kms/tests/fixtures/slh_dsa_sha2_128f_acvp_vectors.json
"""

import hashlib
import json
import sys

PARAMETER_SETS = ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f")


def groups(directory, parameter_set, mode, **wanted):
    with open(f"{directory}/{mode}.json") as source:
        document = json.load(source)
    wanted["parameterSet"] = parameter_set
    found = [
        group
        for group in document["testGroups"]
        if all(group.get(key) == value for key, value in wanted.items())
    ]
    if len(found) != 1:
        sys.exit(f"{mode}: expected one {wanted} group, found {len(found)}")
    return document["vsId"], found[0]["tests"]


def seed_of(case):
    """SK.seed || SK.prf || PK.seed, checked against the public key."""
    secret, public = case["sk"].lower(), case["pk"].lower()
    if secret[64:] != public:
        sys.exit(f"case {case['tcId']}: sk does not end with pk")
    return secret[:96]


def main():
    if len(sys.argv) != 4 or sys.argv[3] not in PARAMETER_SETS:
        sys.exit(__doc__)
    directory, commit, parameter_set = sys.argv[1:]

    vs_id, cases = groups(directory, parameter_set, "keyGen")
    key_gen = [
        {
            "tc_id": case["tcId"],
            "seed": (case["skSeed"] + case["skPrf"] + case["pkSeed"]).lower(),
            "public_key": case["pk"].lower(),
        }
        for case in cases
    ]

    _, cases = groups(
        directory,
        parameter_set,
        "sigGen",
        deterministic=True,
        signatureInterface="internal",
    )
    sig_gen = [
        {
            "tc_id": case["tcId"],
            "seed": seed_of(case),
            "public_key": case["pk"].lower(),
            "message": case["message"].lower(),
            "signature_sha256": hashlib.sha256(
                bytes.fromhex(case["signature"])
            ).hexdigest(),
        }
        for case in cases
    ]

    _, cases = groups(directory, parameter_set, "sigVer", signatureInterface="internal")
    shortest = {}
    for case in cases:
        kept = shortest.get(case["reason"])
        if kept is None or len(case["message"]) < len(kept["message"]):
            shortest[case["reason"]] = case
    sig_ver = [
        {
            "tc_id": case["tcId"],
            "reason": case["reason"],
            "valid": case["testPassed"],
            "public_key": case["pk"].lower(),
            "message": case["message"].lower(),
            "signature": case["signature"].lower(),
        }
        for case in sorted(shortest.values(), key=lambda case: case["tcId"])
    ]

    json.dump(
        {
            "_source": {
                "repository": "https://github.com/usnistgov/ACVP-Server",
                "commit": commit,
                "files": "gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json",
                "vs_id": vs_id,
                "parameter_set": parameter_set,
                "extracted_by": "tools/l1-acvp-vectors.py",
            },
            "key_gen": key_gen,
            "sig_gen": sig_gen,
            "sig_ver": sig_ver,
        },
        sys.stdout,
        indent=1,
    )
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
