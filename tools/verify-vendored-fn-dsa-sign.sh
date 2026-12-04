#!/usr/bin/env bash
# Authenticate vendor/fn-dsa-sign against crates.io: download fn-dsa-sign 0.4.0,
# check its SHA-256 against both the value pinned here and the crates.io index,
# then check every "upstream" hash in PATCH.md's table against the unpacked
# package. With the offline test (crates/kms/tests/vendored_fn_dsa_sign.rs,
# which reverses the documented diff onto those hashes), this ties the
# vendored sources to crates.io plus exactly the documented patch.
# Needs network access, curl and python3.
set -euo pipefail

CRATE=fn-dsa-sign
VERSION=0.4.0
PINNED_SHA256=01a64adea5213c0f5d5f77d862b5d06b56a47dc317f19d7e3b164830c92f4693

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
patch_md="$root/vendor/fn-dsa-sign/PATCH.md"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

curl --fail --silent --show-error --location \
  -o "$work/crate.tgz" "https://static.crates.io/crates/$CRATE/$CRATE-$VERSION.crate"
got="$(sha256sum "$work/crate.tgz" | cut -d' ' -f1)"
index="$(curl --fail --silent --show-error "https://index.crates.io/fn/-d/$CRATE" \
  | python3 -c 'import json,sys; print(next(json.loads(l)["cksum"] for l in sys.stdin if json.loads(l)["vers"] == sys.argv[1]))' "$VERSION")"
[[ "$got" == "$PINNED_SHA256" ]] || { echo "::error::package SHA-256 $got != pinned $PINNED_SHA256"; exit 1; }
[[ "$got" == "$index" ]] || { echo "::error::package SHA-256 $got != crates.io index $index"; exit 1; }
grep -q "$PINNED_SHA256" "$patch_md" || { echo "::error::PATCH.md does not state the pinned SHA-256"; exit 1; }

tar -xzf "$work/crate.tgz" -C "$work"
python3 - "$patch_md" "$work/$CRATE-$VERSION" <<'PY'
import hashlib, pathlib, re, sys
def fail(message):
    sys.exit(f"::error::{message}")

match = re.search(r"```sha256\n(.*?)```", open(sys.argv[1]).read(), re.S)
if match is None:
    fail("PATCH.md has no sha256 table")
upstream = pathlib.Path(sys.argv[2])
files = {str(p.relative_to(upstream)) for p in upstream.rglob("*") if p.is_file()}
listed = set()
for line in match.group(1).splitlines():
    fields = line.split()
    if len(fields) != 3:
        fail(f"malformed table line: {line!r}")
    _, want, path = fields
    if want == "added":
        if path in files:
            fail(f"{path} is marked added but exists upstream")
        continue
    listed.add(path)
    if not (upstream / path).is_file():
        fail(f"{path} is not in the crates.io package")
    got = hashlib.sha256((upstream / path).read_bytes()).hexdigest()
    if got != want:
        fail(f"{path}: upstream {got} != PATCH.md {want}")
if listed != files:
    fail(f"upstream files not in PATCH.md: {sorted(files - listed)}")
print(f"vendor/fn-dsa-sign: {len(listed)} upstream hashes match crates.io {sys.argv[2].rsplit('/', 1)[1]}")
PY
