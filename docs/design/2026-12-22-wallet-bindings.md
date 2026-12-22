# Wallet bindings and the WASM input contract

## Scope

Retire the repository-only Dart package and its CI, ownership, dependency
update and header-comparison rules. The public C header, ABI version and
Swift and JVM packages stay in place. Historical release notes still describe
what shipped at the time.

Keep the npm API, including optional and nullable arguments. For callers
using the generated web package, a valid input must produce the same key,
address, message or hash. The Rust WASM crate is unpublished. Its Rust
signatures and the generated low-level `InitOutput` ABI change. Deploy the
generated JavaScript and `.wasm` from the same build together.

## Text and keys

Pass secret text as a JS reference. Check the primitive type without coercion
and decode UTF-16 once into a `Zeroizing<String>`. Reject an unmatched
surrogate because substituting another character changes the derivation
input. Accept embedded NUL and supplementary characters. There is no new
passphrase limit.

Reserve before writing. Three UTF-8 bytes per UTF-16 code unit cover the
worst case, including four bytes for a surrogate pair. Check the product and
use fallible reservation. For short inputs, read one code unit at a time.
At 256 units or more, `TextEncoder.encodeInto` writes through a temporary
view of the guarded allocation when available. Check the number of units
read, the byte count and UTF-8 validity. If U+FFFD occurs, check the
original UTF-16 to distinguish a literal character from a substitution.
Both paths wipe the buffer on return through success or error.

A keypair owns its private key until replacement or disposal. The JS getter
reads from that buffer. The setter validates the replacement first and moves
the previous allocation into the wipe guard. An invalid assignment leaves
the old key usable. Default serialization still omits it.

These guarantees cover the binding's input buffers and keypair fields on
normal Rust drop paths. The caller controls JS strings, including outputs.
Compiler temporaries, dependency internals, a compromised JS runtime, traps
and process termination are outside this guarantee.

## Objects and arrays

Read the known V3 resource bounds by name, once per spelling, with fallible
property operations. Support snake case and camel case. Refuse duplicate
spellings, inherited values, unreadable properties and non-string limits.
Keep the existing number parsing and the zero default for missing, null or
undefined data gas. Ignore unrelated properties. A read error always
terminates the operation. Never stringify a thrown value.

Array inputs must be actual arrays with own elements. Check the length once
as an exact unsigned integer, enforce any protocol count before traversal,
then read each item with fallible operations. Parse variable-length felt
lists incrementally. This avoids a second list of strings and an allocation
sized by an unverified length. The PSBT signers share an upper bound of
100,000 indices, above the number of distinct inputs a 4 MiB PSBT can
contain. A writable QSB commitment round is replaced only after all 150
entries meet its documented format. The L1 body reader retains its depth,
size and shape checks. A proxy can still supply a different value.
Callers should pass stable data from a trusted source.

## Verification

The export snapshot records each complete literal TypeScript section on a
single JSON-escaped line, including spaces inside literal types. Unsupported
initializers fail the check. Scanner tests change fields after the first
semicolon and cover a restricted-visibility import.

`bash tools/check.sh wasm` exercises Rust and the generated web package.
The web tests cover text and keypair lifetimes, array and object errors,
the public transaction vectors and successful calls after errors. The
allocation check measures memory growth using synthetic text. It does not
prove absence of every copy. `bash tools/check.sh all` also checks the native
workspace, C header and binding snapshots.
