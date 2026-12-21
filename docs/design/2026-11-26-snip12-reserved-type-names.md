# SNIP-12 documents refused where starknet.js hashes differently

`compute_typed_data_message_hash` refuses SNIP-12 documents that the pinned
`starknet-rust-core` parser would read differently from starknet.js (#275):
type and field names whose parsing, escaping or sort order can differ between the
two (including an empty type name, and U+2028 or U+2029 in a name), padded
enum variant types, and revision 1-only types or enum definitions in a
revision 0 document. Refusal keeps the exact-or-fail-closed rule from
#108 without forking the upstream type-hash logic.

Declared types named after a built-in or preset, the issue's headline case,
are already refused by the declared-domain decode (#276). The remaining checks
are `names_parse_alike` in `crates/kms/src/typed_data_guard.rs`, beside the
other structural checks. They run once the domain's `revision` value has
selected the revision, so revision 0 here means the same thing as in hashing.

The name checks are conservative: they refuse such a name wherever it is
declared, even in a type the message never reaches; for characters above
U+FFFF or U+2028/U+2029, in a field name; and, in revision 0, for `"`, `\`
and control characters, which neither side escapes there, and for an empty
type name or U+2028/U+2029, which matter only to revision 1 enums. In those
cases the two would happen to agree.

Field names holding `:`, `(`, `)` or `,` are also refused, in both revisions,
as hardening: they are the delimiters of a type signature, and a name holding
one leaves the signature open to more than one reading.
