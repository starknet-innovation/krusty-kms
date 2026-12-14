# Opaque account capabilities

## Purpose

FFI account handles authorize reads, state changes, proof generation, and
destruction. They must therefore be capabilities rather than predictable object
identifiers: a caller that was not given a handle must not be able to derive a
live handle from account creation order.

## Design

`KmsAccountHandle` is a two-word C-layout value populated from 128 bits of OS
randomness. Creation rejects the reserved legacy shape whose high word is zero
and checks the registry for collisions before insertion. Every account and proof
operation continues to resolve the complete value through the existing shared
registry helpers, so unknown capabilities retain `KMS_ERR_INVALID_HANDLE`
semantics.

Java, Dart, and Swift expose account handles as opaque values created only by
their account factories. Their wrappers preserve both words across every read,
update, proof, and destroy call without exposing a public raw-value constructor.
The C representation remains visible for ABI interoperability, but its fields
are documented as opaque.

## Compatibility

Changing a by-value account handle from one word to two changes function calling
conventions, so the C ABI major version moves from 2 to 3. Existing account
lifecycle and proof APIs otherwise keep their names, status codes, and behavior.
The canonical C header, language bindings, and frozen FFI snapshot move together.

## Mixed versions

A wrapper and a `libkms` built for different ABI majors disagree on the size of
a by-value handle, so the pairing must be rejected rather than attempted. Each
wrapper compares `kms_get_abi_version` with the major it was built for and
fails closed on a mismatch:

- JNI: `JNI_OnLoad` fails, so `System.loadLibrary` throws `UnsatisfiedLinkError`.
- Dart: constructing `Kms` throws `KmsException` and no instance is cached.
- Swift: account creation, the only source of handles, throws `KmsError`.

Limits of this check:

- It protects wrappers from this release on. A wrapper released earlier has no
  check and cannot gain one, so a wrapper and `libkms` must always be taken
  from the same release; the library file name does not encode the ABI major.
- The Swift guard covers account creation only, which is what the 2 to 3
  change affects. A later major that changes another by-value type must widen it.
- Only the major is compared. A library older than the wrapper within one major
  can still lack a symbol. In Dart that surfaces as an `ArgumentError` when the
  bindings are created. In the JNI bridge symbols are bound lazily unless it is
  linked with `-Wl,-z,now`, so the process aborts with a symbol lookup error at
  the first call to the missing function instead of raising a Java exception.

## Verification in CI

`wrappers.yml` builds `libkms` and runs the Dart `integration` tests against
it, and runs a Java account-lifecycle smoke test through the JNI bridge under
`-Xcheck:jni`, plus a check that a bridge built for another ABI major refuses
to load. Swift and the Kotlin extensions are compiled but not executed.
