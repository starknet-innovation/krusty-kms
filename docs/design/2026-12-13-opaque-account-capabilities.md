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

Java and Dart check the library's ABI major before exposing native operations.
The JNI version probe and the account and proof entry points include `V3` in
their names to prevent stale Java and JNI builds from binding across the change.
Deploy C consumers with a library built for their headers.

Two further checks cover pairings the Java check cannot see:

- The JNI bridge compares the library's ABI major with the `kms.h` it was
  compiled against in `JNI_OnLoad`, so a bridge and `libkms` built for
  different majors fail at `System.loadLibrary` with `UnsatisfiedLinkError`.
- Swift refuses account creation, the only source of handles, when the loaded
  library's major differs from its header. A later major that changes another
  by-value type must widen that guard.

Limits: a wrapper released before these checks has none and cannot gain one, so
a wrapper and `libkms` must come from the same release; the library file name
does not encode the ABI major. Only the major is compared. A library older than
the wrapper within one major can still lack a symbol: Dart raises
`ArgumentError` when the bindings are created, while the JNI bridge binds
symbols lazily unless linked with `-Wl,-z,now`, so the process exits with a
symbol lookup error at the first call to the missing function.

## Verification in CI

`wrappers.yml` builds `libkms` and runs the Dart `integration` tests against
it. A `jvm-runtime` job runs a Java account-lifecycle smoke test through the
JNI bridge under `-Xcheck:jni` and checks that a bridge built for another ABI
major refuses to load. Swift and the Kotlin extensions are compiled but not
executed.
