# Opaque account capabilities

## Purpose

Treat FFI account handles as opaque capabilities for account reads, state
changes, proof generation, and destruction.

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

ABI 3 changes the handle representation from one word to two. The ten C
account and proof functions use an `_v3` suffix. Older programs require their
matching ABI 2 library. An incompatible account or proof symbol fails to
resolve when a consumer links or loads it. Keep the library and headers
together. C callers should recompile against the new headers, update the
function names, and recreate account handles after upgrading. Rust keeps its
implementation names and assigns versioned linker names to those functions.

Java and Dart check the library's ABI major at initialization. The JNI bridge
also checks the ABI major in `JNI_OnLoad` against its own C header. Its JNI
version probe and account and proof entry points use a `V3` suffix. Java callers
should use the public `Kms` facade because `KmsNative` is package-private. Swift
checks the ABI before creating a handle. Java, Dart, and Swift callers should get
handles from account factories because the raw constructors and accessors have
been removed.

## Verification in CI

The FFI job compares the native account and proof exports against the headers.

`wrappers.yml` builds `libkms` and runs the Dart `integration` tests against
it. A `jvm-runtime` job runs a Java account-lifecycle smoke test through the
JNI bridge under `-Xcheck:jni` and checks that a bridge built for another ABI
major refuses to load. Swift and the Kotlin extensions are compiled but not
executed.
