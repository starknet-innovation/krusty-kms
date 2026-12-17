# krusty-kms-jvm

Shared JNI-backed JVM package for Java and Kotlin.

- `src/main/java/io/krustykms` contains the Java API.
- `src/main/kotlin/io/krustykms` contains the Kotlin extensions and
  [Starknet L1 wallet functions](../../docs/l1-wallets.md).
- `src/main/c/kms_jni.c` bridges to `libkms`.

Use native ABI 3.1 for L1. Kotlin callers import the top-level functions from
`io.krustykms`. Java callers use static methods on `io.krustykms.L1`.
Pass raw bytes as `ByteArray` and `null` for an absent passphrase or role.
Run signing on a worker thread after checking the network, account, requested
action and signer policy against trusted state.

```kotlin
val body = l1DevnetEncodeBody(approvedRequest)
val hash = l1DevnetTransactionHash(body)
val owner = authorizeL1Transaction(words, passphrase, tag, index, hash)
val transaction = l1DevnetEncodeTransaction(body, owner, null)
```

JNI wipes temporary UTF-16 and UTF-8 buffers. The JVM controls the lifetime of
the original strings and may retain copies. The bridge refuses to load with
`UnsatisfiedLinkError` when `libkms` reports a different ABI major version.

On macOS or Linux with JDK 21 (`JAVA_HOME`), Gradle 8.14.4 and a C compiler,
run `bash tools/check.sh jvm` from the repository root. It builds the JNI
bridge and tests all L1 operations against the optimized native library
with JNI diagnostics enabled. CI also checks the Java account lifecycle
and ABI major mismatch via `.github/scripts/jvm-account-smoke.sh`.
