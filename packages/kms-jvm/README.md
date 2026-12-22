# krusty-kms-jvm

Shared JNI-backed JVM package for Java and Kotlin.

- `src/main/java/io/krustykms`: Java API.
- `src/main/kotlin/io/krustykms`: Kotlin extensions.
- `src/main/c/kms_jni.c`: JNI bridge to `libkms`.

CI builds with Gradle (without a checked-in wrapper) and validates Java/Kotlin compilation.
It also builds the JNI bridge against a fresh `libkms` and runs
`src/test/java/AccountLifecycleSmoke.java` and `src/test/java/L1Smoke.java`
(`.github/scripts/jvm-account-smoke.sh`).

The bridge refuses to load (`UnsatisfiedLinkError`) when `libkms` reports a
different ABI major version from the `kms.h` it was compiled against.
