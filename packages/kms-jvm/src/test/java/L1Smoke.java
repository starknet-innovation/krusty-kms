import io.krustykms.Kms;
import io.krustykms.KmsException;
import io.krustykms.L1Scheme;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Runtime smoke test of the Starknet L1 functions through the JNI bridge,
 * against a vector of crates/kms/tests/fixtures/l1_account_mnemonic_vectors.json.
 * Run by .github/scripts/jvm-account-smoke.sh; exits non-zero on the first failure.
 */
public final class L1Smoke {
    private static final String MNEMONIC =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    private static final int KMS_ERR_INVALID_INPUT = 2;

    private static void require(boolean condition, String what) {
        if (!condition) throw new AssertionError(what);
    }

    private static void requireCode(int code, Runnable call, String what) {
        try {
            call.run();
        } catch (KmsException e) {
            require(e.code() == code, what + ": code " + e.code());
            return;
        }
        throw new AssertionError(what + ": no exception");
    }

    public static void main(String[] args) {
        HexFormat hex = HexFormat.of();
        byte[] expectedKey =
            hex.parseHex("0d991c7e661750c080849393136313b2e7581a868e894845d485bbda3a303183");
        byte[] expectedAddress =
            hex.parseHex("94724113beed81fa2c4c0b5ff26f878f28227a7868765f75140b277ce22fcdfa");
        byte[] hash =
            hex.parseHex("030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc");
        L1Scheme scheme = L1Scheme.SLH_BLAKE2S_128F;

        byte[] key = Kms.l1PublicKey(MNEMONIC, scheme, 1, "");
        require(Arrays.equals(key, expectedKey), "the public key matches the vector");
        require(Arrays.equals(Kms.l1Address(scheme, key), expectedAddress),
            "the address matches the vector");
        require(!Arrays.equals(Kms.l1PublicKey(MNEMONIC, scheme, 1, "x"), key),
            "a passphrase changes the key");

        byte[] authorization = Kms.l1AuthorizeTx(MNEMONIC, scheme, 1, "", hash);
        require(authorization.length == 17121, "a 128f authorization is 17121 bytes");
        require(authorization[0] == scheme.tag(), "it starts with the scheme's tag");
        require(Arrays.equals(Arrays.copyOfRange(authorization, 1, 33), key),
            "it carries the public key");
        require(Kms.l1VerifyTx(authorization, hash), "it verifies on its hash");
        byte[] other = hash.clone();
        other[0] ^= 1;
        require(!Kms.l1VerifyTx(authorization, other), "it verifies on no other hash");

        require(!Kms.l1VerifyTx(new byte[0], hash), "an empty authorization is not valid");
        require(!Kms.l1VerifyTx(new byte[] {3, 0}, hash), "a short authorization is not valid");
        byte[] oversized = new byte[40000];
        oversized[0] = 3;
        require(!Kms.l1VerifyTx(oversized, hash), "an oversized authorization is not valid");
        requireCode(KMS_ERR_INVALID_INPUT, () -> Kms.l1VerifyTx(new byte[] {9, 0}, hash),
            "an unknown tag in an authorization");
        requireCode(KMS_ERR_INVALID_INPUT, () -> Kms.l1Address(scheme, new byte[31]),
            "a 31-byte public key");
        requireCode(KMS_ERR_INVALID_INPUT,
            () -> Kms.l1AuthorizeTx(MNEMONIC, scheme, 0, "", new byte[33]), "a 33-byte hash");
        requireCode(KMS_ERR_INVALID_INPUT, () -> Kms.l1PublicKey(MNEMONIC, scheme, -1, ""),
            "an account index at or above 2^31");

        System.out.println("Starknet L1 through JNI: ok");
    }
}
