import io.krustykms.AccountHandle;
import io.krustykms.AccountState;
import io.krustykms.Felt;
import io.krustykms.Kms;

/**
 * Runtime smoke test for the JNI bridge: drives the account lifecycle through
 * the public Java API against a real libkms. Run by
 * .github/scripts/jvm-account-smoke.sh; exits non-zero on the first failure.
 */
public final class AccountLifecycleSmoke {
    private static void require(boolean condition, String what) {
        if (!condition) throw new AssertionError(what);
    }

    public static void main(String[] args) {
        int[] abi = Kms.getAbiVersion();
        require(abi[0] == 3, "ABI major is 3");

        Felt contract = Kms.feltFromHex("0x1c8");
        AccountHandle first = Kms.accountCreateFromPrivateKey(Kms.feltFromHex("0x2a"), contract);
        AccountHandle second = Kms.accountCreateFromMnemonic(
            Kms.generateMnemonic(12), 0, 0, contract, "");
        try {
            require(!first.equals(second), "handles are distinct");
            require(first.toString().equals("AccountHandle(<opaque>)"), "toString is opaque");

            AccountState zero = new AccountState(0, 0, 0, 0, 0);
            require(Kms.accountGetState(first).equals(zero), "new account starts at zero");

            // -1L is 0xFFFF_FFFF_FFFF_FFFF: checks the full 64-bit words survive JNI.
            AccountState updated = new AccountState(1000, -1L, 50, 2, 5);
            Kms.accountUpdateState(first, updated);
            require(Kms.accountGetState(first).equals(updated), "update round-trips");
            require(Kms.accountGetState(second).equals(zero), "other account is untouched");
        } finally {
            Kms.accountDestroy(first);
            Kms.accountDestroy(second);
        }

        boolean rejected = false;
        try {
            Kms.accountGetState(first);
        } catch (Throwable expected) {
            rejected = true;
        }
        require(rejected, "destroyed handle is rejected");

        System.out.println("account lifecycle smoke: ok");
    }
}
