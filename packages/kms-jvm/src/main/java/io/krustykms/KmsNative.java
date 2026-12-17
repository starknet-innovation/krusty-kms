package io.krustykms;

final class KmsNative {
    private static final int ABI_MAJOR = 3;

    static {
        System.loadLibrary("kms_jni");
        int[] version = getAbiVersionV3();
        if (version[0] != ABI_MAJOR) {
            throw new UnsatisfiedLinkError(
                "Krusty KMS native ABI " + ABI_MAJOR + " is required, found "
                + version[0] + "." + version[1]);
        }
    }

    private KmsNative() {}

    // Version / ABI
    public static native int[] getAbiVersionV3();
    public static native String getVersionString();

    // Felt ops
    public static native byte[] feltFromHex(String hex);
    public static native String feltToHex(byte[] value);
    public static native byte[] feltFromBytesBe(byte[] bytes);
    public static native byte[] feltToBytesBe(byte[] value);

    // Point ops
    public static native byte[] projectiveFromAffine(byte[] affineX, byte[] affineY);
    public static native byte[] projectiveToAffine(byte[] pointX, byte[] pointY, byte[] pointZ);

    // Hash
    public static native byte[] pedersenHash(byte[] left, byte[] right);
    public static native byte[] poseidonHashMany(byte[][] values);

    // Mnemonic
    public static native String generateMnemonic(int wordCount);
    public static native String generateMnemonicFromEntropy(byte[] entropy);
    public static native int validateMnemonic(String phrase);
    public static native byte[] mnemonicToSeed(String phrase, String passphrase);

    // Key derivation
    public static native byte[] derivePrivateKey(String mnemonic, int index, int accountIndex, int coinType, String passphrase);
    public static native byte[] deriveKeypair(String mnemonic, int index, int accountIndex, int coinType, String passphrase);
    public static native byte[] deriveNostrPrivateKey(String mnemonic, int index, int accountIndex, String passphrase);
    public static native byte[] deriveNostrKeypair(String mnemonic, int index, int accountIndex, String passphrase);

    // Starknet L1, ABI 3.1
    public static native byte[] l1PublicKey(String mnemonic, String passphrase, int tag, int accountIndex);
    public static native byte[] l1Address(int tag, byte[] publicKey);
    public static native byte[] l1DevnetEncodeDefinition(String definitionJson);
    public static native byte[] l1DevnetEncodeBody(String bodyJson);
    public static native byte[] l1DevnetTransactionHash(byte[] body);
    public static native byte[] authorizeL1Transaction(String mnemonic, String passphrase, int tag, int accountIndex, byte[] hash);
    public static native boolean verifyL1Authorization(byte[] authorization, byte[] hash);
    public static native byte[] l1DevnetEncodeTransaction(byte[] body, byte[] owner, byte[] guardian);

    // Address
    public static native byte[] calculateContractAddress(byte[] salt, byte[] classHash, byte[][] constructorCalldata, byte[] deployerAddress);
    public static native byte[] deriveOzAccountAddress(byte[] publicKeyX, byte[] classHash, byte[] salt);

    // Coin types
    public static native int coinTypeTongo();
    public static native int coinTypeStarknet();
    public static native int coinTypeNostr();

    // Error
    public static native String errorName(int code);
    public static native String errorMessage(int code);

    // Account and proof JNI names include the ABI major so older Java code
    // cannot bind to entry points that use the two-word handle.
    // Account management
    public static native long[] accountCreateFromMnemonicV3(String mnemonic, int index, int accountIndex, byte[] contractAddress, String passphrase);
    public static native long[] accountCreateFromPrivateKeyV3(byte[] privateKey, byte[] contractAddress);
    public static native long[] accountGetStateV3(long handleLow, long handleHigh);
    public static native void accountUpdateStateV3(long handleLow, long handleHigh, long balanceLow, long balanceHigh, long pendingBalanceLow, long pendingBalanceHigh, long nonce);
    public static native void accountDestroyV3(long handleLow, long handleHigh);

    // Proof generation
    public static native String generateFundProofV3(long handleLow, long handleHigh, String paramsJson);
    public static native String generateTransferProofV3(long handleLow, long handleHigh, String paramsJson);
    public static native String generateRolloverProofV3(long handleLow, long handleHigh, String paramsJson);
    public static native String generateWithdrawProofV3(long handleLow, long handleHigh, String paramsJson);
    public static native String generateRagequitProofV3(long handleLow, long handleHigh, String paramsJson);

    // ElGamal
    public static native byte[][] elgamalEncrypt(byte[] message, byte[] pubX, byte[] pubY, byte[] pubZ, byte[] random, byte[] prefix);
    public static native byte[][] elgamalEncryptStrong(byte[] message, byte[] pubX, byte[] pubY, byte[] pubZ, byte[] random, byte[] prefix);
    public static native byte[] elgamalDecrypt(byte[] ciphLX, byte[] ciphLY, byte[] ciphLZ, byte[] ciphRX, byte[] ciphRY, byte[] ciphRZ, byte[] privateKey);

    // Signing
    public static native byte[][] starkSign(byte[] hash, byte[] privateKey);
    public static native byte[][] ethSign(byte[] hash, byte[] ethPrivateKeyBytes);

    // Calldata encoding
    public static native String encodeErc20Approve(String paramsJson);
    public static native String encodeFundCalls(String paramsJson);
    public static native String encodeTransferCalls(String paramsJson);
    public static native String encodeRolloverCalls(String paramsJson);
    public static native String encodeWithdrawCalls(String paramsJson);
    public static native String encodeRagequitCalls(String paramsJson);
}
