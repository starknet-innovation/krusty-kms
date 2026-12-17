@file:JvmName("L1")

package io.krustykms

// Keep these methods independent of the existing ABI 3.0 entry points.
private val l1Version = Kms.getAbiVersion().also {
    if (it[0] != 3 || it[1] < 1) throw UnsatisfiedLinkError("Starknet L1 requires native ABI 3.1")
}

/** Derive an L1 key. Use null for the empty passphrase. */
fun l1PublicKey(mnemonic: String, passphrase: String?, tag: Int, accountIndex: Int): ByteArray =
    KmsNative.l1PublicKey(mnemonic, passphrase, tag, accountIndex)

/** The implicit address and key hash for a public key. */
fun l1Address(tag: Int, publicKey: ByteArray): ByteArray = KmsNative.l1Address(tag, publicKey)

/** Encode a complete account definition on the public devnet. */
fun l1DevnetEncodeDefinition(definitionJson: String): ByteArray =
    KmsNative.l1DevnetEncodeDefinition(definitionJson)

/** Canonical action bytes from lossless wallet JSON. See docs/l1-wallets.md. */
fun l1DevnetEncodeBody(bodyJson: String): ByteArray = KmsNative.l1DevnetEncodeBody(bodyJson)

/** Validate and hash canonical action bytes. */
fun l1DevnetTransactionHash(body: ByteArray): ByteArray = KmsNative.l1DevnetTransactionHash(body)

/** Sign a locally computed transaction hash. Call from a worker thread. */
fun authorizeL1Transaction(
    mnemonic: String, passphrase: String?, tag: Int, accountIndex: Int, hash: ByteArray,
): ByteArray = KmsNative.authorizeL1Transaction(mnemonic, passphrase, tag, accountIndex, hash)

/** Check the embedded signature. Check key membership against trusted state separately. */
fun verifyL1Authorization(authorization: ByteArray, hash: ByteArray): Boolean =
    KmsNative.verifyL1Authorization(authorization, hash)

/** Verify the required signatures and assemble a signed action. Use null for absent roles. */
fun l1DevnetEncodeTransaction(body: ByteArray, owner: ByteArray?, guardian: ByteArray?): ByteArray =
    KmsNative.l1DevnetEncodeTransaction(body, owner, guardian)
