import CKms

/// Starknet L1 development network. All byte arrays are raw bytes.
extension Kms {
    private static let l1ABI = (try? abiVersion()).map {
        $0.major == KMS_ABI_VERSION_MAJOR && $0.minor >= 1
    } ?? false

    private static func requireL1() throws {
        guard l1ABI else {
            throw KmsError.code(KMS_ERR_INTERNAL, "Starknet L1 requires native ABI 3.1")
        }
    }

    private static func l1Output(
        _ capacity: Int,
        _ call: (UnsafeMutablePointer<UInt8>?, Int, UnsafeMutablePointer<Int>) -> Int32
    ) throws -> [UInt8] {
        try requireL1()
        var output = [UInt8](repeating: 0, count: capacity)
        var written = 0
        try check(call(&output, capacity, &written))
        guard (1...capacity).contains(written) else {
            throw KmsError.fromCode(KMS_ERR_INTERNAL)
        }
        output.removeLast(capacity - written)
        return output
    }

    // Bound the copy before allocating. Wipe the actual storage passed to C,
    // including on a throwing path. Swift owns the original immutable String.
    private static func withL1Text<T>(
        _ text: String, limit: Int = Int(KMS_L1_MAX_TEXT_BYTES),
        _ call: (UnsafePointer<UInt8>?, Int) throws -> T
    ) throws -> T {
        guard text.utf8.prefix(limit + 1).count <= limit else {
            throw KmsError.fromCode(KMS_ERR_INVALID_INPUT)
        }
        var bytes = Array(text.utf8)
        return try bytes.withUnsafeMutableBufferPointer { buffer in
            defer { kms_secure_wipe(buffer.baseAddress, buffer.count) }
            return try call(UnsafePointer(buffer.baseAddress), buffer.count)
        }
    }

    /// Derive a 32-byte L1 public key. Use nil for the empty passphrase.
    public static func l1PublicKey(
        mnemonic: String, passphrase: String? = nil, tag: UInt32, accountIndex: UInt32
    ) throws -> [UInt8] {
        try withL1Text(mnemonic) { words, wordsLen in
            try withL1Text(passphrase ?? "") { pass, passLen in
                try l1Output(32) { out, cap, written in
                    kms_l1_public_key(
                        words, wordsLen, pass, passLen, tag, accountIndex, out, cap, written)
                }
            }
        }
    }

    /// Compute the implicit account address and key hash.
    public static func l1Address(tag: UInt32, publicKey: [UInt8]) throws -> [UInt8] {
        try l1Output(32) { out, cap, written in
            kms_l1_address(tag, publicKey, publicKey.count, out, cap, written)
        }
    }

    /// Encode a complete account definition on the public devnet.
    public static func l1DevnetEncodeDefinition(definitionJson: String) throws -> [UInt8] {
        try withL1Text(definitionJson, limit: Int(KMS_L1_MAX_JSON_BYTES)) { input, len in
            try l1Output(Int(KMS_L1_MAX_DEFINITION_BYTES)) { out, cap, written in
                kms_l1_devnet_encode_definition(input, len, out, cap, written)
            }
        }
    }

    /// Encode a lossless wallet request. See docs/l1-wallets.md for the JSON schema.
    public static func l1DevnetEncodeBody(bodyJson: String) throws -> [UInt8] {
        try withL1Text(bodyJson, limit: Int(KMS_L1_MAX_JSON_BYTES)) { input, len in
            try l1Output(Int(KMS_L1_MAX_BODY_BYTES)) { out, cap, written in
                kms_l1_devnet_encode_body(input, len, out, cap, written)
            }
        }
    }

    /// Validate and hash the canonical transaction body.
    public static func l1DevnetTransactionHash(body: [UInt8]) throws -> [UInt8] {
        try l1Output(32) { out, cap, written in
            kms_l1_devnet_transaction_hash(body, body.count, out, cap, written)
        }
    }

    /// Sign a locally computed transaction hash. Run signing off the UI thread.
    public static func authorizeL1Transaction(
        mnemonic: String, passphrase: String? = nil, tag: UInt32,
        accountIndex: UInt32, hash: [UInt8]
    ) throws -> [UInt8] {
        try withL1Text(mnemonic) { words, wordsLen in
            try withL1Text(passphrase ?? "") { pass, passLen in
                try l1Output(Int(KMS_L1_MAX_AUTHORIZATION_BYTES)) { out, cap, written in
                    kms_authorize_l1_transaction(
                        words, wordsLen, pass, passLen, tag, accountIndex,
                        hash, hash.count, out, cap, written)
                }
            }
        }
    }

    /// Verify the embedded signature. Check key ownership against trusted state separately.
    public static func verifyL1Authorization(authorization: [UInt8], hash: [UInt8]) throws -> Bool {
        try requireL1()
        var valid: UInt8 = 0
        try check(kms_verify_l1_authorization(
            authorization, authorization.count, hash, hash.count, &valid))
        return valid == 1
    }

    /// Verify and assemble the signed transaction. Pass nil for an absent role.
    public static func l1DevnetEncodeTransaction(
        body: [UInt8], owner: [UInt8]?, guardian: [UInt8]?
    ) throws -> [UInt8] {
        guard owner?.isEmpty != true, guardian?.isEmpty != true else {
            throw KmsError.fromCode(KMS_ERR_INVALID_INPUT)
        }
        return try l1Output(Int(KMS_L1_MAX_TRANSACTION_BYTES)) { out, cap, written in
            kms_l1_devnet_encode_transaction(
                body, body.count, owner ?? [], owner?.count ?? 0,
                guardian ?? [], guardian?.count ?? 0, out, cap, written)
        }
    }
}
