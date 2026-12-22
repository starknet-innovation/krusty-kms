import Foundation
import CKms

public enum KmsError: Error {
    case code(Int32, String)
    case invalidFeltLength(Int)

    static func fromCode(_ code: Int32) -> KmsError {
        let msg = String(cString: kms_error_message(code))
        return .code(code, msg)
    }
}

public struct Felt: Equatable {
    public let bytes: [UInt8]

    public init(bytes: [UInt8]) throws {
        guard bytes.count == 32 else { throw KmsError.invalidFeltLength(bytes.count) }
        self.bytes = bytes
    }

    fileprivate init(cValue: KmsFelt) {
        self.bytes = withUnsafeBytes(of: cValue.bytes) { Array($0) }
    }

    fileprivate func toCValue() -> KmsFelt {
        var out = KmsFelt()
        withUnsafeMutableBytes(of: &out.bytes) { dst in
            dst.copyBytes(from: bytes)
        }
        return out
    }
}

public struct AffinePoint: Equatable {
    public let x: Felt
    public let y: Felt

    fileprivate init(cValue: KmsAffinePoint) {
        self.x = Felt(cValue: cValue.x)
        self.y = Felt(cValue: cValue.y)
    }

    fileprivate func toCValue() -> KmsAffinePoint {
        KmsAffinePoint(
            x: x.toCValue(),
            y: y.toCValue()
        )
    }
}

public struct ProjectivePoint: Equatable {
    public let x: Felt
    public let y: Felt
    public let z: Felt

    fileprivate init(cValue: KmsProjectivePoint) {
        self.x = Felt(cValue: cValue.x)
        self.y = Felt(cValue: cValue.y)
        self.z = Felt(cValue: cValue.z)
    }

    fileprivate func toCValue() -> KmsProjectivePoint {
        KmsProjectivePoint(
            x: x.toCValue(),
            y: y.toCValue(),
            z: z.toCValue()
        )
    }
}

public struct TongoKeyPair: Equatable {
    public let privateKey: Felt
    public let publicKey: ProjectivePoint

    fileprivate init(cValue: KmsTongoKeyPair) {
        self.privateKey = Felt(cValue: cValue.private_key)
        self.publicKey = ProjectivePoint(cValue: cValue.public_key)
    }
}

public struct NostrKeyPair: Equatable {
    public let privateKey: [UInt8]
    public let publicKeyXOnly: [UInt8]

    fileprivate init(cValue: KmsNostrKeyPair) {
        self.privateKey = withUnsafeBytes(of: cValue.private_key) { Array($0) }
        self.publicKeyXOnly = withUnsafeBytes(of: cValue.public_key_xonly) { Array($0) }
    }
}

public struct AccountHandle: Equatable, CustomStringConvertible, CustomReflectable {
    public var description: String { "AccountHandle(<opaque>)" }
    public var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }

    fileprivate let cValue: KmsAccountHandle

    fileprivate init(cValue: KmsAccountHandle) {
        self.cValue = cValue
    }

    public static func == (lhs: AccountHandle, rhs: AccountHandle) -> Bool {
        lhs.cValue.low == rhs.cValue.low && lhs.cValue.high == rhs.cValue.high
    }
}

public struct AccountState: Equatable {
    public let balanceLow: UInt64
    public let balanceHigh: UInt64
    public let pendingBalanceLow: UInt64
    public let pendingBalanceHigh: UInt64
    public let nonce: UInt64

    public init(balanceLow: UInt64, balanceHigh: UInt64, pendingBalanceLow: UInt64, pendingBalanceHigh: UInt64, nonce: UInt64) {
        self.balanceLow = balanceLow
        self.balanceHigh = balanceHigh
        self.pendingBalanceLow = pendingBalanceLow
        self.pendingBalanceHigh = pendingBalanceHigh
        self.nonce = nonce
    }

    fileprivate init(cValue: KmsAccountState) {
        self.balanceLow = cValue.balance_low
        self.balanceHigh = cValue.balance_high
        self.pendingBalanceLow = cValue.pending_balance_low
        self.pendingBalanceHigh = cValue.pending_balance_high
        self.nonce = cValue.nonce
    }

    fileprivate func toCValue() -> KmsAccountState {
        KmsAccountState(
            balance_low: balanceLow,
            balance_high: balanceHigh,
            pending_balance_low: pendingBalanceLow,
            pending_balance_high: pendingBalanceHigh,
            nonce: nonce
        )
    }
}

public struct EthSignature: Equatable {
    public let rLow: Felt
    public let rHigh: Felt
    public let sLow: Felt
    public let sHigh: Felt
    public let v: Felt

    fileprivate init(cValue: KmsEthSignature) {
        self.rLow = Felt(cValue: cValue.r_low)
        self.rHigh = Felt(cValue: cValue.r_high)
        self.sLow = Felt(cValue: cValue.s_low)
        self.sHigh = Felt(cValue: cValue.s_high)
        self.v = Felt(cValue: cValue.v)
    }
}

public enum CoinTypes {
    public static let tongo = Int(kms_get_coin_type_tongo())
    public static let starknet = Int(kms_get_coin_type_starknet())
    public static let nostr = Int(kms_get_coin_type_nostr())
}

public enum Kms {
    private static func check(_ code: Int32) throws {
        if code != KMS_OK { throw KmsError.fromCode(code) }
    }

    /// Whether the loaded libkms reports the ABI major of the `kms.h` this
    /// package was compiled against. Evaluated once.
    private static let abiMajorMatches: Bool = {
        var major: UInt32 = 0
        var minor: UInt32 = 0
        return kms_get_abi_version(&major, &minor) == KMS_OK
            && major == UInt32(KMS_ABI_VERSION_MAJOR)
    }()

    /// Account handles are passed by value and their layout is tied to the ABI
    /// major, so account creation (the only source of handles) refuses a
    /// library built for another major.
    private static func requireMatchingAbi() throws {
        guard abiMajorMatches else {
            throw KmsError.code(
                KMS_ERR_INTERNAL,
                "libkms ABI major version does not match this package")
        }
    }

    /// Best-effort wipe of secret bytes before buffer release.
    ///
    /// Uses `kms_secure_wipe` (`memset_s` on Apple, `explicit_bzero` on Linux)
    /// so the store cannot be optimized away when the buffer is about to die.
    private static func secureZero(_ buffer: inout [UInt8]) {
        buffer.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            kms_secure_wipe(base, raw.count)
        }
    }

    private static func secureZeroCChars(_ buffer: inout [CChar]) {
        buffer.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            kms_secure_wipe(base, raw.count)
        }
    }

    private static func secureZeroFelt(_ felt: inout KmsFelt) {
        withUnsafeMutableBytes(of: &felt) { raw in
            guard let base = raw.baseAddress else { return }
            kms_secure_wipe(base, raw.count)
        }
    }

    private static func secureZeroBytes<T>(_ value: inout T) {
        withUnsafeMutableBytes(of: &value) { raw in
            guard let base = raw.baseAddress else { return }
            kms_secure_wipe(base, raw.count)
        }
    }

    private static func dynamicString(
        _ call: (_ out: UnsafeMutablePointer<CChar>?, _ outLen: Int, _ outWritten: UnsafeMutablePointer<Int>?) -> Int32
    ) throws -> String {
        var written = 0
        try check(call(nil, 0, &written))

        var out = [CChar](repeating: 0, count: written + 1)
        try check(call(&out, out.count, &written))
        let result = String(cString: out)
        secureZeroCChars(&out)
        return result
    }

    public static func abiVersion() throws -> (major: UInt32, minor: UInt32) {
        var major: UInt32 = 0
        var minor: UInt32 = 0
        try check(kms_get_abi_version(&major, &minor))
        return (major, minor)
    }

    public static func versionString() throws -> String {
        try dynamicString(kms_get_version_string)
    }

    public static func errorName(code: Int32) -> String {
        String(cString: kms_error_name(code))
    }

    public static func errorMessage(code: Int32) -> String {
        String(cString: kms_error_message(code))
    }

    public static func feltFromHex(_ hex: String) throws -> Felt {
        var out = KmsFelt()
        let rc = hex.withCString { kms_felt_from_hex($0, &out) }
        try check(rc)
        return Felt(cValue: out)
    }

    public static func feltToHex(_ value: Felt) throws -> String {
        var cValue = value.toCValue()
        return try dynamicString { out, outLen, outWritten in
            kms_felt_to_hex(&cValue, out, outLen, outWritten)
        }
    }

    public static func feltFromBytesBe(_ bytes: [UInt8]) throws -> Felt {
        var out = KmsFelt()
        let rc = bytes.withUnsafeBufferPointer { ptr in
            kms_felt_from_bytes_be(ptr.baseAddress, ptr.count, &out)
        }
        try check(rc)
        return Felt(cValue: out)
    }

    public static func feltToBytesBe(_ value: Felt) throws -> [UInt8] {
        var cValue = value.toCValue()
        var out = [UInt8](repeating: 0, count: 32)
        var written = 0
        let rc = out.withUnsafeMutableBufferPointer { ptr in
            kms_felt_to_bytes_be(&cValue, ptr.baseAddress, ptr.count, &written)
        }
        try check(rc)
        return Array(out.prefix(written))
    }

    public static func projectiveFromAffine(_ value: AffinePoint) throws -> ProjectivePoint {
        var cAffine = value.toCValue()
        var out = KmsProjectivePoint()
        try check(kms_projective_from_affine(&cAffine, &out))
        return ProjectivePoint(cValue: out)
    }

    public static func projectiveToAffine(_ value: ProjectivePoint) throws -> AffinePoint {
        var cPoint = value.toCValue()
        var out = KmsAffinePoint()
        try check(kms_projective_to_affine(&cPoint, &out))
        return AffinePoint(cValue: out)
    }

    public static func pedersenHash(_ left: Felt, _ right: Felt) throws -> Felt {
        var cLeft = left.toCValue()
        var cRight = right.toCValue()
        var out = KmsFelt()
        try check(kms_pedersen_hash(&cLeft, &cRight, &out))
        return Felt(cValue: out)
    }

    public static func poseidonHashMany(_ values: [Felt]) throws -> Felt {
        var cValues = values.map { $0.toCValue() }
        var out = KmsFelt()
        let rc = cValues.withUnsafeMutableBufferPointer { ptr in
            kms_poseidon_hash_many(ptr.baseAddress, ptr.count, &out)
        }
        try check(rc)
        return Felt(cValue: out)
    }

    public static func generateMnemonic(_ wordCount: UInt32) throws -> String {
        // Random each call: do not size from a probe phrase. Fixed capacity with
        // grow-on-BUFFER_TOO_SMALL (same strategy as the JNI wrapper).
        var capacity = 512
        for _ in 0..<4 {
            var out = [CChar](repeating: 0, count: capacity)
            var written = 0
            let rc = kms_generate_mnemonic(wordCount, &out, out.count, &written)
            if rc == KMS_OK {
                let result = String(cString: out)
                secureZeroCChars(&out)
                return result
            }
            if rc == KMS_ERR_BUFFER_TOO_SMALL, written + 1 > capacity {
                secureZeroCChars(&out)
                capacity = written + 1
                continue
            }
            secureZeroCChars(&out)
            try check(rc)
        }
        throw KmsError.fromCode(KMS_ERR_INTERNAL)
    }

    public static func generateMnemonicFromEntropy(_ entropy: [UInt8]) throws -> String {
        try entropy.withUnsafeBufferPointer { ptr in
            try dynamicString { out, outLen, outWritten in
                kms_generate_mnemonic_from_entropy(
                    ptr.baseAddress,
                    ptr.count,
                    out,
                    outLen,
                    outWritten
                )
            }
        }
    }

    public static func validateMnemonic(_ phrase: String) throws {
        let rc = phrase.withCString { kms_validate_mnemonic($0) }
        try check(rc)
    }

    public static func mnemonicToSeed(_ phrase: String, passphrase: String = "") throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 64)
        var written = 0
        let rc = phrase.withCString { p in
            passphrase.withCString { pp in
                kms_mnemonic_to_seed(p, pp, &out, out.count, &written)
            }
        }
        try check(rc)
        let result = Array(out.prefix(written))
        secureZero(&out)
        return result
    }

    public static func derivePrivateKey(
        mnemonic: String,
        index: UInt32,
        accountIndex: UInt32,
        coinType: UInt32,
        passphrase: String = ""
    ) throws -> Felt {
        var out = KmsFelt()
        let rc = mnemonic.withCString { m in
            passphrase.withCString { p in
                kms_derive_private_key_with_coin_type(m, index, accountIndex, coinType, p, &out)
            }
        }
        try check(rc)
        let result = Felt(cValue: out)
        secureZeroFelt(&out)
        return result
    }

    public static func deriveKeypair(
        mnemonic: String,
        index: UInt32,
        accountIndex: UInt32,
        coinType: UInt32,
        passphrase: String = ""
    ) throws -> TongoKeyPair {
        var out = KmsTongoKeyPair()
        let rc = mnemonic.withCString { m in
            passphrase.withCString { p in
                kms_derive_keypair_with_coin_type(m, index, accountIndex, coinType, p, &out)
            }
        }
        try check(rc)
        let result = TongoKeyPair(cValue: out)
        secureZeroBytes(&out)
        return result
    }

    public static func deriveNostrPrivateKey(
        mnemonic: String,
        index: UInt32,
        accountIndex: UInt32,
        passphrase: String = ""
    ) throws -> [UInt8] {
        // ABI: kms_derive_nostr_private_key always writes exactly 32 bytes.
        var out = [UInt8](repeating: 0, count: 32)
        let rc = mnemonic.withCString { m in
            passphrase.withCString { p in
                kms_derive_nostr_private_key(m, index, accountIndex, p, &out)
            }
        }
        try check(rc)
        let result = Array(out)
        secureZero(&out)
        return result
    }

    public static func deriveNostrKeypair(
        mnemonic: String,
        index: UInt32,
        accountIndex: UInt32,
        passphrase: String = ""
    ) throws -> NostrKeyPair {
        var out = KmsNostrKeyPair()
        let rc = mnemonic.withCString { m in
            passphrase.withCString { p in
                kms_derive_nostr_keypair(m, index, accountIndex, p, &out)
            }
        }
        try check(rc)
        let result = NostrKeyPair(cValue: out)
        secureZeroBytes(&out)
        return result
    }

    public static func calculateContractAddress(
        salt: Felt,
        classHash: Felt,
        constructorCalldata: [Felt],
        deployer: Felt
    ) throws -> Felt {
        var cSalt = salt.toCValue()
        var cClassHash = classHash.toCValue()
        var cDeployer = deployer.toCValue()
        var cCalldata = constructorCalldata.map { $0.toCValue() }
        var out = KmsFelt()

        let rc = cCalldata.withUnsafeMutableBufferPointer { ptr in
            kms_calculate_contract_address(
                &cSalt,
                &cClassHash,
                ptr.baseAddress,
                ptr.count,
                &cDeployer,
                &out
            )
        }
        try check(rc)
        return Felt(cValue: out)
    }

    public static func deriveOzAccountAddress(
        publicKeyX: Felt,
        classHash: Felt,
        salt: Felt? = nil
    ) throws -> Felt {
        var cPublicKeyX = publicKeyX.toCValue()
        var cClassHash = classHash.toCValue()
        var cSalt = salt?.toCValue()
        var out = KmsFelt()

        let rc = withUnsafeMutablePointer(to: &cSalt) { saltPtr in
            let rawSaltPtr = salt == nil ? nil : UnsafeMutableRawPointer(saltPtr).assumingMemoryBound(to: KmsFelt.self)
            return kms_derive_oz_account_address(
                &cPublicKeyX,
                &cClassHash,
                rawSaltPtr,
                &out
            )
        }
        try check(rc)
        return Felt(cValue: out)
    }

    // MARK: - Account management

    public static func accountCreateFromMnemonic(
        mnemonic: String,
        index: UInt32,
        accountIndex: UInt32,
        contractAddress: Felt,
        passphrase: String = ""
    ) throws -> AccountHandle {
        try requireMatchingAbi()
        var cAddr = contractAddress.toCValue()
        var handle = KmsAccountHandle()
        let rc = mnemonic.withCString { m in
            passphrase.withCString { p in
                kms_account_create_from_mnemonic_v3(m, index, accountIndex, &cAddr, p, &handle)
            }
        }
        try check(rc)
        return AccountHandle(cValue: handle)
    }

    public static func accountCreateFromPrivateKey(
        privateKey: Felt,
        contractAddress: Felt
    ) throws -> AccountHandle {
        try requireMatchingAbi()
        var cPrivateKey = privateKey.toCValue()
        var cAddr = contractAddress.toCValue()
        var handle = KmsAccountHandle()
        // Wipe the C-side copy of the private key once the FFI call returns.
        defer { secureZeroFelt(&cPrivateKey) }
        try check(kms_account_create_from_private_key_v3(&cPrivateKey, &cAddr, &handle))
        return AccountHandle(cValue: handle)
    }

    public static func accountGetState(_ handle: AccountHandle) throws -> AccountState {
        var out = KmsAccountState()
        try check(kms_account_get_state_v3(handle.cValue, &out))
        return AccountState(cValue: out)
    }

    public static func accountUpdateState(_ handle: AccountHandle, state: AccountState) throws {
        var cState = state.toCValue()
        try check(kms_account_update_state_v3(handle.cValue, &cState))
    }

    public static func accountDestroy(_ handle: AccountHandle) throws {
        try check(kms_account_destroy_v3(handle.cValue))
    }

    // MARK: - Proof generation

    public static func generateFundProof(handle: AccountHandle, paramsJson: String) throws -> String {
        try paramsJson.withCString { json in
            try dynamicString { out, outLen, outWritten in
                kms_generate_fund_proof_v3(handle.cValue, json, out, outLen, outWritten)
            }
        }
    }

    public static func generateTransferProof(handle: AccountHandle, paramsJson: String) throws -> String {
        try paramsJson.withCString { json in
            try dynamicString { out, outLen, outWritten in
                kms_generate_transfer_proof_v3(handle.cValue, json, out, outLen, outWritten)
            }
        }
    }

    public static func generateRolloverProof(handle: AccountHandle, paramsJson: String) throws -> String {
        try paramsJson.withCString { json in
            try dynamicString { out, outLen, outWritten in
                kms_generate_rollover_proof_v3(handle.cValue, json, out, outLen, outWritten)
            }
        }
    }

    public static func generateWithdrawProof(handle: AccountHandle, paramsJson: String) throws -> String {
        try paramsJson.withCString { json in
            try dynamicString { out, outLen, outWritten in
                kms_generate_withdraw_proof_v3(handle.cValue, json, out, outLen, outWritten)
            }
        }
    }

    public static func generateRagequitProof(handle: AccountHandle, paramsJson: String) throws -> String {
        try paramsJson.withCString { json in
            try dynamicString { out, outLen, outWritten in
                kms_generate_ragequit_proof_v3(handle.cValue, json, out, outLen, outWritten)
            }
        }
    }

    // MARK: - ElGamal

    /// Encrypts with the legacy Fiat-Shamir transcript `H(prefix, L, R, AL)`,
    /// which does not bind the public key or the `AR` commitment. Only use for
    /// verifiers pinned to the legacy transcript (e.g. deployed Cairo
    /// contracts); otherwise prefer `elgamalEncryptStrong`.
    public static func elgamalEncrypt(
        message: Felt,
        publicKey: ProjectivePoint,
        random: Felt,
        prefix: Felt
    ) throws -> (l: ProjectivePoint, r: ProjectivePoint, proofJson: String) {
        try elgamalEncryptImpl(message: message, publicKey: publicKey, random: random, prefix: prefix, strong: false)
    }

    /// Encrypts with the fully transcript-bound proof
    /// `H(prefix, pk, L, R, AL, AR)`. Rejected by legacy-transcript verifiers.
    public static func elgamalEncryptStrong(
        message: Felt,
        publicKey: ProjectivePoint,
        random: Felt,
        prefix: Felt
    ) throws -> (l: ProjectivePoint, r: ProjectivePoint, proofJson: String) {
        try elgamalEncryptImpl(message: message, publicKey: publicKey, random: random, prefix: prefix, strong: true)
    }

    private static func elgamalEncryptImpl(
        message: Felt,
        publicKey: ProjectivePoint,
        random: Felt,
        prefix: Felt,
        strong: Bool
    ) throws -> (l: ProjectivePoint, r: ProjectivePoint, proofJson: String) {
        var cMsg = message.toCValue()
        var cPub = publicKey.toCValue()
        var cRand = random.toCValue()
        var cPrefix = prefix.toCValue()
        var outL = KmsProjectivePoint()
        var outR = KmsProjectivePoint()
        // Wipe confidential scalars once the FFI calls return: the message is
        // often a confidential amount, and the blinding scalar reveals the
        // plaintext point (L - pk^r).
        defer {
            secureZeroFelt(&cMsg)
            secureZeroFelt(&cRand)
        }

        let encryptFn = strong ? kms_elgamal_encrypt_strong : kms_elgamal_encrypt

        // Two-call pattern for the proof JSON
        var written = 0
        try check(encryptFn(
            &cMsg, &cPub, &cRand, &cPrefix,
            &outL, &outR,
            nil, 0, &written
        ))

        var proofBuf = [CChar](repeating: 0, count: written + 1)
        try check(encryptFn(
            &cMsg, &cPub, &cRand, &cPrefix,
            &outL, &outR,
            &proofBuf, proofBuf.count, &written
        ))

        return (
            l: ProjectivePoint(cValue: outL),
            r: ProjectivePoint(cValue: outR),
            proofJson: String(cString: proofBuf)
        )
    }

    public static func elgamalDecrypt(
        ciphertextL: ProjectivePoint,
        ciphertextR: ProjectivePoint,
        privateKey: Felt
    ) throws -> ProjectivePoint {
        var cL = ciphertextL.toCValue()
        var cR = ciphertextR.toCValue()
        var cKey = privateKey.toCValue()
        var out = KmsProjectivePoint()
        // Wipe the C-side copy of the private key once the FFI call returns.
        defer { secureZeroFelt(&cKey) }
        try check(kms_elgamal_decrypt(&cL, &cR, &cKey, &out))
        return ProjectivePoint(cValue: out)
    }

    // MARK: - Signing

    public static func starkSign(hash: Felt, privateKey: Felt) throws -> (r: Felt, s: Felt) {
        var cHash = hash.toCValue()
        var cKey = privateKey.toCValue()
        var outR = KmsFelt()
        var outS = KmsFelt()
        // Wipe the C-side copy of the private key once the FFI call returns.
        defer { secureZeroFelt(&cKey) }
        try check(kms_stark_sign(&cHash, &cKey, &outR, &outS))
        return (r: Felt(cValue: outR), s: Felt(cValue: outS))
    }

    public static func ethSign(hash: Felt, privateKeyBytes: [UInt8]) throws -> EthSignature {
        // The C ABI reads exactly 32 bytes from the pointer without any length
        // metadata; a shorter array would read out of bounds, a longer one
        // would silently truncate. Reject both before crossing the boundary.
        guard privateKeyBytes.count == 32 else {
            throw KmsError.invalidFeltLength(privateKeyBytes.count)
        }
        var cHash = hash.toCValue()
        var keyBytes = privateKeyBytes
        var out = KmsEthSignature()
        // Wipe the Swift-side copy of the private key once the FFI call returns.
        // kms_secure_wipe (memset_s / explicit_bzero) cannot be dead-store
        // eliminated, unlike replaceSubrange on a buffer about to die.
        defer { secureZero(&keyBytes) }
        let rc = keyBytes.withUnsafeMutableBufferPointer { ptr in
            kms_eth_sign(&cHash, ptr.baseAddress, &out)
        }
        try check(rc)
        return EthSignature(cValue: out)
    }

    // MARK: - Calldata encoding

    public static func encodeErc20Approve(paramsJson: String) throws -> String {
        try paramsJson.withCString { json in
            try dynamicString { out, outLen, outWritten in
                kms_encode_erc20_approve(json, out, outLen, outWritten)
            }
        }
    }

    public static func encodeFundCalls(paramsJson: String) throws -> String {
        try paramsJson.withCString { json in
            try dynamicString { out, outLen, outWritten in
                kms_encode_fund_calls(json, out, outLen, outWritten)
            }
        }
    }

    public static func encodeTransferCalls(paramsJson: String) throws -> String {
        try paramsJson.withCString { json in
            try dynamicString { out, outLen, outWritten in
                kms_encode_transfer_calls(json, out, outLen, outWritten)
            }
        }
    }

    public static func encodeRolloverCalls(paramsJson: String) throws -> String {
        try paramsJson.withCString { json in
            try dynamicString { out, outLen, outWritten in
                kms_encode_rollover_calls(json, out, outLen, outWritten)
            }
        }
    }

    public static func encodeWithdrawCalls(paramsJson: String) throws -> String {
        try paramsJson.withCString { json in
            try dynamicString { out, outLen, outWritten in
                kms_encode_withdraw_calls(json, out, outLen, outWritten)
            }
        }
    }

    public static func encodeRagequitCalls(paramsJson: String) throws -> String {
        try paramsJson.withCString { json in
            try dynamicString { out, outLen, outWritten in
                kms_encode_ragequit_calls(json, out, outLen, outWritten)
            }
        }
    }
}

// MARK: - Starknet L1

/// A Starknet L1 signature scheme. The raw value is its tag on the wire.
public enum L1Scheme: UInt8, CaseIterable {
    case slhDsaSha2_128s = 1
    case slhBlake2s128s = 2
    case slhBlake2s128f = 3
    case slhDsaSha2_128f = 4
}

/// Starknet L1 keys, addresses and transaction authorizations. A public key,
/// an address and a transaction hash are 32 bytes.
extension Kms {
    private static func require32(_ bytes: [UInt8], _ what: String) throws {
        guard bytes.count == 32 else {
            throw KmsError.code(KMS_ERR_INVALID_INPUT, "\(what) must be 32 bytes")
        }
    }

    /// The public key of `scheme` for account `accountIndex` (below 2^31).
    public static func l1PublicKey(
        mnemonic: String,
        scheme: L1Scheme,
        accountIndex: UInt32,
        passphrase: String = ""
    ) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        let rc = mnemonic.withCString { m in
            passphrase.withCString { p in
                kms_l1_public_key(m, scheme.rawValue, accountIndex, p, &out)
            }
        }
        try check(rc)
        return out
    }

    /// The address of the account `publicKey` controls under the network's
    /// default account definition. Provisional, as the network's address is.
    public static func l1Address(scheme: L1Scheme, publicKey: [UInt8]) throws -> [UInt8] {
        try require32(publicKey, "A Starknet L1 public key")
        var out = [UInt8](repeating: 0, count: 32)
        try check(kms_l1_address(scheme.rawValue, publicKey, &out))
        return out
    }

    /// Signs `txHash` and returns the authorization a transaction carries:
    /// the scheme tag, the public key and the signature.
    ///
    /// Slow next to an elliptic-curve signature, and slowest under the two
    /// 128s schemes: call it off the main thread. The signature says the key
    /// approved these 32 bytes; what they stand for is the caller's to check.
    public static func l1AuthorizeTx(
        mnemonic: String,
        scheme: L1Scheme,
        accountIndex: UInt32,
        txHash: [UInt8],
        passphrase: String = ""
    ) throws -> [UInt8] {
        try require32(txHash, "A Starknet L1 transaction hash")
        var length = 0
        try check(kms_l1_authorization_len(scheme.rawValue, &length))
        var out = [UInt8](repeating: 0, count: length)
        var written = 0
        let rc = mnemonic.withCString { m in
            passphrase.withCString { p in
                kms_l1_authorize_tx(
                    m, scheme.rawValue, accountIndex, p, txHash, &out, out.count, &written)
            }
        }
        try check(rc)
        return Array(out.prefix(written))
    }

    /// Whether `authorization` is a valid authorization of `txHash`.
    ///
    /// `false` is for an invalid signature and for a malformed authorization
    /// of a known scheme. An authorization whose first byte is the tag of no
    /// scheme this library has throws: it cannot be judged.
    ///
    /// `true` says the key in the authorization signed this hash. It says
    /// nothing about whose key it is.
    public static func l1VerifyTx(authorization: [UInt8], txHash: [UInt8]) throws -> Bool {
        try require32(txHash, "A Starknet L1 transaction hash")
        guard !authorization.isEmpty else { return false }
        var valid: UInt8 = 0
        try check(kms_l1_verify_tx(authorization, authorization.count, txHash, &valid))
        return valid == 1
    }
}
