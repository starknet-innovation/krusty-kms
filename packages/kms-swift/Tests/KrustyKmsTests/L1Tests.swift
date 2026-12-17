import CryptoKit
import Foundation
import KrustyKms
import XCTest

final class L1Tests: XCTestCase {
    private struct Wallet: Decodable {
        let mnemonic: String
        let passphrase: String
        let account_index: UInt32
        let tag: UInt32
        let tx_hash: String
        let public_key: String
        let address: String
        let authorization_sha256: String
    }

    private struct Vector: Decodable {
        let name: String
        let body: String
        let hash: String
        let guardian_tag: UInt32
        let signed_sha256: String
    }

    private func fixture(_ key: String) throws -> Data {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        let path = "crates/kms/tests/fixtures/l1_\(key)_vectors.json"
        return try Data(contentsOf: root.appendingPathComponent(path))
    }

    private func hex(_ bytes: some Sequence<UInt8>) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func sha256(_ bytes: [UInt8]) -> String {
        hex(SHA256.hash(data: Data(bytes)))
    }

    func testWalletsAgainstPublicReference() throws {
        let wallets = try JSONDecoder().decode([Wallet].self, from: fixture("wallet"))
        XCTAssertEqual(wallets.count, 4)
        for w in wallets {
            let key = try Kms.l1PublicKey(
                mnemonic: w.mnemonic, passphrase: w.passphrase, tag: w.tag,
                accountIndex: w.account_index)
            XCTAssertEqual(hex(key), w.public_key)
            XCTAssertEqual(try hex(Kms.l1Address(tag: w.tag, publicKey: key)), w.address)
            let hash = [UInt8](repeating: 17, count: 32)
            XCTAssertEqual(hex(hash), w.tx_hash)
            var auth = try Kms.authorizeL1Transaction(
                mnemonic: w.mnemonic, passphrase: w.passphrase, tag: w.tag,
                accountIndex: w.account_index, hash: hash)
            XCTAssertEqual(sha256(auth), w.authorization_sha256)
            XCTAssertTrue(try Kms.verifyL1Authorization(authorization: auth, hash: hash))
            auth[auth.count - 1] ^= 1
            XCTAssertFalse(try Kms.verifyL1Authorization(authorization: auth, hash: hash))
        }
    }

    func testTransactionsAgainstPublicLedger() throws {
        let rows = try JSONDecoder().decode([Vector].self, from: fixture("devnet"))
        let requests = try JSONSerialization.jsonObject(with: fixture("request"))
        let inputs = try XCTUnwrap(requests as? [String: Any])
        let words = try JSONDecoder().decode([Wallet].self, from: fixture("wallet"))[2].mnemonic
        XCTAssertEqual(rows.count, 11)
        func json(_ object: Any) throws -> String {
            String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
        }
        let definitions = try XCTUnwrap(
            JSONSerialization.jsonObject(with: fixture("definition")) as? [[String: Any]])
        XCTAssertEqual(definitions.count, 2)
        for definition in definitions {
            let request = try json(XCTUnwrap(definition["request"]))
            let encoded = try Kms.l1DevnetEncodeDefinition(definitionJson: request)
            XCTAssertEqual(hex(encoded), try XCTUnwrap(definition["encoded"] as? String))
        }
        for row in rows {
            let input = try XCTUnwrap(inputs[row.name] as? [String: Any])
            let body = try Kms.l1DevnetEncodeBody(bodyJson: json(input))
            XCTAssertEqual(hex(body), row.body)
            let hash = try Kms.l1DevnetTransactionHash(body: body)
            XCTAssertEqual(hex(hash), row.hash)
            let set = try XCTUnwrap(input["signer_set"] as? String)
            func sign(_ tag: UInt32, _ index: UInt32) throws -> [UInt8] {
                try Kms.authorizeL1Transaction(
                    mnemonic: words, tag: tag, accountIndex: index, hash: hash)
            }
            let signed = try Kms.l1DevnetEncodeTransaction(
                body: body, owner: set == "guardian" ? nil : sign(3, 0),
                guardian: set == "owner" ? nil : sign(row.guardian_tag, 1))
            XCTAssertEqual(sha256(signed), row.signed_sha256)
            XCTAssertThrowsError(
                try Kms.l1DevnetEncodeTransaction(body: body, owner: nil, guardian: nil))
        }
    }

    func testInvalidLengthsUnknownTagsAndNul() throws {
        let words = try JSONDecoder().decode([Wallet].self, from: fixture("wallet"))[0].mnemonic
        let hash = [UInt8](repeating: 17, count: 32)
        XCTAssertThrowsError(try Kms.l1Address(tag: 259, publicKey: hash))
        XCTAssertThrowsError(try Kms.l1Address(tag: 3, publicKey: [0]))
        XCTAssertThrowsError(try Kms.l1PublicKey(mnemonic: words, tag: 3, accountIndex: 1 << 31))
        XCTAssertThrowsError(try Kms.l1PublicKey(mnemonic: words,
            passphrase: String(repeating: "é", count: 2049), tag: 3, accountIndex: 0))
        XCTAssertThrowsError(try Kms.l1DevnetEncodeBody(bodyJson: "{}"))
        XCTAssertThrowsError(try Kms.verifyL1Authorization(authorization: [99], hash: hash))
        XCTAssertFalse(try Kms.verifyL1Authorization(authorization: [], hash: hash))
        XCTAssertNotEqual(
            try Kms.l1PublicKey(mnemonic: words, passphrase: "a\0b", tag: 3, accountIndex: 0),
            try Kms.l1PublicKey(mnemonic: words, passphrase: "a", tag: 3, accountIndex: 0))
    }
}
