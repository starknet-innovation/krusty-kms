package io.krustykms

import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import java.io.File
import java.security.MessageDigest
import java.util.HexFormat

@EnabledIfEnvironmentVariable(named = "KMS_JNI_DIR", matches = ".+")
class L1Test {
    private fun fixture(key: String): Any =
        JsonSlurper().parse(File("../../crates/kms/tests/fixtures/l1_${key}_vectors.json"), "UTF-8")

    private val wallets = fixture("wallet") as List<*>
    private val words = (wallets[0] as Map<*, *>)["mnemonic"] as String
    private val hex = HexFormat.of()

    private fun digest(data: ByteArray): String =
        hex.formatHex(MessageDigest.getInstance("SHA-256").digest(data))

    @Test
    fun everySchemeMatchesItsPublicWallet() {
        assertEquals(4, wallets.size)
        for (item in wallets) {
            val record = item as Map<*, *>
            val tag = record["tag"] as Int
            val index = record["account_index"] as Int
            val password = record["passphrase"] as String
            val hash = hex.parseHex(record["tx_hash"] as String)
            val key = l1PublicKey(words, password, tag, index)
            assertEquals(record["public_key"], hex.formatHex(key))
            assertEquals(record["address"], hex.formatHex(l1Address(tag, key)))
            val auth = authorizeL1Transaction(words, password, tag, index, hash)
            assertEquals(record["authorization_sha256"], digest(auth))
            assertTrue(verifyL1Authorization(auth, hash))
            auth[auth.lastIndex] = (auth.last().toInt() xor 1).toByte()
            assertFalse(verifyL1Authorization(auth, hash))
        }
    }

    @Test
    fun actionsAndRolesMatchThePublicNode() {
        val requests = fixture("request") as Map<*, *>
        val vectors = fixture("devnet") as List<*>
        assertEquals(11, vectors.size)
        val definitions = fixture("definition") as List<*>
        assertEquals(2, definitions.size)
        for (item in definitions) {
            val record = item as Map<*, *>
            val encoded = l1DevnetEncodeDefinition(JsonOutput.toJson(record["request"]))
            assertEquals(record["encoded"], hex.formatHex(encoded))
        }
        for (item in vectors) {
            val vector = item as Map<*, *>
            val request = requests[vector["name"]] as Map<*, *>
            val body = l1DevnetEncodeBody(JsonOutput.toJson(request))
            val hash = l1DevnetTransactionHash(body)
            assertEquals(vector["body"], hex.formatHex(body))
            assertEquals(vector["hash"], hex.formatHex(hash))
            fun sign(tag: Int, index: Int) = authorizeL1Transaction(words, null, tag, index, hash)
            val owner = if (request["signer_set"] == "guardian") null else sign(3, 0)
            val guardian = if (request["signer_set"] == "owner") null
                else sign(vector["guardian_tag"] as Int, 1)
            val transaction = l1DevnetEncodeTransaction(body, owner, guardian)
            assertEquals(vector["signed_sha256"], digest(transaction))
            assertThrows(KmsException::class.java) { l1DevnetEncodeTransaction(body, null, null) }
        }
    }

    @Test
    fun rejectInvalidInputBeforeNarrowingOrCopying() {
        val hash = ByteArray(32)
        for (tag in listOf(-1, 0, 5, 259)) {
            assertThrows(KmsException::class.java) { l1Address(tag, hash) }
        }
        for (value in listOf("\uD800", "\uDC00", "x".repeat(4097), "é".repeat(2049))) {
            assertThrows(KmsException::class.java) { l1PublicKey(words, value, 3, 0) }
        }
        assertThrows(KmsException::class.java) { l1PublicKey(words, null, 3, -1) }
        assertThrows(KmsException::class.java) { l1Address(3, ByteArray(31)) }
        assertThrows(KmsException::class.java) { l1DevnetEncodeBody("{}") }
        assertThrows(KmsException::class.java) {
            authorizeL1Transaction(words, null, 3, 0, ByteArray(0))
        }
        assertThrows(KmsException::class.java) { verifyL1Authorization(byteArrayOf(0), hash) }
        assertThrows(KmsException::class.java) { verifyL1Authorization(ByteArray(17122), hash) }
        assertFalse(verifyL1Authorization(byteArrayOf(), hash))
        assertArrayEquals(
            l1PublicKey(words, "café🔐", 4, 0),
            l1PublicKey(words, "cafe\u0301🔐", 4, 0),
        )
        val withNul = l1PublicKey(words, "a\u0000b", 3, 0)
        assertFalse(withNul.contentEquals(l1PublicKey(words, "a", 3, 0)))
    }
}
