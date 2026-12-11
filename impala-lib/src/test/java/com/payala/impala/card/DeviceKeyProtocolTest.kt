package com.payala.impala.card

import com.impala.simulator.Jca
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The signature-suite table and the device-key assertion message
 * (`docs/pqc-p384.md` §2 and §3.2), pinned against the bridge's bytes.
 */
class DeviceKeyProtocolTest {
    private val account = "00112233-4455-6677-8899-aabbccddeeff"
    private val challenge = ByteArray(32) { 0x07 }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    @Test
    fun `the suite table is the bridge's`() {
        // id, wire name, public key length: impala-bridge/src/sigsuite.rs
        assertEquals(
            listOf(
                Triple(0x01, "p256", 65),
                Triple(0x02, "p384", 97),
                Triple(0x44, "p384-mldsa44", 1409),
                Triple(0x65, "p384-mldsa65", 2049),
                Triple(0x87, "p384-mldsa87", 2689)
            ),
            SignatureSuite.values().map { Triple(it.id.toInt() and 0xFF, it.wireName, it.publicKeyLength) }
        )
        assertEquals(130, SignatureSuite.P256.publicKeyHexLength)
        assertEquals(194, SignatureSuite.P384.publicKeyHexLength)
        for (suite in SignatureSuite.values()) {
            assertEquals(suite, SignatureSuite.fromName(suite.wireName))
            assertEquals(suite, SignatureSuite.fromId(suite.id))
            assertEquals(suite.wireName, suite.toString())
        }
        // exact names only
        for (name in listOf("P384", "p-384", "p384 ", "", "mldsa65", "p521")) assertNull(name, SignatureSuite.fromName(name))
        assertNull(SignatureSuite.fromName(null))
        assertNull(SignatureSuite.fromId(0x03))
        // a key listed without `alg` is from before the suites: p256; an unknown name is unknown, not p256
        assertEquals(SignatureSuite.P256, SignatureSuite.ofListedKey(null))
        assertEquals(SignatureSuite.P384_MLDSA65, SignatureSuite.ofListedKey("p384-mldsa65"))
        assertNull(SignatureSuite.ofListedKey("p521"))
    }

    @Test
    fun `only p256 and p384 are keys this library makes, and the hybrids are display only`() {
        assertEquals(listOf(SignatureSuite.P256, SignatureSuite.P384), SignatureSuite.values().filter { it.androidKeystore })
        assertEquals(
            listOf(SignatureSuite.P384_MLDSA44, SignatureSuite.P384_MLDSA65, SignatureSuite.P384_MLDSA87),
            SignatureSuite.values().filter { it.isHybrid }
        )
        assertEquals(listOf(0, 0, 44, 65, 87), SignatureSuite.values().map { it.mlDsaLevel })
        assertEquals("secp256r1", DeviceKeys.curveName(SignatureSuite.P256))
        assertEquals("secp384r1", DeviceKeys.curveName(SignatureSuite.P384))
        assertEquals("SHA256withECDSA", DeviceKeys.signatureAlgorithm(SignatureSuite.P256))
        assertEquals("SHA384withECDSA", DeviceKeys.signatureAlgorithm(SignatureSuite.P384))
        for (hybrid in SignatureSuite.values().filter { it.isHybrid }) {
            assertThrows(IllegalArgumentException::class.java) { DeviceKeys.curveName(hybrid) }
            assertThrows(IllegalArgumentException::class.java) { DeviceKeys.signatureAlgorithm(hybrid) }
            // generation refuses before the keystore is asked for anything
            assertThrows(IllegalArgumentException::class.java) { DeviceKeys.generate("alias", false, hybrid) }
        }
    }

    @Test
    fun `the p256 message is the 78-byte version 1 layout, byte for byte`() {
        // The bridge's vector (impala-bridge/src/mfa/mod.rs): account, purpose 2, challenge 07 x 32.
        val expected = "494d50414c412d444b45593a0102e34f7b59834d35a6dcb646f99b7d856df3ffbc955cece7c90714d137057036800707070707070707070707070707070707070707070707070707070707070707"
        val v1 = DeviceKeyProtocol.message(DeviceKeyProtocol.PURPOSE_STEP_UP, account, challenge)
        assertEquals(expected, hex(v1))
        assertEquals(DeviceKeyProtocol.MESSAGE_LENGTH, v1.size)
        // naming the suite changes nothing for p256
        assertArrayEquals(v1, DeviceKeyProtocol.message(SignatureSuite.P256, DeviceKeyProtocol.PURPOSE_STEP_UP, account, challenge))
    }

    @Test
    fun `the version 2 message matches the shared vector`() {
        // Account 00112233-4455-6677-8899-aabbccddeeff, purpose 2, challenge 07 x 32, suite p384-mldsa65 (0x65).
        // One line: scripts/check-shared-vectors.sh greps for it verbatim.
        val shared = "494d50414c412d444b45593a026502e742fbe6763496369feafa795060347c187ce29819f57635765d812546e13dfc8215f2fccc2c2b55b155fdffeef73a8a0707070707070707070707070707070707070707070707070707070707070707"
        val v2 = DeviceKeyProtocol.message(SignatureSuite.P384_MLDSA65, DeviceKeyProtocol.PURPOSE_STEP_UP, account, challenge)
        assertEquals(shared, hex(v2))
        assertEquals(DeviceKeyProtocol.MESSAGE_V2_LENGTH, v2.size)
        assertEquals(12 + 1 + 1 + 1 + 48 + 32, v2.size)
    }

    @Test
    fun `every suite but p256 signs version 2 and names itself in it`() {
        val accountHash = MessageDigest.getInstance("SHA-384").digest(account.toByteArray())
        for (suite in SignatureSuite.values().filter { it != SignatureSuite.P256 }) {
            val msg = DeviceKeyProtocol.message(suite, DeviceKeyProtocol.PURPOSE_CARD_SIGN_IN, account, challenge)
            assertEquals(suite.wireName, 95, msg.size)
            assertEquals("IMPALA-DKEY:", String(msg.copyOfRange(0, 12)))
            assertEquals(DeviceKeyProtocol.VERSION_2, msg[12])
            assertEquals(suite.id, msg[13])
            assertEquals(DeviceKeyProtocol.PURPOSE_CARD_SIGN_IN, msg[14])
            assertArrayEquals(accountHash, msg.copyOfRange(15, 63))
            assertArrayEquals(challenge, msg.copyOfRange(63, 95))
        }
        // two suites never sign the same bytes: the ECDSA half of a hybrid assertion is not a p384 assertion
        val messages = SignatureSuite.values().map { hex(DeviceKeyProtocol.message(it, DeviceKeyProtocol.PURPOSE_STEP_UP, account, challenge)) }
        assertEquals(messages.size, messages.toSet().size)
        assertThrows(IllegalArgumentException::class.java) {
            DeviceKeyProtocol.message(SignatureSuite.P384, DeviceKeyProtocol.PURPOSE_STEP_UP, account, ByteArray(31))
        }
        assertThrows(IllegalArgumentException::class.java) {
            DeviceKeyProtocol.message(DeviceKeyProtocol.PURPOSE_STEP_UP, account, ByteArray(33))
        }
    }

    @Test
    fun `a p384 device key signs the version 2 message and verifies with SHA-384 only`() {
        val key = Jca.genP384()
        val point = DeviceKeys.uncompressed(key.public as ECPublicKey)
        assertEquals(SignatureSuite.P384.publicKeyLength, point.size)
        assertEquals(0x04, point[0].toInt())
        assertArrayEquals(Jca.uncompressedPoint(key.public as ECPublicKey), point)
        assertEquals(SignatureSuite.P384, DeviceKeys.suiteOfCurve(key.public as ECPublicKey))

        val message = DeviceKeyProtocol.message(SignatureSuite.P384, DeviceKeyProtocol.PURPOSE_ENROLL, account, challenge)
        val der = java.security.Signature.getInstance(DeviceKeys.signatureAlgorithm(SignatureSuite.P384)).run {
            initSign(key.private); update(message); sign()
        }
        assertTrue(der.size in 8..104)
        // verified the way the bridge does: from the 97-byte point, ECDSA P-384 / SHA-384, over the rebuilt message
        val pub = Jca.jcaPublicKey384(point)
        assertTrue(Jca.verifyP384(pub, message, der))
        // not over the p256 layout, another purpose, another account or another suite's message
        assertFalse(Jca.verifyP384(pub, DeviceKeyProtocol.message(DeviceKeyProtocol.PURPOSE_ENROLL, account, challenge), der))
        assertFalse(Jca.verifyP384(pub, DeviceKeyProtocol.message(SignatureSuite.P384, DeviceKeyProtocol.PURPOSE_STEP_UP, account, challenge), der))
        assertFalse(Jca.verifyP384(pub, DeviceKeyProtocol.message(SignatureSuite.P384, DeviceKeyProtocol.PURPOSE_ENROLL, "someone-else", challenge), der))
        assertFalse(Jca.verifyP384(pub, DeviceKeyProtocol.message(SignatureSuite.P384_MLDSA65, DeviceKeyProtocol.PURPOSE_ENROLL, account, challenge), der))
    }

    @Test
    fun `a p256 key encodes as a 65-byte point`() {
        val key = Jca.genP256()
        val point = DeviceKeys.uncompressed(key.public as ECPublicKey)
        assertEquals(65, point.size)
        assertArrayEquals(Jca.uncompressedPoint(key.public as ECPublicKey), point)
        assertEquals(SignatureSuite.P256, DeviceKeys.suiteOfCurve(key.public as ECPublicKey))
    }
}
