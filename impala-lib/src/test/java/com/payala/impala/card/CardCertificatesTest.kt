package com.payala.impala.card

import com.impala.sdk.models.TransferProtocol
import com.impala.simulator.Jca
import com.impala.simulator.TestIssuer
import com.impala.simulator.personalizedCard
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CardCertificatesTest {
    private val issuer = TestIssuer()
    private val account = uuidBytes()
    private val card = personalizedCard(issuer, account)
    private val usdc = TransferProtocol.CURRENCY_USDC

    @Test
    fun `a card's certificate verifies under its issuer key`() {
        assertTrue(CardCertificates.verify(issuer.pub65, issuer.programId, account, usdc, card.pub65, card.cert))
    }

    @Test
    fun `a tampered certificate, another issuer or another field does not verify`() {
        val tampered = card.cert.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertFalse(CardCertificates.verify(issuer.pub65, issuer.programId, account, usdc, card.pub65, tampered))
        assertFalse(CardCertificates.verify(TestIssuer().pub65, issuer.programId, account, usdc, card.pub65, card.cert))
        assertFalse(CardCertificates.verify(issuer.pub65, TestIssuer.randomProgramId(), account, usdc, card.pub65, card.cert))
        assertFalse(CardCertificates.verify(issuer.pub65, issuer.programId, uuidBytes(), usdc, card.pub65, card.cert))
        assertFalse(CardCertificates.verify(issuer.pub65, issuer.programId, account, TransferProtocol.CURRENCY_XLM, card.pub65, card.cert))
    }

    @Test
    fun `malformed input is false, never an exception`() {
        assertFalse(CardCertificates.verify(ByteArray(65), issuer.programId, account, usdc, card.pub65, card.cert))
        assertFalse(CardCertificates.verify(issuer.pub65.copyOf(64), issuer.programId, account, usdc, card.pub65, card.cert))
        assertFalse(CardCertificates.verify(issuer.pub65, issuer.programId.copyOf(15), account, usdc, card.pub65, card.cert))
        assertFalse(CardCertificates.verify(issuer.pub65, issuer.programId, account, usdc, card.pub65, byteArrayOf(0x30, 0x00)))
        assertFalse(CardCertificates.verify(issuer.pub65, issuer.programId, account, usdc, card.pub65, ByteArray(0)))
    }

    // ── P-384 issuer: version-2 certificates (docs/pqc-p384.md §5.2) ──────────

    private val issuer384 = TestIssuer.p384()
    private val account384 = uuidBytes()
    private val card384 = personalizedCard(issuer384, account384)

    @Test
    fun `a card certified by a P-384 issuer verifies under the 97-byte key`() {
        assertEquals(97, issuer384.pub65.size)
        assertTrue(card384.cert.size in 8..104)
        assertTrue(CardCertificates.verify(issuer384.pub65, issuer384.programId, account384, usdc, card384.pub65, card384.cert))
        // it is ECDSA P-384 / SHA-384 over the version-2 message, and the certified key is the card's P-256 key
        val v2 = TransferProtocol.certMessage(issuer384.programId, account384, usdc, card384.pub65, TransferProtocol.CERT_VERSION_P384)
        assertEquals(0x02, v2[12].toInt())
        assertEquals(65, card384.pub65.size)
        assertTrue(Jca.verifyP384(issuer384.keys.public, v2, card384.cert))
    }

    @Test
    fun `a tampered version-2 certificate, another issuer or another field does not verify`() {
        val tampered = card384.cert.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertFalse(CardCertificates.verify(issuer384.pub65, issuer384.programId, account384, usdc, card384.pub65, tampered))
        assertFalse(CardCertificates.verify(TestIssuer.p384().pub65, issuer384.programId, account384, usdc, card384.pub65, card384.cert))
        assertFalse(CardCertificates.verify(issuer384.pub65, TestIssuer.randomProgramId(), account384, usdc, card384.pub65, card384.cert))
        assertFalse(CardCertificates.verify(issuer384.pub65, issuer384.programId, uuidBytes(), usdc, card384.pub65, card384.cert))
        assertFalse(CardCertificates.verify(issuer384.pub65, issuer384.programId, account384, TransferProtocol.CURRENCY_XLM, card384.pub65, card384.cert))
        assertFalse(CardCertificates.verify(issuer384.pub65, issuer384.programId, account384, usdc, card.pub65, card384.cert))
    }

    @Test
    fun `the certificate version follows the issuer key - a version-1 certificate is refused under a P-384 key`() {
        // The P-384 issuer's own key signing the version-1 message (with SHA-384, and with SHA-256):
        // a real signature by the right key, over the wrong version. Refused.
        val v1 = TransferProtocol.certMessage(issuer384.programId, account384, usdc, card384.pub65)
        assertEquals(0x01, v1[12].toInt())
        val v1ByP384 = Jca.signP384(issuer384.keys.private, v1)
        assertTrue("the signature itself is good", Jca.verifyP384(issuer384.keys.public, v1, v1ByP384))
        assertFalse(CardCertificates.verify(issuer384.pub65, issuer384.programId, account384, usdc, card384.pub65, v1ByP384))
        val v2WithSha256 = java.security.Signature.getInstance("SHA256withECDSA").run {
            initSign(issuer384.keys.private)
            update(TransferProtocol.certMessage(issuer384.programId, account384, usdc, card384.pub65, TransferProtocol.CERT_VERSION_P384))
            sign()
        }
        assertFalse("SHA-384 is part of version 2", CardCertificates.verify(issuer384.pub65, issuer384.programId, account384, usdc, card384.pub65, v2WithSha256))

        // And the reverse: a P-256 issuer signing the version-2 message is not a version-1 certificate.
        val v2ByP256 = Jca.signP256(issuer.keys.private, TransferProtocol.certMessage(issuer.programId, account, usdc, card.pub65, TransferProtocol.CERT_VERSION_P384))
        assertFalse(CardCertificates.verify(issuer.pub65, issuer.programId, account, usdc, card.pub65, v2ByP256))

        // A card of one issuer is nothing under the other issuer's key, whatever the curve.
        assertFalse(CardCertificates.verify(issuer384.pub65, issuer.programId, account, usdc, card.pub65, card.cert))
        assertFalse(CardCertificates.verify(issuer.pub65, issuer384.programId, account384, usdc, card384.pub65, card384.cert))
    }

    @Test
    fun `malformed P-384 input is false, never an exception`() {
        assertFalse(CardCertificates.verify(ByteArray(97), issuer384.programId, account384, usdc, card384.pub65, card384.cert))
        assertFalse(CardCertificates.verify(ByteArray(97).also { it[0] = 0x04 }, issuer384.programId, account384, usdc, card384.pub65, card384.cert))
        assertFalse(CardCertificates.verify(issuer384.pub65.copyOf(96), issuer384.programId, account384, usdc, card384.pub65, card384.cert))
        assertFalse(CardCertificates.verify(issuer384.pub65 + 0, issuer384.programId, account384, usdc, card384.pub65, card384.cert))
        assertFalse(CardCertificates.verify(issuer384.pub65, issuer384.programId, account384, usdc, card384.pub65, byteArrayOf(0x30, 0x00)))
        // longer than a P-384 DER signature can be (104): refused by length
        assertFalse(CardCertificates.verify(issuer384.pub65, issuer384.programId, account384, usdc, card384.pub65, card384.cert + ByteArray(105 - card384.cert.size)))
        // a P-256 certificate may not exceed 72 bytes either
        assertFalse(CardCertificates.verify(issuer.pub65, issuer.programId, account, usdc, card.pub65, card.cert + ByteArray(73 - card.cert.size)))
    }

    @Test
    fun `the certificate id is SHA-256 of the message for both versions, and the issuer alg follows the key length`() {
        val sha = java.security.MessageDigest.getInstance("SHA-256")
        assertEquals(
            sha.digest(TransferProtocol.certMessage(issuer.programId, account, usdc, card.pub65)).toList(),
            CardCertificates.certId(issuer.pub65.size, issuer.programId, account, usdc, card.pub65).toList()
        )
        assertEquals(
            sha.digest(TransferProtocol.certMessage(issuer384.programId, account384, usdc, card384.pub65, TransferProtocol.CERT_VERSION_P384)).toList(),
            CardCertificates.certId(issuer384.pub65.size, issuer384.programId, account384, usdc, card384.pub65).toList()
        )
        assertEquals("p256", CardCertificates.issuerAlg(65))
        assertEquals("p384", CardCertificates.issuerAlg(97))
        assertEquals(null, CardCertificates.issuerAlg(64))
        assertEquals(issuer.alg, CardCertificates.issuerAlg(issuer.pub65.size))
        assertEquals(issuer384.alg, CardCertificates.issuerAlg(issuer384.pub65.size))
        // a P-384 key has a fingerprint of the same shape
        assertTrue(CardCertificates.fingerprint(issuer384.pub65).matches(Regex("""[0-9a-f]{2}(:[0-9a-f]{2}){9}""")))
    }

    @Test
    fun `fingerprint is the first 10 bytes of sha256 as colon-separated lower-case hex`() {
        val fp = CardCertificates.fingerprint(issuer.pub65)
        assertTrue(fp, fp.matches(Regex("""[0-9a-f]{2}(:[0-9a-f]{2}){9}""")))
        val sha = java.security.MessageDigest.getInstance("SHA-256").digest(issuer.pub65)
        assertEquals(sha.copyOf(10).joinToString(":") { "%02x".format(it) }, fp)
        assertNotEquals(fp, CardCertificates.fingerprint(card.pub65))
    }
}
