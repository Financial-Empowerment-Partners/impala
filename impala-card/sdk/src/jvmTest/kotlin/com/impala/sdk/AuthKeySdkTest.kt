package com.impala.sdk

import com.impala.applet.SecP256r1
import com.impala.applet.SecP384r1
import com.impala.sdk.apdu4j.ApduNames
import com.impala.sdk.apdu4j.BIBO
import com.impala.sdk.flows.CardAuthFlow
import com.impala.sdk.models.AuthCardKey
import com.impala.sdk.models.ImpalaCryptoException
import com.impala.sdk.models.ImpalaException
import com.impala.sdk.models.TransferProtocol
import com.impala.sdk.models.UserVerification
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The SDK side of the P-384 authentication key commands (applet 0.5,
 * `docs/pqc-p384.md` section 4) against a scripted transport: the exact
 * command bytes, how the answers are read, and the two AKEY messages as
 * golden vectors. The applet's side is in [P384InteropTest].
 *
 * The two AKEY literals are a shared fixture: the bridge rebuilds the same
 * messages to verify a card's registration, and `scripts/check-shared-vectors.sh`
 * greps each literal in every file that pins it. Change them on both sides or
 * not at all.
 */
class AuthKeySdkTest {
    private class Script(private val answers: MutableList<ByteArray>) : BIBO {
        val sent = mutableListOf<ByteArray>()
        override fun transceive(bytes: ByteArray?): ByteArray {
            sent += bytes!!
            return if (answers.size > 1) answers.removeAt(0) else answers[0]
        }
        override fun close() {}
    }

    private val ok = byteArrayOf(0x90.toByte(), 0x00)
    private fun sw(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun unhex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private companion object {
        /** The account and card id of the SKEY vectors (impala-bridge/src/sep10/binding.rs). */
        const val ACCOUNT = "00112233445566778899aabbccddeeff"
        const val CARD_ID = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"

        /** "IMPALA-AKEY:" */
        const val AKEY_TAG_HEX = "494d50414c412d414b45593a"

        /** AKEY_A (142 bytes): tag ‖ 0x01 ‖ ACCOUNT ‖ CARD_ID ‖ the P-384 generator as authPub. */
        const val AKEY_A_HEX =
            "494d50414c412d414b45593a0100112233445566778899aabbccddeeffa0a1a2a3a4a5a6a7a8a9aaabacadaeaf04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"

        /** AKEY_B (110 bytes): tag ‖ 0x02 ‖ ACCOUNT ‖ CARD_ID ‖ the P-256 generator as ecPub. */
        const val AKEY_B_HEX =
            "494d50414c412d414b45593a0200112233445566778899aabbccddeeffa0a1a2a3a4a5a6a7a8a9aaabacadaeaf046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    }

    private val authPub = byteArrayOf(0x04) + ByteArray(96) { (0x20 + it).toByte() }
    private val binding = byteArrayOf(0x30, 0x44) + ByteArray(68) { 0x11 }     // 70 bytes of DER
    private val proof = byteArrayOf(0x30, 0x66) + ByteArray(102) { 0x22 }      // 104 bytes of DER
    private fun keyResponse(bound: Boolean) =
        byteArrayOf(0x01) + authPub + (if (bound) TransferProtocol.padSlot72(binding) else ByteArray(72))
    private fun proofResponse(bound: Boolean) = if (bound) proof else ByteArray(104)

    // ------------------------------------------------------------------ golden vectors

    @Test
    fun `the AKEY messages are the documented bytes`() {
        val account = unhex(ACCOUNT)
        val cardId = unhex(CARD_ID)
        val a = AuthCardKey.bindingMessage(account, cardId, SecP384r1.G.copyOf())
        val b = AuthCardKey.proofMessage(account, cardId, SecP256r1.P_secp256r1.copyOf())
        assertEquals(AKEY_A_HEX, hex(a))
        assertEquals(AKEY_B_HEX, hex(b))
        assertEquals(142, a.size)
        assertEquals(110, b.size)
        assertEquals(Constants.AKEY_BINDING_MESSAGE_LENGTH.toInt(), a.size)
        assertEquals(Constants.AKEY_PROOF_MESSAGE_LENGTH.toInt(), b.size)
        // The layout, field by field.
        assertEquals(AKEY_TAG_HEX, hex(AuthCardKey.DOMAIN_TAG))
        assertEquals(AKEY_TAG_HEX + "01" + ACCOUNT + CARD_ID + hex(SecP384r1.G), hex(a))
        assertEquals(AKEY_TAG_HEX + "02" + ACCOUNT + CARD_ID + hex(SecP256r1.P_secp256r1), hex(b))
        assertContentEquals("IMPALA-AKEY:".encodeToByteArray(), a.copyOfRange(0, 12))
        // Its own domain: not the tag of any other message a card key signs.
        for (other in listOf("IMPALA-AUTH:", "IMPALA-APIN:", "IMPALA-XFER:", "IMPALA-CERT:", "IMPALA-SKEY:", "IMPALA-DKEY:")) {
            assertFalse(other.encodeToByteArray().contentEquals(AuthCardKey.DOMAIN_TAG), other)
        }
        // AKEY_B and SKEY_B differ in their tag alone (both end in the card's P-256 key), which is why the tag must.
        assertEquals(b.size, com.impala.sdk.models.StellarCardKey.proofMessage(account, cardId, SecP256r1.P_secp256r1.copyOf()).size)
        // Shapes that are not the documented ones are refused.
        assertFailsWith<IllegalArgumentException> { AuthCardKey.bindingMessage(account, cardId, ByteArray(97)) }                // not 04
        assertFailsWith<IllegalArgumentException> { AuthCardKey.bindingMessage(account, cardId, SecP256r1.P_secp256r1.copyOf()) } // a P-256 point
        assertFailsWith<IllegalArgumentException> { AuthCardKey.proofMessage(account, cardId, SecP384r1.G.copyOf()) }            // a P-384 point
        assertFailsWith<IllegalArgumentException> { AuthCardKey.proofMessage(account.copyOf(15), cardId, SecP256r1.P_secp256r1.copyOf()) }
        assertFailsWith<IllegalArgumentException> { AuthCardKey.bindingMessage(account, cardId.copyOf(17), SecP384r1.G.copyOf()) }
    }

    @Test
    fun `the applet's P-384 generator is the curve's`() {
        // SEC 2, section 2.5.1: the point the vectors above use as authPub.
        assertEquals(
            "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7" +
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
            hex(SecP384r1.G)
        )
        assertEquals(97, SecP384r1.G.size)
        // The JDK's secp384r1 agrees on every domain parameter.
        val spec = java.security.AlgorithmParameters.getInstance("EC").apply { init(java.security.spec.ECGenParameterSpec("secp384r1")) }
            .getParameterSpec(java.security.spec.ECParameterSpec::class.java)
        fun big(b: ByteArray) = java.math.BigInteger(1, b)
        assertEquals((spec.curve.field as java.security.spec.ECFieldFp).p, big(SecP384r1.P))
        assertEquals(spec.curve.a, big(SecP384r1.A))
        assertEquals(spec.curve.b, big(SecP384r1.B))
        assertEquals(spec.order, big(SecP384r1.N))
        assertEquals(spec.generator.affineX, big(SecP384r1.G.copyOfRange(1, 49)))
        assertEquals(spec.generator.affineY, big(SecP384r1.G.copyOfRange(49, 97)))
        assertEquals(1, spec.cofactor)
    }

    // ------------------------------------------------------------------ GET_AUTH_KEY

    @Test
    fun `getAuthKey sends the two parts and reads a bound key`() {
        val script = Script(mutableListOf(keyResponse(true) + ok, proofResponse(true) + ok))
        val key = ImpalaSDK(script).getAuthKey()!!
        assertEquals(2, script.sent.size)
        assertEquals("003c0000", hex(script.sent[0].copyOfRange(0, 4)), "P1 0x00: the key and its binding")
        assertEquals("003c0100", hex(script.sent[1].copyOfRange(0, 4)), "P1 0x01: the proof")
        assertContentEquals(authPub, key.publicKey)
        assertContentEquals(binding, key.bindingSignature)
        assertContentEquals(proof, key.proofSignature)
        assertTrue(key.isBound)
    }

    @Test
    fun `an unpersonalized card's key has no signatures, and a card without the key reads as null`() {
        val fresh = ImpalaSDK(Script(mutableListOf(keyResponse(false) + ok, proofResponse(false) + ok))).getAuthKey()!!
        assertContentEquals(authPub, fresh.publicKey)
        assertNull(fresh.bindingSignature)
        assertNull(fresh.proofSignature)
        assertFalse(fresh.isBound)

        // 623D: no P-384 on the card. 6D00: an applet before 0.5. Neither sends a second part.
        for (status in intArrayOf(0x623D, 0x6D00)) {
            val script = Script(mutableListOf(sw(status)))
            assertNull(ImpalaSDK(script).getAuthKey())
            assertEquals(1, script.sent.size)
        }
        // Any other refusal is an error, and so are answers of the wrong shape.
        assertEquals(0x6E00, assertFailsWith<ImpalaException> { ImpalaSDK(Script(mutableListOf(sw(0x6E00)))).getAuthKey() }.statusWord)
        assertEquals(0x623D, assertFailsWith<ImpalaException> { ImpalaSDK(Script(mutableListOf(keyResponse(true) + ok, sw(0x623D)))).getAuthKey() }.statusWord)
        assertFailsWith<ImpalaException> { ImpalaSDK(Script(mutableListOf(ByteArray(169) + ok, proofResponse(true) + ok))).getAuthKey() }
        assertFailsWith<ImpalaException> { ImpalaSDK(Script(mutableListOf(keyResponse(true) + ok, ByteArray(103) + ok))).getAuthKey() }
        assertFailsWith<ImpalaException> {
            ImpalaSDK(Script(mutableListOf((byteArrayOf(0x02) + authPub + ByteArray(72)) + ok, proofResponse(false) + ok))).getAuthKey()
        }
        assertFailsWith<IllegalArgumentException> { AuthCardKey.parse(ByteArray(170).also { it[0] = 1; it[1] = 2 }, ByteArray(104)) }
    }

    @Test
    fun `623D is a named status, a typed exception and an expected answer of GET_AUTH_KEY only`() {
        assertEquals("AUTH_KEY_MISSING", ApduNames.sw(0x623D))
        assertEquals("GET_AUTH_KEY", ApduNames.ins(0x00, 0x3C))
        assertEquals("SIGN_AUTH_384", ApduNames.ins(0x00, 0x3D))
        val e = ImpalaException.fromStatusWord(0x623D)
        assertIs<ImpalaCryptoException>(e)
        assertTrue(e.message!!.contains("623D"))
        assertTrue(ApduNames.isExpectedStatus(0x00, 0x3C, 0x623D))
        assertFalse(ApduNames.isExpectedStatus(0x00, 0x3D, 0x623D), "a refused signature is a failure")
        assertFalse(ApduNames.isExpectedStatus(0x00, 0x37, 0x623D))
        assertFalse(ApduNames.isExpectedStatus(0x00, 0x3C, 0x623C))
        assertTrue(ApduNames.isReadOnly(0x00, 0x3C))
        assertFalse(ApduNames.isReadOnly(0x00, 0x3D), "a read-only session never asks for a signature")
    }

    // ------------------------------------------------------------------ SIGN_AUTH_384

    @Test
    fun `signAuthChallenge384 and signPinProof384 send INS 3D with the form in P1`() {
        val challenge = ByteArray(32) { (it + 1).toByte() }
        val plain = Script(mutableListOf(proof + ok))
        assertContentEquals(proof, ImpalaSDK(plain).signAuthChallenge384(challenge).toByteArray())
        assertEquals("003d000020" + hex(challenge), hex(plain.sent.single().copyOfRange(0, 37)))
        val pin = Script(mutableListOf(proof + ok))
        assertContentEquals(proof, ImpalaSDK(pin).signPinProof384(challenge).toByteArray())
        assertEquals("003d010020" + hex(challenge), hex(pin.sent.single().copyOfRange(0, 37)))
        // The P-256 commands are what they were.
        val legacy = Script(mutableListOf(binding + ok))
        ImpalaSDK(legacy).signAuthChallenge(challenge)
        ImpalaSDK(legacy).signPinProof(challenge)
        assertEquals(listOf("00250000", "00250100"), legacy.sent.map { hex(it.copyOfRange(0, 4)) })

        // Nothing is sent for a challenge the card would refuse; an answer that cannot be a signature is an error.
        for (bad in listOf(0, 7, 65)) {
            val script = Script(mutableListOf(ok))
            assertFailsWith<IllegalArgumentException> { ImpalaSDK(script).signAuthChallenge384(ByteArray(bad)) }
            assertFailsWith<IllegalArgumentException> { ImpalaSDK(script).signPinProof384(ByteArray(bad)) }
            assertTrue(script.sent.isEmpty())
        }
        assertFailsWith<ImpalaException> { ImpalaSDK(Script(mutableListOf(ok))).signAuthChallenge384(challenge) }
        assertFailsWith<ImpalaException> { ImpalaSDK(Script(mutableListOf(ByteArray(105) + ok))).signAuthChallenge384(challenge) }
        assertEquals(0x623D, assertFailsWith<ImpalaException> { ImpalaSDK(Script(mutableListOf(sw(0x623D)))).signAuthChallenge384(challenge) }.statusWord)
    }

    // ------------------------------------------------------------------ the policy bit and the flow's choice

    @Test
    fun `policy bit 08 of GET_USER_VERIFICATION is the authentication key, and a card that has it signs twice`() {
        fun uv(policy: Int) = UserVerification.parse(byteArrayOf(0x01, policy.toByte(), 0x05, 0x00))
        assertFalse(uv(0x00).authKey)
        assertFalse(uv(0x07).authKey)
        assertTrue(uv(0x08).authKey)
        assertTrue(uv(0x0C).authKey && uv(0x0C).pinProvisioned && !uv(0x0C).signInPinRequired)
        assertFalse(CardAuthFlow.hasAuthKey(uv(0x04)))
        assertTrue(CardAuthFlow.hasAuthKey(uv(0x08)))
        assertFalse(CardAuthFlow.hasAuthKey(null))
        fun headers(script: Script) = script.sent.map { hex(it.copyOfRange(0, 4)) }

        val hexChallenge = "ab".repeat(32)
        // The card reports the key: GET_USER_VERIFICATION, SIGN_AUTH, then SIGN_AUTH_384, over the same challenge.
        val with = Script(mutableListOf(byteArrayOf(0x01, 0x0C, 0x05, 0x00) + ok, binding + ok, proof + ok))
        val both = CardAuthFlow.signBoth(ImpalaSDK(with), hexChallenge)
        assertEquals(hex(binding), both.signatureHex)
        assertEquals(hex(proof), both.signature384Hex)
        assertEquals(listOf("00390000", "00250000", "003d0000"), headers(with))
        assertContentEquals(with.sent[1].copyOfRange(4, 37), with.sent[2].copyOfRange(4, 37), "the same Lc and challenge")
        // It does not: SIGN_AUTH alone.
        val without = Script(mutableListOf(byteArrayOf(0x01, 0x04, 0x05, 0x00) + ok, binding + ok))
        val one = CardAuthFlow.signBoth(ImpalaSDK(without), hexChallenge)
        assertEquals(hex(binding), one.signatureHex)
        assertNull(one.signature384Hex)
        assertEquals(listOf("00390000", "00250000"), headers(without))
        // An applet before 0.4 (6D00 to GET_USER_VERIFICATION): SIGN_AUTH alone.
        val old = Script(mutableListOf(sw(0x6D00), binding + ok))
        assertNull(CardAuthFlow.signBoth(ImpalaSDK(old), hexChallenge).signature384Hex)
        assertEquals(listOf("00390000", "00250000"), headers(old))
        // The PIN proof is doubled the same way.
        val pinWith = Script(mutableListOf(byteArrayOf(0x01, 0x0C, 0x05, 0x01) + ok, binding + ok, proof + ok))
        val proofs = CardAuthFlow.signPinProofBoth(ImpalaSDK(pinWith), ByteArray(32))
        assertEquals(hex(binding) to hex(proof), proofs.signatureHex to proofs.signature384Hex)
        assertEquals(listOf("00390000", "00250100", "003d0100"), headers(pinWith))
        val pinWithout = Script(mutableListOf(byteArrayOf(0x01, 0x04, 0x05, 0x01) + ok, binding + ok))
        assertNull(CardAuthFlow.signPinProofBoth(ImpalaSDK(pinWithout), ByteArray(32)).signature384Hex)
        assertEquals(listOf("00390000", "00250100"), headers(pinWithout))
        // The read-back passed in: no GET_USER_VERIFICATION.
        val known = Script(mutableListOf(binding + ok, proof + ok))
        CardAuthFlow.signBoth(ImpalaSDK(known), hexChallenge, uv(0x0C))
        assertEquals(listOf("00250000", "003d0000"), headers(known))
        // The plain calls are the P-256 command alone, one exchange.
        val plain = Script(mutableListOf(binding + ok))
        assertEquals(hex(binding), CardAuthFlow.sign(ImpalaSDK(plain), hexChallenge))
        assertEquals(hex(binding), CardAuthFlow.signPinProof(ImpalaSDK(plain), ByteArray(32)))
        assertEquals(listOf("00250000", "00250100"), headers(plain))

        // 623D from SIGN_AUTH_384: the card has no key after all, the P-256 signature stands alone.
        val noKey = Script(mutableListOf(byteArrayOf(0x01, 0x0C, 0x05, 0x00) + ok, binding + ok, sw(0x623D)))
        val alone = CardAuthFlow.signBoth(ImpalaSDK(noKey), hexChallenge)
        assertEquals(hex(binding), alone.signatureHex)
        assertNull(alone.signature384Hex)
        // Any other refusal, of either command, is an error and nothing is returned.
        for (status in intArrayOf(0x6690, 0x6985, 0x6687, 0x6D00, 0x6683)) {
            val second = Script(mutableListOf(byteArrayOf(0x01, 0x0C, 0x05, 0x00) + ok, binding + ok, sw(status)))
            val e = assertFailsWith<com.impala.sdk.flows.CardFlowException> { CardAuthFlow.signBoth(ImpalaSDK(second), hexChallenge) }
            assertEquals("%04X".format(status), e.error.statusWordHex)
        }
        val first = Script(mutableListOf(byteArrayOf(0x01, 0x0C, 0x05, 0x00) + ok, sw(0x6690)))
        assertFailsWith<com.impala.sdk.flows.CardFlowException> { CardAuthFlow.signBoth(ImpalaSDK(first), hexChallenge) }
        assertEquals(listOf("00390000", "00250000"), headers(first), "SIGN_AUTH_384 is not tried after a refused SIGN_AUTH")
    }

    // ------------------------------------------------------------------ GET_PERSONALIZATION by length

    @Test
    fun `getPersonalization asks for the wide layout and reads either by its length`() {
        val wide = Script(mutableListOf(ByteArray(224) + ok))
        ImpalaSDK(wide).getPersonalization()
        assertEquals("00340200", hex(wide.sent.single().copyOfRange(0, 4)))
        // An applet before 0.5 ignores P1 and answers 159 bytes.
        val legacy = Script(mutableListOf(ByteArray(159) + ok))
        ImpalaSDK(legacy).getPersonalization()
        assertEquals("00340200", hex(legacy.sent.single().copyOfRange(0, 4)))
        // The legacy read asks for the legacy layout and takes nothing else.
        val plain = Script(mutableListOf(ByteArray(159) + ok))
        ImpalaSDK(plain).getLegacyPersonalization()
        assertEquals("00340000", hex(plain.sent.single().copyOfRange(0, 4)))
        assertFailsWith<ImpalaException> { ImpalaSDK(Script(mutableListOf(ByteArray(224) + ok))).getLegacyPersonalization() }
        for (bad in intArrayOf(158, 160, 223, 225)) {
            assertFailsWith<ImpalaException>("$bad bytes") { ImpalaSDK(Script(mutableListOf(ByteArray(bad) + ok))).getPersonalization() }
        }
        // An issuer algorithm the SDK does not know is an error, not a guess.
        assertFailsWith<ImpalaException> { ImpalaSDK(Script(mutableListOf(ByteArray(224).also { it[22] = 0x07 } + ok))).getPersonalization() }
    }
}
