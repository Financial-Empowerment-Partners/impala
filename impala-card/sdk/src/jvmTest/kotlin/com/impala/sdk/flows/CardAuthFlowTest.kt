package com.impala.sdk.flows

import com.impala.sdk.ImpalaSDK
import com.impala.simulator.Jca
import com.impala.simulator.SimulatorBibo
import com.impala.simulator.TestIssuer
import com.impala.simulator.personalizedCard
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class CardAuthFlowTest {
    @Test
    fun `signature over the bridge challenge verifies host-side over IMPALA-AUTH prefix + account + challenge`() {
        val account = uuidBytes()
        val card = personalizedCard(TestIssuer(), account)
        val identity = CardIdentity.read(card.sdk)
        assertEquals(UuidBytes.format(account), identity.accountUuid)
        assertEquals(130, identity.pubKeyHex.length)
        assertEquals(32, identity.wireCardId.length)

        val challengeHex = "a1".repeat(32)
        val sigHex = CardAuthFlow.sign(card.sdk, challengeHex)
        assertEquals(sigHex, sigHex.lowercase())
        val msg = "IMPALA-AUTH:".encodeToByteArray() + account + Hex.decode(challengeHex)
        assertTrue(Jca.verifyP256(Jca.jcaPublicKey(identity.pubKey), msg, Hex.decode(sigHex)))
        // Applet 0.5 on a card with P-384: the identity carries the authentication key too.
        assertTrue(identity.hasAuthKey)
        assertEquals(194, identity.authPubKeyHex!!.length)
    }

    @Test
    fun `a card with an authentication key signs the same challenge twice, P-256 first, and each signature verifies under its own key`() {
        val account = uuidBytes()
        val card = personalizedCard(TestIssuer(), account)
        val sent = mutableListOf<String>()
        card.bibo.debugTrace = { c, _ -> sent += "%02X%02X".format(c[1].toInt() and 0xFF, c[2].toInt() and 0xFF) }
        val uv = card.sdk.getUserVerification()!!
        assertTrue(uv.authKey && CardAuthFlow.hasAuthKey(uv))
        assertTrue(!CardAuthFlow.hasAuthKey(null), "an applet before 0.4 has no read-back and no key")
        val challengeHex = "b2".repeat(32)
        val challenge = Hex.decode(challengeHex)
        val p256 = Jca.jcaPublicKey(card.pub65)
        val p384 = Jca.jcaPublicKey384(card.sdk.getAuthKey()!!.publicKey)
        fun fails(check: () -> Boolean) = !runCatching(check).getOrDefault(false)

        // Sign-in: GET_USER_VERIFICATION, SIGN_AUTH, SIGN_AUTH_384, in that order.
        sent.clear()
        val both = CardAuthFlow.signBoth(card.sdk, challengeHex)
        assertEquals(listOf("3900", "2500", "3D00"), sent)
        val message = "IMPALA-AUTH:".encodeToByteArray() + account + challenge
        assertTrue(both.hasP384)
        assertTrue(Jca.verifyP256(p256, message, Hex.decode(both.signatureHex)), "signature: P-256 / SHA-256")
        assertTrue(Jca.verifyP384(p384, message, Hex.decode(both.signature384Hex!!)), "signature_p384: P-384 / SHA-384")
        assertTrue(fails { Jca.verifyP384(p384, message, Hex.decode(both.signatureHex)) } && fails { Jca.verifyP256(p256, message, Hex.decode(both.signature384Hex!!)) })
        assertEquals(both.signature384Hex, both.signature384Hex!!.lowercase())
        // With the read-back in hand: the two signing commands and nothing else.
        sent.clear()
        CardAuthFlow.signBoth(card.sdk, challengeHex, uv)
        assertEquals(listOf("2500", "3D00"), sent)
        // The P-256-only call is one exchange, as it always was.
        sent.clear()
        CardAuthFlow.sign(card.sdk, challengeHex)
        assertEquals(listOf("2500"), sent)

        // The PIN proof is doubled the same way, under its own tag, and only with the PIN verified.
        val unverified = assertFailsWith<CardFlowException> { CardAuthFlow.signPinProofBoth(card.sdk, challenge) }
        assertEquals("6690", unverified.error.statusWordHex)
        card.sdk.verifyUserPin("1111")
        sent.clear()
        val proofs = CardAuthFlow.signPinProofBoth(card.sdk, challenge)
        assertEquals(listOf("3900", "2501", "3D01"), sent)
        val proofMessage = "IMPALA-APIN:".encodeToByteArray() + account + challenge
        assertTrue(Jca.verifyP256(p256, proofMessage, Hex.decode(proofs.signatureHex)))
        assertTrue(Jca.verifyP384(p384, proofMessage, Hex.decode(proofs.signature384Hex!!)))
        assertTrue(!Jca.verifyP384(p384, message, Hex.decode(proofs.signature384Hex!!)), "a PIN proof is not a sign-in signature")
        sent.clear()
        CardAuthFlow.signPinProofBoth(card.sdk, challenge, uv)
        assertEquals(listOf("2501", "3D01"), sent)
        sent.clear()
        assertTrue(Jca.verifyP256(p256, proofMessage, Hex.decode(CardAuthFlow.signPinProof(card.sdk, challenge))))
        assertEquals(listOf("2501"), sent)
    }

    @Test
    fun `a card without an authentication key signs once, and a refusal is never dropped`() {
        val account = uuidBytes()
        val card = personalizedCard(TestIssuer(), account, platform = com.impala.jcardsim.jc31.CardPlatform.JC305_NO_P384)
        val identity = CardIdentity.read(card.sdk)
        assertEquals(null, identity.authKey)
        assertEquals(null, identity.authPubKeyHex)
        val sent = mutableListOf<String>()
        card.bibo.debugTrace = { c, _ -> sent += "%02X%02X".format(c[1].toInt() and 0xFF, c[2].toInt() and 0xFF) }
        val challengeHex = "a1".repeat(32)
        val msg = "IMPALA-AUTH:".encodeToByteArray() + account + Hex.decode(challengeHex)
        val only = CardAuthFlow.signBoth(card.sdk, challengeHex)
        assertEquals(listOf("3900", "2500"), sent, "no SIGN_AUTH_384 for a card that does not report the key")
        assertEquals(null, only.signature384Hex)
        assertTrue(!only.hasP384)
        assertTrue(Jca.verifyP256(Jca.jcaPublicKey(identity.pubKey), msg, Hex.decode(only.signatureHex)))
        card.sdk.verifyUserPin("1111")
        assertEquals(null, CardAuthFlow.signPinProofBoth(card.sdk, Hex.decode(challengeHex)).signature384Hex)

        // A read-back that claims the key on a card without one: SIGN_AUTH_384 answers 623D and
        // the result is the P-256 signature alone.
        val claimed = com.impala.sdk.models.UserVerification(false, false, true, false, 5, authKey = true)
        sent.clear()
        val fallback = CardAuthFlow.signBoth(card.sdk, challengeHex, claimed)
        assertEquals(listOf("2500", "3D00"), sent)
        assertEquals(null, fallback.signature384Hex)
        assertTrue(Jca.verifyP256(Jca.jcaPublicKey(identity.pubKey), msg, Hex.decode(fallback.signatureHex)))

        // Any other refusal of either command is the outcome: nothing is returned.
        val keyed = personalizedCard(TestIssuer(), uuidBytes(), userPin = "2468")
        val uv = keyed.sdk.getUserVerification()!!
        val e = assertFailsWith<CardFlowException> { CardAuthFlow.signPinProofBoth(keyed.sdk, Hex.decode(challengeHex), uv) }
        assertEquals("6690", e.error.statusWordHex)
        keyed.sdk.verifyUserPin("2468")
        keyed.sdk.setSignInPinRequired(true)
        keyed.bibo.reset()
        val aid = SimulatorBibo.APPLET_INSTANCE_AID.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        keyed.bibo.transceive(byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, aid.size.toByte()) + aid)
        assertEquals("6690", assertFailsWith<CardFlowException> { CardAuthFlow.signBoth(keyed.sdk, challengeHex) }.error.statusWordHex)
    }

    @Test
    fun `unpersonalized card yields CardError NotPersonalized, not a raw status word`() {
        val sdk = ImpalaSDK(SimulatorBibo())
        sdk.setSeed()
        val e = assertFailsWith<CardFlowException> { CardAuthFlow.sign(sdk, "00".repeat(32)) }
        assertIs<CardError.NotPersonalized>(e.error)
        assertEquals("card_error_not_personalized", e.error.userMessageKey)

        val blank = ImpalaSDK(SimulatorBibo())
        val e2 = assertFailsWith<CardFlowException> { CardIdentity.read(blank) }
        assertIs<CardError.NotPersonalized>(e2.error)
    }

    @Test
    fun `challenge outside 8 to 64 bytes or not hex is refused before any APDU`() {
        var sent = 0
        val bibo = SimulatorBibo().apply { debugTrace = { _, _ -> sent++ } }
        val sdk = ImpalaSDK(bibo)
        for (bad in listOf("00".repeat(7), "00".repeat(65), "zz".repeat(16), "abc")) {
            val e = assertFailsWith<CardFlowException> { CardAuthFlow.sign(sdk, bad) }
            assertIs<CardError.InvalidRequest>(e.error)
        }
        assertEquals(0, sent)
    }
}
