package com.payala.impala.card

import com.impala.jcardsim.jc31.CardPlatform
import com.impala.sdk.ImpalaSDK
import com.impala.sdk.models.AuthCardKey
import com.impala.simulator.Jca
import com.impala.simulator.SimulatorBibo
import com.impala.simulator.TestIssuer
import com.impala.simulator.personalizedCard
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * The card authentication key's cross-signatures (`docs/pqc-p384.md` §4.3),
 * checked on the phone the way the bridge checks them, against the real
 * applet under jcardsim.
 */
@RunWith(RobolectricTestRunner::class)
class CardAuthKeysTest {
    private val account = uuidBytes()
    private val card = personalizedCard(TestIssuer(), account)
    private val identity = offMain { ImpalaCardSession.fromBibo(card.bibo, readOnly = true).identity }
    private val key: AuthCardKey = identity.authKey!!

    private fun flipped(b: ByteArray, at: Int) = b.copyOf().also { it[at] = (it[at].toInt() xor 0x01).toByte() }

    @Test
    fun `a personalized card's authentication key carries both cross-signatures and they verify`() {
        assertEquals(97, key.publicKey.size)
        assertTrue(key.isBound)
        assertTrue(key.bindingSignature!!.size in 8..72)
        assertTrue(key.proofSignature!!.size in 8..104)
        assertTrue(CardAuthKeys.bindingVerifies(identity.pubKey, identity.accountId, identity.cardId, key))
        assertTrue(CardAuthKeys.proofVerifies(identity.pubKey, identity.accountId, identity.cardId, key))
        assertTrue(CardAuthKeys.verifies(identity.pubKey, identity.accountId, identity.cardId, key))
        // the session's helper is the same key, with no further exchange
        val session = ImpalaCardSession.fromBibo(card.bibo, readOnly = true)
        assertEquals(key.publicKey.toList(), offMain { CardAuthenticator.authKey(session) }!!.publicKey.toList())
    }

    @Test
    fun `the checks are the two messages of the contract, under the two keys`() {
        // AKEY_A: P-256 / SHA-256 by the card key, over the 142 bytes that name the P-384 key
        val a = "IMPALA-AKEY:".toByteArray() + byteArrayOf(0x01) + identity.accountId + identity.cardId + key.publicKey
        assertEquals(142, a.size)
        assertTrue(Jca.verifyP256(Jca.jcaPublicKey(identity.pubKey), a, key.bindingSignature!!))
        // AKEY_B: P-384 / SHA-384 by the authentication key, over the 110 bytes that name the P-256 key
        val b = "IMPALA-AKEY:".toByteArray() + byteArrayOf(0x02) + identity.accountId + identity.cardId + identity.pubKey
        assertEquals(110, b.size)
        assertTrue(Jca.verifyP384(Jca.jcaPublicKey384(key.publicKey), b, key.proofSignature!!))
    }

    @Test
    fun `a tampered signature does not verify`() {
        val binding = key.bindingSignature!!
        val proof = key.proofSignature!!
        for (at in listOf(4, binding.size / 2, binding.size - 1)) {
            val bad = AuthCardKey(key.publicKey, flipped(binding, at), proof)
            assertFalse("binding byte $at", CardAuthKeys.bindingVerifies(identity.pubKey, identity.accountId, identity.cardId, bad))
            assertTrue("the proof is untouched", CardAuthKeys.proofVerifies(identity.pubKey, identity.accountId, identity.cardId, bad))
            assertFalse(CardAuthKeys.verifies(identity.pubKey, identity.accountId, identity.cardId, bad))
        }
        for (at in listOf(4, proof.size / 2, proof.size - 1)) {
            val bad = AuthCardKey(key.publicKey, binding, flipped(proof, at))
            assertFalse("proof byte $at", CardAuthKeys.proofVerifies(identity.pubKey, identity.accountId, identity.cardId, bad))
            assertTrue("the binding is untouched", CardAuthKeys.bindingVerifies(identity.pubKey, identity.accountId, identity.cardId, bad))
            assertFalse(CardAuthKeys.verifies(identity.pubKey, identity.accountId, identity.cardId, bad))
        }
        // the two signatures swapped: each is under the other key and digest
        val swapped = AuthCardKey(key.publicKey, proof, binding)
        assertFalse(CardAuthKeys.bindingVerifies(identity.pubKey, identity.accountId, identity.cardId, swapped))
        assertFalse(CardAuthKeys.proofVerifies(identity.pubKey, identity.accountId, identity.cardId, swapped))
    }

    @Test
    fun `the signatures are for this account, this card and these two keys`() {
        assertFalse(CardAuthKeys.bindingVerifies(identity.pubKey, uuidBytes(), identity.cardId, key))
        assertFalse(CardAuthKeys.proofVerifies(identity.pubKey, uuidBytes(), identity.cardId, key))
        assertFalse(CardAuthKeys.bindingVerifies(identity.pubKey, identity.accountId, uuidBytes(), key))
        assertFalse(CardAuthKeys.proofVerifies(identity.pubKey, identity.accountId, uuidBytes(), key))

        // another card of the same account: neither key vouches for the other card's
        val other = offMain { ImpalaCardSession.fromBibo(personalizedCard(TestIssuer(), account).bibo, readOnly = true).identity }
        assertFalse(CardAuthKeys.bindingVerifies(other.pubKey, identity.accountId, identity.cardId, key))
        assertFalse(CardAuthKeys.proofVerifies(other.pubKey, identity.accountId, identity.cardId, key))
        // this card's signatures presented with another authentication key
        val transplanted = AuthCardKey(other.authKey!!.publicKey, key.bindingSignature, key.proofSignature)
        assertFalse(CardAuthKeys.bindingVerifies(identity.pubKey, identity.accountId, identity.cardId, transplanted))
        assertFalse(CardAuthKeys.proofVerifies(identity.pubKey, identity.accountId, identity.cardId, transplanted))
    }

    @Test
    fun `malformed input is false, never an exception`() {
        assertFalse(CardAuthKeys.bindingVerifies(ByteArray(65), identity.accountId, identity.cardId, key))
        assertFalse(CardAuthKeys.bindingVerifies(identity.pubKey.copyOf(64), identity.accountId, identity.cardId, key))
        assertFalse(CardAuthKeys.proofVerifies(ByteArray(65), identity.accountId, identity.cardId, key))
        assertFalse(CardAuthKeys.bindingVerifies(identity.pubKey, ByteArray(15), identity.cardId, key))
        assertFalse(CardAuthKeys.proofVerifies(identity.pubKey, identity.accountId, ByteArray(17), key))
        val notAPoint = AuthCardKey(ByteArray(97).also { it[0] = 0x04 }, key.bindingSignature, key.proofSignature)
        assertFalse(CardAuthKeys.proofVerifies(identity.pubKey, identity.accountId, identity.cardId, notAPoint))
        val shortKey = AuthCardKey(key.publicKey.copyOf(96), key.bindingSignature, key.proofSignature)
        assertFalse(CardAuthKeys.bindingVerifies(identity.pubKey, identity.accountId, identity.cardId, shortKey))
        assertFalse(CardAuthKeys.proofVerifies(identity.pubKey, identity.accountId, identity.cardId, shortKey))
        val garbage = AuthCardKey(key.publicKey, byteArrayOf(0x30, 0x00), ByteArray(0))
        assertFalse(CardAuthKeys.bindingVerifies(identity.pubKey, identity.accountId, identity.cardId, garbage))
        assertFalse(CardAuthKeys.proofVerifies(identity.pubKey, identity.accountId, identity.cardId, garbage))
        // a P-384 signature longer than the bridge takes (104 bytes) is refused by length
        val long = AuthCardKey(key.publicKey, key.bindingSignature, key.proofSignature!! + ByteArray(105 - key.proofSignature!!.size))
        assertFalse(CardAuthKeys.proofVerifies(identity.pubKey, identity.accountId, identity.cardId, long))
    }

    @Test
    fun `a card that is initialized but not personalized has the key and no signatures`() {
        val fresh = SimulatorBibo().also { ImpalaSDK(it).setSeed() }
        val unbound = ImpalaSDK(fresh).getAuthKey()!!
        assertEquals(97, unbound.publicKey.size)
        assertFalse(unbound.isBound)
        assertNull(unbound.bindingSignature)
        assertNull(unbound.proofSignature)
        assertFalse(CardAuthKeys.bindingVerifies(identity.pubKey, identity.accountId, identity.cardId, unbound))
        assertFalse(CardAuthKeys.proofVerifies(identity.pubKey, identity.accountId, identity.cardId, unbound))
        assertFalse(CardAuthKeys.verifies(identity.pubKey, identity.accountId, identity.cardId, unbound))
    }

    @Test
    fun `a card on a platform without P-384 has no authentication key`() {
        for (platform in listOf(CardPlatform.JC305_NO_P384, CardPlatform.JC32_NO_P384)) {
            val plain = personalizedCard(TestIssuer(), uuidBytes(), platform = platform)
            val id = offMain { ImpalaCardSession.fromBibo(plain.bibo, readOnly = true).identity }
            assertEquals(platform.name(), "0.5", id.versionString)
            assertNull(platform.name(), id.authKey)
            assertFalse(id.hasAuthKey)
            assertNull(id.authPubKeyHex)
            assertNull(offMain { CardAuthenticator.authKey(ImpalaCardSession.fromBibo(plain.bibo, readOnly = true)) })
        }
    }

    @Test
    fun `a sign-in signature by the authentication key verifies over the sign-in message only`() {
        val challenge = ByteArray(32) { 0x5a }
        val both = com.impala.sdk.flows.CardAuthFlow.signBoth(card.sdk, "5a".repeat(32))
        val der = com.impala.sdk.flows.Hex.decode(both.signature384Hex!!)
        assertTrue(CardAuthKeys.signInSignatureVerifies(key.publicKey, identity.accountId, challenge, der))
        assertFalse("not a PIN proof", CardAuthKeys.signInSignatureVerifies(key.publicKey, identity.accountId, challenge, der, pinProof = true))
        assertFalse(CardAuthKeys.signInSignatureVerifies(key.publicKey, identity.accountId, ByteArray(32), der))
        assertFalse(CardAuthKeys.signInSignatureVerifies(key.publicKey, uuidBytes(), challenge, der))
        assertFalse(CardAuthKeys.signInSignatureVerifies(key.publicKey, ByteArray(15), challenge, der))
        // the P-256 signature over the same challenge is not one
        val p256 = com.impala.sdk.flows.Hex.decode(both.signatureHex)
        assertFalse(CardAuthKeys.signInSignatureVerifies(key.publicKey, identity.accountId, challenge, p256))
    }
}
