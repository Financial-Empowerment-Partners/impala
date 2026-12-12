package com.impala.simulator

import com.impala.sdk.ImpalaSDK
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DistinctKeysTest {
    @Test
    fun `every simulated card gets its own key, and it signs verifiably`() {
        val keys = (1..3).map { ImpalaSDK(SimulatorBibo()).apply { setSeed() }.getECPubKey().hex() }
        assertEquals(3, keys.toSet().size, "simulated cards must not share a key: $keys")
        val account = java.nio.ByteBuffer.allocate(16).putLong(UUID.randomUUID().mostSignificantBits).putLong(1).array()
        val card = personalizedCard(TestIssuer(), account)
        val challenge = ByteArray(16) { 7 }
        val sig = card.sdk.signAuthChallenge(challenge).toByteArray()
        assertTrue(Jca.verifyP256(Jca.jcaPublicKey(card.pub65), "IMPALA-AUTH:".encodeToByteArray() + account + challenge, sig))
    }

    @Test
    fun `every simulated card gets its own P-384 authentication key, and it signs verifiably`() {
        fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        val keys = (1..3).map { hex(ImpalaSDK(SimulatorBibo()).apply { setSeed() }.getAuthKey()!!.publicKey) }
        assertEquals(3, keys.toSet().size, "simulated cards must not share an authentication key: $keys")
        val account = java.nio.ByteBuffer.allocate(16).putLong(UUID.randomUUID().mostSignificantBits).putLong(2).array()
        val card = personalizedCard(TestIssuer(), account)
        val challenge = ByteArray(16) { 9 }
        val sig = card.sdk.signAuthChallenge384(challenge).toByteArray()
        val key = card.sdk.getAuthKey()!!.publicKey
        assertTrue(Jca.verifyP384(Jca.jcaPublicKey384(key), "IMPALA-AUTH:".encodeToByteArray() + account + challenge, sig))
    }

    @Test
    fun `without distinct keys the simulator's keys are the same on every run`() {
        fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        fun card() = ImpalaSDK(SimulatorBibo(distinctKeys = false)).apply { setSeed() }
        val a = card()
        val b = card()
        assertEquals(a.getECPubKey().hex(), b.getECPubKey().hex())
        assertEquals(hex(a.getAuthKey()!!.publicKey), hex(b.getAuthKey()!!.publicKey))
    }
}
