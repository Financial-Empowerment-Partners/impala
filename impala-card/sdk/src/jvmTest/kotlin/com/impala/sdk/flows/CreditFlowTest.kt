package com.impala.sdk.flows

import com.impala.sdk.models.Signable
import com.impala.sdk.models.TransferProtocol
import com.impala.simulator.TestIssuer
import com.impala.simulator.personalizedCard
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

class CreditFlowTest {
    @Test
    fun `bridge-style credit tail is applied and the receive counter advances, a replayed tail answers 6233 and is reported as an ack status word, not thrown`() {
        val issuer = TestIssuer()
        val account = uuidBytes()
        val card = personalizedCard(issuer, account, TransferProtocol.CURRENCY_XLM)
        val redemptionUuid = uuidBytes()
        val treasury = issuer.externalSender(redemptionUuid, TransferProtocol.CURRENCY_XLM)
        val counter = TransferProtocol.nextReceiveCounter(card.sdk.getReceiveState().counter)
        val signable = Signable(1, redemptionUuid, account, TransferProtocol.CURRENCY_XLM, 100_000, 0, counter).encode()
        val tail = treasury.envelope(signable).tail209()

        assertEquals("9000", CreditFlow.apply(card.sdk, signable, tail))
        assertEquals(counter, card.sdk.getReceiveState().counter)
        assertEquals(100_000L, card.sdk.getBalance())

        assertEquals("6233", CreditFlow.apply(card.sdk, signable, tail))
        assertEquals(100_000L, card.sdk.getBalance())
    }

    @Test
    fun `malformed tail is refused before the card`() {
        val card = personalizedCard(TestIssuer(), uuidBytes())
        val e = assertFailsWith<CardFlowException> { CreditFlow.apply(card.sdk, ByteArray(60), ByteArray(208)) }
        assertIs<CardError.InvalidRequest>(e.error)
        // The two tail sizes are 209 and 241; nothing between or beyond is a tail.
        for (size in intArrayOf(210, 240, 242)) {
            assertIs<CardError.InvalidRequest>(assertFailsWith<CardFlowException> { CreditFlow.apply(card.sdk, ByteArray(60), ByteArray(size)) }.error)
        }
    }

    @Test
    fun `a credit under a P-384 issuer carries the 241-byte tail, and a tail of the other issuer's size is reported as 6C02`() {
        val issuer = TestIssuer.p384()
        val account = uuidBytes()
        val card = personalizedCard(issuer, account, TransferProtocol.CURRENCY_XLM)
        assertEquals(true, card.sdk.getPersonalization().p384Issuer)
        val treasuryId = uuidBytes()
        val treasury = issuer.externalSender(treasuryId, TransferProtocol.CURRENCY_XLM)
        val counter = TransferProtocol.nextReceiveCounter(card.sdk.getReceiveState().counter)
        val signable = Signable(1, treasuryId, account, TransferProtocol.CURRENCY_XLM, 100_000, 0, counter).encode()
        val envelope = treasury.envelope(signable)
        val tail = envelope.tail()
        assertEquals(241, tail.size)
        val (sig, pub, cert) = CreditFlow.splitTail(tail)
        assertEquals(listOf(envelope.signature.toList(), envelope.pubKey.toList(), envelope.certificate.toList()), listOf(sig.toList(), pub.toList(), cert.toList()))

        // A 209-byte tail (a P-256 issuer's) is not this card's: the card says 6C02, and that is the ack.
        val p256 = TestIssuer(issuer.programId)
        val foreign = p256.externalSender(treasuryId, TransferProtocol.CURRENCY_XLM).envelope(signable).tail209()
        assertEquals("6C02", CreditFlow.apply(card.sdk, signable, foreign))
        assertEquals(0L, card.sdk.getBalance())

        assertEquals("9000", CreditFlow.apply(card.sdk, signable, tail))
        assertEquals(100_000L, card.sdk.getBalance())
        assertEquals("6233", CreditFlow.apply(card.sdk, signable, tail))

        // And the reverse: a P-256 issuer's card answers 6C02 to a 241-byte tail.
        val narrow = personalizedCard(p256, uuidBytes(), TransferProtocol.CURRENCY_XLM)
        assertEquals("6C02", CreditFlow.apply(narrow.sdk, signable, tail))
    }
}
