package com.impala.sdk

import com.impala.applet.ImpalaApplet
import com.impala.jcardsim.jc31.CardPlatform
import com.impala.sdk.apdu4j.CommandAPDU
import com.impala.sdk.apdu4j.ResponseAPDU
import com.impala.sdk.models.AuthCardKey
import com.impala.sdk.models.ImpalaException
import com.impala.sdk.models.PersonalizationProtocol
import com.impala.sdk.models.TransferProtocol
import com.impala.sdk.scp03.SCP03Constants
import com.impala.simulator.SimulatorBibo
import com.licel.jcardsim.base.Simulator
import com.licel.jcardsim.base.SimulatorRuntime
import java.security.PublicKey
import javacard.framework.AID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * P-384 on the real applet (applet 0.5, `docs/pqc-p384.md` sections 4 and 5),
 * under jcardsim with the JDK as the independent oracle:
 *
 * - the card's P-384 authentication key: present or absent with the
 *   platform, `GET_AUTH_KEY`, `SIGN_AUTH_384` in both forms with the guards of
 *   `SIGN_AUTH`, the two AKEY cross-signatures of PERSONALIZE part C;
 * - P-384 issuers: PERSONALIZE parts B and C, the install program block,
 *   version-2 certificates, both `GET_PERSONALIZATION` layouts, and certified
 *   transfers with the 241-byte tail.
 *
 * What must hold throughout: the authentication key signs the two SIGN_AUTH
 * messages and its proof and nothing else (never a transfer, never a value the
 * host supplies whole), and a card without P-384 behaves like applet 0.4.
 */
class P384InteropTest {
    private fun account(n: Int) = ByteArray(16) { (n * 16 + it + 1).toByte() }

    private fun sw(block: () -> Unit): Int =
        assertNotNull(assertFailsWith<ImpalaException> { block() }.statusWord, "a card status word")

    private fun authMessage(accountId: ByteArray, challenge: ByteArray) = "IMPALA-AUTH:".encodeToByteArray() + accountId + challenge
    private fun pinProofMessage(accountId: ByteArray, challenge: ByteArray) = "IMPALA-APIN:".encodeToByteArray() + accountId + challenge

    /** JCA verification that answers false, rather than throwing, for a signature of the wrong shape for the key. */
    private fun verifies(check: () -> Boolean): Boolean = runCatching(check).getOrDefault(false)

    private fun authPub(card: PersonalizedCard): PublicKey = Jca.jcaPublicKey384(card.sdk.getAuthKey()!!.publicKey)

    private fun cardIdOf(sdk: ImpalaSDK): ByteArray = sdk.tx(CommandAPDU(Constants.INS_GET_USER_DATA)).data.copyOfRange(16, 32)

    private fun part(sdk: ImpalaSDK, p1: Int, data: ByteArray): ResponseAPDU =
        sdk.secureTx(CommandAPDU(SCP03Constants.CLA_GP.toInt(), SCP03Constants.INS_PERSONALIZE.toInt(), p1, 0x00, data))

    /** A fresh, initialized, custom-key card (optionally program-bound at install) on [platform]. */
    private fun freshInitialized(platform: CardPlatform? = null, boundTo: TestIssuer? = null, enforce: Boolean = true): Pair<ImpalaSDK, SimulatorBibo> {
        val keys = customKeys()
        val params = PersonalizationProtocol.installParams(
            enforce = enforce, keys = keys, pins = null, program = boundTo?.let { Pair(it.programId, it.pub65) }
        )
        val bibo = SimulatorBibo(installParams = params, platform = platform)
        val sdk = ImpalaSDK(bibo, keys)
        sdk.setSeed()
        return sdk to bibo
    }

    /** The applet instance behind a simulated card, for the two tests that must look at or set its fields. */
    private fun appletOf(bibo: SimulatorBibo): Any {
        fun own(name: String) = SimulatorBibo::class.java.getDeclaredField(name).apply { isAccessible = true }.get(bibo)
        val runtime = Simulator::class.java.getDeclaredField("runtime").apply { isAccessible = true }.get(own("simulator"))
        return SimulatorRuntime::class.java.getDeclaredMethod("getApplet", AID::class.java)
            .apply { isAccessible = true }.invoke(runtime, own("aid"))
    }

    private fun field(applet: Any, name: String): Any? =
        ImpalaApplet::class.java.getDeclaredField(name).apply { isAccessible = true }.get(applet)

    // ------------------------------------------------------------------ the key: lifecycle

    @Test
    fun `the authentication key appears at INITIALIZE and its signature slots stay zero until the card is personalized`() {
        val bibo = SimulatorBibo()
        val sdk = ImpalaSDK(bibo)
        // A blank card: no key yet, and it says so.
        assertNull(sdk.getAuthKey())
        assertEquals(0x623D, swOf(bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x00, 0x00))))
        assertEquals(0x623D, swOf(bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x01, 0x00))))
        assertFalse(sdk.getUserVerification()!!.authKey)
        // Not personalized comes before the key, as for SIGN_AUTH.
        assertEquals(0x6234, sw { sdk.signAuthChallenge384(ByteArray(32)) })

        sdk.setSeed()
        val keyResponse = bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x00, 0x00))
        assertEquals(0x9000, swOf(keyResponse))
        assertEquals(170 + 2, keyResponse.size)
        assertEquals(0x01, keyResponse[0].toInt(), "format")
        assertEquals(0x04, keyResponse[1].toInt(), "an uncompressed point")
        assertTrue(keyResponse.copyOfRange(98, 170).all { it == 0.toByte() }, "the binding slot is zero before PERSONALIZE")
        val proofResponse = bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x01, 0x00))
        assertEquals(104 + 2, proofResponse.size)
        assertTrue(proofResponse.copyOfRange(0, 104).all { it == 0.toByte() }, "the proof slot is zero before PERSONALIZE")

        val key = sdk.getAuthKey()!!
        assertEquals(97, key.publicKey.size)
        assertFalse(key.isBound)
        assertNull(key.bindingSignature)
        assertNull(key.proofSignature)
        Jca.jcaPublicKey384(key.publicKey) // a point on secp384r1, or this throws
        assertTrue(sdk.getUserVerification()!!.authKey, "policy bit 0x08")
        assertEquals(0x08, bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_USER_VERIFICATION, 0, 0))[1].toInt() and 0x08)
        // Initialized, not personalized: still no signature.
        assertEquals(0x6234, sw { sdk.signAuthChallenge384(ByteArray(32)) })
        // Another P1 is not a third part.
        assertEquals(0x6A86, swOf(bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x02, 0x00))))
        // The key is not the P-256 key in another size, and it does not change.
        assertContentEquals(key.publicKey, sdk.getAuthKey()!!.publicKey)
    }

    @Test
    fun `a card without P-384 has no authentication key and is otherwise the card it was`() {
        for (platform in listOf(CardPlatform.JC305_NO_P384, CardPlatform.JC32_NO_P384)) {
            val card = personalizedCard(TestIssuer(), account(1), platform = platform)
            val what = platform.name()
            assertNull(card.sdk.getAuthKey(), what)
            assertFalse(card.sdk.getUserVerification()!!.authKey, what)
            assertEquals(0x623D, swOf(card.bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x00, 0x00))), what)
            assertEquals(0x623D, swOf(card.bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x01, 0x00))), what)
            val challenge = ByteArray(32) { (it + 3).toByte() }
            assertEquals(0x623D, sw { card.sdk.signAuthChallenge384(challenge) }, what)
            assertEquals(0x623D, sw { card.sdk.signPinProof384(challenge) }, what)
            // Everything applet 0.4 did: the P-256 sign-in, the PIN proof, the legacy read-back.
            val pub = Jca.jcaPublicKey(card.pub65)
            assertTrue(Jca.verifyP256(pub, authMessage(card.accountId, challenge), card.sdk.signAuthChallenge(challenge).toByteArray()), what)
            card.sdk.verifyUserPin("1111")
            assertTrue(Jca.verifyP256(pub, pinProofMessage(card.accountId, challenge), card.sdk.signPinProof(challenge).toByteArray()), what)
            assertContentEquals(card.cert, card.sdk.getLegacyPersonalization().certificate, what)
            val policy = card.bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_USER_VERIFICATION, 0, 0))[1].toInt()
            assertEquals(0x04, policy and 0x0C, "$what: PIN provisioned (0x04), no authentication key (0x08 clear)")
        }
    }

    // ------------------------------------------------------------------ SIGN_AUTH_384

    @Test
    fun `SIGN_AUTH_384 signs the sign-in message with the P-384 key and SHA-384, and nothing verifies under the other key`() {
        val card = personalizedCard(TestIssuer(), account(2))
        val p384 = authPub(card)
        val p256 = Jca.jcaPublicKey(card.pub65)
        for (size in intArrayOf(8, 32, 64)) {
            val challenge = ByteArray(size) { (it * 7 + size).toByte() }
            val signature = card.sdk.signAuthChallenge384(challenge).toByteArray()
            assertTrue(signature.size in 8..104 && signature[0] == 0x30.toByte() && signature[1] + 2 == signature.size, "DER, $size bytes")
            val message = authMessage(card.accountId, challenge)
            assertTrue(Jca.verifyP384(p384, message, signature), "$size bytes: P-384 / SHA-384")
            // Not a P-256 signature in any reading...
            assertFalse(verifies { Jca.verifyP256(p256, message, signature) }, "$size bytes: not under the P-256 key")
            // ...not over the bare challenge (the card builds the message), not over the PIN-proof message...
            assertFalse(Jca.verifyP384(p384, challenge, signature), "$size bytes: not over the host's bytes alone")
            assertFalse(Jca.verifyP384(p384, pinProofMessage(card.accountId, challenge), signature), "$size bytes: not a PIN proof")
            // ...and SIGN_AUTH's signature is the P-256 key's, as ever.
            val legacy = card.sdk.signAuthChallenge(challenge).toByteArray()
            assertTrue(Jca.verifyP256(p256, message, legacy))
            assertFalse(verifies { Jca.verifyP384(p384, message, legacy) })
        }
        // The message is bound to this card's account: another account's message does not verify.
        val challenge = ByteArray(32) { 0x5A }
        val signature = card.sdk.signAuthChallenge384(challenge).toByteArray()
        assertFalse(Jca.verifyP384(p384, authMessage(account(9), challenge), signature))
    }

    @Test
    fun `the P-384 PIN proof is made only while the user PIN is verified, under its own tag`() {
        val card = personalizedCard(TestIssuer(), account(3), userPin = "2468")
        val p384 = authPub(card)
        val challenge = ByteArray(32) { (it + 1).toByte() }
        assertEquals(0x6690, sw { card.sdk.signPinProof384(challenge) }, "before the PIN is verified")
        // A wrong PIN verifies nothing.
        assertFails { card.sdk.verifyUserPin("1111") }
        assertEquals(0x6690, sw { card.sdk.signPinProof384(challenge) })

        card.sdk.verifyUserPin("2468")
        val proof = card.sdk.signPinProof384(challenge).toByteArray()
        assertTrue(Jca.verifyP384(p384, pinProofMessage(card.accountId, challenge), proof))
        assertFalse(Jca.verifyP384(p384, authMessage(card.accountId, challenge), proof), "a PIN proof is not a sign-in signature")
        assertFalse(verifies { Jca.verifyP256(Jca.jcaPublicKey(card.pub65), pinProofMessage(card.accountId, challenge), proof) })
        // The plain form in the same session is a different signature over a different message.
        val plain = card.sdk.signAuthChallenge384(challenge).toByteArray()
        assertFalse(Jca.verifyP384(p384, pinProofMessage(card.accountId, challenge), plain), "a sign-in signature is not a PIN proof")

        // A card whose user PIN was never provisioned cannot make one at all: 0x6985.
        val unprovisioned = personalizedCard(TestIssuer(), account(4), provisionPin = false)
        assertEquals(0x6985, sw { unprovisioned.sdk.signPinProof384(challenge) })
    }

    @Test
    fun `SIGN_AUTH_384 has the guards of SIGN_AUTH`() {
        val challenge = ByteArray(32) { (it + 9).toByte() }

        // The provisioning gate (ENFORCE without a provisioned PIN): 0x6985, both commands.
        val gated = personalizedCard(TestIssuer(), account(5), provisionPin = false)
        assertEquals(0x6985, sw { gated.sdk.signAuthChallenge384(challenge) })
        assertEquals(0x6985, sw { gated.sdk.signAuthChallenge(challenge) })

        val card = personalizedCard(TestIssuer(), account(6))
        // Challenge bounds: 8..64 bytes.
        for (bad in intArrayOf(1, 7, 65, 100)) {
            val resp = card.bibo.transceive(byteArrayOf(0x00, Constants.INS_SIGN_AUTH_384, 0x00, 0x00, bad.toByte()) + ByteArray(bad))
            assertEquals(0x6700, swOf(resp), "$bad challenge bytes")
        }
        // An unknown form is refused, never signed as the plain one.
        for (p1 in intArrayOf(0x02, 0x03, 0x80, 0xFF)) {
            val resp = card.bibo.transceive(byteArrayOf(0x00, Constants.INS_SIGN_AUTH_384, p1.toByte(), 0x00, 0x20) + challenge)
            assertEquals(0x6A86, swOf(resp), "P1 %02X".format(p1))
        }

        // The sign-in PIN policy: once on, the plain form needs the PIN too.
        card.sdk.verifyUserPin("1111")
        card.sdk.setSignInPinRequired(true)
        card.bibo.reset()
        val aid = SimulatorBibo.APPLET_INSTANCE_AID.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        assertEquals(0x9000, swOf(card.bibo.transceive(byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, aid.size.toByte()) + aid)))
        assertEquals(0x6690, sw { card.sdk.signAuthChallenge384(challenge) })
        assertEquals(0x6690, sw { card.sdk.signAuthChallenge(challenge) })
        card.sdk.verifyUserPin("1111")
        assertTrue(Jca.verifyP384(authPub(card), authMessage(card.accountId, challenge), card.sdk.signAuthChallenge384(challenge).toByteArray()))

        // Terminated: 0x6687, the key's private half is cleared, and the public reads stay.
        val key = card.sdk.getAuthKey()!!
        card.sdk.openSecureChannel()
        card.sdk.terminate(card.accountId)
        card.sdk.closeSecureChannel()
        assertEquals(0x6687, sw { card.sdk.signAuthChallenge384(challenge) })
        assertEquals(0x6687, sw { card.sdk.signPinProof384(challenge) })
        val after = card.sdk.getAuthKey()!!
        assertContentEquals(key.publicKey, after.publicKey)
        assertContentEquals(key.proofSignature, after.proofSignature)
        val applet = appletOf(card.bibo)
        assertFalse((field(applet, "authPrivateKey") as javacard.security.ECPrivateKey).isInitialized, "TERMINATE clears the authentication key")
        assertFalse((field(applet, "cardECPrivateKey") as javacard.security.ECPrivateKey).isInitialized, "and the P-256 key, as before")
    }

    @Test
    fun `GET_AUTH_KEY refuses the secured CLA and SIGN_AUTH_384 answers through it like SIGN_AUTH`() {
        val card = personalizedCard(TestIssuer(), account(7))
        val challenge = ByteArray(64) { (it + 1).toByte() }
        card.sdk.openSecureChannel()
        assertEquals(0x6E00, sw { card.sdk.secureTx(CommandAPDU(Constants.INS_GET_AUTH_KEY)) })
        // The largest signature (104 bytes) over the largest challenge fits the response wrap.
        repeat(4) {
            val wrapped = card.sdk.secureTx(CommandAPDU(0x00, Constants.INS_SIGN_AUTH_384.toInt(), 0x00, 0x00, challenge)).data
            assertTrue(Jca.verifyP384(authPub(card), authMessage(card.accountId, challenge), wrapped))
        }
        card.sdk.closeSecureChannel()
    }

    // ------------------------------------------------------------------ the cross-signatures

    @Test
    fun `PERSONALIZE makes the two AKEY cross-signatures and they verify off-card over the documented bytes`() {
        val card = personalizedCard(TestIssuer(), account(8))
        val key = card.sdk.getAuthKey()!!
        assertTrue(key.isBound)
        val cardId = cardIdOf(card.sdk)
        val binding = AuthCardKey.bindingMessage(card.accountId, cardId, key.publicKey)
        val proof = AuthCardKey.proofMessage(card.accountId, cardId, card.pub65)
        assertEquals(142, binding.size)
        assertEquals(110, proof.size)
        // The certified P-256 key vouches for the P-384 key (SHA-256)...
        assertTrue(Jca.verifyP256(Jca.jcaPublicKey(card.pub65), binding, key.bindingSignature!!))
        // ...and the P-384 key proves possession, bound to this account and card (SHA-384).
        assertTrue(Jca.verifyP384(Jca.jcaPublicKey384(key.publicKey), proof, key.proofSignature!!))
        assertTrue(key.bindingSignature!!.size in 8..72 && key.proofSignature!!.size in 8..104)

        // Bound to the account, the card and the keys: any other value fails.
        val p256 = Jca.jcaPublicKey(card.pub65)
        val p384 = Jca.jcaPublicKey384(key.publicKey)
        assertFalse(Jca.verifyP256(p256, AuthCardKey.bindingMessage(account(9), cardId, key.publicKey), key.bindingSignature!!))
        assertFalse(Jca.verifyP256(p256, AuthCardKey.bindingMessage(card.accountId, ByteArray(16) { 1 }, key.publicKey), key.bindingSignature!!))
        assertFalse(Jca.verifyP384(p384, AuthCardKey.proofMessage(account(9), cardId, card.pub65), key.proofSignature!!))
        assertFalse(Jca.verifyP384(p384, AuthCardKey.proofMessage(card.accountId, ByteArray(16) { 1 }, card.pub65), key.proofSignature!!))
        // The two versions are two messages, and the SKEY domain is another: no signature stands in for another.
        assertFalse(verifies { Jca.verifyP384(p384, binding, key.proofSignature!!) })
        val stellar = card.sdk.getStellarKey()!!
        assertFalse(Jca.verifyP256(p256, binding, stellar.bindingSignature!!), "the Stellar binding is over IMPALA-SKEY")
        assertFalse(Jca.verifyP256(p256, com.impala.sdk.models.StellarCardKey.bindingMessage(card.accountId, cardId, stellar.publicKey), key.bindingSignature!!))
        // The raw slots: zero-padded DER.
        val raw = card.bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x00, 0x00))
        val slot = raw.copyOfRange(98, 170)
        assertContentEquals(key.bindingSignature!!, slot.copyOfRange(0, key.bindingSignature!!.size))
        assertTrue(slot.copyOfRange(key.bindingSignature!!.size, 72).all { it == 0.toByte() })
        val proofSlot = card.bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x01, 0x00)).copyOfRange(0, 104)
        assertContentEquals(key.proofSignature!!, proofSlot.copyOfRange(0, key.proofSignature!!.size))
        assertTrue(proofSlot.copyOfRange(key.proofSignature!!.size, 104).all { it == 0.toByte() })
    }

    @Test
    fun `a failed or unfinished PERSONALIZE never shows a bound authentication key`() {
        val issuer = TestIssuer()
        val (sdk, bibo) = freshInitialized()
        val pub = sdk.getECPubKey().toByteArray()
        sdk.openSecureChannel()
        // Part C with a certificate for another account: 0x6677, nothing committed.
        part(sdk, 0x01, PersonalizationProtocol.identityPart(account(1), USDC, issuer.programId))
        part(sdk, 0x02, issuer.pub65)
        assertEquals(0x6677, sw { part(sdk, 0x03, issuer.certify(account(2), USDC, pub)) })
        assertFalse(sdk.getPersonalization().personalized)
        assertFalse(sdk.getAuthKey()!!.isBound)

        // The slots are read through `personalized`, not through their content: even with
        // bytes in them (a ceremony torn between signing and the commit), an unpersonalized
        // card reports zeros.
        val applet = appletOf(bibo)
        (field(applet, "authBindingSig") as ByteArray).fill(0x31)
        (field(applet, "authProofSig") as ByteArray).fill(0x32)
        val half = sdk.getAuthKey()!!
        assertNull(half.bindingSignature)
        assertNull(half.proofSignature)
        assertTrue(bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x01, 0x00)).copyOfRange(0, 104).all { it == 0.toByte() })

        // The ceremony that completes overwrites both slots whole, for the identity it commits.
        sdk.personalize(account(3), USDC, issuer.programId, issuer.certify(account(3), USDC, pub), issuer.pub65)
        sdk.closeSecureChannel()
        val key = sdk.getAuthKey()!!
        val cardId = cardIdOf(sdk)
        assertTrue(Jca.verifyP256(Jca.jcaPublicKey(pub), AuthCardKey.bindingMessage(account(3), cardId, key.publicKey), key.bindingSignature!!))
        assertTrue(Jca.verifyP384(Jca.jcaPublicKey384(key.publicKey), AuthCardKey.proofMessage(account(3), cardId, pub), key.proofSignature!!))
        // No leftover of the filler behind the DER: the slots were cleared before they were written.
        val proofSlot = bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x01, 0x00)).copyOfRange(0, 104)
        assertTrue(proofSlot.copyOfRange(key.proofSignature!!.size, 104).all { it == 0.toByte() })
        val bindingSlot = bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x00, 0x00)).copyOfRange(98, 170)
        assertTrue(bindingSlot.copyOfRange(key.bindingSignature!!.size, 72).all { it == 0.toByte() })
    }

    // ------------------------------------------------------------------ P-384 issuers: personalization

    @Test
    fun `a card is personalized under a P-384 issuer with a version-2 certificate, and both read-back layouts say so`() {
        val issuer = TestIssuer(p384 = true)
        assertEquals(97, issuer.pub65.size)
        val card = personalizedCard(issuer, account(1))
        assertTrue(card.cert.size > 72, "a P-384 DER signature is longer than a 72-byte slot (${card.cert.size})")

        // The wide layout (P1 0x02): alg, the 97-byte key, the certificate in its 104-byte slot.
        val wide = card.bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_PERSONALIZATION, 0x02, 0x00))
        assertEquals(224 + 2, wide.size)
        assertEquals(0x02, wide[0].toInt(), "state: personalized")
        assertContentEquals(issuer.programId, wide.copyOfRange(2, 18))
        assertContentEquals(USDC, wide.copyOfRange(18, 22))
        assertEquals(0x02, wide[22].toInt(), "issuerAlg: p384")
        assertContentEquals(issuer.pub65, wide.copyOfRange(23, 120))
        assertContentEquals(card.cert, wide.copyOfRange(120, 120 + card.cert.size))
        assertTrue(wide.copyOfRange(120 + card.cert.size, 224).all { it == 0.toByte() })
        val p = card.sdk.getPersonalization()
        assertTrue(p.personalized && p.programBound && p.p384Issuer)
        assertEquals(PersonalizationProtocol.ISSUER_ALG_P384, p.issuerAlg)
        assertContentEquals(issuer.pub65, p.issuerPubKey)
        assertContentEquals(card.cert, p.certificate)
        assertEquals(TransferProtocol.CERT_VERSION_P384, p.certVersion)

        // The legacy layout (any other P1): 159 bytes, the same header, issuer key and certificate zero.
        for (p1 in intArrayOf(0x00, 0x01, 0x03, 0xFF)) {
            val legacy = card.bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_PERSONALIZATION, p1.toByte(), 0x00))
            assertEquals(159 + 2, legacy.size, "P1 %02X".format(p1))
            assertContentEquals(wide.copyOfRange(0, 22), legacy.copyOfRange(0, 22))
            assertTrue(legacy.copyOfRange(22, 159).all { it == 0.toByte() }, "P1 %02X: key and certificate read as zero".format(p1))
        }
        val legacy = card.sdk.getLegacyPersonalization()
        assertTrue(legacy.personalized && legacy.programBound)
        assertNull(legacy.issuerPubKey)
        assertNull(legacy.certificate)

        // The certificate is the issuer's P-384 signature over the version-2 message, and only that.
        val issuerKey = Jca.jcaPublicKey384(issuer.pub65)
        val v2 = TransferProtocol.certMessage(issuer.programId, card.accountId, USDC, card.pub65, TransferProtocol.CERT_VERSION_P384)
        val v1 = TransferProtocol.certMessage(issuer.programId, card.accountId, USDC, card.pub65)
        assertEquals(0x02, v2[12].toInt())
        assertTrue(Jca.verifyP384(issuerKey, v2, card.cert))
        assertFalse(Jca.verifyP384(issuerKey, v1, card.cert))

        // The card's own keys are what they are under any issuer: sign-in, the P-384 key, the Stellar key.
        val challenge = ByteArray(32) { (it + 2).toByte() }
        assertTrue(Jca.verifyP384(authPub(card), authMessage(card.accountId, challenge), card.sdk.signAuthChallenge384(challenge).toByteArray()))
        assertTrue(Jca.verifyP256(Jca.jcaPublicKey(card.pub65), authMessage(card.accountId, challenge), card.sdk.signAuthChallenge(challenge).toByteArray()))
        assertTrue(card.sdk.getAuthKey()!!.isBound && card.sdk.getStellarKey()!!.isBound)
    }

    @Test
    fun `the wide layout on a card of a P-256 issuer and before any issuer`() {
        // Blank, then initialized: no issuer.
        val bibo = SimulatorBibo()
        val sdk = ImpalaSDK(bibo)
        val blank = bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_PERSONALIZATION, 0x02, 0x00))
        assertEquals(224 + 2, blank.size)
        assertEquals(0x00, blank[22].toInt(), "issuerAlg: none")
        assertTrue(blank.copyOfRange(23, 224).all { it == 0.toByte() })
        assertEquals(PersonalizationProtocol.ISSUER_ALG_NONE, sdk.getPersonalization().issuerAlg)
        assertNull(sdk.getPersonalization().issuerPubKey)

        // A P-256 issuer: alg 0x01, the 65-byte key left-aligned in the 97-byte slot, the certificate in the first 72 of 104.
        val issuer = TestIssuer()
        val card = personalizedCard(issuer, account(2))
        val wide = card.bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_PERSONALIZATION, 0x02, 0x00))
        assertEquals(0x01, wide[22].toInt())
        assertContentEquals(issuer.pub65, wide.copyOfRange(23, 88))
        assertTrue(wide.copyOfRange(88, 120).all { it == 0.toByte() }, "the key slot is zero-padded")
        assertContentEquals(card.cert, wide.copyOfRange(120, 120 + card.cert.size))
        assertTrue(wide.copyOfRange(120 + card.cert.size, 224).all { it == 0.toByte() })
        // The legacy 159 bytes of that card are what applet 0.4 answered.
        val legacy = card.bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_PERSONALIZATION, 0x00, 0x00))
        assertEquals(159 + 2, legacy.size)
        assertContentEquals(wide.copyOfRange(0, 22), legacy.copyOfRange(0, 22))
        assertContentEquals(issuer.pub65, legacy.copyOfRange(22, 87))
        assertContentEquals(TransferProtocol.padSlot72(card.cert), legacy.copyOfRange(87, 159))
        // The SDK reads the same card the same way through either layout.
        val a = card.sdk.getPersonalization()
        val b = card.sdk.getLegacyPersonalization()
        assertEquals(PersonalizationProtocol.ISSUER_ALG_P256, a.issuerAlg)
        assertEquals(a.issuerAlg, b.issuerAlg)
        assertContentEquals(a.issuerPubKey, b.issuerPubKey)
        assertContentEquals(a.certificate, b.certificate)
        assertFalse(a.p384Issuer)
        // The wide layout does not ride the secure channel either.
        card.sdk.openSecureChannel()
        assertEquals(0x6E00, sw { card.sdk.secureTx(CommandAPDU(0x00, Constants.INS_GET_PERSONALIZATION.toInt(), 0x02, 0x00)) })
        card.sdk.closeSecureChannel()
    }

    @Test
    fun `a certificate of the wrong version, key or account is refused with 6677 under either kind of issuer`() {
        val p384 = TestIssuer(p384 = true)
        val p256 = TestIssuer()
        fun attempt(issuer: TestIssuer, certificate: (pub: ByteArray, accountId: ByteArray) -> ByteArray): Int {
            val (sdk, _) = freshInitialized()
            val pub = sdk.getECPubKey().toByteArray()
            sdk.openSecureChannel()
            part(sdk, 0x01, PersonalizationProtocol.identityPart(account(1), USDC, issuer.programId))
            part(sdk, 0x02, issuer.pub65)
            val result = runCatching { part(sdk, 0x03, certificate(pub, account(1))) }
            val status = (result.exceptionOrNull() as? ImpalaException)?.statusWord ?: 0x9000
            assertEquals(status == 0x9000, sdk.getPersonalization().personalized)
            if (status != 0x9000) {
                // The stage is cleared: part C again is out of sequence, and the card is still unbound.
                assertEquals(0x6237, sw { part(sdk, 0x03, certificate(pub, account(1))) })
                assertFalse(sdk.getPersonalization().programBound)
                assertEquals(PersonalizationProtocol.ISSUER_ALG_NONE, sdk.getPersonalization().issuerAlg)
            }
            return status
        }
        fun message(issuer: TestIssuer, pub: ByteArray, accountId: ByteArray, version: Byte) =
            TransferProtocol.certMessage(issuer.programId, accountId, USDC, pub, version)

        // The right certificate, each way.
        assertEquals(0x9000, attempt(p384) { pub, a -> p384.sign(message(p384, pub, a, 0x02)) })
        assertEquals(0x9000, attempt(p256) { pub, a -> p256.sign(message(p256, pub, a, 0x01)) })
        // A version-1 message signed by a P-384 issuer, and a version-2 message signed by a P-256 issuer.
        assertEquals(0x6677, attempt(p384) { pub, a -> p384.sign(message(p384, pub, a, 0x01)) })
        assertEquals(0x6677, attempt(p256) { pub, a -> p256.sign(message(p256, pub, a, 0x02)) })
        // Another account, another issuer of the same curve, a flipped bit.
        assertEquals(0x6677, attempt(p384) { pub, _ -> p384.sign(message(p384, pub, account(2), 0x02)) })
        val other384 = TestIssuer(p384 = true)
        assertEquals(0x6677, attempt(p384) { pub, a -> other384.sign(message(p384, pub, a, 0x02)) })
        assertEquals(0x6677, attempt(p384) { pub, a -> p384.sign(message(p384, pub, a, 0x02).also { it[60] = (it[60].toInt() xor 1).toByte() }) })
        // A P-256 issuer's signature offered under a staged P-384 key: it is short enough to be read, and does not verify.
        assertEquals(0x6677, attempt(p384) { pub, a -> p256.sign(message(p384, pub, a, 0x02)) })
        // A P-384 signature under a staged P-256 key: longer than that issuer's certificates can be (0x6700).
        val long = attempt(p256) { pub, a -> p384.sign(message(p256, pub, a, 0x01)) }
        assertEquals(0x6700, long)
        // Under a P-384 issuer the bound is 104: 105 bytes is a wrong length, a DER header that claims more is wrong data.
        assertEquals(0x6700, attempt(p384) { _, _ -> byteArrayOf(0x30, 0x67) + ByteArray(103) })
        assertEquals(0x6A80, attempt(p384) { _, _ -> byteArrayOf(0x30, 0x67) + ByteArray(102) })
    }

    @Test
    fun `a repeated part B replaces the staged issuer key and its kind`() {
        val p384 = TestIssuer(p384 = true)
        val p256 = TestIssuer()
        // 97 bytes, then 65: the card ends up under the P-256 issuer, with a version-1 certificate.
        run {
            val (sdk, _) = freshInitialized()
            val pub = sdk.getECPubKey().toByteArray()
            sdk.openSecureChannel()
            part(sdk, 0x01, PersonalizationProtocol.identityPart(account(1), USDC, p256.programId))
            part(sdk, 0x02, p384.pub65)
            part(sdk, 0x02, p256.pub65)
            // The certificate the first key would have wanted is now the wrong one.
            assertEquals(0x6700, sw { part(sdk, 0x03, p384.sign(TransferProtocol.certMessage(p256.programId, account(1), USDC, pub, 0x02))) })
            part(sdk, 0x01, PersonalizationProtocol.identityPart(account(1), USDC, p256.programId))
            part(sdk, 0x02, p384.pub65)
            part(sdk, 0x02, p256.pub65)
            part(sdk, 0x03, p256.certify(account(1), USDC, pub))
            val p = sdk.getPersonalization()
            assertEquals(PersonalizationProtocol.ISSUER_ALG_P256, p.issuerAlg)
            assertContentEquals(p256.pub65, p.issuerPubKey)
        }
        // 65 bytes, then 97: under the P-384 issuer.
        run {
            val (sdk, _) = freshInitialized()
            val pub = sdk.getECPubKey().toByteArray()
            sdk.openSecureChannel()
            part(sdk, 0x01, PersonalizationProtocol.identityPart(account(1), USDC, p384.programId))
            part(sdk, 0x02, p256.pub65)
            part(sdk, 0x02, p384.pub65)
            part(sdk, 0x03, p384.certify(account(1), USDC, pub))
            val p = sdk.getPersonalization()
            assertEquals(PersonalizationProtocol.ISSUER_ALG_P384, p.issuerAlg)
            assertContentEquals(p384.pub65, p.issuerPubKey)
        }
        // A part B of neither size is a wrong length; a 97-byte one that is not an uncompressed point is wrong data.
        val (sdk, _) = freshInitialized()
        sdk.openSecureChannel()
        for (size in intArrayOf(64, 66, 96, 98)) {
            part(sdk, 0x01, PersonalizationProtocol.identityPart(account(1), USDC, p384.programId))
            assertEquals(0x6700, sw { part(sdk, 0x02, byteArrayOf(0x04) + ByteArray(size - 1)) }, "$size bytes")
        }
        part(sdk, 0x01, PersonalizationProtocol.identityPart(account(1), USDC, p384.programId))
        assertEquals(0x6A80, sw { part(sdk, 0x02, byteArrayOf(0x03) + p384.pub65.copyOfRange(1, 97)) })
    }

    @Test
    fun `a card without P-384 refuses a 97-byte issuer key with 623D and takes a P-256 issuer as before`() {
        val p384 = TestIssuer(p384 = true)
        val p256 = TestIssuer()
        for (platform in listOf(CardPlatform.JC305_NO_P384, CardPlatform.JC32_NO_P384)) {
            val what = platform.name()
            val (sdk, _) = freshInitialized(platform)
            val pub = sdk.getECPubKey().toByteArray()
            sdk.openSecureChannel()
            part(sdk, 0x01, PersonalizationProtocol.identityPart(account(1), USDC, p384.programId))
            assertEquals(0x623D, sw { part(sdk, 0x02, p384.pub65) }, what)
            // The refusal cleared the stage, as every failed part does, and nothing was bound.
            assertEquals(0x6237, sw { part(sdk, 0x03, p384.certify(account(1), USDC, pub)) }, what)
            val p = sdk.getPersonalization()
            assertFalse(p.programBound || p.personalized, what)
            // The same card under a P-256 issuer: an ordinary personalization.
            sdk.personalize(account(1), USDC, p256.programId, p256.certify(account(1), USDC, pub), p256.pub65)
            sdk.closeSecureChannel()
            val done = sdk.getPersonalization()
            assertTrue(done.personalized, what)
            assertEquals(PersonalizationProtocol.ISSUER_ALG_P256, done.issuerAlg, what)

            // The install program block: a 97-byte key fails the install of such a card, a 65-byte one does not.
            val keys = customKeys()
            assertFails(what) {
                SimulatorBibo(installParams = PersonalizationProtocol.installParams(true, keys, null, Pair(p384.programId, p384.pub65)), platform = platform)
            }
            val bound = ImpalaSDK(
                SimulatorBibo(installParams = PersonalizationProtocol.installParams(true, keys, null, Pair(p256.programId, p256.pub65)), platform = platform),
                keys
            )
            assertTrue(bound.getPersonalization().programBound, what)
        }
    }

    @Test
    fun `a card bound to a P-384 issuer at install personalizes without part B and refuses one`() {
        val issuer = TestIssuer(p384 = true)
        val (sdk, bibo) = freshInitialized(boundTo = issuer)
        // Bound before personalization: the wide layout shows the key, the legacy one cannot.
        val before = sdk.getPersonalization()
        assertTrue(before.programBound && !before.personalized)
        assertEquals(PersonalizationProtocol.ISSUER_ALG_P384, before.issuerAlg)
        assertContentEquals(issuer.pub65, before.issuerPubKey)
        assertNull(before.certificate)
        assertNull(sdk.getLegacyPersonalization().issuerPubKey)
        assertEquals(2 + 48 + 113, PersonalizationProtocol.installParams(true, customKeys(), null, Pair(issuer.programId, issuer.pub65)).size)

        val pub = sdk.getECPubKey().toByteArray()
        sdk.openSecureChannel()
        // Part B is refused outright on a bound card, whatever the key's size.
        assertEquals(0x623B, sw { part(sdk, 0x02, issuer.pub65) })
        assertEquals(0x623B, sw { part(sdk, 0x02, TestIssuer().pub65) })
        // A version-1 certificate (a P-256 issuer's) does not fit the bound key's kind.
        val p256 = TestIssuer(issuer.programId)
        part(sdk, 0x01, PersonalizationProtocol.identityPart(account(1), USDC, issuer.programId))
        assertEquals(0x6677, sw { part(sdk, 0x03, p256.certify(account(1), USDC, pub)) })
        sdk.personalize(account(1), USDC, issuer.programId, issuer.certify(account(1), USDC, pub), issuerPubKey = null)
        sdk.closeSecureChannel()
        val p = sdk.getPersonalization()
        assertTrue(p.personalized && p.p384Issuer)
        assertEquals(0x9000, swOf(bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_AUTH_KEY, 0x00, 0x00))))

        // Malformed program blocks still fail the install: a size that is neither, a 97-byte key that is not a point marker.
        val keys = customKeys()
        val head = byteArrayOf(0x01, 0x0B) + keys.first + keys.second + keys.third + issuer.programId
        assertFails { SimulatorBibo(installParams = head + issuer.pub65.copyOfRange(0, 96)) }
        assertFails { SimulatorBibo(installParams = head + issuer.pub65 + byteArrayOf(0)) }
        assertFails { SimulatorBibo(installParams = head + byteArrayOf(0x02) + issuer.pub65.copyOfRange(1, 97)) }
    }

    // ------------------------------------------------------------------ P-384 issuers: transfers

    private val seq = SeqAllocator()

    @Test
    fun `a certified transfer between two cards of a P-384 issuer carries the 241-byte tail and conserves value`() {
        val issuer = TestIssuer(PROGRAM_A, p384 = true)
        val cardA = personalizedCard(issuer, account(1))
        val cardB = personalizedCard(issuer, account(2))
        val treasury = issuer.externalSender(account(3))
        fund(cardA, treasury, 1000, seq)
        assertEquals(1000L, cardA.sdk.getBalance())

        val counterB = TransferProtocol.nextReceiveCounter(cardB.sdk.getReceiveState().counter)
        val s = signable(account(1), account(2), 250, counterB, seq)
        val raw = cardA.bibo.transceive(byteArrayOf(0x00, Constants.INS_SIGN_TRANSFER_V2, 0x00, 0x00, 0x40, 1, 1, 1, 1) + s)
        assertEquals(0x9000, swOf(raw))
        assertEquals(241 + 2, raw.size, "sig(72) ‖ pubKey(65) ‖ cert(104)")
        // A byte-identical re-send replays the same 241 bytes, without a second debit.
        assertContentEquals(raw, cardA.bibo.transceive(byteArrayOf(0x00, Constants.INS_SIGN_TRANSFER_V2, 0x00, 0x00, 0x40, 0, 0, 0, 0) + s))
        assertEquals(750L, cardA.sdk.getBalance())
        val env = cardA.sdk.signTransferV2("1111", s)
        assertTrue(env.p384Issuer)
        assertEquals(241, env.tail().size)
        assertContentEquals(raw.copyOfRange(0, 241), env.tail())
        assertFailsWith<IllegalArgumentException> { env.tail209() }
        assertContentEquals(cardA.pub65, env.pubKey)
        assertContentEquals(cardA.cert, env.certificate)

        cardB.sdk.verifyTransferV2(env)
        assertEquals(750L, cardA.sdk.getBalance())
        assertEquals(250L, cardB.sdk.getBalance())
        assertEquals(TransferProtocol.transferId(PROGRAM_A, s).hex(), cardB.sdk.getReceiveState().lastDigest.hex())

        // Host-side: the transfer signature is the P-256 card key's over the XFER message...
        val pubA = Jca.jcaPublicKey(cardA.pub65)
        assertTrue(env.signature.size <= 72)
        assertTrue(Jca.verifyP256(pubA, TransferProtocol.xferMessage(PROGRAM_A, s), env.signature))
        // ...never the authentication key's: that key signs no transfer...
        assertFalse(verifies { Jca.verifyP384(authPub(cardA), TransferProtocol.xferMessage(PROGRAM_A, s), env.signature) })
        // ...and the certificate is the P-384 issuer's over the version-2 message.
        assertTrue(Jca.verifyP384(Jca.jcaPublicKey384(issuer.pub65), TransferProtocol.certMessage(PROGRAM_A, account(1), USDC, cardA.pub65, 0x02), env.certificate))
        // The stored record is what it always was: signable and the 72-byte signature slot.
        val last = cardA.sdk.getLastTransfer()!!
        assertContentEquals(s, last.first)
        assertContentEquals(env.signature, last.second)
        assertEquals(132 + 2, cardA.bibo.transceive(byteArrayOf(0x00, Constants.INS_GET_LAST_TRANSFER, 0, 0)).size)

        // And back: value is conserved.
        val counterA = TransferProtocol.nextReceiveCounter(cardA.sdk.getReceiveState().counter)
        cardA.sdk.verifyTransferV2(cardB.sdk.signTransferV2("1111", signable(account(2), account(1), 100, counterA, seq)))
        assertEquals(850L, cardA.sdk.getBalance())
        assertEquals(150L, cardB.sdk.getBalance())
        // The replayed envelope is refused by the counter, as under any issuer.
        assertEquals(0x6233, sw { cardB.sdk.verifyTransferV2(env) })
    }

    @Test
    fun `cards of a P-256 issuer and cards of a P-384 issuer do not transact, nor do cards of two P-384 issuers`() {
        val issuer384 = TestIssuer(PROGRAM_A, p384 = true)
        val issuer256 = TestIssuer(PROGRAM_A)          // the same program id: only the issuer key differs
        val other384 = TestIssuer(PROGRAM_A, p384 = true)
        val wide = personalizedCard(issuer384, account(1))
        val narrow = personalizedCard(issuer256, account(2))
        fund(wide, issuer384.externalSender(account(3)), 500, seq)
        fund(narrow, issuer256.externalSender(account(3)), 500, seq)

        fun stage(card: PersonalizedCard, signable: ByteArray) =
            assertEquals(0x9000, swOf(card.bibo.transceive(byteArrayOf(0x00, Constants.INS_VERIFY_TRANSFER_V2, 0x00, 0x00, 0x3C) + signable)))
        fun tail(card: PersonalizedCard, bytes: ByteArray): Int =
            swOf(card.bibo.transceive(byteArrayOf(0x00, Constants.INS_VERIFY_TRANSFER_V2, 0x01, 0x00, bytes.size.toByte()) + bytes))

        // P-256 issuer's card → P-384 issuer's card: its 209-byte tail is the wrong size...
        val toWide = signable(account(2), account(1), 10, TransferProtocol.nextReceiveCounter(wide.sdk.getReceiveState().counter), seq)
        val fromNarrow = narrow.sdk.signTransferV2("1111", toWide)
        assertFalse(fromNarrow.p384Issuer)
        assertEquals(0x6C02, sw { wide.sdk.verifyTransferV2(fromNarrow) })
        // ...and stretched to 241 bytes, its certificate does not verify under the P-384 issuer key.
        stage(wide, toWide)
        assertEquals(0x0022, tail(wide, TransferProtocol.padSlot72(fromNarrow.signature) + fromNarrow.pubKey + fromNarrow.certificate.copyOf(104)))

        // P-384 issuer's card → P-256 issuer's card: 241 bytes is the wrong size...
        val toNarrow = signable(account(1), account(2), 10, TransferProtocol.nextReceiveCounter(narrow.sdk.getReceiveState().counter), seq)
        val fromWide = wide.sdk.signTransferV2("1111", toNarrow)
        assertEquals(0x6C02, sw { narrow.sdk.verifyTransferV2(fromWide) })
        // ...and cut to 209 bytes the certificate is no longer a DER signature that fits its slot.
        stage(narrow, toNarrow)
        assertEquals(0x6A80, tail(narrow, fromWide.tail().copyOf(209)))

        // Two P-384 issuers: the right size, the wrong trust root.
        val stranger = personalizedCard(other384, account(4))
        val toStranger = signable(account(1), account(4), 10, TransferProtocol.nextReceiveCounter(stranger.sdk.getReceiveState().counter), seq)
        assertEquals(0x0022, sw { stranger.sdk.verifyTransferV2(wide.sdk.signTransferV2("1111", toStranger)) })
        // A sender certified with a version-1 message by the right P-384 key is not certified.
        val v1Sender = issuer384.externalSender(account(5)).let { good ->
            CertifiedKey(
                good.accountId, good.currency, good.keys, good.pub65,
                issuer384.sign(TransferProtocol.certMessage(PROGRAM_A, good.accountId, USDC, good.pub65)), PROGRAM_A, p384Issuer = true
            )
        }
        val fromV1 = signable(account(5), account(1), 10, TransferProtocol.nextReceiveCounter(wide.sdk.getReceiveState().counter), seq)
        assertEquals(0x0022, sw { wide.sdk.verifyTransferV2(v1Sender.envelope(fromV1)) })

        // Nothing was credited by any of it.
        assertEquals(500L - 10L, narrow.sdk.getBalance(), "the one debit it signed")
        assertEquals(500L - 20L, wide.sdk.getBalance(), "the two debits it signed")
        assertEquals(0L, stranger.sdk.getBalance())
    }

    @Test
    fun `malformed 241-byte tails are refused before crypto`() {
        val issuer = TestIssuer(PROGRAM_A, p384 = true)
        val card = personalizedCard(issuer, account(1))
        val sender = issuer.externalSender(account(2))
        val s = signable(account(2), account(1), 100, TransferProtocol.nextReceiveCounter(card.sdk.getReceiveState().counter), seq)
        val env = sender.envelope(s)
        fun stage() = card.bibo.transceive(byteArrayOf(0x00, Constants.INS_VERIFY_TRANSFER_V2, 0x00, 0x00, 0x3C) + s)
        fun tail(bytes: ByteArray): Int =
            swOf(card.bibo.transceive(byteArrayOf(0x00, Constants.INS_VERIFY_TRANSFER_V2, 0x01, 0x00, bytes.size.toByte()) + bytes))
        val sig = TransferProtocol.padSlot72(env.signature)
        val cert = TransferProtocol.padSlot104(env.certificate)

        stage()
        // The certificate's DER header claims 105 bytes: more than its slot.
        assertEquals(0x6A80, tail(sig + env.pubKey + (byteArrayOf(0x30, 0x67) + ByteArray(102))))
        stage()
        // The transfer signature is P-256 under any issuer: its slot is still 72 bytes.
        assertEquals(0x6A80, tail((byteArrayOf(0x30, 0x47) + ByteArray(70)) + env.pubKey + cert))
        stage()
        // One byte short or long.
        assertEquals(0x6C02, tail((sig + env.pubKey + cert).copyOf(240)))
        stage()
        assertEquals(0x6C02, tail(sig + env.pubKey + cert + byteArrayOf(0)))
        stage()
        // A flipped certificate bit, then a flipped signature bit.
        val badCert = cert.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() }
        assertTrue(tail(sig + env.pubKey + badCert) in intArrayOf(0x0022, 0x6A80))
        stage()
        val badSig = sig.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() }
        assertTrue(tail(badSig + env.pubKey + cert) in intArrayOf(0x0023, 0x6A80))
        assertEquals(0L, card.sdk.getBalance())
        // The intact envelope still credits.
        card.sdk.verifyTransferV2(env)
        assertEquals(100L, card.sdk.getBalance())
    }
}
