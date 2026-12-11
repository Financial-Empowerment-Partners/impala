package com.payala.impala.demo

import androidx.test.core.app.ApplicationProvider
import com.google.gson.Gson
import com.impala.sdk.flows.Hex
import com.impala.simulator.Jca
import com.payala.impala.card.DeviceKeyProtocol
import com.payala.impala.card.SignatureSuite
import com.payala.impala.demo.api.BridgeApiService
import com.payala.impala.demo.auth.DeviceKeyAlgRefusedException
import com.payala.impala.demo.auth.DeviceMfa
import com.payala.impala.demo.model.DeviceKeyView
import com.payala.impala.demo.model.EnrollDeviceKeyRequest
import com.payala.impala.demo.model.EnrollDeviceKeyResponse
import com.payala.impala.demo.model.MfaChallengeResponse
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.times
import org.mockito.kotlin.verifyBlocking
import org.robolectric.RobolectricTestRunner
import retrofit2.HttpException
import retrofit2.Response

/**
 * The app's device-key MFA wiring ([DeviceMfa]): the signer it hands the
 * sign-in / step-up flows produces a device assertion that verifies under the
 * enrolled key over the shared `IMPALA-DKEY:` message of the key's suite,
 * without touching the platform Keystore (a JCA key stands in for it).
 */
@RunWith(RobolectricTestRunner::class)
class DeviceMfaTest {
    /** A JCA-backed stand-in for the Android Keystore, with the Keystore's rule: a key signs under its own suite only. */
    private class FakeKeystore : DeviceMfa.DeviceKeystore {
        val keys = HashMap<String, Pair<SignatureSuite, KeyPair>>()
        val generated = ArrayList<SignatureSuite>()
        override fun generate(alias: String, requireBiometric: Boolean, suite: SignatureSuite): ByteArray {
            val kp = when (suite) {
                SignatureSuite.P256 -> Jca.genP256()
                SignatureSuite.P384 -> Jca.genP384()
                else -> throw IllegalArgumentException("no keystore holds $suite")
            }
            keys[alias] = suite to kp
            generated += suite
            return Jca.uncompressedPoint(kp.public as ECPublicKey)
        }
        override fun sign(alias: String, message: ByteArray, suite: SignatureSuite): ByteArray {
            val (own, kp) = keys.getValue(alias)
            check(own == suite) { "the key under $alias is a $own key, not $suite" }
            return if (suite == SignatureSuite.P384) Jca.signP384(kp.private, message) else Jca.signP256(kp.private, message)
        }
        override fun delete(alias: String) { keys.remove(alias) }
    }

    private fun prefs() =
        ApplicationProvider.getApplicationContext<android.content.Context>()
            .getSharedPreferences("device_mfa_test_${System.nanoTime()}", android.content.Context.MODE_PRIVATE)

    private val challengeHex = "0b".repeat(32)

    private fun api(): BridgeApiService = mock {
        onBlocking { mfaChallenge() } doReturn MfaChallengeResponse(challengeHex, 120)
        onBlocking { enrollDeviceKey(any()) } doReturn EnrollDeviceKeyResponse(true, "key-1")
    }

    private fun refusing(status: Int, body: String): BridgeApiService = mock {
        onBlocking { mfaChallenge() } doReturn MfaChallengeResponse(challengeHex, 120)
        onBlocking { enrollDeviceKey(any()) } doAnswer {
            throw HttpException(Response.error<Any>(status, body.toResponseBody("application/json".toMediaType())))
        }
    }

    private fun enrolled(api: BridgeApiService): EnrollDeviceKeyRequest =
        argumentCaptor<EnrollDeviceKeyRequest>().also { verifyBlocking(api) { enrollDeviceKey(it.capture()) } }.firstValue

    @Test
    fun `no signer and not enrolled before enrollment`() {
        val mfa = DeviceMfa(prefs(), FakeKeystore())
        assertFalse(mfa.isEnrolled("acct-1"))
        assertNull(mfa.signer("acct-1"))
        assertNull(mfa.enrolledKeyId("acct-1"))
        assertNull(mfa.enrolledSuite("acct-1"))
    }

    @Test
    fun `the signer produces an assertion that verifies under the enrolled key`() {
        val ks = FakeKeystore()
        val p = prefs()
        val accountId = "acct-xyz"
        // A key enrolled before suites were recorded: a generated P-256 key and a mapping with no suite.
        val alias = "impala_device_${accountId}_1"
        val pub = ks.generate(alias, requireBiometric = true, suite = SignatureSuite.P256)
        p.edit().putString("device_mfa_key_id_$accountId", "key-7")
            .putString("device_mfa_alias_$accountId", alias).apply()

        val mfa = DeviceMfa(p, ks)
        assertTrue(mfa.isEnrolled(accountId))
        assertEquals("a key with no recorded suite is p256", SignatureSuite.P256, mfa.enrolledSuite(accountId))
        val signer = mfa.signer(accountId)!!
        val challenge = ByteArray(32) { (it + 3).toByte() }
        val assertion = signer.sign(DeviceKeyProtocol.PURPOSE_STEP_UP, challenge)!!

        assertEquals("key-7", assertion.keyId)
        val der = Hex.decode(assertion.signatureDerHex)
        val expected = DeviceKeyProtocol.message(DeviceKeyProtocol.PURPOSE_STEP_UP, accountId, challenge)
        assertEquals(78, expected.size)
        assertTrue(Jca.verifyP256(Jca.jcaPublicKey(pub), expected, der))
        // A different purpose is a different signed message: not interchangeable.
        val wrong = DeviceKeyProtocol.message(DeviceKeyProtocol.PURPOSE_CARD_SIGN_IN, accountId, challenge)
        assertFalse(Jca.verifyP256(Jca.jcaPublicKey(pub), wrong, der))
    }

    @Test
    fun `forget deletes the key and clears the mapping`() {
        val ks = FakeKeystore()
        val p = prefs()
        val alias = "impala_device_acct-9_1"
        ks.generate(alias, true, SignatureSuite.P384)
        p.edit().putString("device_mfa_key_id_acct-9", "k").putString("device_mfa_alias_acct-9", alias)
            .putString("device_mfa_alg_acct-9", "p384").apply()
        val mfa = DeviceMfa(p, ks)
        assertEquals(SignatureSuite.P384, mfa.enrolledSuite("acct-9"))
        mfa.forget("acct-9")
        assertFalse(mfa.isEnrolled("acct-9"))
        assertNull(mfa.signer("acct-9"))
        assertNull(mfa.enrolledSuite("acct-9"))
        assertTrue(ks.keys.isEmpty())
        assertFalse(p.contains("device_mfa_alg_acct-9"))
    }

    // ── Signature suites (docs/pqc-p384.md §3) ─────────────────────────────

    @Test
    fun `enrollment defaults to p384 - a 97-byte key, alg on the wire, the version 2 message, SHA-384`() {
        assertSame(SignatureSuite.P384, DeviceMfa.DEFAULT_SUITE)
        val ks = FakeKeystore()
        val api = api()
        val mfa = DeviceMfa(prefs(), ks)
        val accountId = "00112233-4455-6677-8899-aabbccddeeff"
        assertEquals("key-1", runBlocking { mfa.enroll(api, accountId, "Pixel") })

        val request = enrolled(api)
        assertEquals("p384", request.alg)
        assertEquals(194, request.public_key.length)
        assertEquals(request.public_key, request.public_key.lowercase())
        assertEquals("android", request.platform)
        assertEquals("biometric", request.user_verification)
        assertEquals(challengeHex, request.challenge)
        // The bridge's check: ECDSA P-384 / SHA-384 under the 97-byte point, over the version-2 enroll message.
        val pub = Jca.jcaPublicKey384(Hex.decode(request.public_key))
        val message = DeviceKeyProtocol.message(SignatureSuite.P384, DeviceKeyProtocol.PURPOSE_ENROLL, accountId, Hex.decode(challengeHex))
        assertEquals(95, message.size)
        assertEquals(0x02, message[12].toInt())
        assertEquals(SignatureSuite.P384.id, message[13])
        assertTrue(Jca.verifyP384(pub, message, Hex.decode(request.signature)))
        assertTrue(request.signature.length <= 208)

        // The suite is kept with the alias, and later assertions use it: message and algorithm.
        assertEquals(SignatureSuite.P384, mfa.enrolledSuite(accountId))
        val challenge = ByteArray(32) { 0x44 }
        val assertion = mfa.signer(accountId)!!.sign(DeviceKeyProtocol.PURPOSE_CARD_SIGN_IN, challenge)!!
        assertEquals("key-1", assertion.keyId)
        val signed = DeviceKeyProtocol.message(SignatureSuite.P384, DeviceKeyProtocol.PURPOSE_CARD_SIGN_IN, accountId, challenge)
        assertTrue(Jca.verifyP384(pub, signed, Hex.decode(assertion.signatureDerHex)))
        // not the p256 layout
        assertFalse(Jca.verifyP384(pub, DeviceKeyProtocol.message(DeviceKeyProtocol.PURPOSE_CARD_SIGN_IN, accountId, challenge), Hex.decode(assertion.signatureDerHex)))
        assertEquals(listOf(SignatureSuite.P384), ks.generated)
    }

    @Test
    fun `a p256 enrollment is the request it always was - no alg in the JSON`() {
        val ks = FakeKeystore()
        val api = api()
        val mfa = DeviceMfa(prefs(), ks)
        runBlocking { mfa.enroll(api, "acct-p256", "Pixel", SignatureSuite.P256) }

        val request = enrolled(api)
        assertNull(request.alg)
        assertEquals(130, request.public_key.length)
        // Gson omits the null: an older bridge sees exactly the fields it knows, in the order they always had.
        assertEquals(
            """{"public_key":"${request.public_key}","label":"Pixel","platform":"android","user_verification":"biometric",""" +
                """"challenge":"$challengeHex","signature":"${request.signature}"}""",
            Gson().toJson(request)
        )
        val message = DeviceKeyProtocol.message(DeviceKeyProtocol.PURPOSE_ENROLL, "acct-p256", Hex.decode(challengeHex))
        assertTrue(Jca.verifyP256(Jca.jcaPublicKey(Hex.decode(request.public_key)), message, Hex.decode(request.signature)))
        assertEquals(SignatureSuite.P256, mfa.enrolledSuite("acct-p256"))
    }

    @Test
    fun `the alg field goes on the wire for every suite but p256, after the fields an old bridge knows`() {
        assertNull(DeviceMfa.wireAlg(SignatureSuite.P256))
        for (suite in SignatureSuite.values().filter { it != SignatureSuite.P256 }) assertEquals(suite.wireName, DeviceMfa.wireAlg(suite))
        val json = Gson().toJson(EnrollDeviceKeyRequest("04ab", "L", "android", "biometric", "00", "30", alg = "p384"))
        assertEquals(
            """{"public_key":"04ab","label":"L","platform":"android","user_verification":"biometric","challenge":"00","signature":"30","alg":"p384"}""",
            json
        )
    }

    @Test
    fun `a bridge that refuses the suite is reported as that, and nothing weaker is tried`() {
        for (code in listOf("device_key_alg_unknown", "device_key_alg_not_allowed")) {
            val ks = FakeKeystore()
            val p = prefs()
            val api = refusing(400, """{"error":{"code":"$code","message":"alg is not a signature suite this bridge knows"}}""")
            val mfa = DeviceMfa(p, ks)
            val e = assertThrows(DeviceKeyAlgRefusedException::class.java) { runBlocking { mfa.enroll(api, "acct-r", "Pixel") } }
            assertEquals(code, e.code)
            assertEquals(SignatureSuite.P384, e.suite)
            assertTrue(e.message!!, e.message!!.contains("p384"))
            // one attempt, with the suite that was asked for; no second request under p256
            verifyBlocking(api, times(1)) { enrollDeviceKey(any()) }
            assertEquals("p384", enrolled(api).alg)
            assertEquals(listOf(SignatureSuite.P384), ks.generated)
            // nothing enrolled, and the key made for the attempt is gone
            assertFalse(mfa.isEnrolled("acct-r"))
            assertNull(mfa.signer("acct-r"))
            assertTrue(ks.keys.isEmpty())
        }
    }

    @Test
    fun `any other refusal is passed on as it is`() {
        val ks = FakeKeystore()
        // a 400 with another code, and a 403: not suite refusals
        for ((status, body) in listOf(
            400 to """{"error":{"code":"invalid_request","message":"bad"}}""",
            403 to """{"error":{"code":"mfa_reauth_required","message":"re-authenticate"}}""",
            // the suite codes mean what they mean only on a 400
            409 to """{"error":{"code":"device_key_alg_unknown","message":"x"}}"""
        )) {
            val mfa = DeviceMfa(prefs(), ks)
            val e = assertThrows(HttpException::class.java) { runBlocking { mfa.enroll(refusing(status, body), "acct-o", "Pixel") } }
            assertEquals(status, e.code())
            assertFalse(mfa.isEnrolled("acct-o"))
        }
        assertTrue(ks.keys.isEmpty())
    }

    @Test
    fun `a hybrid suite is refused before a key is made or a request sent`() {
        val ks = FakeKeystore()
        val api = api()
        val mfa = DeviceMfa(prefs(), ks)
        for (suite in SignatureSuite.values().filter { it.isHybrid }) {
            assertThrows(IllegalArgumentException::class.java) { runBlocking { mfa.enroll(api, "acct-h", "Pixel", suite) } }
        }
        assertTrue(ks.generated.isEmpty())
        verifyBlocking(api, never()) { mfaChallenge() }
        verifyBlocking(api, never()) { enrollDeviceKey(any()) }
    }

    @Test
    fun `a recorded suite this build cannot sign under yields no signer rather than a guess`() {
        val ks = FakeKeystore()
        val p = prefs()
        ks.generate("alias-1", true, SignatureSuite.P384)
        for (recorded in listOf("p384-mldsa65", "p521")) {
            p.edit().putString("device_mfa_key_id_acct-u", "k").putString("device_mfa_alias_acct-u", "alias-1")
                .putString("device_mfa_alg_acct-u", recorded).apply()
            val mfa = DeviceMfa(p, ks)
            assertTrue(mfa.isEnrolled("acct-u"))
            assertNull(recorded, mfa.enrolledSuite("acct-u"))
            assertNull(recorded, mfa.signer("acct-u"))
        }
    }

    @Test
    fun `a listed key shows its suite, hybrids included, and an older bridge's key is p256`() {
        val gson = Gson()
        val old = gson.fromJson("""{"key_id":"a","label":"Pixel","platform":"android","user_verification":"biometric","created_at_unix":1}""", DeviceKeyView::class.java)
        assertNull(old.alg)
        assertEquals(SignatureSuite.P256, SignatureSuite.ofListedKey(old.alg))
        val hybrid = gson.fromJson("""{"key_id":"b","alg":"p384-mldsa65","platform":"impalactl","user_verification":"none","created_at_unix":2}""", DeviceKeyView::class.java)
        assertEquals(SignatureSuite.P384_MLDSA65, SignatureSuite.ofListedKey(hybrid.alg))
        assertTrue(SignatureSuite.ofListedKey(hybrid.alg)!!.isHybrid)
        val unknown = gson.fromJson("""{"key_id":"c","alg":"p521"}""", DeviceKeyView::class.java)
        assertNull(SignatureSuite.ofListedKey(unknown.alg))
    }
}
