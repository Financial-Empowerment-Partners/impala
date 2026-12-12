package com.payala.impala.demo

import android.content.Context
import androidx.arch.core.executor.testing.InstantTaskExecutorRule
import androidx.test.core.app.ApplicationProvider
import com.google.gson.Gson
import com.impala.jcardsim.jc31.CardPlatform
import com.impala.sdk.flows.CardIdentity
import com.impala.sdk.flows.Hex
import com.impala.sdk.flows.UuidBytes
import com.impala.sdk.models.AuthCardKey
import com.impala.simulator.Jca
import com.impala.simulator.PersonalizedCard
import com.impala.simulator.SimulatorBibo
import com.impala.simulator.TestIssuer
import com.impala.simulator.personalizedCard
import com.payala.impala.card.ImpalaCardSession
import com.payala.impala.card.SignInOptions
import com.payala.impala.demo.api.BridgeApiService
import com.payala.impala.demo.card.CardAuthKeyRegistration
import com.payala.impala.demo.card.CardAuthKeyRegistration.Outcome
import com.payala.impala.demo.card.CardStore
import com.payala.impala.demo.model.CardAuthRequest
import com.payala.impala.demo.model.CardChallengeResponse
import com.payala.impala.demo.model.CardIssuerResponse
import com.payala.impala.demo.model.CardResponse
import com.payala.impala.demo.model.SetCardAuthKeyRequest
import com.payala.impala.demo.model.StepUpRequest
import com.payala.impala.demo.model.TokenResponse
import com.payala.impala.demo.ui.cards.CardsViewModel
import com.payala.impala.demo.ui.login.CardLoginTap
import com.payala.impala.demo.ui.login.LoginViewModel
import com.payala.impala.demo.ui.login.LoginViewModel.LoginState
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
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
 * The card's P-384 authentication key in the app (docs/pqc-p384.md §4.4),
 * against the real applet on jcardsim: a card that has the key signs every
 * legacy challenge with both keys and the app posts both; a card without it
 * posts the request it always posted; and the key is registered with the
 * bridge (`PUT /card/auth-key`) after a registration and after a card login,
 * checked on the phone first, with a failure reported and never fatal.
 */
@RunWith(RobolectricTestRunner::class)
class CardAuthKeyTest {
    @get:Rule
    val instantExecutorRule = InstantTaskExecutorRule()

    private val gson = Gson() // the converter the app's Retrofit client uses (GsonConverterFactory.create())
    private val challengeHex = "a5".repeat(32)
    private val challenge = Hex.decode(challengeHex)

    @Before
    fun setUp() = Dispatchers.setMain(Dispatchers.Unconfined)

    @After
    fun tearDown() = Dispatchers.resetMain()

    /** No Stellar key, so the tap takes the legacy path; [platform] decides whether the card has P-384. */
    private fun card(platform: CardPlatform? = null, account: ByteArray = UuidBytes.parse(UUID.randomUUID().toString())): PersonalizedCard =
        personalizedCard(TestIssuer(), account, ed25519 = SimulatorBibo.ED25519_NONE, platform = platform)

    private fun identityOf(card: PersonalizedCard): CardIdentity =
        offMain { ImpalaCardSession.fromBibo(card.bibo, readOnly = true).identity }

    private fun httpError(status: Int, code: String?): HttpException {
        val body = if (code == null) "" else """{"error":{"code":"$code","message":"refused"}}"""
        return HttpException(Response.error<Any>(status, body.toResponseBody("application/json".toMediaType())))
    }

    /** A bridge that answers the challenge, the exchange and the token refresh; `PUT /card/auth-key` as [authKey] says. */
    private fun bridge(authKey: (SetCardAuthKeyRequest) -> CardResponse = { CardResponse(true, "Authentication key registered") }): BridgeApiService = mock {
        onBlocking { cardChallenge(any()) } doReturn CardChallengeResponse(true, challengeHex, 60)
        onBlocking { cardTokenExchange(any()) } doReturn TokenResponse(true, "ok", refresh_token = "r")
        onBlocking { token(any()) } doReturn TokenResponse(true, "ok", temporal_token = "t")
        onBlocking { setCardAuthKey(any()) } doAnswer { authKey(it.getArgument(0)) }
    }

    private fun tap(card: PersonalizedCard, api: BridgeApiService, pin: String? = null): CardLoginTap = offMain {
        LoginViewModel().signInWithCardTap(ImpalaCardSession.fromBibo(card.bibo), api, null, SignInOptions(pin = pin))
    }

    private fun login(api: BridgeApiService, tap: CardLoginTap): LoginViewModel = LoginViewModel().also {
        assertTrue(it.tryBeginCardLogin())
        it.loginWithCard(api, mock(), tap)
    }

    private fun posted(api: BridgeApiService): CardAuthRequest =
        argumentCaptor<CardAuthRequest>().also { verifyBlocking(api) { cardTokenExchange(it.capture()) } }.firstValue

    /** The bridge routes called on [api], in the order they were called. */
    private fun callsOf(api: BridgeApiService): List<String> =
        org.mockito.Mockito.mockingDetails(api).invocations.sortedBy { it.sequenceNumber }.map { it.method.name }

    private fun authKeyRequests(api: BridgeApiService, count: Int = 1): List<SetCardAuthKeyRequest> =
        argumentCaptor<SetCardAuthKeyRequest>().also { verifyBlocking(api, times(count)) { setCardAuthKey(it.capture()) } }.allValues

    // ── A. Both signatures, one counts ─────────────────────────────────────

    @Test
    fun `a card with an authentication key posts both signatures, each verifying under its own key`() {
        val card = card()
        val api = bridge()
        val tap = tap(card, api)
        val auth = identityOf(card).authKey!!
        assertTrue(login(api, tap).loginState.value is LoginState.Success)

        val request = posted(api)
        val message = "IMPALA-AUTH:".encodeToByteArray() + card.accountId + challenge
        // P-256, in the field it always had
        assertTrue(Jca.verifyP256(Jca.jcaPublicKey(card.pub65), message, Hex.decode(request.signature)))
        // P-384 beside it: the same message, SHA-384, under the authentication key
        assertTrue(Jca.verifyP384(Jca.jcaPublicKey384(auth.publicKey), message, Hex.decode(request.signature_p384!!)))
        assertTrue(request.signature_p384!!.length <= 208)
        assertNull(request.pin_proof)
        assertNull(request.pin_proof_p384)
        // The body: the two fields an old bridge reads, then the one a new bridge reads. Nothing else.
        assertEquals(
            """{"card_id":"${tap.identity.wireCardId}","signature":"${request.signature}","signature_p384":"${request.signature_p384}"}""",
            gson.toJson(request)
        )
    }

    @Test
    fun `a card without P-384 posts the body it always posted, byte for byte`() {
        for (platform in listOf(CardPlatform.JC305_NO_P384, CardPlatform.JC32_NO_P384)) {
            val card = card(platform)
            val api = bridge()
            val tap = tap(card, api)
            assertNull(platform.name(), tap.signatureP384Hex)
            assertTrue(login(api, tap).loginState.value is LoginState.Success)
            val request = posted(api)
            assertNull(request.signature_p384)
            assertEquals(
                """{"card_id":"${tap.identity.wireCardId}","signature":"${request.signature}"}""",
                gson.toJson(request)
            )
            // and there is no key to register: the bridge is not asked
            verifyBlocking(api, never()) { setCardAuthKey(any()) }
        }
    }

    @Test
    fun `a PIN proof is posted under both keys too, and under one for a card without P-384`() {
        val card = card()
        val api = bridge()
        val tap = tap(card, api, pin = "1111")
        val auth = identityOf(card).authKey!!
        login(api, tap)
        val request = posted(api)
        val apin = "IMPALA-APIN:".encodeToByteArray() + card.accountId + challenge
        assertTrue(Jca.verifyP256(Jca.jcaPublicKey(card.pub65), apin, Hex.decode(request.pin_proof!!)))
        assertTrue(Jca.verifyP384(Jca.jcaPublicKey384(auth.publicKey), apin, Hex.decode(request.pin_proof_p384!!)))
        // a PIN proof is not a sign-in signature under either key
        assertFalse(Jca.verifyP384(Jca.jcaPublicKey384(auth.publicKey), apin, Hex.decode(request.signature_p384!!)))
        assertEquals(
            """{"card_id":"${tap.identity.wireCardId}","signature":"${request.signature}","pin_proof":"${request.pin_proof}",""" +
                """"signature_p384":"${request.signature_p384}","pin_proof_p384":"${request.pin_proof_p384}"}""",
            gson.toJson(request)
        )

        val plain = card(CardPlatform.JC305_NO_P384)
        val plainApi = bridge()
        val plainTap = tap(plain, plainApi, pin = "1111")
        login(plainApi, plainTap)
        val plainRequest = posted(plainApi)
        assertNull(plainRequest.pin_proof_p384)
        assertEquals(
            """{"card_id":"${plainTap.identity.wireCardId}","signature":"${plainRequest.signature}","pin_proof":"${plainRequest.pin_proof}"}""",
            gson.toJson(plainRequest)
        )
    }

    @Test
    fun `the request models omit what is absent and name the twins as the bridge does`() {
        // POST /auth/card: unchanged when no P-384 value exists, device extras included
        assertEquals("""{"card_id":"c","signature":"30"}""", gson.toJson(CardAuthRequest("c", "30")))
        assertEquals(
            """{"card_id":"c","signature":"30","pin_proof":"31","device_key_id":"k","device_signature":"32"}""",
            gson.toJson(CardAuthRequest("c", "30", "31", "k", "32"))
        )
        assertEquals(
            """{"card_id":"c","signature":"30","pin_proof":"31","device_key_id":"k","device_signature":"32","signature_p384":"33","pin_proof_p384":"34"}""",
            gson.toJson(CardAuthRequest("c", "30", "31", "k", "32", "33", "34"))
        )
        // POST /mfa/step-up, card factor: the same two twins
        assertEquals(
            """{"mfa_type":"card","card_id":"c","signature":"30","pin_proof":"31"}""",
            gson.toJson(StepUpRequest(mfa_type = "card", card_id = "c", signature = "30", pin_proof = "31"))
        )
        assertEquals(
            """{"mfa_type":"card","card_id":"c","signature":"30","pin_proof":"31","signature_p384":"33","pin_proof_p384":"34"}""",
            gson.toJson(StepUpRequest(mfa_type = "card", card_id = "c", signature = "30", pin_proof = "31", signature_p384 = "33", pin_proof_p384 = "34"))
        )
        assertEquals("""{"mfa_type":"totp","code":"123456"}""", gson.toJson(StepUpRequest(mfa_type = "totp", code = "123456")))
        // PUT /card/auth-key
        assertEquals(
            """{"card_id":"c","auth_pubkey":"04","auth_binding_sig":"30","auth_proof_sig":"31"}""",
            gson.toJson(SetCardAuthKeyRequest("c", "04", "30", "31"))
        )
    }

    // ── B. Registering the key ────────────────────────────────────────────

    @Test
    fun `the registration request is the card's own key and signatures, in the bridge's wire form`() {
        val card = card()
        val identity = identityOf(card)
        val key = identity.authKey!!
        val (request, refusal) = CardAuthKeyRegistration.request(identity)
        assertNull(refusal)
        request!!
        assertEquals(identity.wireCardId, request.card_id)
        assertEquals(194, request.auth_pubkey.length)
        assertTrue(request.auth_pubkey.startsWith("04"))
        assertEquals(Hex.encode(key.publicKey), request.auth_pubkey)
        // trimmed DER, lowercase hex: 30 LL …, exactly LL + 2 bytes, within the bridge's column widths (144 / 208)
        for ((sig, max) in listOf(request.auth_binding_sig to 144, request.auth_proof_sig to 208)) {
            assertTrue(sig, sig.matches(Regex("30[0-9a-f]+")))
            assertEquals(sig.length, (sig.substring(2, 4).toInt(16) + 2) * 2)
            assertTrue(sig.length <= max)
        }
        assertEquals(request.auth_pubkey, request.auth_pubkey.lowercase())
        // what the bridge verifies: P-256 / SHA-256 over AKEY_A by the card key, P-384 / SHA-384 over AKEY_B by the auth key
        assertTrue(
            Jca.verifyP256(
                Jca.jcaPublicKey(identity.pubKey),
                AuthCardKey.bindingMessage(identity.accountId, identity.cardId, key.publicKey), Hex.decode(request.auth_binding_sig)
            )
        )
        assertTrue(
            Jca.verifyP384(
                Jca.jcaPublicKey384(key.publicKey),
                AuthCardKey.proofMessage(identity.accountId, identity.cardId, identity.pubKey), Hex.decode(request.auth_proof_sig)
            )
        )
    }

    /** [identity] with its authentication key replaced. */
    private fun withAuthKey(identity: CardIdentity, key: AuthCardKey?) = CardIdentity(
        identity.version, identity.accountId, identity.cardId, identity.pubKey, identity.personalization, identity.fullName, key
    )

    @Test
    fun `nothing is sent for a key that is absent, unbound or does not verify on the phone`() {
        val identity = identityOf(card())
        val key = identity.authKey!!
        val api = bridge()
        fun register(id: CardIdentity) = runBlocking { CardAuthKeyRegistration.register(api, id, "Test") }

        assertSame(Outcome.NoKey, register(withAuthKey(identity, null)))
        assertSame(Outcome.NoKey, register(identityOf(card(CardPlatform.JC305_NO_P384))))
        assertSame(Outcome.NotBound, register(withAuthKey(identity, AuthCardKey(key.publicKey, null, null))))
        assertSame(Outcome.NotBound, register(withAuthKey(identity, AuthCardKey(key.publicKey, key.bindingSignature, null))))

        val binding = key.bindingSignature!!
        val proof = key.proofSignature!!
        fun flipped(b: ByteArray) = b.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        assertSame(Outcome.SignaturesInvalid, register(withAuthKey(identity, AuthCardKey(key.publicKey, flipped(binding), proof))))
        assertSame(Outcome.SignaturesInvalid, register(withAuthKey(identity, AuthCardKey(key.publicKey, binding, flipped(proof)))))
        // another card's key with this card's signatures, and this card's key presented for another account
        val other = identityOf(card()).authKey!!
        assertSame(Outcome.SignaturesInvalid, register(withAuthKey(identity, AuthCardKey(other.publicKey, binding, proof))))
        val elsewhere = CardIdentity(
            identity.version, UuidBytes.parse(UUID.randomUUID().toString()), identity.cardId, identity.pubKey,
            identity.personalization, identity.fullName, key
        )
        assertSame(Outcome.SignaturesInvalid, register(elsewhere))

        verifyBlocking(api, never()) { setCardAuthKey(any()) }
        assertFalse(Outcome.NoKey.isFailure)
        assertTrue(Outcome.NotBound.isFailure && Outcome.SignaturesInvalid.isFailure)
    }

    @Test
    fun `the bridge's answers are reported as what they are`() {
        val identity = identityOf(card())
        fun register(api: BridgeApiService) = runBlocking { CardAuthKeyRegistration.register(api, identity, "Test") }

        // 200, now or already
        assertSame(Outcome.Registered, register(bridge()))
        assertFalse(Outcome.Registered.isFailure)
        // the documented refusals, by status and code
        for ((status, code) in listOf(
            400 to "invalid_auth_key_binding", 404 to null, 409 to "auth_key_already_set", 409 to "auth_key_in_use",
            403 to "mfa_reauth_required", 429 to null
        )) {
            val outcome = register(bridge { throw httpError(status, code) })
            assertEquals(Outcome.Refused(status, code), outcome)
            assertTrue(outcome.isFailure)
            assertTrue(outcome.describe(), outcome.describe().isNotBlank())
        }
        assertTrue(Outcome.Refused(409, "auth_key_already_set").describe().contains("another authentication key"))
        assertTrue(Outcome.Refused(409, "auth_key_in_use").describe().contains("another card"))
        assertTrue(Outcome.Refused(400, "invalid_auth_key_binding").describe().contains("could not verify"))
        assertTrue(Outcome.Refused(404, null).describe().contains("no such card"))
        // a 200 that says no, an outage, and an unusable answer
        assertEquals(Outcome.Refused(200, null), register(bridge { CardResponse(false, "no") }))
        assertEquals(Outcome.Failed("IOException"), register(bridge { throw java.io.IOException("down") }))
        assertTrue(register(bridge { throw IllegalStateException("x") }).isFailure)
    }

    @Test
    fun `a card login registers the card's authentication key, after the session is open`() {
        val card = card()
        val api = bridge()
        val tap = tap(card, api)
        assertTrue(login(api, tap).loginState.value is LoginState.Success)

        val request = authKeyRequests(api).single()
        assertEquals(tap.identity.wireCardId, request.card_id)
        assertEquals(tap.identity.authPubKeyHex, request.auth_pubkey)
        assertEquals(Hex.encode(tap.identity.authKey!!.bindingSignature!!), request.auth_binding_sig)
        assertEquals(Hex.encode(tap.identity.authKey!!.proofSignature!!), request.auth_proof_sig)
        // it needs the holder's token: the exchange and the token refresh come first
        assertEquals(listOf("cardChallenge", "cardTokenExchange", "token", "setCardAuthKey"), callsOf(api))
    }

    @Test
    fun `a refusal or an outage of the key registration never fails the login`() {
        val card = card()
        val failures = listOf<() -> Nothing>(
            { throw httpError(400, "invalid_auth_key_binding") },
            { throw httpError(404, null) },
            { throw httpError(409, "auth_key_already_set") },
            { throw httpError(409, "auth_key_in_use") },
            { throw httpError(403, "mfa_reauth_required") },
            { throw java.io.IOException("down") },
            { throw IllegalStateException("x") }
        )
        for (failure in failures) {
            val api = bridge { failure() }
            val vm = login(api, tap(card, api))
            assertTrue("${vm.loginState.value}", vm.loginState.value is LoginState.Success)
            // tried once, not retried, and never with other values
            assertEquals(1, authKeyRequests(api).size)
        }
    }

    @Test
    fun `a failed card login registers nothing`() {
        val card = card()
        val api: BridgeApiService = mock {
            onBlocking { cardChallenge(any()) } doReturn CardChallengeResponse(true, challengeHex, 60)
            onBlocking { cardTokenExchange(any()) } doAnswer { throw httpError(401, null) }
        }
        val vm = login(api, tap(card, api))
        assertTrue("${vm.loginState.value}", vm.loginState.value is LoginState.Error)
        verifyBlocking(api, never()) { setCardAuthKey(any()) }
    }

    // ── Cards screen: POST /card, then PUT /card/auth-key ─────────────────

    private fun store(): CardStore {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        return CardStore(ctx.getSharedPreferences("cards-authkey-${System.nanoTime()}", Context.MODE_PRIVATE))
    }

    private fun registrar(authKey: (SetCardAuthKeyRequest) -> CardResponse = { CardResponse(true, "ok") }): BridgeApiService = mock {
        onBlocking { createCard(any()) } doReturn CardResponse(true, "Card created successfully")
        onBlocking { cardIssuer() } doReturn CardIssuerResponse(configured = false)
        onBlocking { setCardAuthKey(any()) } doAnswer { authKey(it.getArgument(0)) }
    }

    @Test
    fun `registering a card registers its authentication key right after, and POST card is unchanged`() {
        val account = "0f0e0d0c-0b0a-0908-0706-050403020100"
        val identity = identityOf(card(account = UuidBytes.parse(account)))
        val api = registrar()
        val vm = CardsViewModel()
        val store = store()
        vm.register(api, store, account, identity, CardsViewModel.ProgramMismatchPolicy.WARN)

        val event = vm.events.value as CardsViewModel.Event.Registered
        assertSame(Outcome.Registered, event.authKey)
        assertEquals(listOf("cardIssuer", "createCard", "setCardAuthKey"), callsOf(api))
        // POST /card carries no authentication key: the body is what it was
        val created = argumentCaptor<com.payala.impala.demo.model.CreateCardRequest>().also { verifyBlocking(api) { createCard(it.capture()) } }.firstValue
        assertEquals(
            """{"account_id":"$account","card_id":"${identity.wireCardId}","ec_pubkey":"${identity.pubKeyHex}"}""",
            gson.toJson(created)
        )
        assertEquals(identity.authPubKeyHex, authKeyRequests(api).single().auth_pubkey)
        assertEquals(listOf(identity.wireCardId), store.list(account).map { it.cardId })
    }

    @Test
    fun `the card stays registered when its key is refused, and the event says why`() {
        val account = "0f0e0d0c-0b0a-0908-0706-050403020100"
        val identity = identityOf(card(account = UuidBytes.parse(account)))
        val api = registrar { throw httpError(409, "auth_key_in_use") }
        val vm = CardsViewModel()
        val store = store()
        vm.register(api, store, account, identity, CardsViewModel.ProgramMismatchPolicy.WARN)
        val event = vm.events.value as CardsViewModel.Event.Registered
        assertEquals(Outcome.Refused(409, "auth_key_in_use"), event.authKey)
        assertTrue(event.authKey.isFailure)
        assertEquals(listOf(identity.wireCardId), store.list(account).map { it.cardId })
    }

    @Test
    fun `a card without the key, and a card the bridge refused, register no key`() {
        val account = "0f0e0d0c-0b0a-0908-0706-050403020100"
        // no P-384 on the card
        val plain = identityOf(card(CardPlatform.JC305_NO_P384, UuidBytes.parse(account)))
        val api = registrar()
        val vm = CardsViewModel()
        vm.register(api, store(), account, plain, CardsViewModel.ProgramMismatchPolicy.WARN)
        assertSame(Outcome.NoKey, (vm.events.value as CardsViewModel.Event.Registered).authKey)
        verifyBlocking(api, never()) { setCardAuthKey(any()) }

        // POST /card refused: there is no registration to attach a key to
        val refusing: BridgeApiService = mock {
            onBlocking { createCard(any()) } doAnswer { throw httpError(409, "conflict") }
            onBlocking { cardIssuer() } doReturn CardIssuerResponse(configured = false)
        }
        val again = CardsViewModel()
        again.register(refusing, store(), account, identityOf(card(account = UuidBytes.parse(account))), CardsViewModel.ProgramMismatchPolicy.WARN)
        assertTrue(again.events.value is CardsViewModel.Event.BridgeRefused)
        verifyBlocking(refusing, never()) { setCardAuthKey(any()) }
    }
}
