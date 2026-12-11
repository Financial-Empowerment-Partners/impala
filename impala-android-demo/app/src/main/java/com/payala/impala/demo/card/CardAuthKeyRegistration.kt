package com.payala.impala.demo.card

import com.impala.sdk.flows.CardIdentity
import com.impala.sdk.flows.Hex
import com.payala.impala.card.CardAuthKeys
import com.payala.impala.demo.api.BridgeApiService
import com.payala.impala.demo.api.BridgeErrors
import com.payala.impala.demo.log.AppLogger
import com.payala.impala.demo.model.SetCardAuthKeyRequest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withTimeoutOrNull
import retrofit2.HttpException

/**
 * Registers a card's P-384 authentication key with the bridge
 * (`PUT /card/auth-key`, docs/pqc-p384.md §4.4), under the holder's session.
 *
 * The key and its two cross-signatures are read with the card's identity
 * (`GET_AUTH_KEY`, applet 0.5), so this needs no tap of its own. Both
 * signatures are checked here first ([CardAuthKeys]) and nothing is sent
 * unless they verify for this card and account; the bridge makes the decision
 * that counts.
 *
 * It runs in two places: after a card is registered (`POST /card` carries no
 * authentication key: the Cards screen follows it with this), and after a
 * card login. The second is not a repair of a known state, because there is
 * none to know: the bridge never says whether a card's row has the key, so
 * the app offers it at each card login and the bridge answers 200 for a key
 * it already has.
 *
 * Until the key is registered the card keeps signing in with its P-256 key
 * (the app sends both signatures every time). A failure here is therefore
 * reported and never fails what it follows. Nothing here logs a key, a
 * signature or a response body.
 */
object CardAuthKeyRegistration {
    /** How long a registration may take before it is given up for this time. */
    const val TIMEOUT_MS = 10_000L

    /** Bridge error codes of `PUT /card/auth-key`. */
    const val CODE_INVALID_BINDING = "invalid_auth_key_binding"
    const val CODE_ALREADY_SET = "auth_key_already_set"
    const val CODE_IN_USE = "auth_key_in_use"

    sealed class Outcome {
        /** The card has no authentication key (an older applet, or a platform without P-384): nothing to do. */
        object NoKey : Outcome()

        /** The bridge has the key, now or already: the card's sign-ins are verified under it from here on. */
        object Registered : Outcome()

        /** The key has no cross-signatures: the card is not personalized. Nothing was sent. */
        object NotBound : Outcome()

        /** The card's cross-signatures do not verify on this phone for this card and account. Nothing was sent. */
        object SignaturesInvalid : Outcome()

        /**
         * The bridge refused: [status] is the HTTP status and [code] the
         * bridge's error code when it sent one ([CODE_INVALID_BINDING],
         * [CODE_ALREADY_SET], [CODE_IN_USE], `mfa_reauth_required`, …).
         */
        data class Refused(val status: Int, val code: String?) : Outcome()

        /** No answer within [TIMEOUT_MS]. */
        object TimedOut : Outcome()

        /** The request failed before an answer (network), or the answer was not usable. [reason] is an exception class name. */
        data class Failed(val reason: String) : Outcome()

        /** True when the card has a key and the bridge does not (yet) have it. */
        val isFailure: Boolean get() = this !is NoKey && this !is Registered

        /** A short, secret-free description for a message or a log line. */
        fun describe(): String = when (this) {
            NoKey -> "the card has no P-384 authentication key"
            Registered -> "registered"
            NotBound -> "the card's key is not cross-signed (the card is not personalized)"
            SignaturesInvalid -> "the card's signatures over its key do not verify"
            is Refused -> when (code) {
                CODE_INVALID_BINDING -> "the bridge could not verify the card's signatures over its key"
                CODE_ALREADY_SET -> "the bridge has another authentication key for this card"
                CODE_IN_USE -> "the bridge has this key on another card"
                null -> if (status == 404) "the bridge has no such card for this account" else "HTTP $status"
                else -> "$code (HTTP $status)"
            }
            TimedOut -> "the bridge did not answer in time"
            is Failed -> reason
        }
    }

    /**
     * The request for [identity]'s authentication key, or the reason there is
     * none to send: no key, no cross-signatures, or signatures that do not
     * verify here.
     */
    fun request(identity: CardIdentity): Pair<SetCardAuthKeyRequest?, Outcome?> {
        val key = identity.authKey ?: return null to Outcome.NoKey
        val binding = key.bindingSignature
        val proof = key.proofSignature
        if (binding == null || proof == null) return null to Outcome.NotBound
        if (!CardAuthKeys.verifies(identity.pubKey, identity.accountId, identity.cardId, key)) {
            return null to Outcome.SignaturesInvalid
        }
        return SetCardAuthKeyRequest(
            card_id = identity.wireCardId,
            auth_pubkey = Hex.encode(key.publicKey),
            auth_binding_sig = Hex.encode(binding),
            auth_proof_sig = Hex.encode(proof)
        ) to null
    }

    /**
     * Registers [identity]'s authentication key under the current session.
     * Never throws (but for cancellation): the outcome says what happened.
     */
    suspend fun register(api: BridgeApiService, identity: CardIdentity, logTag: String): Outcome {
        val (request, refusal) = request(identity)
        val outcome = if (request == null) refusal!! else send(api, request)
        when (outcome) {
            Outcome.NoKey -> Unit
            Outcome.Registered -> AppLogger.i(logTag, "The card's P-384 authentication key is registered")
            else -> AppLogger.w(
                logTag,
                "The card's P-384 authentication key was not registered (${outcome.describe()}); the card keeps signing in with its P-256 key"
            )
        }
        return outcome
    }

    private suspend fun send(api: BridgeApiService, request: SetCardAuthKeyRequest): Outcome = try {
        val response = withTimeoutOrNull(TIMEOUT_MS) { api.setCardAuthKey(request) }
        when {
            response == null -> Outcome.TimedOut
            response.success -> Outcome.Registered
            else -> Outcome.Refused(200, null)
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: HttpException) {
        Outcome.Refused(e.code(), BridgeErrors.parse(e)?.code)
    } catch (e: Exception) {
        Outcome.Failed(e.javaClass.simpleName)
    }
}
