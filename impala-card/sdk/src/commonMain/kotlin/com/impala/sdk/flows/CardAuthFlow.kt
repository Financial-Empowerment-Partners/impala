package com.impala.sdk.flows

import com.impala.sdk.ImpalaSDK
import com.impala.sdk.models.ImpalaException
import com.impala.sdk.models.UserVerification

/**
 * What a card signed over one challenge: always its P-256 signature, and its
 * P-384 one when the card holds an authentication key. Both are DER, lowercase
 * hex, over the same message.
 */
class CardSignatures(
    /** ECDSA P-256/SHA-256 (`SIGN_AUTH`): the bridge's `signature` / `pin_proof`. */
    val signatureHex: String,
    /**
     * ECDSA P-384/SHA-384 (`SIGN_AUTH_384`): the bridge's `signature_p384` /
     * `pin_proof_p384`. Null for a card without a P-384 authentication key;
     * the field is then left out of the request.
     */
    val signature384Hex: String?
) {
    val hasP384: Boolean get() = signature384Hex != null

    override fun toString(): String = "CardSignatures(p256" + (if (hasP384) ", p384)" else ")")
}

/**
 * Card login (`POST /auth/card`): the card signs
 * `"IMPALA-AUTH:" ‖ accountId(16) ‖ challenge` and the bridge verifies it
 * against the key it registered for the card. The challenge is the bridge's
 * hex string (32 bytes today; the card accepts 8..64).
 *
 * **Two signatures from a card with an authentication key** (`docs/pqc-p384.md`
 * §4.4). A card that reports a P-384 authentication key (policy bit `0x08` of
 * GET_USER_VERIFICATION, applet 0.5) signs the same challenge twice: with its
 * P-256 key (`SIGN_AUTH`, first) and with its P-384 key (`SIGN_AUTH_384`), and
 * the client sends both (`signature` and `signature_p384`; `pin_proof` and
 * `pin_proof_p384` for a PIN proof). The bridge decides which one counts: for
 * a card whose authentication key it has registered, the P-384 one and no
 * other; for any other card, the P-256 one. The client never chooses, so a
 * card whose key is not registered yet, or a bridge older than the key, still
 * signs in, and a registered card cannot be downgraded. Every other card
 * signs once, as before. [signBoth] and [signPinProofBoth] are that rule;
 * [sign] and [signPinProof] are the P-256 signature alone, which is all a
 * card without the key has and not enough for one whose key is registered.
 *
 * A refusal is an error and is never dropped, with one exception: a card that
 * reported the key and then answers `623D` to `SIGN_AUTH_384` has no key to
 * sign with, and the result carries the P-256 signature alone. This is all
 * inside the legacy challenge mechanism; it is not one of the cases of the
 * SEP-10 fallback.
 */
object CardAuthFlow {
    const val MIN_CHALLENGE_BYTES = 8
    const val MAX_CHALLENGE_BYTES = 64

    private const val SW_AUTH_KEY_MISSING = 0x623D

    /** Decodes and range-checks a challenge without touching the card. */
    fun decodeChallenge(challengeHex: String): ByteArray {
        val challenge = try {
            Hex.decode(challengeHex)
        } catch (e: IllegalArgumentException) {
            throw CardFlowException(CardError.InvalidRequest("challenge is not hex"), e)
        }
        if (challenge.size !in MIN_CHALLENGE_BYTES..MAX_CHALLENGE_BYTES) {
            throw CardFlowException(CardError.InvalidRequest("challenge must be $MIN_CHALLENGE_BYTES..$MAX_CHALLENGE_BYTES bytes"))
        }
        return challenge
    }

    /**
     * True when a card with this GET_USER_VERIFICATION read-back holds a P-384
     * authentication key and so signs twice. `null` is an applet older than
     * 0.4, which has neither the read-back nor the key.
     */
    fun hasAuthKey(verification: UserVerification?): Boolean = verification?.authKey == true

    /**
     * Signs [challengeHex] with the card's P-256 key (`SIGN_AUTH`) and returns
     * the DER signature as lowercase hex. One exchange. For a card that may
     * hold an authentication key use [signBoth].
     */
    fun sign(sdk: ImpalaSDK, challengeHex: String): String {
        val challenge = decodeChallenge(challengeHex)
        return cardFlow { Hex.encode(sdk.signAuthChallenge(challenge).toByteArray()) }
    }

    /**
     * Sign-in: signs [challengeHex] with every key the card signs in with.
     * Reads GET_USER_VERIFICATION first; a caller that has already read it in
     * this session passes it to the other overload and saves the exchange.
     */
    fun signBoth(sdk: ImpalaSDK, challengeHex: String): CardSignatures {
        val challenge = decodeChallenge(challengeHex)
        return cardFlow { both(sdk, challenge, sdk.getUserVerification(), pinProof = false) }
    }

    /** [signBoth] for a card whose GET_USER_VERIFICATION read-back is [verification]. */
    fun signBoth(sdk: ImpalaSDK, challengeHex: String, verification: UserVerification?): CardSignatures {
        val challenge = decodeChallenge(challengeHex)
        return cardFlow { both(sdk, challenge, verification, pinProof = false) }
    }

    /**
     * Produces a card PIN proof (`SIGN_AUTH` P1=0x01) over [challenge] with the
     * card's P-256 key and returns the DER signature as lowercase hex. The
     * user PIN must have been verified this session, or the card refuses
     * (`CardError.PinRequired`). For a card that may hold an authentication
     * key use [signPinProofBoth].
     */
    fun signPinProof(sdk: ImpalaSDK, challenge: ByteArray): String =
        cardFlow { Hex.encode(sdk.signPinProof(challenge).toByteArray()) }

    /**
     * The PIN proof under every key the card signs in with (`SIGN_AUTH` and,
     * with an authentication key, `SIGN_AUTH_384`, both P1=0x01). Reads
     * GET_USER_VERIFICATION first.
     */
    fun signPinProofBoth(sdk: ImpalaSDK, challenge: ByteArray): CardSignatures =
        cardFlow { both(sdk, challenge, sdk.getUserVerification(), pinProof = true) }

    /** [signPinProofBoth] for a card whose GET_USER_VERIFICATION read-back is [verification]. */
    fun signPinProofBoth(sdk: ImpalaSDK, challenge: ByteArray, verification: UserVerification?): CardSignatures =
        cardFlow { both(sdk, challenge, verification, pinProof = true) }

    /** SIGN_AUTH, then SIGN_AUTH_384 when the card reported the key. */
    private fun both(sdk: ImpalaSDK, challenge: ByteArray, verification: UserVerification?, pinProof: Boolean): CardSignatures {
        val p256 = Hex.encode((if (pinProof) sdk.signPinProof(challenge) else sdk.signAuthChallenge(challenge)).toByteArray())
        if (!hasAuthKey(verification)) return CardSignatures(p256, null)
        val p384 = try {
            Hex.encode((if (pinProof) sdk.signPinProof384(challenge) else sdk.signAuthChallenge384(challenge)).toByteArray())
        } catch (e: ImpalaException) {
            // The card has no key to sign with after all: the P-256 signature
            // stands alone. Any other refusal is the outcome of the sign-in.
            if (e.statusWord != SW_AUTH_KEY_MISSING) throw e
            null
        }
        return CardSignatures(p256, p384)
    }
}
