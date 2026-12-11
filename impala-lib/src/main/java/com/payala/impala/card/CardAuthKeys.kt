package com.payala.impala.card

import com.impala.sdk.models.AuthCardKey

/**
 * Local checks of the two signatures that bind a card's P-384 authentication
 * key to its P-256 key, its account and its card id (`docs/pqc-p384.md` §4.3):
 *
 * ```
 * AKEY_A = "IMPALA-AKEY:" ‖ 0x01 ‖ accountId (16) ‖ cardId (16) ‖ authPub (97)
 * AKEY_B = "IMPALA-AKEY:" ‖ 0x02 ‖ accountId (16) ‖ cardId (16) ‖ ecPub (65)
 * bindingSig = ECDSA P-256 / SHA-256 (card EC key,   AKEY_A)
 * proofSig   = ECDSA P-384 / SHA-384 (card auth key, AKEY_B)
 * ```
 *
 * A server checks the same two before it registers the key
 * (`PUT /card/auth-key`); here they tell a client whether the card would
 * pass, before anything is sent. Nothing here logs.
 */
object CardAuthKeys {
    /**
     * True when the card's P-256 key ([cardPub65]) signed "this is my
     * authentication key" for this account and card: [key]'s binding
     * signature verifies over `AuthCardKey.bindingMessage`. False for an
     * unbound key or any malformed input, never an exception.
     */
    @JvmStatic
    fun bindingVerifies(cardPub65: ByteArray, accountId: ByteArray, cardId: ByteArray, key: AuthCardKey): Boolean {
        val signature = key.bindingSignature ?: return false
        return try {
            CardCertificates.verifyP256(cardPub65, AuthCardKey.bindingMessage(accountId, cardId, key.publicKey), signature)
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    /**
     * True when the authentication key itself signed for this account, card
     * and P-256 key (proof of possession): [key]'s proof signature verifies
     * over `AuthCardKey.proofMessage` under the P-384 key. False for an
     * unbound key or any malformed input, never an exception.
     */
    @JvmStatic
    fun proofVerifies(cardPub65: ByteArray, accountId: ByteArray, cardId: ByteArray, key: AuthCardKey): Boolean {
        val signature = key.proofSignature ?: return false
        return try {
            CardCertificates.verifyP384(key.publicKey, AuthCardKey.proofMessage(accountId, cardId, cardPub65), signature)
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    /** Both checks: what a server requires before it registers the key. */
    @JvmStatic
    fun verifies(cardPub65: ByteArray, accountId: ByteArray, cardId: ByteArray, key: AuthCardKey): Boolean =
        bindingVerifies(cardPub65, accountId, cardId, key) && proofVerifies(cardPub65, accountId, cardId, key)

    /**
     * True when [signatureDer] is this card's P-384 signature over a sign-in
     * challenge: ECDSA / SHA-384 under [authPub97] over
     * `"IMPALA-AUTH:" ‖ accountId ‖ challenge`, or with [pinProof] over
     * `"IMPALA-APIN:" ‖ accountId ‖ challenge` (the messages SIGN_AUTH signs,
     * `docs/pqc-p384.md` §4.2). False for any malformed input.
     */
    @JvmStatic
    @JvmOverloads
    fun signInSignatureVerifies(
        authPub97: ByteArray, accountId: ByteArray, challenge: ByteArray, signatureDer: ByteArray, pinProof: Boolean = false
    ): Boolean {
        if (accountId.size != 16) return false
        val tag = (if (pinProof) "IMPALA-APIN:" else "IMPALA-AUTH:").toByteArray(Charsets.US_ASCII)
        return CardCertificates.verifyP384(authPub97, tag + accountId + challenge, signatureDer)
    }
}
