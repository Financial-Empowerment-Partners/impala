package com.impala.sdk.models

import com.impala.sdk.Constants

/**
 * GET_AUTH_KEY read-back (applet 0.5): the card's P-384 authentication key and
 * the two static signatures that bind it to the card's P-256 key, its account
 * and its card id (`docs/pqc-p384.md`, section 4.3).
 *
 * The key signs sign-in challenges and PIN proofs (SIGN_AUTH_384) next to
 * the P-256 key, and is the one a bridge that has it registered goes by; it
 * never signs a transfer. [bindingSignature] and
 * [proofSignature] are `null` until the card is personalized (both slots read
 * as zeros before that). The SDK does no signature verification itself;
 * [bindingMessage] and [proofMessage] build the exact bytes a verifier checks
 * them over.
 */
class AuthCardKey(
    /** The 97-byte uncompressed P-384 public key (`04 ‖ X ‖ Y`). */
    val publicKey: ByteArray,
    /** The card P-256 key's DER ECDSA/SHA-256 signature over [bindingMessage], trimmed (8..72 bytes). */
    val bindingSignature: ByteArray?,
    /** The authentication key's DER ECDSA/SHA-384 signature over [proofMessage], trimmed (8..104 bytes). */
    val proofSignature: ByteArray?
) {
    /** True once both cross-signatures are present (the card is personalized). */
    val isBound: Boolean get() = bindingSignature != null && proofSignature != null

    override fun toString(): String = "AuthCardKey(p384, bound=$isBound)"

    companion object {
        /** The format byte that leads the key response. */
        const val FORMAT: Int = 0x01

        /** GET_AUTH_KEY P1 `0x00`: `format(1) ‖ authPub(97) ‖ bindingSig(72 slot)`. */
        const val KEY_RESPONSE_LENGTH: Int = 170

        /** GET_AUTH_KEY P1 `0x01`: `proofSig(104 slot)`. */
        const val PROOF_RESPONSE_LENGTH: Int = 104

        const val PUBLIC_KEY_LENGTH: Int = 97

        /** ASCII `IMPALA-AKEY:` — `49 4D 50 41 4C 41 2D 41 4B 45 59 3A`. */
        val DOMAIN_TAG: ByteArray get() = "IMPALA-AKEY:".encodeToByteArray()

        /** Parses the two GET_AUTH_KEY responses (P1 `0x00`, then P1 `0x01`). */
        fun parse(keyResponse: ByteArray, proofResponse: ByteArray): AuthCardKey {
            require(keyResponse.size == KEY_RESPONSE_LENGTH) { "GET_AUTH_KEY (key) must be $KEY_RESPONSE_LENGTH bytes, got ${keyResponse.size}" }
            require(proofResponse.size == PROOF_RESPONSE_LENGTH) { "GET_AUTH_KEY (proof) must be $PROOF_RESPONSE_LENGTH bytes, got ${proofResponse.size}" }
            require((keyResponse[0].toInt() and 0xFF) == FORMAT) {
                "unknown GET_AUTH_KEY format 0x" + (keyResponse[0].toInt() and 0xFF).toString(16)
            }
            val publicKey = keyResponse.copyOfRange(1, 1 + PUBLIC_KEY_LENGTH)
            require(publicKey[0] == 0x04.toByte()) { "the authentication key is a 97-byte uncompressed point" }
            val bindingSlot = keyResponse.copyOfRange(1 + PUBLIC_KEY_LENGTH, KEY_RESPONSE_LENGTH)
            return AuthCardKey(
                publicKey = publicKey,
                bindingSignature = if (bindingSlot.all { it == 0.toByte() }) null else TransferProtocol.trimDer(bindingSlot),
                proofSignature = if (proofResponse.all { it == 0.toByte() }) null else TransferProtocol.trimDer384(proofResponse)
            )
        }

        /**
         * AKEY message 0x01 (142 bytes), signed by the card's P-256 key
         * (ECDSA/SHA-256): `"IMPALA-AKEY:" ‖ 0x01 ‖ accountId(16) ‖ cardId(16) ‖ authPub(97)`.
         */
        fun bindingMessage(accountId: ByteArray, cardId: ByteArray, authPublicKey: ByteArray): ByteArray {
            require(accountId.size == 16 && cardId.size == 16) { "accountId and cardId are 16 bytes each" }
            require(authPublicKey.size == PUBLIC_KEY_LENGTH && authPublicKey[0] == 0x04.toByte()) {
                "the authentication key is a 97-byte uncompressed point"
            }
            return DOMAIN_TAG + byteArrayOf(Constants.AKEY_BINDING_VERSION) + accountId + cardId + authPublicKey
        }

        /**
         * AKEY message 0x02 (110 bytes), signed by the card's authentication
         * key (ECDSA/SHA-384): `"IMPALA-AKEY:" ‖ 0x02 ‖ accountId(16) ‖ cardId(16) ‖ ecPub(65)`.
         */
        fun proofMessage(accountId: ByteArray, cardId: ByteArray, ecPublicKey: ByteArray): ByteArray {
            require(accountId.size == 16 && cardId.size == 16) { "accountId and cardId are 16 bytes each" }
            require(ecPublicKey.size == Constants.PUB_KEY_LENGTH.toInt() && ecPublicKey[0] == 0x04.toByte()) {
                "the card key is a 65-byte uncompressed point"
            }
            return DOMAIN_TAG + byteArrayOf(Constants.AKEY_PROOF_VERSION) + accountId + cardId + ecPublicKey
        }
    }
}
