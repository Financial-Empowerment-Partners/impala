package com.payala.impala.card

import com.impala.sdk.models.TransferProtocol
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Local checks of a card's issuer certificate with `java.security` (the SDK
 * deliberately carries no crypto). The certificate is the issuer's DER ECDSA
 * signature over `TransferProtocol.certMessage(programId, accountId, currency,
 * cardPubKey, version)`, and the issuer key's curve decides the rest
 * (`docs/pqc-p384.md` §5.2):
 *
 * | issuer key | message version | signature |
 * |---|---|---|
 * | P-256, 65 bytes | `0x01` | ECDSA / SHA-256, DER 8..72 |
 * | P-384, 97 bytes | `0x02` | ECDSA / SHA-384, DER 8..104 |
 *
 * The certified key is the card's P-256 key under both. Nothing here logs.
 */
object CardCertificates {
    /** SubjectPublicKeyInfo header for an uncompressed P-256 point (id-ecPublicKey, prime256v1). */
    private val P256_SPKI_PREFIX = byteArrayOf(
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00
    )

    /** SubjectPublicKeyInfo header for an uncompressed P-384 point (id-ecPublicKey, secp384r1). */
    private val P384_SPKI_PREFIX = byteArrayOf(
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x02, 0x01,
        0x06, 0x05, 0x2B, 0x81.toByte(), 0x04, 0x00, 0x22, 0x03, 0x62, 0x00
    )

    /** An uncompressed P-256 point: `04 ‖ X(32) ‖ Y(32)`. */
    const val P256_POINT_LENGTH = 65

    /** An uncompressed P-384 point: `04 ‖ X(48) ‖ Y(48)`. */
    const val P384_POINT_LENGTH = 97

    /** The longest DER ECDSA signature on P-256 and on P-384. */
    const val P256_DER_MAX = 72
    const val P384_DER_MAX = 104
    private const val DER_MIN = 8

    /**
     * True when [certDer] verifies under [issuerPub] over the certificate
     * message of this card. [issuerPub] is the issuer key as an uncompressed
     * point: 65 bytes (P-256: a version-1 certificate, SHA-256) or 97 bytes
     * (P-384: a version-2 certificate, SHA-384). The version follows the
     * issuer key and nothing else, so a version-1 certificate never verifies
     * under a P-384 key, whoever signed it. Any malformed input (bad point,
     * bad DER, wrong field length) is false, never an exception.
     */
    @JvmStatic
    fun verify(
        issuerPub: ByteArray, programId: ByteArray, accountId: ByteArray,
        currency: ByteArray, cardPub65: ByteArray, certDer: ByteArray
    ): Boolean = try {
        val message = TransferProtocol.certMessage(
            programId, accountId, currency, cardPub65, TransferProtocol.certVersionFor(issuerPub.size)
        )
        if (issuerPub.size == P384_POINT_LENGTH) verifyP384(issuerPub, message, certDer) else verifyP256(issuerPub, message, certDer)
    } catch (_: IllegalArgumentException) {
        false
    }

    /**
     * The certificate id of this card under an issuer key of
     * [issuerPubLength] bytes: SHA-256 of the certificate message (for both
     * versions; the version byte is inside the message).
     *
     * @throws IllegalArgumentException for a wrong field or key length
     */
    @JvmStatic
    fun certId(issuerPubLength: Int, programId: ByteArray, accountId: ByteArray, currency: ByteArray, cardPub65: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(
            TransferProtocol.certMessage(programId, accountId, currency, cardPub65, TransferProtocol.certVersionFor(issuerPubLength))
        )

    /**
     * The bridge's name for the curve of an issuer key of this length
     * (`GET /card-issuer` `alg`): `"p256"`, `"p384"`, or null.
     */
    @JvmStatic
    fun issuerAlg(issuerPubLength: Int): String? = when (issuerPubLength) {
        P256_POINT_LENGTH -> "p256"
        P384_POINT_LENGTH -> "p384"
        else -> null
    }

    /**
     * SHA-256 of [pub] (an uncompressed point of either curve), first 10
     * bytes as lower-case hex pairs joined by `:` (`ab:cd:…`).
     */
    @JvmStatic
    fun fingerprint(pub: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(pub).copyOf(10)
            .joinToString(":") { ((it.toInt() and 0xFF) + 0x100).toString(16).substring(1) }

    /** ECDSA P-256 / SHA-256 over [message]; false for anything malformed. */
    internal fun verifyP256(pub65: ByteArray, message: ByteArray, der: ByteArray): Boolean =
        verify("SHA256withECDSA", { p256PublicKey(pub65) }, message, der, P256_DER_MAX)

    /** ECDSA P-384 / SHA-384 over [message]; false for anything malformed. */
    internal fun verifyP384(pub97: ByteArray, message: ByteArray, der: ByteArray): Boolean =
        verify("SHA384withECDSA", { p384PublicKey(pub97) }, message, der, P384_DER_MAX)

    private inline fun verify(algorithm: String, key: () -> PublicKey, message: ByteArray, der: ByteArray, derMax: Int): Boolean = try {
        der.size in DER_MIN..derMax && Signature.getInstance(algorithm).run {
            initVerify(key())
            update(message)
            verify(der)
        }
    } catch (_: GeneralSecurityException) {
        false
    } catch (_: IllegalArgumentException) {
        false
    }

    internal fun p256PublicKey(pub65: ByteArray): PublicKey {
        require(pub65.size == P256_POINT_LENGTH && pub65[0] == 0x04.toByte()) { "not an uncompressed P-256 point" }
        return KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(P256_SPKI_PREFIX + pub65))
    }

    internal fun p384PublicKey(pub97: ByteArray): PublicKey {
        require(pub97.size == P384_POINT_LENGTH && pub97[0] == 0x04.toByte()) { "not an uncompressed P-384 point" }
        return KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(P384_SPKI_PREFIX + pub97))
    }
}
