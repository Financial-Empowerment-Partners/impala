package com.payala.impala.card

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * The phone's device-key MFA factor (`docs/mfa-card-pin-biometrics.md` §4,
 * `docs/pqc-p384.md` §3): an EC key in the Android Keystore, never exported,
 * that signs bridge challenges so the bridge can credit "something you have"
 * (`dev`), and `bio` where the key is biometric-bound and the operator trusts
 * that.
 *
 * The key has a [SignatureSuite], chosen by the caller when it is generated:
 * [SignatureSuite.P256] (`secp256r1`, `SHA256withECDSA`, a 65-byte point) or
 * [SignatureSuite.P384] (`secp384r1`, `SHA384withECDSA`, a 97-byte point).
 * The suite decides the signature algorithm **and** the message
 * ([DeviceKeyProtocol.message]), so the caller keeps it with the alias and
 * passes it back to [sign] / [assertion]; a suite that is not the key's is
 * refused rather than signed under. StrongBox implements P-256 only: a
 * StrongBox-bound key stays `p256` (this class does not ask for StrongBox).
 * The hybrid suites are not available here: the Keystore has no ML-DSA.
 *
 * This class owns the keystore operations (generate, read the public key,
 * sign, delete). The *biometric prompt* is the app's: a key created with
 * `requireBiometric` can only sign inside a `BiometricPrompt`-authorized
 * window, so the app shows the prompt, then calls [sign]. The mapping from the
 * bridge's `key_id` to a keystore alias and suite is the app's to keep too.
 *
 * Signatures are DER ECDSA over the suite's digest: the shape the bridge
 * verifies.
 */
object DeviceKeys {
    private const val PROVIDER = "AndroidKeyStore"

    /**
     * Generates (or replaces) a `p256` device key under [alias] and returns
     * its 65-byte uncompressed public key. See the three-argument overload.
     */
    fun generate(alias: String, requireBiometric: Boolean): ByteArray =
        generate(alias, requireBiometric, SignatureSuite.P256)

    /**
     * Generates (or replaces) a device key of [suite] under [alias] and
     * returns its uncompressed public key (65 bytes for `p256`, 97 for
     * `p384`). With [requireBiometric] the key is usable only for
     * [AUTH_VALIDITY_SECONDS] after a successful strong biometric
     * authentication, and is invalidated when biometrics are re-enrolled, so
     * a device-key signature means a recent biometric.
     *
     * @throws IllegalArgumentException for a suite the Keystore cannot hold
     *   (the hybrid suites)
     */
    fun generate(alias: String, requireBiometric: Boolean, suite: SignatureSuite): ByteArray {
        // Refuse a suite the Keystore cannot hold before it is asked for anything.
        val curve = curveName(suite)
        val digest = keystoreDigest(suite)
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec(curve))
            .setDigests(digest)
            .apply {
                if (requireBiometric) {
                    setUserAuthenticationRequired(true)
                    // Seconds-based validity keeps one BiometricPrompt covering
                    // the whole tap; invalidate on new biometric enrollment.
                    setUserAuthenticationValidityDurationSeconds(AUTH_VALIDITY_SECONDS)
                    setInvalidatedByBiometricEnrollment(true)
                }
            }
            .build()
        generator.initialize(spec)
        val pair = generator.generateKeyPair()
        return uncompressed(pair.public as ECPublicKey).also {
            check(it.size == suite.publicKeyLength) { "the keystore made a key on another curve than $suite" }
        }
    }

    /** The uncompressed public key for [alias] (65 or 97 bytes), or null when absent. */
    fun publicKey(alias: String): ByteArray? = ecPublicKey(alias)?.let { uncompressed(it) }

    /**
     * The suite of the key under [alias], told from its curve, or null when
     * there is no key (or it is on a curve no suite uses).
     */
    fun suite(alias: String): SignatureSuite? = ecPublicKey(alias)?.let { suiteOfCurve(it) }

    /** True when [alias] holds a device key. */
    fun exists(alias: String): Boolean {
        val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
        return ks.containsAlias(alias)
    }

    /**
     * Signs [message] with the key under [alias] as a `p256` key (DER
     * ECDSA-SHA256). See the three-argument overload.
     */
    fun sign(alias: String, message: ByteArray): ByteArray = sign(alias, message, SignatureSuite.P256)

    /**
     * Signs [message] with the key under [alias] under [suite], returning a
     * DER ECDSA signature over the suite's digest. Throws when the key is
     * absent, when it is not a key of [suite] (a `p384` key never signs a
     * `p256` message, nor the reverse), or (for a biometric-bound key) when no
     * biometric authorization is in force: the app must show its
     * `BiometricPrompt` first.
     */
    fun sign(alias: String, message: ByteArray, suite: SignatureSuite): ByteArray {
        val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw IllegalStateException("no device key under alias")
        val actual = (entry.certificate?.publicKey as? ECPublicKey)?.let { suiteOfCurve(it) }
        check(actual == suite) { "the device key under alias is not a $suite key" }
        return Signature.getInstance(signatureAlgorithm(suite)).run {
            initSign(entry.privateKey)
            update(message)
            sign()
        }
    }

    /**
     * The device assertion for [purpose], [accountId] and [challenge] by the
     * key under [alias]: the message of [suite] ([DeviceKeyProtocol.message]),
     * signed under [suite]. One call, so the message and the algorithm cannot
     * disagree.
     */
    fun assertion(alias: String, suite: SignatureSuite, purpose: Byte, accountId: String, challenge: ByteArray): ByteArray =
        sign(alias, DeviceKeyProtocol.message(suite, purpose, accountId, challenge), suite)

    /** Removes the key under [alias] (a revoked or replaced device key). */
    fun delete(alias: String) {
        val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
    }

    private fun ecPublicKey(alias: String): ECPublicKey? {
        val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
        return ks.getCertificate(alias)?.publicKey as? ECPublicKey
    }

    /** The JCA curve name of a suite the Keystore can hold. */
    internal fun curveName(suite: SignatureSuite): String = when (suite) {
        SignatureSuite.P256 -> "secp256r1"
        SignatureSuite.P384 -> "secp384r1"
        else -> throw IllegalArgumentException("the Android Keystore cannot hold a $suite key")
    }

    /** The JCA signature algorithm of a suite the Keystore can hold. */
    internal fun signatureAlgorithm(suite: SignatureSuite): String = when (suite) {
        SignatureSuite.P256 -> "SHA256withECDSA"
        SignatureSuite.P384 -> "SHA384withECDSA"
        else -> throw IllegalArgumentException("the Android Keystore cannot sign under $suite")
    }

    private fun keystoreDigest(suite: SignatureSuite): String = when (suite) {
        SignatureSuite.P256 -> KeyProperties.DIGEST_SHA256
        SignatureSuite.P384 -> KeyProperties.DIGEST_SHA384
        else -> throw IllegalArgumentException("the Android Keystore cannot sign under $suite")
    }

    /** The suite of an EC public key by its curve's field size, or null. */
    internal fun suiteOfCurve(pub: ECPublicKey): SignatureSuite? = when (pub.params.curve.field.fieldSize) {
        256 -> SignatureSuite.P256
        384 -> SignatureSuite.P384
        else -> null
    }

    /** `04 ‖ X ‖ Y`, each coordinate the curve's field length (32 or 48 bytes). */
    internal fun uncompressed(pub: ECPublicKey): ByteArray {
        val size = (pub.params.curve.field.fieldSize + 7) / 8
        fun pad(v: BigInteger): ByteArray {
            val raw = v.toByteArray().let { if (it.size > size) it.copyOfRange(it.size - size, it.size) else it }
            return ByteArray(size - raw.size) + raw
        }
        return byteArrayOf(0x04) + pad(pub.w.affineX) + pad(pub.w.affineY)
    }

    /** How long a biometric authorization covers device-key signing. */
    const val AUTH_VALIDITY_SECONDS = 30
}
