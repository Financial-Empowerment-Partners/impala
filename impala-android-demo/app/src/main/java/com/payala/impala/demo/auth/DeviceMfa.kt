package com.payala.impala.demo.auth

import android.content.SharedPreferences
import com.impala.sdk.flows.Hex
import com.payala.impala.card.DeviceAssertion
import com.payala.impala.card.DeviceAssertionSigner
import com.payala.impala.card.DeviceKeyProtocol
import com.payala.impala.card.DeviceKeys
import com.payala.impala.card.SignatureSuite
import com.payala.impala.demo.api.BridgeApiService
import com.payala.impala.demo.api.BridgeErrors
import com.payala.impala.demo.log.AppLogger
import com.payala.impala.demo.model.EnrollDeviceKeyRequest
import retrofit2.HttpException

/**
 * The bridge refused to enroll a device key of [suite]: either it does not
 * know the suite at all ([CODE_ALG_UNKNOWN]: a bridge older than the suite, or
 * a name it never had) or its policy does not enroll it
 * ([CODE_ALG_NOT_ALLOWED], `MFA_DEVICE_KEY_ALGS`). Nothing was enrolled and
 * the key made for the attempt is gone. The app does not try again with a
 * weaker suite on its own: which suite a deployment accepts is the operator's
 * decision, and falling back silently would hide that the phone's factor is
 * weaker than the one asked for.
 */
class DeviceKeyAlgRefusedException(val suite: SignatureSuite, val code: String) : Exception(
    when (code) {
        DeviceMfa.CODE_ALG_UNKNOWN -> "This bridge does not know the device-key suite ${suite.wireName}; it may be older than the suite."
        else -> "This bridge does not enroll device keys of the suite ${suite.wireName} (its policy allows other suites only)."
    }
)

/**
 * The phone device-key MFA factor for this app (`docs/mfa-card-pin-biometrics.md`
 * §4, `docs/pqc-p384.md` §3): a Keystore key, biometric-bound, that signs
 * bridge challenges so the bridge can credit `dev` (and `bio`). This object
 * owns enrollment and the [DeviceAssertionSigner] the sign-in / step-up flows
 * use; the *biometric prompt* is the caller's (show a class-3
 * `BiometricPrompt`, then sign within [DeviceKeys.AUTH_VALIDITY_SECONDS]).
 *
 * A key has a signature suite, chosen at enrollment: [DEFAULT_SUITE] (`p384`)
 * unless the caller asks for `p256`. The suite decides the key's curve, the
 * signature's digest and the message that is signed, so it is recorded with
 * the alias and used for every later signature. A key enrolled before suites
 * existed has no record and is `p256`. The hybrid post-quantum suites
 * (`p384-mldsa…`) are not offered: the Keystore has no ML-DSA.
 *
 * The bridge's `key_id` ↔ Keystore alias mapping lives in [prefs]; the alias is
 * never the key_id (the key is generated before the bridge assigns an id).
 */
class DeviceMfa(
    private val prefs: SharedPreferences,
    private val keystore: DeviceKeystore = AndroidDeviceKeystore,
) {
    /** The Keystore operations, injectable so unit tests can avoid the platform Keystore. */
    interface DeviceKeystore {
        /** A new key of [suite] under [alias]; its uncompressed public key (65 bytes for `p256`, 97 for `p384`). */
        fun generate(alias: String, requireBiometric: Boolean, suite: SignatureSuite): ByteArray

        /** A DER ECDSA signature over [message] under [suite] (SHA-256 for `p256`, SHA-384 for `p384`). */
        fun sign(alias: String, message: ByteArray, suite: SignatureSuite): ByteArray
        fun delete(alias: String)
    }

    /** Production Keystore (`com.payala.impala.card.DeviceKeys`). */
    object AndroidDeviceKeystore : DeviceKeystore {
        override fun generate(alias: String, requireBiometric: Boolean, suite: SignatureSuite) =
            DeviceKeys.generate(alias, requireBiometric, suite)
        override fun sign(alias: String, message: ByteArray, suite: SignatureSuite) = DeviceKeys.sign(alias, message, suite)
        override fun delete(alias: String) = DeviceKeys.delete(alias)
    }

    /** The key id of the device key enrolled on this phone for [accountId], or null. */
    fun enrolledKeyId(accountId: String): String? = prefs.getString(keyIdPref(accountId), null)

    /** True when this phone has a device key for [accountId]. */
    fun isEnrolled(accountId: String): Boolean = enrolledKeyId(accountId) != null

    /**
     * The suite of this phone's device key for [accountId], or null when none
     * is enrolled. A key enrolled before suites were recorded is `p256`. A
     * recorded name this build does not know is null too: such a key is not
     * signed with under a guess.
     */
    fun enrolledSuite(accountId: String): SignatureSuite? {
        if (!isEnrolled(accountId)) return null
        val recorded = prefs.getString(algPref(accountId), null) ?: return SignatureSuite.P256
        return SignatureSuite.fromName(recorded)?.takeIf { it.androidKeystore }
    }

    /**
     * A signer the sign-in / step-up flows call: it signs the assertion message
     * for a purpose and challenge with this phone's device key, under the
     * key's own suite, or returns null when none is enrolled for [accountId].
     * Signing a biometric-bound key requires a recent `BiometricPrompt`; the
     * caller shows it first.
     */
    fun signer(accountId: String): DeviceAssertionSigner? {
        val keyId = enrolledKeyId(accountId) ?: return null
        val alias = prefs.getString(aliasPref(accountId), null) ?: return null
        val suite = enrolledSuite(accountId) ?: return null
        return DeviceAssertionSigner { purpose, challenge ->
            val message = DeviceKeyProtocol.message(suite, purpose, accountId, challenge)
            DeviceAssertion(keyId, Hex.encode(keystore.sign(alias, message, suite)))
        }
    }

    /**
     * Enrolls a new device key of [suite] for [accountId]: generates a
     * biometric-bound Keystore key, proves possession by signing a fresh
     * `/mfa/challenge` (purpose enroll), registers it, and records the
     * `key_id` ↔ alias ↔ suite mapping. The caller must hold a multi-factor
     * session the bridge accepts for a factor change. Returns the new key id.
     *
     * `alg` goes on the wire only for a suite other than `p256`, so a `p256`
     * enrollment is the request it always was and an older bridge takes it.
     *
     * @throws DeviceKeyAlgRefusedException when the bridge does not know or
     *   does not enroll [suite] (400 `device_key_alg_unknown` /
     *   `device_key_alg_not_allowed`); nothing is retried with another suite
     * @throws IllegalArgumentException for a suite a phone cannot hold (the
     *   hybrid suites), before anything is generated or sent
     */
    suspend fun enroll(
        api: BridgeApiService,
        accountId: String,
        label: String,
        suite: SignatureSuite = DEFAULT_SUITE,
    ): String {
        require(suite.androidKeystore) { "a phone cannot hold a ${suite.wireName} device key" }
        val alias = "impala_device_" + accountId + "_" + System.currentTimeMillis()
        val publicKey = keystore.generate(alias, requireBiometric = true, suite = suite)
        try {
            check(publicKey.size == suite.publicKeyLength) { "the keystore made a key of another suite" }
            val challenge = api.mfaChallenge().challenge
            val challengeBytes = Hex.decode(challenge)
            val message = DeviceKeyProtocol.message(suite, DeviceKeyProtocol.PURPOSE_ENROLL, accountId, challengeBytes)
            val assertion = keystore.sign(alias, message, suite)
            val response = try {
                api.enrollDeviceKey(
                    EnrollDeviceKeyRequest(
                        public_key = Hex.encode(publicKey),
                        label = label,
                        platform = "android",
                        user_verification = "biometric",
                        challenge = challenge,
                        signature = Hex.encode(assertion),
                        alg = wireAlg(suite),
                    )
                )
            } catch (e: HttpException) {
                val code = if (e.code() == 400) BridgeErrors.parse(e)?.code else null
                if (code == CODE_ALG_UNKNOWN || code == CODE_ALG_NOT_ALLOWED) {
                    AppLogger.w("Mfa", "The bridge refused a ${suite.wireName} device key: $code")
                    throw DeviceKeyAlgRefusedException(suite, code)
                }
                throw e
            }
            val keyId = response.key_id
            if (!response.success || keyId == null) {
                throw IllegalStateException("device key enrollment was refused")
            }
            prefs.edit()
                .putString(keyIdPref(accountId), keyId)
                .putString(aliasPref(accountId), alias)
                .putString(algPref(accountId), suite.wireName)
                .apply()
            AppLogger.i("Mfa", "Device key enrolled for the account (${suite.wireName})")
            return keyId
        } catch (e: Exception) {
            keystore.delete(alias)
            throw e
        }
    }

    /** Forgets this phone's device key for [accountId] (after a bridge revoke). */
    fun forget(accountId: String) {
        prefs.getString(aliasPref(accountId), null)?.let { keystore.delete(it) }
        prefs.edit().remove(keyIdPref(accountId)).remove(aliasPref(accountId)).remove(algPref(accountId)).apply()
    }

    private fun keyIdPref(accountId: String) = "device_mfa_key_id_$accountId"
    private fun aliasPref(accountId: String) = "device_mfa_alias_$accountId"
    private fun algPref(accountId: String) = "device_mfa_alg_$accountId"

    companion object {
        /** The suite a new device key gets unless the caller chooses another. */
        @JvmField
        val DEFAULT_SUITE: SignatureSuite = SignatureSuite.P384

        const val CODE_ALG_UNKNOWN = "device_key_alg_unknown"
        const val CODE_ALG_NOT_ALLOWED = "device_key_alg_not_allowed"

        /** The `alg` to send for [suite]: none for `p256` (absent means `p256`), its name otherwise. */
        fun wireAlg(suite: SignatureSuite): String? = if (suite == SignatureSuite.P256) null else suite.wireName
    }
}
