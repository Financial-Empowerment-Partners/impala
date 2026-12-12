package com.impala.sdk.models

/**
 * Pure builders/parsers for the card personalization ceremony (applet 0.2+):
 * the install-parameter TLV (`gp --params`), PERSONALIZE part A, and the
 * GET_PERSONALIZATION read-back. No crypto, no I/O.
 */
object PersonalizationProtocol {
    const val TAG_INSTALL_PROVISIONING: Byte = 0x01

    /** Gate SIGN_* with 0x6985 until a user PIN is provisioned. */
    const val FLAG_ENFORCE = 0x01
    /** ENC(16) ‖ MAC(16) ‖ DEK(16) follow the flags. */
    const val FLAG_KEYS = 0x02
    /** masterPIN(8 digits) ‖ userPIN(4 digits) follow the keys. */
    const val FLAG_PINS = 0x04
    /** programId(16) ‖ issuerPubKey(65, or 97 for a P-384 issuer) follow the PINs (requires FLAG_KEYS). */
    const val FLAG_PROGRAM = 0x08
    /** Require the user PIN to be verified before the card signs in, for life. No data. */
    const val FLAG_SIGN_IN_PIN = 0x10

    const val IDENTITY_LENGTH = 40
    const val PERSONALIZATION_LENGTH = 159
    /** GET_PERSONALIZATION P1 `0x02` (applet 0.5): the layout with room for a P-384 issuer. */
    const val PERSONALIZATION_WIDE_LENGTH = 224

    const val ISSUER_ALG_NONE = 0x00
    const val ISSUER_ALG_P256 = 0x01
    const val ISSUER_ALG_P384 = 0x02

    /**
     * Builds the install-parameter TLV
     * `[0x01][flags] [ENC MAC DEK] [masterPIN userPIN] [programId issuerPubKey]`.
     * A program block without custom keys is refused here exactly as the applet
     * refuses it (a program-bound card must never run on the GP default keys).
     */
    fun installParams(
        enforce: Boolean,
        keys: Triple<ByteArray, ByteArray, ByteArray>?,
        pins: Pair<ByteArray, ByteArray>?,
        program: Pair<ByteArray, ByteArray>?,
        signInPin: Boolean = false
    ): ByteArray {
        require(program == null || keys != null) { "a program block requires custom SCP03 keys (flag 0x08 needs 0x02)" }
        var flags = 0
        if (enforce) flags = flags or FLAG_ENFORCE
        if (keys != null) flags = flags or FLAG_KEYS
        if (pins != null) flags = flags or FLAG_PINS
        if (program != null) flags = flags or FLAG_PROGRAM
        if (signInPin) flags = flags or FLAG_SIGN_IN_PIN
        var out = byteArrayOf(TAG_INSTALL_PROVISIONING, flags.toByte())
        keys?.let { (enc, mac, dek) ->
            require(enc.size == 16 && mac.size == 16 && dek.size == 16) { "SCP03 keys must be 16 bytes each" }
            out += enc + mac + dek
        }
        pins?.let { (master, user) ->
            require(master.size == 8 && user.size == 4) { "master PIN is 8 digits, user PIN is 4 digits" }
            out += master + user
        }
        program?.let { (programId, issuerPubKey) ->
            require(programId.size == 16 && (issuerPubKey.size == 65 || issuerPubKey.size == 97) && issuerPubKey[0] == 0x04.toByte()) {
                "programId must be 16 bytes and issuerPubKey a 65-byte (P-256) or 97-byte (P-384) uncompressed point"
            }
            out += programId + issuerPubKey
        }
        return out
    }

    /** PERSONALIZE part A (P1=0x01): `accountId(16) ‖ currency(4) ‖ programId(16) ‖ initialReceiveCounter(4)`. */
    fun identityPart(accountId: ByteArray, currency: ByteArray, programId: ByteArray, initialReceiveCounter: Int = 0): ByteArray {
        require(accountId.size == 16 && accountId.any { it != 0.toByte() }) { "accountId must be a non-nil 16-byte UUID" }
        require(currency.size == 4 && currency.any { it != 0.toByte() }) { "currency must be 4 non-zero bytes" }
        require(programId.size == 16 && programId.any { it != 0.toByte() }) { "programId must be 16 non-zero bytes" }
        require(initialReceiveCounter >= 0) { "initialReceiveCounter must be non-negative" }
        val out = ByteArray(IDENTITY_LENGTH)
        accountId.copyInto(out, 0)
        currency.copyInto(out, 16)
        programId.copyInto(out, 20)
        Signable.putInt(out, 36, initialReceiveCounter)
        return out
    }

    /**
     * Parses a GET_PERSONALIZATION response, telling the layout by its length:
     * the legacy 159 bytes (every applet; all an applet before 0.5 answers,
     * whatever P1 said) or the wide 224 bytes of P1 `0x02` on applet 0.5
     * (`docs/pqc-p384.md` §5.3):
     *
     * `state ‖ flags ‖ programId(16) ‖ currency(4) ‖ issuerAlg(1) ‖ issuerPubKey(97 slot) ‖ cardCert(104 slot)`
     *
     * In the legacy layout a P-384 issuer's key and certificate do not fit and
     * read as zeros, so both come back null there and [CardPersonalization.issuerAlg]
     * is [ISSUER_ALG_NONE] although the card is bound: read the wide layout to know.
     */
    fun parsePersonalization(data: ByteArray): CardPersonalization {
        if (data.size == PERSONALIZATION_WIDE_LENGTH) return parseWidePersonalization(data)
        require(data.size == PERSONALIZATION_LENGTH) {
            "GET_PERSONALIZATION must be $PERSONALIZATION_LENGTH or $PERSONALIZATION_WIDE_LENGTH bytes, got ${data.size}"
        }
        val issuerPubKey = data.copyOfRange(22, 87)
        val certSlot = data.copyOfRange(87, 159)
        val bound = issuerPubKey.any { it != 0.toByte() }
        return CardPersonalization(
            state = data[0],
            flags = data[1],
            programId = data.copyOfRange(2, 18),
            currency = data.copyOfRange(18, 22),
            issuerPubKey = if (bound) issuerPubKey else null,
            certificate = if (certSlot.all { it == 0.toByte() }) null else TransferProtocol.trimDer(certSlot),
            issuerAlg = if (bound) ISSUER_ALG_P256 else ISSUER_ALG_NONE
        )
    }

    private fun parseWidePersonalization(data: ByteArray): CardPersonalization {
        val alg = data[22].toInt() and 0xFF
        val keySlot = data.copyOfRange(23, 120)
        val certSlot = data.copyOfRange(120, 224)
        val issuerPubKey = when (alg) {
            ISSUER_ALG_NONE -> null
            ISSUER_ALG_P256 -> keySlot.copyOfRange(0, 65)
            ISSUER_ALG_P384 -> keySlot
            else -> throw IllegalArgumentException("unknown issuer algorithm 0x" + alg.toString(16) + " in GET_PERSONALIZATION")
        }
        val certificate = when {
            certSlot.all { it == 0.toByte() } -> null
            alg == ISSUER_ALG_P384 -> TransferProtocol.trimDer384(certSlot)
            // A P-256 certificate fills at most 72 bytes of the slot; the rest is padding.
            else -> TransferProtocol.trimDer(certSlot.copyOfRange(0, TransferProtocol.SLOT_LENGTH))
        }
        return CardPersonalization(
            state = data[0],
            flags = data[1],
            programId = data.copyOfRange(2, 18),
            currency = data.copyOfRange(18, 22),
            issuerPubKey = issuerPubKey,
            certificate = certificate,
            issuerAlg = alg
        )
    }
}

/**
 * GET_PERSONALIZATION read-back. [state] is `0x00` blank, `0x01` initialized,
 * `0x02` personalized, `0xFF` terminated; [flags] carries the orthogonal bits.
 * [issuerPubKey] / [certificate] are `null` while the slot is all zeros.
 * [issuerPubKey] is 65 bytes for a P-256 issuer and 97 for a P-384 one, and
 * [certificate] the trimmed DER of that issuer (up to 72 or 104 bytes).
 */
class CardPersonalization(
    val state: Byte,
    val flags: Byte,
    val programId: ByteArray,
    val currency: ByteArray,
    val issuerPubKey: ByteArray?,
    val certificate: ByteArray?,
    /**
     * The issuer key's curve: [PersonalizationProtocol.ISSUER_ALG_P256],
     * [PersonalizationProtocol.ISSUER_ALG_P384], or
     * [PersonalizationProtocol.ISSUER_ALG_NONE] while no issuer key is known
     * (not bound yet, or a P-384 issuer read through the legacy layout).
     */
    val issuerAlg: Int = if (issuerPubKey == null) PersonalizationProtocol.ISSUER_ALG_NONE else PersonalizationProtocol.ISSUER_ALG_P256
) {
    /** The card's issuer key is P-384: version-2 certificates and 241-byte transfer tails. */
    val p384Issuer: Boolean get() = issuerAlg == PersonalizationProtocol.ISSUER_ALG_P384

    /** The version byte of this card's certificate message (`0x01` unless the issuer is P-384). */
    val certVersion: Byte get() = if (p384Issuer) TransferProtocol.CERT_VERSION_P384 else TransferProtocol.CERT_VERSION

    val initialized: Boolean get() = flags.toInt() and 0x01 != 0
    val programBound: Boolean get() = flags.toInt() and 0x02 != 0
    val personalized: Boolean get() = flags.toInt() and 0x04 != 0
    val scp03KeysDefault: Boolean get() = flags.toInt() and 0x08 != 0
    val pinProvisioned: Boolean get() = flags.toInt() and 0x10 != 0
    val provisioningEnforced: Boolean get() = flags.toInt() and 0x20 != 0
    val terminated: Boolean get() = flags.toInt() and 0x40 != 0

    /** The card holds a Stellar (Ed25519) key and can sign in with SEP-10 (applet 0.3+). */
    val stellarKey: Boolean get() = flags.toInt() and 0x80 != 0

    override fun toString(): String =
        "CardPersonalization(state=0x${hex2(state)}, flags=0x${hex2(flags)}, programBound=$programBound, " +
            "personalized=$personalized, terminated=$terminated)"

    private fun hex2(b: Byte): String = (b.toInt() and 0xFF).toString(16).uppercase().padStart(2, '0')
}
