package com.impala.sdk

import com.impala.sdk.Constants.INS_VERIFY_PIN
import com.impala.sdk.apdu4j.APDUBIBO
import com.impala.sdk.apdu4j.BIBO
import com.impala.sdk.apdu4j.BIBOException
import com.impala.sdk.apdu4j.CommandAPDU
import com.impala.sdk.apdu4j.CommandAPDU.Companion.decodeHexString_imp
import com.impala.sdk.apdu4j.CommandAPDU.Companion.encodeHexString_imp
import com.impala.sdk.apdu4j.ResponseAPDU
import com.impala.sdk.models.AuthCardKey
import com.impala.sdk.models.CardPersonalization
import com.impala.sdk.models.ImpalaCardUser
import com.impala.sdk.models.ImpalaException
import com.impala.sdk.models.ImpalaUser
import com.impala.sdk.models.ImpalaVersion
import com.impala.sdk.models.PersonalizationProtocol
import com.impala.sdk.models.ReceiveState
import com.impala.sdk.models.StellarCardKey
import com.impala.sdk.models.TransferEnvelope
import com.impala.sdk.models.TransferProtocol
import com.impala.sdk.models.UserVerification
import com.impala.sdk.models.toUuid
import com.impala.sdk.scp03.SCP03Channel
import com.impala.sdk.scp03.SCP03Constants
import okio.ByteString
import okio.ByteString.Companion.toByteString
import okio.internal.commonAsUtf8ToByteArray
import kotlin.math.pow

/**
 * ImpalaSDK is API for ImpalaApplet
 *
 * @version 1.0
 * @since 02.06.2026
 */
class ImpalaSDK(
    apduChannel: BIBO,
    private val scp03Keys: Triple<ByteArray, ByteArray, ByteArray>? = null
) {
    private val apduChannel: APDUBIBO = APDUBIBO(apduChannel)
    private var scp03Channel: SCP03Channel? = null

    private companion object {
        /** The data field of a short (case 3) command APDU. */
        const val MAX_SHORT_APDU_DATA = 255
    }

    /**
     * Sends prepared APDU.
     *
     * @param cmd APDU to send.
     * @return ResponseAPDU with response.
     */
    fun tx(cmd: CommandAPDU): ResponseAPDU {
        val resp: ResponseAPDU
        try {
            resp = apduChannel.transmit(cmd)
            if (!this.isResponseOk(resp)) {
                throw ImpalaException.fromStatusWord(resp.sw)
            }
        } catch (e: ImpalaException) {
            throw e
        } catch (e: BIBOException) {
            throw ImpalaException("Unable to write to card", e)
        }
        return resp
    }

    /**
     * Gets installed ImpalaApplet version from the card.
     * The response is 10 bytes: [major(2)] [minor(2)] [revList(2)] [shortHash(4)].
     *
     * @return ImpalaVersion
     * @throws ImpalaException
     */
    @Throws(ImpalaException::class)
    fun getImpalaAppletVersion() : ImpalaVersion {
        val resp: ResponseAPDU = tx(CommandAPDU(Constants.INS_GET_VERSION))
        val data: ByteArray = resp.data

        if (data.size != 10) {
            throw ImpalaException(
                "Error while getting applet-version: incorrect length (" + data.size + ") expected 10."
            )
        }

        val major = ((data[0].toInt() and 0xFF shl 8) or (data[1].toInt() and 0xFF)).toShort()
        val minor = ((data[2].toInt() and 0xFF shl 8) or (data[3].toInt() and 0xFF)).toShort()
        var revList = ((data[4].toInt() and 0xFF shl 8) or (data[5].toInt() and 0xFF)).toShort()
        val shortHash = data.sliceArray(6..9).let { bytes ->
            bytes.joinToString("") { b -> (b.toInt() and 0xFF).toString(16).padStart(2, '0') }
        }
        return ImpalaVersion(major, minor, revList, shortHash)
    }

    /**
     * Set users gender on the card.
     *
     * @param gender to set
     * @return true if successfull.
     * @throws ImpalaException
     */
    @Throws(ImpalaException::class)
    fun setGender(gender: String) {
        val barr = gender.encodeToByteArray();
        require(barr.size in 1..16) { "Gender must be 1-16 bytes" }
        tx(CommandAPDU(Constants.INS_SET_GENDER, barr))
    }

    /**
     * Gets the value of the gender stored on the card.
     *
     * @return gender as string
     * @throws ImpalaException
     */
    @Throws(ImpalaException::class)
    fun getGender() : String {
            return tx(CommandAPDU(Constants.INS_GET_GENDER)).data.decodeToString()
    }


    /**
     * Set the PRNG seed for the card
     *
     * @return gender as string
     * @throws ImpalaException
     */
    @Throws(ImpalaException::class)
    fun setSeed() {
        tx(getSeedPrngCmd(4.toShort()))
    }

    /**
     * Gets the EC Pub key from the card.
     *
     * @return ByteString with pubkey.
     * @throws ImpalaException
     */
    fun getECPubKey(): ByteString {
        val resp = tx(CommandAPDU(Constants.INS_GET_EC_PUB_KEY))
        return resp.data.toByteString()
    }

    /**
     * Get RSA pub key from the card.
     *
     * @return ByteString with RSA modulus
     * @throws ImpalaException
     */
    @Deprecated("not dispatched by the applet (0x6D00)")
    fun getRSAPubKey(): ByteString {
        val resp: ResponseAPDU = tx(CommandAPDU(Constants.INS_GET_RSA_PUB_KEY))
        return resp.data.toByteString()
    }

    /**
     * Get generated nonce from the card.
     *
     * @returns int containing nonce
     * @throws ImpalaException
     */
    @Deprecated("not dispatched by the applet (0x6D00)")
    fun getNonce(): Int {
        val resp: ResponseAPDU = tx(CommandAPDU(Constants.INS_GET_CARD_NONCE))
        // Int32 from 4B long bArr
        var result = 0
        for (index in 0..3) {
            result += resp.data[index].toUByte().toInt() * 256f.pow(index).toInt()
        }
        return result
    }

    /**
     * Get user data stored on the card.
     *
     * @returns ImpalaUser containing the data from the card.
     * @throws ImpalaException
     */
    fun getUserData(): ImpalaUser {
        val resp: ResponseAPDU = tx(CommandAPDU(Constants.INS_GET_USER_DATA))
        return ImpalaUser(ImpalaCardUser(resp.data))
    }

    /**
     * Set name of the user on the card.
     *
     * @param name: full name of the user to write on the card
     * @throws ImpalaException
     */
    fun setUserName(name: String) {
        val barr = name.encodeToByteArray()
        require(barr.size in 1..128) { "Name must be 1-128 bytes" }
        tx(CommandAPDU(Constants.INS_SET_FULL_NAME, barr))
    }

    /**
     * Gets the on-card balance as a Long (8-byte big-endian).
     *
     * @return the balance in the card's lowest denomination
     * @throws ImpalaException
     */
    @Throws(ImpalaException::class)
    fun getBalance(): Long {
        val resp = tx(CommandAPDU(Constants.INS_GET_BALANCE))
        val data = resp.data
        if (data.size != 8) {
            throw ImpalaException("Expected 8 bytes for balance, got ${data.size}")
        }
        var value = 0L
        for (i in 0..7) {
            value = (value shl 8) or (data[i].toLong() and 0xFF)
        }
        return value
    }

    /**
     * Gets the account ID stored on the card as a UUID string.
     *
     * @return 16-byte UUID formatted as a string
     * @throws ImpalaException
     */
    @Throws(ImpalaException::class)
    fun getAccountId(): String {
        val resp = tx(CommandAPDU(Constants.INS_GET_ACCOUNT_ID))
        val data = resp.data
        if (data.size != 16) {
            throw ImpalaException("Expected 16 bytes for account ID, got ${data.size}")
        }
        return data.toUuid().toString()
    }

    /**
     * Gets the full name stored on the card.
     *
     * @return the cardholder's full name
     * @throws ImpalaException
     */
    @Throws(ImpalaException::class)
    fun getFullName(): String {
        val resp = tx(CommandAPDU(Constants.INS_GET_FULL_NAME))
        return resp.data.decodeToString()
    }

    /**
     * Signs a transfer with the user PIN and signable data.
     * The card returns: [signature (72B)] [pubKey (65B)] [pubKeySig (72B)].
     *
     * @param userPin the 4-digit user PIN
     * @param signableData the 60-byte signable transaction data
     * @return Triple of (signature, pubKey, pubKeySig) as ByteStrings
     * @throws ImpalaException
     */
    @Deprecated("retired INS 0x06/0x14 — applet 0.2 answers 0x6D00; use signTransferV2/verifyTransferV2")
    @Throws(ImpalaException::class)
    fun signTransfer(userPin: String, signableData: ByteArray): Triple<ByteString, ByteString, ByteString> {
        require(signableData.size == Constants.SIGNABLE_LENGTH.toInt()) {
            "Signable data must be ${Constants.SIGNABLE_LENGTH} bytes"
        }
        val pinBytes = mapDigitsToByteArray(userPin)
        val payload = pinBytes + signableData
        val cmd = CommandAPDU(Constants.INS_SIGN_TRANSFER, payload)
        val resp = tx(cmd)
        val data = resp.data

        val sigLen = Constants.MAX_SIG_LENGTH.toInt()
        val pubKeyLen = Constants.PUB_KEY_LENGTH.toInt()
        val expectedLen = sigLen + pubKeyLen + sigLen
        if (data.size != expectedLen) {
            throw ImpalaException("Expected $expectedLen bytes for signTransfer response, got ${data.size}")
        }

        val signature = data.sliceArray(0 until sigLen).toByteString()
        val pubKey = data.sliceArray(sigLen until sigLen + pubKeyLen).toByteString()
        val pubKeySig = data.sliceArray(sigLen + pubKeyLen until expectedLen).toByteString()
        return Triple(signature, pubKey, pubKeySig)
    }

    /**
     * Verifies an incoming transfer in two phases.
     * Phase 1 (P1=0x00): sends signable data + signature.
     * Phase 2 (P1=0x01): sends pubKey + pubKeySig.
     *
     * @param signableData the 60-byte signable transaction data
     * @param signature DER-encoded ECDSA signature
     * @param pubKey 65-byte EC public key
     * @param pubKeySig DER-encoded ECDSA signature of the public key
     * @throws ImpalaException
     */
    @Deprecated("retired INS 0x06/0x14 — applet 0.2 answers 0x6D00; use signTransferV2/verifyTransferV2")
    @Throws(ImpalaException::class)
    fun verifyTransfer(signableData: ByteArray, signature: ByteArray, pubKey: ByteArray, pubKeySig: ByteArray) {
        // Phase 1: send signable data
        val cmd1 = CommandAPDU(0x00, Constants.INS_VERIFY_TRANSFER.toInt(), 0x00, 0x00, signableData)
        tx(cmd1)
        // Phase 2: send signature + pubKey + pubKeySig
        val tailPayload = signature + pubKey + pubKeySig
        val cmd2 = CommandAPDU(0x00, Constants.INS_VERIFY_TRANSFER.toInt(), 0x01, 0x00, tailPayload)
        tx(cmd2)
    }

    /**
     * Sets arbitrary card data on the applet.
     *
     * @param data the data to store on the card
     * @throws ImpalaException
     */
    @Deprecated("not dispatched by the applet (0x6D00)")
    @Throws(ImpalaException::class)
    fun setCardData(data: ByteArray) {
        tx(CommandAPDU(Constants.INS_SET_CARD_DATA, data))
    }

    /**
     * Updates the master PIN on the card.
     *
     * @param newPin the new 8-digit master PIN
     * @throws ImpalaException
     */
    @Deprecated("not dispatched by the applet (0x6D00)")
    @Throws(ImpalaException::class)
    fun updateMasterPin(newPin: String) {
        require(newPin.length == 8 && newPin.all { it.isDigit() }) { "Master PIN must be exactly 8 digits" }
        val pinBytes = mapDigitsToByteArray(newPin)
        val cmd = CommandAPDU(0x00, Constants.INS_UPDATE_MASTER_PIN.toInt(), 0x00, 0x00, pinBytes)
        tx(cmd)
    }

    // --- Transfer protocol v1 (applet 0.2) ---

    /**
     * Verifies the card runs the certified transfer protocol (applet >= 0.2)
     * before any V2 flow is driven, so a 0.1 card fails with a clear message
     * rather than 0x6D00 mid-ceremony.
     *
     * @throws ImpalaException when the applet predates 0.2
     */
    @Throws(ImpalaException::class)
    fun requireCertifiedProtocol(): ImpalaVersion {
        val v = getImpalaAppletVersion()
        if (!(v.major > 0 || v.minor >= 2)) {
            throw ImpalaException("applet ${v.major}.${v.minor} predates the certified transfer protocol (needs 0.2+)")
        }
        return v
    }

    /**
     * The key diversification data (`cardId[0..10)`) reported by the last
     * INITIALIZE UPDATE, or null when no channel has been opened.
     */
    val keyDiversification: ByteArray? get() = scp03Channel?.keyDiversification

    /**
     * Runs the PERSONALIZE ceremony over an open SCP03 channel (CLA 0x84, INS 0x72):
     * part A identity, optional part B issuer key, part C certificate.
     *
     * @param accountId 16-byte account UUID
     * @param currency 4-byte currency tag
     * @param programId 16-byte issuer program id
     * @param certificateDer the issuer's DER ECDSA signature over the CERT message: 8..72 bytes
     *   from a P-256 issuer (CERT version 0x01, SHA-256), 8..104 from a P-384 one (version
     *   0x02, SHA-384; applet 0.5 on a card with P-384, else 0x623D at part B)
     * @param issuerPubKey the 65-byte (P-256) or 97-byte (P-384) issuer public key; null when
     *   the card was program-bound at install
     * @param initialReceiveCounter the replacement/issuance floor for the receive counter
     * @throws ImpalaException on a closed channel or any card-side refusal
     */
    @Throws(ImpalaException::class)
    fun personalize(
        accountId: ByteArray,
        currency: ByteArray,
        programId: ByteArray,
        certificateDer: ByteArray,
        issuerPubKey: ByteArray? = null,
        initialReceiveCounter: Int = 0
    ) {
        require(accountId.size == 16) { "accountId must be 16 bytes" }
        require(currency.size == 4) { "currency must be 4 bytes" }
        require(programId.size == 16) { "programId must be 16 bytes" }
        issuerPubKey?.let {
            require((it.size == 65 || it.size == 97) && it[0] == 0x04.toByte()) {
                "issuerPubKey must be a 65-byte (P-256) or 97-byte (P-384) uncompressed point"
            }
        }
        // Validates the DER shape (0x30 LL) and the size the issuer's curve allows.
        // Bound at install, the curve is the card's to know: up to 104 here.
        if (issuerPubKey != null && issuerPubKey.size == 65) TransferProtocol.trimDer(certificateDer)
        else TransferProtocol.trimDer384(certificateDer)

        val identity = PersonalizationProtocol.identityPart(accountId, currency, programId, initialReceiveCounter)
        secureTx(personalizeCmd(Constants.P1_PERSONALIZE_IDENTITY.toInt(), identity))
        if (issuerPubKey != null) {
            secureTx(personalizeCmd(Constants.P1_PERSONALIZE_ISSUER_KEY.toInt(), issuerPubKey))
        }
        secureTx(personalizeCmd(Constants.P1_PERSONALIZE_CERTIFICATE.toInt(), certificateDer))
    }

    private fun personalizeCmd(p1: Int, data: ByteArray): CommandAPDU = CommandAPDU(
        SCP03Constants.CLA_GP.toInt(), SCP03Constants.INS_PERSONALIZE.toInt(), p1, 0x00, data
    )

    /**
     * Terminates the card irreversibly over an open SCP03 channel (CLA 0x84, INS 0x73).
     * The card checks the payload equals its accountId.
     *
     * @throws ImpalaException on a closed channel or any card-side refusal
     */
    @Throws(ImpalaException::class)
    fun terminate(accountId: ByteArray) {
        require(accountId.size == 16) { "accountId must be 16 bytes" }
        secureTx(CommandAPDU(SCP03Constants.CLA_GP.toInt(), SCP03Constants.INS_TERMINATE.toInt(), 0x00, 0x00, accountId))
    }

    /**
     * Rotates the static SCP03 ENC/MAC/DEK keys (APPLET_UPDATE seq 0x0001) over
     * an open channel. The GP default key value is refused by the card (0x6684).
     */
    @Throws(ImpalaException::class)
    fun rotateScp03Keys(enc: ByteArray, mac: ByteArray, dek: ByteArray) {
        require(enc.size == 16 && mac.size == 16 && dek.size == 16) { "each SCP03 key must be 16 bytes" }
        sendAppletUpdate(0x0001, enc + mac + dek)
    }

    /**
     * Reads GET_PERSONALIZATION (INS 0x34) and parses it. The wide layout is
     * asked for (P1 0x02, 224 bytes): it is the one that can show a P-384
     * issuer. An applet before 0.5 ignores P1 and answers the legacy 159
     * bytes; the two are told apart by length.
     *
     * @throws ImpalaException on an unexpected length or a card error
     */
    @Throws(ImpalaException::class)
    fun getPersonalization(): CardPersonalization {
        val resp = tx(CommandAPDU(0x00, Constants.INS_GET_PERSONALIZATION.toInt(), Constants.P1_PERSONALIZATION_WIDE.toInt(), 0x00))
        if (resp.data.size != Constants.PERSONALIZATION_LENGTH.toInt() &&
            resp.data.size != Constants.PERSONALIZATION_WIDE_LENGTH.toInt()
        ) {
            throw ImpalaException(
                "Expected ${Constants.PERSONALIZATION_LENGTH} or ${Constants.PERSONALIZATION_WIDE_LENGTH} bytes for GET_PERSONALIZATION, got ${resp.data.size}"
            )
        }
        return try {
            PersonalizationProtocol.parsePersonalization(resp.data)
        } catch (e: IllegalArgumentException) {
            throw ImpalaException("GET_PERSONALIZATION: ${e.message}")
        }
    }

    /**
     * Reads GET_PERSONALIZATION in the legacy layout (P1 0x00, 159 bytes), as
     * every applet since 0.2 answers it. On a card with a P-384 issuer the
     * issuer key and the certificate read as absent there.
     */
    @Throws(ImpalaException::class)
    fun getLegacyPersonalization(): CardPersonalization {
        val resp = tx(CommandAPDU(Constants.INS_GET_PERSONALIZATION))
        if (resp.data.size != Constants.PERSONALIZATION_LENGTH.toInt()) {
            throw ImpalaException("Expected ${Constants.PERSONALIZATION_LENGTH} bytes for GET_PERSONALIZATION, got ${resp.data.size}")
        }
        return PersonalizationProtocol.parsePersonalization(resp.data)
    }

    /**
     * Reads GET_RECEIVE_STATE (INS 0x35, 36 bytes): the last accepted receive
     * counter (MSB must be clear) and the digest of the transfer it belongs to.
     */
    @Throws(ImpalaException::class)
    fun getReceiveState(): ReceiveState {
        val resp = tx(CommandAPDU(Constants.INS_GET_RECEIVE_STATE))
        val data = resp.data
        if (data.size != Constants.RECEIVE_STATE_LENGTH.toInt()) {
            throw ImpalaException("Expected ${Constants.RECEIVE_STATE_LENGTH} bytes for GET_RECEIVE_STATE, got ${data.size}")
        }
        if (data[0].toInt() and 0x80 != 0) {
            throw ImpalaException("receive counter has its sign bit set")
        }
        var counter = 0
        for (i in 0..3) counter = (counter shl 8) or (data[i].toInt() and 0xFF)
        return ReceiveState(counter, data.copyOfRange(4, 36).toByteString())
    }

    /**
     * Reads GET_LAST_TRANSFER (INS 0x36, 132 bytes) as `(signable60, trimmedDer)`,
     * or null when the card has never signed a transfer (answers 0x6A83).
     */
    @Throws(ImpalaException::class)
    fun getLastTransfer(): Pair<ByteArray, ByteArray>? {
        val resp = try {
            tx(CommandAPDU(Constants.INS_GET_LAST_TRANSFER))
        } catch (e: ImpalaException) {
            if (e.statusWord == 0x6A83) return null
            throw e
        }
        val data = resp.data
        if (data.size != Constants.LAST_TRANSFER_LENGTH.toInt()) {
            throw ImpalaException("Expected ${Constants.LAST_TRANSFER_LENGTH} bytes for GET_LAST_TRANSFER, got ${data.size}")
        }
        return Pair(data.copyOfRange(0, 60), TransferProtocol.trimDer(data.copyOfRange(60, 132)))
    }

    /**
     * Signs an outgoing transfer (SIGN_TRANSFER_V2, INS 0x30). The card signs the
     * tagged 89-byte XFER message over the 60-byte signable and returns the
     * envelope tail: 209 bytes from a card of a P-256 issuer, 241 from one of
     * a P-384 issuer (a 104-byte certificate slot). Both DER slots are trimmed
     * into the returned [TransferEnvelope], which remembers which it was.
     *
     * @param userPin the 4-digit user PIN (or "0000" for a PIN-less transfer)
     * @param signable the 60-byte signable transaction data
     */
    @Throws(ImpalaException::class)
    fun signTransferV2(userPin: String, signable: ByteArray): TransferEnvelope =
        signTransferV2Digits(mapDigitsToByteArray(userPin), signable)

    /**
     * [signTransferV2] with the PIN as 4 raw digit values (`[1, 2, 3, 4]`), so a
     * caller holding the PIN in a `CharArray` never materialises it as an
     * immutable String. The command buffer is zeroed after transmission; the
     * caller still owns (and should zero) [pinDigits].
     */
    @Throws(ImpalaException::class)
    fun signTransferV2Digits(pinDigits: ByteArray, signable: ByteArray): TransferEnvelope {
        require(pinDigits.size == 4 && pinDigits.all { it in 0..9 }) { "PIN must be 4 digit values" }
        require(signable.size == Constants.SIGNABLE_LENGTH.toInt()) { "Signable data must be ${Constants.SIGNABLE_LENGTH} bytes" }
        val payload = pinDigits + signable
        val cmd = CommandAPDU(Constants.INS_SIGN_TRANSFER_V2, payload)
        payload.fill(0)
        val resp = try { tx(cmd) } finally { cmd.wipe() }
        val data = resp.data
        val p384Issuer = data.size == Constants.TRANSFER_RESPONSE_LENGTH_P384.toInt()
        if (!p384Issuer && data.size != Constants.TRANSFER_RESPONSE_LENGTH.toInt()) {
            throw ImpalaException(
                "Expected ${Constants.TRANSFER_RESPONSE_LENGTH} or ${Constants.TRANSFER_RESPONSE_LENGTH_P384} bytes for SIGN_TRANSFER_V2, got ${data.size}"
            )
        }
        val sig = TransferProtocol.trimDer(data.copyOfRange(0, 72))
        val pubKey = data.copyOfRange(72, 137)
        val cert = if (p384Issuer) TransferProtocol.trimDer384(data.copyOfRange(137, 241))
        else TransferProtocol.trimDer(data.copyOfRange(137, 209))
        return TransferEnvelope(signable, sig, pubKey, cert, p384Issuer)
    }

    /**
     * Verifies and accepts an incoming transfer (VERIFY_TRANSFER_V2, INS 0x31) in
     * two phases: P1=0x00 stages the 60-byte signable, P1=0x01 sends the tail
     * (`pad72(sig) ‖ pubKey ‖ pad72(cert)`, 209 bytes; with `pad104(cert)`, 241
     * bytes, for an envelope of a P-384 issuer) which the card verifies and
     * credits. A card takes only the tail of its own issuer's size (0x6C02).
     */
    @Throws(ImpalaException::class)
    fun verifyTransferV2(env: TransferEnvelope) {
        tx(CommandAPDU(0x00, Constants.INS_VERIFY_TRANSFER_V2.toInt(), 0x00, 0x00, env.signable))
        tx(CommandAPDU(0x00, Constants.INS_VERIFY_TRANSFER_V2.toInt(), 0x01, 0x00, env.tail()))
    }

    /** [verifyTransferV2] for the parts of an envelope of a P-256 issuer (a 209-byte tail). */
    @Throws(ImpalaException::class)
    fun verifyTransferV2(signable: ByteArray, signature: ByteArray, pubKey: ByteArray, certificate: ByteArray) {
        require(signable.size == Constants.SIGNABLE_LENGTH.toInt()) { "Signable data must be ${Constants.SIGNABLE_LENGTH} bytes" }
        require(pubKey.size == Constants.PUB_KEY_LENGTH.toInt()) { "pubKey must be ${Constants.PUB_KEY_LENGTH} bytes" }
        tx(CommandAPDU(0x00, Constants.INS_VERIFY_TRANSFER_V2.toInt(), 0x00, 0x00, signable))
        val tail = TransferProtocol.padSlot72(signature) + pubKey + TransferProtocol.padSlot72(certificate)
        tx(CommandAPDU(0x00, Constants.INS_VERIFY_TRANSFER_V2.toInt(), 0x01, 0x00, tail))
    }

    // --- Stellar key / SEP-10 sign-in (applet 0.3) ---

    /**
     * Reads GET_STELLAR_KEY (INS 0x37, 169 bytes): the card's Stellar (Ed25519)
     * public key, the engine behind it and the two cross-signatures that bind
     * it to the card's P-256 key, account and card id.
     *
     * @return the key, or null when the card has none: a card built or
     *   installed without an Ed25519 engine answers 0x623C, and an applet older
     *   than 0.3 does not know the command (0x6D00)
     * @throws ImpalaException on an unexpected length or any other card error
     */
    @Throws(ImpalaException::class)
    fun getStellarKey(): StellarCardKey? {
        val resp = try {
            tx(CommandAPDU(Constants.INS_GET_STELLAR_KEY))
        } catch (e: ImpalaException) {
            if (e.statusWord == 0x623C || e.statusWord == 0x6D00) return null
            throw e
        }
        if (resp.data.size != Constants.STELLAR_KEY_RESPONSE_LENGTH.toInt()) {
            throw ImpalaException("Expected ${Constants.STELLAR_KEY_RESPONSE_LENGTH} bytes for GET_STELLAR_KEY, got ${resp.data.size}")
        }
        return StellarCardKey.parse(resp.data)
    }

    /**
     * Signs a SEP-10 challenge transaction with the card's Stellar key
     * (SIGN_SEP10, INS 0x38). The transaction is sent in parts of at most 255
     * bytes (BEGIN with the network id, CONTINUE, FINISH), and FINISH always
     * carries at least one of them: a command without a data field that still
     * expects response data is the one APDU shape on which readers and card
     * runtimes disagree. The card parses it
     * itself, refuses anything that is not a sequence-number-0, manage-data-only
     * challenge addressed to its own key (0x6240..0x6245), computes
     * `SHA-256(networkId ‖ 00000002 ‖ transaction)` and returns the Ed25519
     * signature of that hash: a Stellar signature for that transaction on that
     * network. The host never supplies the value that is signed.
     *
     * @param networkId SHA-256 of the network passphrase (32 bytes)
     * @param transaction the `Transaction` XDR of the challenge (the `tx` of a
     *   v1 envelope, without envelope type and signatures), 2 to 640 bytes
     * @return the 64-byte Ed25519 signature
     * @throws ImpalaException on any card-side refusal
     */
    @Throws(ImpalaException::class)
    fun signSep10(networkId: ByteArray, transaction: ByteArray): ByteArray {
        require(networkId.size == Constants.NETWORK_ID_LENGTH.toInt()) { "networkId must be ${Constants.NETWORK_ID_LENGTH} bytes" }
        require(transaction.size >= 2 && transaction.size <= Constants.SEP10_MAX_TX_LENGTH.toInt()) {
            "the challenge transaction must be 2..${Constants.SEP10_MAX_TX_LENGTH} bytes, got ${transaction.size}"
        }
        val ins = Constants.INS_SIGN_SEP10.toInt()
        // BEGIN takes what fits beside the network id, but never the last byte: that one is FINISH's.
        var sent = minOf(transaction.size - 1, MAX_SHORT_APDU_DATA - networkId.size)
        tx(CommandAPDU(0x00, ins, Constants.P1_SEP10_BEGIN.toInt(), 0x00, networkId + transaction.copyOfRange(0, sent)))
        while (transaction.size - sent > MAX_SHORT_APDU_DATA) {
            tx(CommandAPDU(0x00, ins, Constants.P1_SEP10_CONTINUE.toInt(), 0x00, transaction.copyOfRange(sent, sent + MAX_SHORT_APDU_DATA)))
            sent += MAX_SHORT_APDU_DATA
        }
        val resp = tx(CommandAPDU(0x00, ins, Constants.P1_SEP10_FINISH.toInt(), 0x00, transaction.copyOfRange(sent, transaction.size)))
        if (resp.data.size != Constants.ED25519_SIG_LENGTH.toInt()) {
            throw ImpalaException("Expected ${Constants.ED25519_SIG_LENGTH} bytes for SIGN_SEP10, got ${resp.data.size}")
        }
        return resp.data
    }

    // --- P-384 authentication key (applet 0.5, docs/pqc-p384.md) ---

    /**
     * Reads GET_AUTH_KEY (INS 0x3C, two exchanges: P1 0x00 for the 170-byte
     * key response, P1 0x01 for the 104-byte proof slot): the card's P-384
     * authentication key and the two cross-signatures that bind it to the
     * card's P-256 key, account and card id.
     *
     * @return the key, or null when the card has none: a platform without
     *   P-384 answers 0x623D, and an applet older than 0.5 does not know the
     *   command (0x6D00)
     * @throws ImpalaException on an unexpected length or any other card error
     */
    @Throws(ImpalaException::class)
    fun getAuthKey(): AuthCardKey? {
        val ins = Constants.INS_GET_AUTH_KEY.toInt()
        val key = try {
            tx(CommandAPDU(0x00, ins, Constants.P1_AUTH_KEY_KEY.toInt(), 0x00)).data
        } catch (e: ImpalaException) {
            if (e.statusWord == 0x623D || e.statusWord == 0x6D00) return null
            throw e
        }
        val proof = tx(CommandAPDU(0x00, ins, Constants.P1_AUTH_KEY_PROOF.toInt(), 0x00)).data
        return try {
            AuthCardKey.parse(key, proof)
        } catch (e: IllegalArgumentException) {
            throw ImpalaException("GET_AUTH_KEY: ${e.message}")
        }
    }

    /**
     * Signs a bridge-issued authentication challenge with the card's P-384
     * authentication key (SIGN_AUTH_384, INS 0x3D): ECDSA/SHA-384 over the
     * same message [signAuthChallenge] signs, `"IMPALA-AUTH:" ‖ accountId(16)
     * ‖ challenge`. A card that reports the key (policy bit 0x08 of
     * [getUserVerification]) signs a sign-in challenge with both commands and
     * the client sends both signatures; a server that has the key registered
     * counts this one and no other (`CardAuthFlow.signBoth`). A card without
     * the key answers 0x623D, an applet older than 0.5 0x6D00.
     *
     * @param challenge the bridge-issued challenge (8 to 64 bytes)
     * @return the DER-encoded ECDSA signature (8..104 bytes)
     */
    @Throws(ImpalaException::class)
    fun signAuthChallenge384(challenge: ByteArray): ByteString {
        require(challenge.size in 8..64) { "Challenge must be 8-64 bytes" }
        return getSignedNonce384(challenge, pinProof = false)
    }

    /**
     * [signPinProof] with the card's P-384 authentication key (SIGN_AUTH_384
     * P1=0x01): ECDSA/SHA-384 over `"IMPALA-APIN:" ‖ accountId(16) ‖
     * challenge`, which the applet produces only while the user PIN is
     * verified (0x6690 otherwise, 0x6985 without a provisioned PIN).
     */
    @Throws(ImpalaException::class)
    fun signPinProof384(challenge: ByteArray): ByteString {
        require(challenge.size in 8..64) { "Challenge must be 8-64 bytes" }
        return getSignedNonce384(challenge, pinProof = true)
    }

    private fun getSignedNonce384(nonce: ByteArray, pinProof: Boolean): ByteString {
        val p1 = if (pinProof) Constants.P1_SIGN_AUTH_PIN_PROOF else Constants.P1_SIGN_AUTH_PLAIN
        val data = tx(CommandAPDU(0x00, Constants.INS_SIGN_AUTH_384.toInt(), p1.toInt(), 0x00, nonce)).data
        if (data.size !in 8..Constants.MAX_SIG_LENGTH_384.toInt()) {
            throw ImpalaException("Expected a DER signature of 8..${Constants.MAX_SIG_LENGTH_384} bytes for SIGN_AUTH_384, got ${data.size}")
        }
        return data.toByteString()
    }

    /**
     * Checks if the card is alive (not terminated).
     *
     * @return true if the card responded with SW_OK
     */
    fun isCardAlive(): Boolean {
        return try {
            tx(CommandAPDU(Constants.INS_IS_CARD_ALIVE))
            true
        } catch (_: ImpalaException) {
            false
        }
    }

    /**
     * Verifies the user PIN on the card.
     *
     * @param pin the 4-digit user PIN
     * @throws ImpalaException if PIN verification fails
     */
    @Throws(ImpalaException::class)
    fun verifyUserPin(pin: String) {
        val pinBytes = mapDigitsToByteArray(pin)
        val cmd = CommandAPDU(0x00, Constants.INS_VERIFY_PIN, 0x00, Constants.P2_USER_PIN, pinBytes)
        tx(cmd)
    }

    /**
     * Returns true if the card responded with SW_OK.
     *
     * @param resp is the response 9000
     * @return
     */
    private fun isResponseOk(resp: ResponseAPDU): Boolean {
        return resp.sw == 36864
    }

    fun SWtoString(sw: Int): String {
        val bSW = byteArrayOf(
            (((sw and 0xff00) shr 8) and 0xff).toByte(),
            (sw and 0xff).toByte()
        )
        return encodeHexString_imp(bSW)
    }

    /**
     * Return an array containing CSPRNG random bytes.
     *
     * @param size of the resulting array.
     * @return
     */
    private fun createRandomByteArray(size: Short): ByteArray {
        return secureRandomBytes(size.toInt())
    }

    /**
     * Prepares command to initialize PRNG of the card.
     *
     * @param seedLen length of seed. (usually 4)
     * @return Prepared command.
     */
    private fun getSeedPrngCmd(seedLen: Short): CommandAPDU {
        return CommandAPDU(
            Constants.INS_INITIALIZE,
            createRandomByteArray(seedLen)
        )
    }

    /**
     * Gets the nonce signed by the card via SIGN_AUTH.
     *
     * The applet signs ECDSA-SHA256 over ASCII "IMPALA-AUTH:" (12 bytes) ||
     * accountId (16 bytes) || nonce, and rejects nonces outside 8..64 bytes
     * with 0x6700 (the pinned card-auth contract). With [pinProof] the P1 byte
     * is 0x01 and the tag is "IMPALA-APIN:" instead; the applet produces that
     * form only while the user PIN is verified (see [signPinProof]).
     *
     * @param nonce to sign
     * @return signed nonce
     * @throws ImpalaException
     */
    private fun getSignedNonce(nonce: ByteArray, pinProof: Boolean = false): ByteString {
        val p1 = if (pinProof) Constants.P1_SIGN_AUTH_PIN_PROOF else Constants.P1_SIGN_AUTH_PLAIN
        val cmd = CommandAPDU(0x00, Constants.INS_SIGN_AUTH.toInt(), p1.toInt(), 0x00, nonce)
        val bArr = tx(cmd).data
        return bArr.toByteString()
    }

    /**
     * Signs a bridge-issued authentication challenge with the card's EC key.
     *
     * The card signs ECDSA-SHA256 over the pinned card-auth message:
     * ASCII "IMPALA-AUTH:" (12 bytes) || accountId (16 bytes) || challenge.
     * The bridge's POST /auth/card verifier checks exactly those bytes
     * (CARD_AUTH_DOMAIN_PREFIX in impala-bridge/src/constants.rs).
     *
     * @param challenge the bridge-issued challenge (8 to 64 bytes)
     * @return the DER-encoded ECDSA signature
     * @throws ImpalaException
     */
    @Throws(ImpalaException::class)
    fun signAuthChallenge(challenge: ByteArray): ByteString {
        require(challenge.size in 8..64) { "Challenge must be 8-64 bytes" }
        return getSignedNonce(challenge)
    }

    /**
     * Signs a PIN proof over [challenge] with the card's EC key (SIGN_AUTH
     * P1=0x01). The signed message is "IMPALA-APIN:" || accountId(16) ||
     * challenge, which the applet produces only while the user PIN is verified,
     * so the signature is evidence that it was (the bridge's `pin` factor,
     * CARD_PIN_PROOF_DOMAIN_PREFIX). Verify the user PIN first ([verifyUserPin]);
     * a card whose PIN is not verified answers 0x6690, one without a provisioned
     * PIN 0x6985, and an applet older than 0.4 ignores P1 — so never treat a
     * plain signature as a PIN proof.
     *
     * @param challenge the same 8..64-byte value the plain sign-in signature covers
     * @return the DER-encoded ECDSA signature over the PIN-proof message
     */
    @Throws(ImpalaException::class)
    fun signPinProof(challenge: ByteArray): ByteString {
        require(challenge.size in 8..64) { "Challenge must be 8-64 bytes" }
        return getSignedNonce(challenge, pinProof = true)
    }

    /**
     * Reads GET_USER_VERIFICATION (INS 0x39, 4 bytes): the card's sign-in PIN
     * policy and whether the user PIN is verified now. Returns null for an
     * applet older than 0.4 (0x6D00), which has no such policy.
     */
    @Throws(ImpalaException::class)
    fun getUserVerification(): UserVerification? {
        val resp = try {
            tx(CommandAPDU(Constants.INS_GET_USER_VERIFICATION))
        } catch (e: ImpalaException) {
            if (e.statusWord == 0x6D00) return null
            throw e
        }
        return UserVerification.parse(resp.data)
    }

    /**
     * Turns this card's sign-in PIN requirement on or off (SET_SIGN_IN_POLICY,
     * INS 0x3A). The user PIN must be verified first ([verifyUserPin]); a
     * requirement fixed at install cannot be turned off (0x6985).
     */
    @Throws(ImpalaException::class)
    fun setSignInPinRequired(required: Boolean) {
        val p1 = if (required) Constants.P1_SIGN_IN_PIN_ON else Constants.P1_SIGN_IN_PIN_OFF
        tx(CommandAPDU(0x00, Constants.INS_SET_SIGN_IN_POLICY.toInt(), p1.toInt(), 0x00))
    }

    /**
     * Changes the user PIN (CHANGE_USER_PIN, INS 0x3B) with the current one
     * already verified ([verifyUserPin]). The new PIN is 4 digits and not
     * "0000". The session returns to "not verified" afterwards.
     */
    @Throws(ImpalaException::class)
    fun changeUserPin(pin: String) {
        require(pin.length == 4 && pin.all { it.isDigit() } && pin != "0000") { "User PIN must be 4 digits and not 0000" }
        val pinBytes = mapDigitsToByteArray(pin)
        val cmd = CommandAPDU(0x00, Constants.INS_CHANGE_USER_PIN.toInt(), 0x00, 0x00, pinBytes)
        try { tx(cmd) } finally { cmd.wipe() }
    }

    fun verifyMasterPin(mPin: String) {
        require(mPin.length == 8 && mPin.all { it.isDigit() }) { "Master PIN must be exactly 8 digits" }
        // Raw digit values, NOT UTF-8 char codes: provisionMasterPIN stores
        // the PIN via mapDigitsToByteArray ([1,4,...]), so verifying with
        // mapStringToByteArray ([0x31,0x34,...]) could never match — every
        // attempt burned a retry until the master PIN blocked permanently.
        val masterPin = mapDigitsToByteArray(mPin)
        val cmd = CommandAPDU(0x00, Constants.INS_VERIFY_PIN, 0x00, Constants.P2_MASTER_PIN, masterPin)
        tx(cmd)
    }

    fun getSignedTimestamp(timestamp: Long): ByteString {
        val bytes = okio.Buffer().writeLong(timestamp).readByteArray()
        return getSignedNonce(bytes)
    }

    fun updateUserPin(pin: String) {
        require(pin.length == 4 && pin.all { it.isDigit() } && pin != "0000") { "User PIN must be 4 digits and not 0000" }
        val pinBarr = mapDigitsToByteArray(pin)
        val cmd = CommandAPDU(0x00, Constants.INS_UPDATE_USER_PIN, 0x00, Constants.P2_USER_PIN, pinBarr)
        tx(cmd)
    }

    // IMPORTANT: this maps a string of digits (e.g. a pin like "1234") to [1, 2, 3, 4] instead of the character codes for these digits [31, 32, 33, 34]
    fun mapDigitsToByteArray(digits: String): ByteArray {
        val regex = Regex("^[0-9]+$")
        check(regex.matches(digits))

        return digits.map { c: Char ->
            (c.toByte() - 0x30).toByte() // "1" -> 1
        }.toByteArray()
    }

    fun mapStringToByteArray(str: String): ByteArray {
        return str.commonAsUtf8ToByteArray()
    }

    // --- SCP03 Secure Channel API ---

    /**
     * Opens an SCP03 secure channel to the card.
     * Requires scp03Keys to be provided in the constructor.
     *
     * @param securityLevel desired security level (default 0x33 = C-MAC | C-DEC | R-MAC | R-ENC)
     * @return true if the channel was successfully opened
     * @throws ImpalaException if keys are not configured or authentication fails
     */
    @Throws(ImpalaException::class)
    fun openSecureChannel(securityLevel: Byte = 0x33): Boolean {
        val keys = scp03Keys ?: throw ImpalaException("SCP03 keys not configured")
        val channel = SCP03Channel(apduChannel, keys.first, keys.second, keys.third)
        val result = channel.openSecureChannel(securityLevel)
        scp03Channel = channel
        return result
    }

    /**
     * Closes the SCP03 secure channel.
     */
    fun closeSecureChannel() {
        scp03Channel?.closeSecureChannel()
        scp03Channel = null
    }

    /**
     * Transmits an APDU through the SCP03 secure channel.
     * The command is wrapped (MAC'd and optionally encrypted) before sending,
     * and the response is unwrapped (MAC verified and optionally decrypted).
     *
     * @param cmd the plaintext command APDU
     * @return the unwrapped response APDU
     * @throws ImpalaException if the secure channel is not open
     */
    @Throws(ImpalaException::class)
    fun secureTx(cmd: CommandAPDU): ResponseAPDU {
        val channel = scp03Channel ?: throw ImpalaException("Secure channel is not open")
        val resp = channel.secureTransmit(cmd)
        if (!isResponseOk(resp)) {
            throw ImpalaException.fromStatusWord(resp.sw)
        }
        return resp
    }

    /**
     * Provisions the master PIN (8 digits) over the SCP03 secure channel.
     *
     * @param pin the new master PIN as a digit string (e.g., "14117298")
     * @throws ImpalaException if the secure channel is not open or the operation fails
     */
    @Throws(ImpalaException::class)
    fun provisionMasterPIN(pin: String) {
        val pinBytes = mapDigitsToByteArray(pin)
        require(pinBytes.size == 8) { "Master PIN must be 8 digits" }
        val payload = byteArrayOf(Constants.P2_MASTER_PIN, pinBytes.size.toByte()) + pinBytes
        val cmd = CommandAPDU(
            SCP03Constants.CLA_GP.toInt(),
            SCP03Constants.INS_PROVISION_PIN.toInt(),
            0x00, 0x00, payload
        )
        secureTx(cmd)
    }

    /**
     * Provisions the user PIN (4 digits) over the SCP03 secure channel.
     *
     * @param pin the new user PIN as a digit string (e.g., "1234")
     * @throws ImpalaException if the secure channel is not open or the operation fails
     */
    @Throws(ImpalaException::class)
    fun provisionUserPIN(pin: String) {
        val pinBytes = mapDigitsToByteArray(pin)
        require(pinBytes.size == 4) { "User PIN must be 4 digits" }
        val payload = byteArrayOf(Constants.P2_USER_PIN, pinBytes.size.toByte()) + pinBytes
        val cmd = CommandAPDU(
            SCP03Constants.CLA_GP.toInt(),
            SCP03Constants.INS_PROVISION_PIN.toInt(),
            0x00, 0x00, payload
        )
        secureTx(cmd)
    }

    /**
     * Sends an applet update data chunk over the SCP03 secure channel.
     *
     * @param seq  sequence number for ordering update chunks
     * @param data the update data payload
     * @throws ImpalaException if the secure channel is not open or the operation fails
     */
    @Throws(ImpalaException::class)
    fun sendAppletUpdate(seq: Int, data: ByteArray) {
        val header = byteArrayOf(
            ((seq shr 8) and 0xFF).toByte(),
            (seq and 0xFF).toByte(),
            ((data.size shr 8) and 0xFF).toByte(),
            (data.size and 0xFF).toByte()
        )
        val payload = header + data
        val cmd = CommandAPDU(
            SCP03Constants.CLA_GP.toInt(),
            SCP03Constants.INS_APPLET_UPDATE.toInt(),
            0x00, 0x00, payload
        )
        secureTx(cmd)
    }
}
