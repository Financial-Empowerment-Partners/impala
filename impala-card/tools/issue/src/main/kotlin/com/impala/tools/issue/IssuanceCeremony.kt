package com.impala.tools.issue

import com.impala.sdk.Constants
import com.impala.sdk.ImpalaSDK
import com.impala.sdk.apdu4j.BIBO
import com.impala.sdk.apdu4j.CommandAPDU
import com.impala.sdk.flows.Hex
import com.impala.sdk.flows.UuidBytes
import com.impala.sdk.models.AuthCardKey
import com.impala.sdk.models.CardPersonalization
import com.impala.sdk.models.ImpalaException
import com.impala.sdk.models.ImpalaVersion
import com.impala.sdk.models.StellarCardKey
import com.impala.sdk.models.TransferProtocol
import com.impala.simulator.Jca
import com.impala.simulator.TestIssuer

/** Where the card certificate comes from. */
sealed class CertificateSource {
    /**
     * The bridge certifies the card (`POST /admin/cards/{id}/certificate`,
     * operator token) after the holder registers it (`POST /card`, holder token).
     */
    class Bridge(
        val client: BridgeClient,
        val holderToken: String,
        val operatorToken: String,
        val cardMinorScale: Int
    ) : CertificateSource()

    /**
     * A locally generated issuer (`--test-issuer`): login-only pilot cards. A
     * bridge that does not know this key can never redeem them; re-issue
     * (reflash) before any transfer use.
     */
    class Test(val issuer: TestIssuer = TestIssuer(), val registerWith: Pair<BridgeClient, String>? = null) : CertificateSource()
}

data class IssuanceConfig(
    /** The bridge account (payala_account_id) the card is issued to; must be a UUID. */
    val accountId: String,
    /** "XLM", "USDC" or "USDT0". */
    val currency: String = "XLM",
    val initialCounter: Int = 0,
    /** 16-byte KMK for per-card SCP03 keys (OD-3). */
    val kmk: ByteArray,
    /** SCP03 keys the card was installed with; null = GP defaults (installed without the KEYS flag). */
    val transportKeys: Triple<ByteArray, ByteArray, ByteArray>? = null,
    val userPin: CharArray,
    val masterPin: CharArray,
    val capSha256: String? = null
)

/** The signed-off issuance record printed at the end (and on a no-op re-run). */
data class IssuanceRecord(
    val cardId: String,
    val accountUuid: String,
    val programIdHex: String,
    val currency: String,
    val certIdHex: String,
    val appletVersion: String,
    val capSha256: String?,
    val issuerVersion: Int?,
    val testIssuer: Boolean,
    val alreadyIssued: Boolean,
    /** The card's Stellar account id (`G…`) for SEP-10 sign-in, or null for a card without a Stellar key. */
    val stellarAddress: String? = null,
    /** The card's P-384 authentication key (194 hex, in full), or null for a card without one. */
    val authPubKeyHex: String? = null,
    /** `"p256"` or `"p384"`: the curve of the issuer key the card is bound to; null when the card does not say. */
    val issuerAlg: String? = null
) {
    fun lines(): List<String> = listOfNotNull(
        "card_id=$cardId",
        "account_uuid=$accountUuid",
        "program_id=$programIdHex",
        "currency=$currency",
        "cert_id=$certIdHex",
        "applet_version=$appletVersion",
        capSha256?.let { "cap_sha256=$it" },
        issuerVersion?.let { "issuer_version=$it" },
        "issuer=${if (testIssuer) "TEST (not redeemable)" else "bridge"}",
        issuerAlg?.let { "issuer_alg=$it" },
        stellarAddress?.let { "stellar_address=$it" },
        authPubKeyHex?.let { "auth_pubkey=$it" },
        "status=${if (alreadyIssued) "already-issued" else "issued"}"
    )
}

/**
 * The bridge's currency code for a card's 4-byte currency tag: the inverse of
 * [TransferProtocol.currencyTag]. The record names the currency the way
 * `--currency` and the bridge do (`USDT0`, whose tag on the card is `UST0`);
 * a tag no code maps to is shown as its text.
 */
internal fun currencyCodeOf(tag: ByteArray): String =
    listOf("XLM", "USDC", "USDT0").firstOrNull { TransferProtocol.currencyTag(it).contentEquals(tag) }
        ?: tag.decodeToString().trimEnd('\u0000')

/** A card or bridge refusal the CLI maps to exit 1. */
class CeremonyRefused(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * docs/transfer-protocol.md §5, in order, idempotent per step:
 * (1) version + state; (2) INITIALIZE unless done; (3) read cardId + pubkey;
 * (4) SCP03 on per-card keys, rotating from the transport keys first if needed;
 * (5) register + certify (or test issuer); (6) PERSONALIZE A[,B],C;
 * (7) PROVISION_PIN master + user; (8) read-back and record; (9) register the
 * card's Stellar key with the bridge (applet 0.3: the card makes the two
 * cross-signatures the bridge checks at PERSONALIZE, so this cannot ride on
 * the registration of step 5); (10) register the card's P-384 authentication
 * key the same way (applet 0.5, `PUT /card/auth-key`).
 * A personalized card prints its record and changes nothing on the card; steps
 * 9 and 10 are repeated (the bridge answers a repeat with success), so a
 * re-run also finishes an issuance whose last step was lost.
 * The issuer key may be P-256 or P-384 (`docs/pqc-p384.md` §5): its length
 * decides the certificate's version byte and hash, and a P-384 issuer is
 * refused for an applet older than 0.5 before anything is certified. A torn PERSONALIZE re-runs
 * from part A (the applet commits all-or-nothing). A card that was
 * personalized but never got its PINs (a run that stopped between steps 6 and
 * 7) is finished from step 7: it is the one personalized card a re-run writes
 * to. `impalactl card setup` is the Go port of this ceremony and follows the
 * same steps in the same order (its tests replay recorded sessions of this
 * tool): change the order or a payload in both, or in neither.
 */
class IssuanceCeremony(
    private val bibo: BIBO,
    private val config: IssuanceConfig,
    private val certificates: CertificateSource,
    private val notice: (String) -> Unit = { System.err.println(it) }
) {
    private val accountBytes: ByteArray = try {
        UuidBytes.parse(config.accountId)
    } catch (e: IllegalArgumentException) {
        throw IllegalArgumentException("--account must be a UUID (card auth binds the account UUID the card signs with)", e)
    }
    private val currencyTag: ByteArray = TransferProtocol.currencyTag(config.currency)

    fun run(): IssuanceRecord {
        require(config.userPin.size == 4 && config.userPin.all { it in '0'..'9' }) { "user PIN must be 4 digits" }
        require(!config.userPin.contentEquals(charArrayOf('0', '0', '0', '0'))) { "user PIN 0000 is the PIN-less request marker" }
        require(config.masterPin.size == 8 && config.masterPin.all { it in '0'..'9' }) { "master PIN must be 8 digits" }

        val plain = ImpalaSDK(bibo)
        val version = card { plain.requireCertifiedProtocol() }
        val versionText = "${version.major}.${version.minor}+${version.shortHash}"
        var p = card { plain.getPersonalization() }
        if (p.terminated) throw CeremonyRefused("card is terminated")
        if (p.personalized) {
            if (!p.pinProvisioned) {
                // A ceremony that stopped between PERSONALIZE and PROVISION_PIN.
                // "Personalized" is not "issued" here: under ENFORCE the card
                // refuses to sign (0x6985) until a user PIN is provisioned, so
                // calling this a no-op would leave a card that can never sign
                // in. PERSONALIZE only ran over the per-card keys, so they open.
                val cardId = card { plain.tx(CommandAPDU(Constants.INS_GET_USER_DATA)).data }.copyOfRange(16, 32)
                provisionPins(openPerCardChannel(CardKeys.derive(config.kmk, cardId)))
                notice("PINs provisioned (finishing a ceremony that stopped after PERSONALIZE)")
                p = card { plain.getPersonalization() }
                if (!p.pinProvisioned) throw CeremonyRefused("read-back does not show PIN_PROVISIONED: $p")
                val stellar = registerStellarKey(plain, p)
                return recordFor(plain, p, versionText, alreadyIssued = false, issuerVersion = null, stellar = stellar, auth = registerAuthKey(plain, version))
            }
            notice("card is already personalized; nothing to do")
            val stellar = registerStellarKey(plain, p)
            return recordFor(plain, p, versionText, alreadyIssued = true, issuerVersion = null, stellar = stellar, auth = registerAuthKey(plain, version))
        }

        // (2) INITIALIZE with host entropy, once.
        if (!p.initialized) {
            card { plain.setSeed() }
            notice("initialized (card key generated)")
        }
        // (3) identity
        val userData = card { plain.tx(CommandAPDU(Constants.INS_GET_USER_DATA)).data }
        val cardId = userData.copyOfRange(16, 32)
        val pub = card { plain.getECPubKey().toByteArray() }
        val wireCardId = Hex.encode(cardId)
        notice("card $wireCardId")

        // (4) per-card SCP03 keys
        val perCard = CardKeys.derive(config.kmk, cardId)
        val sdk = openPerCardChannel(perCard)

        try {
            // (5) certificate
            val cert = obtainCertificate(wireCardId, pub, version)
            if (p.programBound && !p.programId.contentEquals(cert.programId)) {
                throw CeremonyRefused("card is bound at install to program ${Hex.encode(p.programId)}, issuer is ${Hex.encode(cert.programId)}")
            }
            // Self-check before touching the card: the certificate verifies under the issuer key,
            // over the message of that key's curve (version 0x01 / SHA-256, or 0x02 / SHA-384).
            val p384 = cert.issuerPub.size == TransferProtocol.P384_PUB_KEY_LENGTH
            val certMsg = TransferProtocol.certMessage(
                cert.programId, accountBytes, currencyTag, pub, TransferProtocol.certVersionFor(cert.issuerPub.size)
            )
            val verifies = if (p384) Jca.verifyP384(Jca.jcaPublicKey384(cert.issuerPub), certMsg, cert.der)
            else Jca.verifyP256(Jca.jcaPublicKey(cert.issuerPub), certMsg, cert.der)
            if (!verifies) {
                throw CeremonyRefused("certificate does not verify under the issuer key over the CERT message")
            }

            // (6) PERSONALIZE A[,B],C
            try {
                card {
                    sdk.personalize(
                        accountBytes, currencyTag, cert.programId, cert.der,
                        issuerPubKey = if (p.programBound) null else cert.issuerPub,
                        initialReceiveCounter = config.initialCounter
                    )
                }
            } catch (e: CeremonyRefused) {
                if (p384 && (e.cause as? ImpalaException)?.statusWord == 0x623D) {
                    throw CeremonyRefused("this card has no P-384 and cannot be issued under a P-384 issuer key (SW=623D)", e.cause)
                }
                throw e
            }
            notice("personalized")

        } catch (e: Throwable) {
            sdk.closeSecureChannel()
            throw e
        }
        // (7) PINs (lifts ENFORCE)
        provisionPins(sdk)
        notice("PINs provisioned")

        // (8) read-back
        p = card { plain.getPersonalization() }
        if (!(p.personalized && p.pinProvisioned && !p.scp03KeysDefault)) {
            throw CeremonyRefused("read-back does not show PERSONALIZED|PIN_PROVISIONED|!SCP03_KEYS_DEFAULT: $p")
        }
        // (9) the Stellar key, now that the card has signed for its identity, then (10) the authentication key
        val stellar = registerStellarKey(plain, p)
        return recordFor(plain, p, versionText, alreadyIssued = false, issuerVersion = lastIssuerVersion, stellar = stellar, auth = registerAuthKey(plain, version))
    }

    /** Step 7 over an open per-card channel, which it closes: the master PIN, then the user PIN. */
    private fun provisionPins(sdk: ImpalaSDK) {
        try {
            card {
                sdk.provisionMasterPIN(String(config.masterPin))
                sdk.provisionUserPIN(String(config.userPin))
            }
        } finally {
            sdk.closeSecureChannel()
        }
    }

    /** Where step 9 registers the Stellar key: the bridge of this ceremony under the holder's token, if any. */
    private fun stellarRegistration(): Pair<BridgeClient, String>? = when (val src = certificates) {
        is CertificateSource.Bridge -> src.client to src.holderToken
        is CertificateSource.Test -> src.registerWith
    }

    /**
     * Step 9. Reads the Stellar key of a card that has one, checks its two
     * cross-signatures here, and registers it with the bridge
     * (`PUT /card/stellar-key`, holder token). Never fatal: a card whose key
     * could not be registered is fully issued and signs in with the legacy
     * challenge until a re-run or the holder's app registers it.
     *
     * @return the key, or null for a card without one
     */
    private fun registerStellarKey(sdk: ImpalaSDK, p: CardPersonalization): StellarCardKey? {
        if (!p.stellarKey) return null
        val key = card { sdk.getStellarKey() } ?: return null
        notice("stellar key ${key.address} (${key.engineName} engine)")
        val (client, holderToken) = stellarRegistration() ?: return key
        val userData = card { sdk.tx(CommandAPDU(Constants.INS_GET_USER_DATA)).data }
        val account = userData.copyOfRange(0, 16)
        val cardId = userData.copyOfRange(16, 32)
        val pub = card { sdk.getECPubKey().toByteArray() }
        val binding = key.bindingSignature
        val proof = key.proofSignature
        if (binding == null || proof == null ||
            !Jca.verifyP256(Jca.jcaPublicKey(pub), StellarCardKey.bindingMessage(account, cardId, key.publicKey), binding) ||
            !Jca.verifyEd25519(key.publicKey, StellarCardKey.proofMessage(account, cardId, pub), proof)
        ) {
            notice("the card's Stellar key signatures do not verify; NOT registered (the card signs in with the legacy challenge)")
            return key
        }
        try {
            client.registerStellarKey(holderToken, Hex.encode(cardId), key.address, Hex.encode(binding), Hex.encode(proof))
            notice("Stellar key registered with the bridge (PUT /card/stellar-key)")
        } catch (e: BridgeException) {
            notice(
                "PUT /card/stellar-key refused (HTTP ${e.status}${e.code?.let { " $it" } ?: ""}); the card is issued and signs in " +
                    "with the legacy challenge until its Stellar key is registered (re-run, or register it from the holder's app)"
            )
        } catch (e: java.io.IOException) {
            notice(
                "PUT /card/stellar-key failed (${e.javaClass.simpleName}); the card is issued and signs in with the legacy " +
                    "challenge until its Stellar key is registered (re-run, or register it from the holder's app)"
            )
        }
        return key
    }

    /**
     * Step 10. Reads the P-384 authentication key of a card that has one
     * (applet 0.5 on a platform with P-384), checks its two cross-signatures
     * here, and registers it with the bridge (`PUT /card/auth-key`, holder
     * token). An older applet is not asked. Never fatal, like step 9: a card
     * signs in with both of its keys and the bridge goes by the P-256 one
     * until the authentication key is registered (`docs/pqc-p384.md` §4.4),
     * so such a card is fully issued and not locked out. A re-run repeats the
     * step.
     *
     * @return the key, or null for a card without one
     */
    private fun registerAuthKey(sdk: ImpalaSDK, version: ImpalaVersion): AuthCardKey? {
        if (!(version.major > 0 || version.minor >= 5)) return null
        val key = card { sdk.getAuthKey() } ?: return null
        notice("authentication key p384 ${Hex.encode(key.publicKey)}")
        val (client, holderToken) = stellarRegistration() ?: return key
        val userData = card { sdk.tx(CommandAPDU(Constants.INS_GET_USER_DATA)).data }
        val account = userData.copyOfRange(0, 16)
        val cardId = userData.copyOfRange(16, 32)
        val pub = card { sdk.getECPubKey().toByteArray() }
        val binding = key.bindingSignature
        val proof = key.proofSignature
        if (binding == null || proof == null ||
            !Jca.verifyP256(Jca.jcaPublicKey(pub), AuthCardKey.bindingMessage(account, cardId, key.publicKey), binding) ||
            !Jca.verifyP384(Jca.jcaPublicKey384(key.publicKey), AuthCardKey.proofMessage(account, cardId, pub), proof)
        ) {
            notice("the card's authentication key signatures do not verify; NOT registered (the card signs in with its P-256 key)")
            return key
        }
        val unregistered = "the card is issued and signs in with its P-256 key until its authentication key is registered (re-run, or register it from the holder's app)"
        try {
            client.registerAuthKey(holderToken, Hex.encode(cardId), Hex.encode(key.publicKey), Hex.encode(binding), Hex.encode(proof))
            notice("authentication key registered with the bridge (PUT /card/auth-key)")
        } catch (e: BridgeException) {
            notice("PUT /card/auth-key refused (HTTP ${e.status}${e.code?.let { " $it" } ?: ""}); $unregistered")
        } catch (e: java.io.IOException) {
            notice("PUT /card/auth-key failed (${e.javaClass.simpleName}); $unregistered")
        }
        return key
    }

    private var lastIssuerVersion: Int? = null

    private class Cert(val der: ByteArray, val programId: ByteArray, val issuerPub: ByteArray)

    /** A P-384 issuer certifies only cards that can verify under it: applet 0.5 and later. */
    private fun requireP384Capable(version: ImpalaVersion) {
        if (!(version.major > 0 || version.minor >= 5)) {
            throw CeremonyRefused("the issuer key is P-384 and applet ${version.major}.${version.minor} predates P-384 issuers (needs 0.5+)")
        }
    }

    private fun obtainCertificate(wireCardId: String, pub: ByteArray, version: ImpalaVersion): Cert = when (val src = certificates) {
        is CertificateSource.Test -> {
            if (src.issuer.isP384) requireP384Capable(version)
            src.registerWith?.let { (client, holderToken) -> register(client, holderToken, wireCardId, pub) }
            notice("TEST ISSUER — this card is not redeemable on any bridge; re-issue before transfer use")
            Cert(src.issuer.certify(accountBytes, currencyTag, pub), src.issuer.programId, src.issuer.publicKey)
        }
        is CertificateSource.Bridge -> {
            val issuer = bridge { src.client.cardIssuer() }
                ?: throw CeremonyRefused("the bridge has no card issuer key (GET /card-issuer: configured=false)")
            // The key's length is what the card and the certificate follow; `alg` must agree with it.
            val issuerKeyBytes = when (issuer.publicKeyHex.length) {
                130 -> 65
                194 -> 97
                else -> throw CeremonyRefused("GET /card-issuer: the issuer key is ${issuer.publicKeyHex.length} hex characters, expected 130 (p256) or 194 (p384)")
            }
            val expectedAlg = if (issuerKeyBytes == 97) "p384" else "p256"
            if (issuer.alg != null && issuer.alg != expectedAlg) {
                throw CeremonyRefused("GET /card-issuer: alg '${issuer.alg}' does not match a $issuerKeyBytes-byte issuer key ($expectedAlg)")
            }
            if (issuerKeyBytes == 97) requireP384Capable(version)
            register(src.client, src.holderToken, wireCardId, pub)
            val resp = try {
                bridge { src.client.certify(src.operatorToken, wireCardId, config.currency, src.cardMinorScale, recertify = false) }
            } catch (e: CeremonyRefused) {
                // A previous run certified this card but tore before PERSONALIZE
                // committed: the card is unpersonalized, so a fresh certificate
                // over the same CERT message is safe.
                val status = (e.cause as? BridgeException)?.status
                if (status != 409) throw e
                notice("card already certified by an earlier run; recertifying")
                bridge { src.client.certify(src.operatorToken, wireCardId, config.currency, src.cardMinorScale, recertify = true) }
            }
            if (!resp.issuerPublicKeyHex.equals(issuer.publicKeyHex, ignoreCase = true)) {
                throw CeremonyRefused("certificate issuer key differs from GET /card-issuer (key rotated mid-ceremony?)")
            }
            val programHex = resp.programIdHex ?: issuer.programIdHex
            if (!programHex.equals(issuer.programIdHex, ignoreCase = true)) {
                throw CeremonyRefused("certificate program id differs from GET /card-issuer")
            }
            lastIssuerVersion = resp.issuerVersion
            Cert(Hex.decode(resp.issuerCertHex), Hex.decode(programHex, 16), Hex.decode(resp.issuerPublicKeyHex, issuerKeyBytes))
        }
    }

    private fun register(client: BridgeClient, holderToken: String, wireCardId: String, pub: ByteArray) {
        try {
            client.registerCard(holderToken, config.accountId, wireCardId, Hex.encode(pub))
            notice("registered with the bridge (POST /card)")
        } catch (e: BridgeException) {
            // The bridge answers a generic error for an already-registered
            // card; certification (which requires the active row) decides.
            notice("POST /card refused (HTTP ${e.status}); continuing — certification requires the card row")
        }
    }

    /** Opens SCP03 (security level 0x33) on the per-card keys, rotating to them first when the card is still on its transport keys. */
    private fun openPerCardChannel(perCard: Triple<ByteArray, ByteArray, ByteArray>): ImpalaSDK {
        val perCardSdk = ImpalaSDK(bibo, perCard)
        if (runCatching { perCardSdk.openSecureChannel(0x33) }.isSuccess) {
            notice("SCP03 open on per-card keys")
            return perCardSdk
        }
        val transport = ImpalaSDK(bibo, config.transportKeys ?: CardKeys.gpDefaultKeys())
        card { transport.openSecureChannel(0x33) }
        try {
            card { transport.rotateScp03Keys(perCard.first, perCard.second, perCard.third) }
        } finally {
            transport.closeSecureChannel()
        }
        notice("SCP03 keys rotated to per-card keys (APPLET_UPDATE seq 0x0001)")
        card { perCardSdk.openSecureChannel(0x33) }
        return perCardSdk
    }

    private fun recordFor(
        sdk: ImpalaSDK, p: CardPersonalization, version: String, alreadyIssued: Boolean, issuerVersion: Int?,
        stellar: StellarCardKey? = null, auth: AuthCardKey? = null
    ): IssuanceRecord {
        val userData = card { sdk.tx(CommandAPDU(Constants.INS_GET_USER_DATA)).data }
        val account = userData.copyOfRange(0, 16)
        val pub = card { sdk.getECPubKey().toByteArray() }
        // The certificate id is over the message of the issuer's curve (version 0x02 under a P-384 issuer).
        val certId = TransferProtocol.certId(p.programId, account, p.currency, pub, p.certVersion).hex()
        return IssuanceRecord(
            cardId = Hex.encode(userData.copyOfRange(16, 32)),
            accountUuid = UuidBytes.format(account),
            programIdHex = Hex.encode(p.programId),
            currency = currencyCodeOf(p.currency),
            certIdHex = certId,
            appletVersion = version,
            capSha256 = config.capSha256,
            issuerVersion = issuerVersion,
            testIssuer = certificates is CertificateSource.Test,
            alreadyIssued = alreadyIssued,
            stellarAddress = stellar?.address,
            authPubKeyHex = auth?.let { Hex.encode(it.publicKey) },
            issuerAlg = when {
                p.p384Issuer -> "p384"
                p.issuerPubKey != null -> "p256"
                else -> null
            }
        )
    }

    private inline fun <T> card(block: () -> T): T = try {
        block()
    } catch (e: ImpalaException) {
        val sw = e.statusWord?.let { " (SW=${it.toString(16).uppercase().padStart(4, '0')})" } ?: ""
        throw CeremonyRefused("card refused: ${e.message}$sw", e)
    }

    private inline fun <T> bridge(block: () -> T): T = try {
        block()
    } catch (e: BridgeException) {
        throw CeremonyRefused(e.message ?: "bridge refused", e)
    }
}
