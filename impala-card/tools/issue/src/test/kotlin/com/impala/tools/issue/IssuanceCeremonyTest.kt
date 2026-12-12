package com.impala.tools.issue

import com.impala.sdk.ImpalaSDK
import com.impala.sdk.apdu4j.BIBO
import com.impala.sdk.apdu4j.BIBOException
import com.impala.sdk.flows.CardAuthFlow
import com.impala.sdk.flows.Hex
import com.impala.sdk.flows.UuidBytes
import com.impala.jcardsim.jc31.CardPlatform
import com.impala.sdk.models.AuthCardKey
import com.impala.sdk.models.ImpalaUser
import com.impala.sdk.models.PersonalizationProtocol
import com.impala.sdk.models.TransferProtocol
import com.impala.simulator.Jca
import com.impala.simulator.SimulatorBibo
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class IssuanceCeremonyTest {
    private val account = UUID.randomUUID().toString()
    private val kmk = ByteArray(16) { (0x70 + it).toByte() }

    private fun freshCard(platform: CardPlatform? = null): SimulatorBibo = SimulatorBibo(
        installParams = PersonalizationProtocol.installParams(enforce = true, keys = null, pins = null, program = null),
        platform = platform
    )

    /** Records the plain (CLA 00) and secured (CLA 84) commands a ceremony sends, as `CLA INS P1` hex. */
    private class Recording(private val inner: BIBO) : BIBO {
        val sent = mutableListOf<String>()
        override fun transceive(bytes: ByteArray?): ByteArray? {
            val b = bytes!!
            sent += "%02X %02X %02X".format(b[0].toInt() and 0xFF, b[1].toInt() and 0xFF, b[2].toInt() and 0xFF)
            return inner.transceive(b)
        }
        override fun close() {}
    }

    private fun config() = IssuanceConfig(
        accountId = account, currency = "XLM", kmk = kmk,
        userPin = "2580".toCharArray(), masterPin = "14117298".toCharArray()
    )

    private fun ceremony(bibo: BIBO, bridge: FakeBridge, notices: MutableList<String> = mutableListOf()) = IssuanceCeremony(
        bibo, config(),
        CertificateSource.Bridge(HttpBridgeClient(bridge.url), bridge.holderToken, bridge.operatorToken, 7),
        notice = { notices += it }
    )

    @Test
    fun `full ceremony on jcardsim against a fake bridge yields a personalized card whose certificate verifies under the fake issuer key`() {
        FakeBridge().use { bridge ->
            val bibo = freshCard()
            val record = ceremony(bibo, bridge).run()
            val sdk = ImpalaSDK(bibo)
            val p = sdk.getPersonalization()
            assertTrue(p.personalized && p.pinProvisioned && !p.scp03KeysDefault)
            assertContentEquals(bridge.issuer.programId, p.programId)
            assertContentEquals(TransferProtocol.CURRENCY_XLM, p.currency)

            val pub = sdk.getECPubKey().toByteArray()
            val certMsg = TransferProtocol.certMessage(bridge.issuer.programId, UuidBytes.parse(account), TransferProtocol.CURRENCY_XLM, pub)
            assertTrue(Jca.verifyP256(bridge.issuer.keys.public, certMsg, p.certificate!!))
            assertEquals(Hex.encode(TransferProtocol.certId(bridge.issuer.programId, UuidBytes.parse(account), TransferProtocol.CURRENCY_XLM, pub).toByteArray()), record.certIdHex)

            // SIGN_AUTH no longer answers 6234.
            val sig = CardAuthFlow.sign(sdk, "11".repeat(32))
            val msg = "IMPALA-AUTH:".encodeToByteArray() + UuidBytes.parse(account) + Hex.decode("11".repeat(32))
            assertTrue(Jca.verifyP256(Jca.jcaPublicKey(pub), msg, Hex.decode(sig)))
            // The card has a P-384 authentication key (applet 0.5): a sign-in carries both signatures.
            val authKey = sdk.getAuthKey()!!
            val both = CardAuthFlow.signBoth(sdk, "11".repeat(32))
            assertTrue(Jca.verifyP256(Jca.jcaPublicKey(pub), msg, Hex.decode(both.signatureHex)))
            assertTrue(Jca.verifyP384(Jca.jcaPublicKey384(authKey.publicKey), msg, Hex.decode(both.signature384Hex!!)))

            // The card row was registered with no rsa_pubkey, under the holder's token.
            assertEquals(account, bridge.cards[record.cardId]!!.first)
            assertEquals(Hex.encode(pub), bridge.cards[record.cardId]!!.second)
            assertEquals(1, record.issuerVersion)
            assertFalse(record.testIssuer)

            // Step 9: the card's Stellar key, made provable only by PERSONALIZE, is registered too.
            val stellar = sdk.getStellarKey()!!
            assertEquals(stellar.address, bridge.stellarKeys[record.cardId])
            assertEquals(stellar.address, record.stellarAddress)
            assertTrue(record.lines().contains("stellar_address=${stellar.address}"))
            // Step 10: and its P-384 authentication key, after the Stellar key.
            assertEquals(Hex.encode(authKey.publicKey), bridge.authKeys[record.cardId])
            assertEquals(Hex.encode(authKey.publicKey), record.authPubKeyHex)
            assertTrue(record.lines().contains("auth_pubkey=${Hex.encode(authKey.publicKey)}"))
            assertTrue(record.lines().contains("issuer_alg=p256"))
            assertEquals(
                listOf("POST /card", "PUT /card/stellar-key", "PUT /card/auth-key"),
                bridge.requests.filter { it.path!!.startsWith("/card") && it.path != "/card-issuer" }.map { "${it.method} ${it.path}" }
            )
        }
    }

    @Test
    fun `the ceremony sends the card these commands in this order`() {
        // The order impalactl's Go port mirrors (its recorded sessions come from this tool).
        // CLA INS P1; 80 50 / 84 82 open SCP03, 84 71 rotates to the per-card keys.
        FakeBridge().use { bridge ->
            val card = Recording(freshCard())
            ceremony(card, bridge).run()
            assertEquals(
                listOf(
                    "00 64 00",             // GET_VERSION
                    "00 34 02",             // GET_PERSONALIZATION (wide)
                    "00 2C 00",             // INITIALIZE
                    "00 1E 00",             // GET_USER_DATA
                    "00 24 00",             // GET_EC_PUB_KEY
                    "80 50 00",             // INITIALIZE UPDATE under the per-card keys: the card's cryptogram does not verify (it is on its transport keys), so nothing more is sent
                    "80 50 00", "84 82 33", // SCP03 on the transport keys
                    "84 71 00",             // APPLET_UPDATE: rotate to the per-card keys
                    "80 50 00", "84 82 33", // SCP03 on the per-card keys
                    "84 72 01", "84 72 02", "84 72 03", // PERSONALIZE A, B, C
                    "84 70 00", "84 70 00", // PROVISION_PIN master, user
                    "00 34 02",             // GET_PERSONALIZATION read-back
                    "00 37 00",             // GET_STELLAR_KEY
                    "00 1E 00", "00 24 00", // ...its registration re-reads the identity
                    "00 3C 00", "00 3C 01", // GET_AUTH_KEY key, proof
                    "00 1E 00", "00 24 00", // ...its registration re-reads the identity
                    "00 1E 00", "00 24 00"  // the record
                ),
                card.sent, card.sent.joinToString()
            )
        }
    }

    @Test
    fun `a card without P-384 is issued as before and no authentication key is registered`() {
        FakeBridge().use { bridge ->
            val card = Recording(freshCard(CardPlatform.JC305_NO_P384))
            val record = ceremony(card, bridge).run()
            val sdk = ImpalaSDK(card)
            assertTrue(sdk.getPersonalization().personalized)
            assertEquals(null, record.authPubKeyHex)
            assertFalse(record.lines().any { it.startsWith("auth_pubkey=") })
            assertTrue(bridge.authKeys.isEmpty())
            assertFalse(bridge.requests.any { it.path == "/card/auth-key" })
            // One GET_AUTH_KEY (623D), no second part, and the Stellar key is registered as ever.
            assertEquals(1, card.sent.count { it.startsWith("00 3C") })
            assertEquals(1, bridge.stellarKeys.size)
            // It signs in with its P-256 key.
            val pub = sdk.getECPubKey().toByteArray()
            val msg = "IMPALA-AUTH:".encodeToByteArray() + UuidBytes.parse(account) + Hex.decode("11".repeat(32))
            assertTrue(Jca.verifyP256(Jca.jcaPublicKey(pub), msg, Hex.decode(CardAuthFlow.sign(sdk, "11".repeat(32)))))
        }
    }

    @Test
    fun `a lost authentication key registration does not fail the issuance, the card still signs in with its P-256 key, and a re-run finishes it`() {
        FakeBridge().use { bridge ->
            val bibo = freshCard()
            bridge.authKeyFailure = 503
            val notices = mutableListOf<String>()
            val first = ceremony(bibo, bridge, notices).run()
            assertFalse(first.alreadyIssued)
            assertTrue(ImpalaSDK(bibo).getPersonalization().personalized, "the card is fully issued")
            assertTrue(bridge.authKeys.isEmpty())
            assertEquals(1, bridge.stellarKeys.size, "the Stellar key step is not affected")
            assertTrue(notices.any { it.contains("PUT /card/auth-key refused (HTTP 503") && it.contains("signs in with its P-256 key") }, notices.joinToString())
            assertFalse(notices.any { it.contains("cannot sign in") }, "the card is not locked out")
            // What a bridge without the key goes by: the P-256 signature the card still sends.
            val sdk = ImpalaSDK(bibo)
            val both = CardAuthFlow.signBoth(sdk, "22".repeat(32))
            val msg = "IMPALA-AUTH:".encodeToByteArray() + UuidBytes.parse(account) + Hex.decode("22".repeat(32))
            assertTrue(Jca.verifyP256(Jca.jcaPublicKey(sdk.getECPubKey().toByteArray()), msg, Hex.decode(both.signatureHex)))
            assertTrue(both.hasP384)

            bridge.authKeyFailure = null
            val second = ceremony(bibo, bridge).run()
            assertTrue(second.alreadyIssued)
            assertEquals(first.authPubKeyHex, second.authPubKeyHex)
            assertEquals(second.authPubKeyHex, bridge.authKeys[second.cardId])
            // And once more: the bridge answers the repeat with success.
            ceremony(bibo, bridge).run()
            assertEquals(1, bridge.authKeys.size)
        }
    }

    @Test
    fun `the fake bridge refuses authentication key signatures that do not verify, as the real one does`() {
        FakeBridge().use { bridge ->
            val bibo = freshCard()
            val record = ceremony(bibo, bridge).run()
            val sdk = ImpalaSDK(bibo)
            val key = sdk.getAuthKey()!!
            val client = HttpBridgeClient(bridge.url)
            val pubHex = Hex.encode(key.publicKey)
            // The two signatures swapped, and a proof for another card id: neither registers.
            for ((binding, proof) in listOf(key.proofSignature!! to key.bindingSignature!!, key.bindingSignature!! to key.bindingSignature!!)) {
                val e = assertFailsWith<BridgeException> { client.registerAuthKey(bridge.holderToken, record.cardId, pubHex, Hex.encode(binding), Hex.encode(proof)) }
                assertEquals("invalid_auth_key_binding", e.code)
            }
            // The signatures are over this card's id: the messages for another id do not match them.
            val other = ByteArray(16) { 0x42 }
            val accountBytes = UuidBytes.parse(account)
            assertFalse(Jca.verifyP256(Jca.jcaPublicKey(sdk.getECPubKey().toByteArray()), AuthCardKey.bindingMessage(accountBytes, other, key.publicKey), key.bindingSignature!!))
            assertFalse(Jca.verifyP384(Jca.jcaPublicKey384(key.publicKey), AuthCardKey.proofMessage(accountBytes, other, sdk.getECPubKey().toByteArray()), key.proofSignature!!))
            // Without the holder's token: 401.
            assertEquals(401, assertFailsWith<BridgeException> { client.registerAuthKey("nope", record.cardId, pubHex, "30", "30") }.status)
        }
    }

    @Test
    fun `a P-384 bridge issuer yields a card with a version-2 certificate that verifies under the issuer key with SHA-384`() {
        FakeBridge(issuerAlg = "p384").use { bridge ->
            val card = Recording(freshCard())
            val record = ceremony(card, bridge).run()
            val sdk = ImpalaSDK(card)
            val p = sdk.getPersonalization()
            assertTrue(p.personalized && p.pinProvisioned && p.p384Issuer)
            assertEquals(97, p.issuerPubKey!!.size)
            assertContentEquals(bridge.issuer.publicKey, p.issuerPubKey)
            val pub = sdk.getECPubKey().toByteArray()
            val accountBytes = UuidBytes.parse(account)
            val v2 = TransferProtocol.certMessage(bridge.issuer.programId, accountBytes, TransferProtocol.CURRENCY_XLM, pub, TransferProtocol.CERT_VERSION_P384)
            assertTrue(Jca.verifyP384(bridge.issuer.keys.public, v2, p.certificate!!))
            // The record's certificate id is over the version-2 message, and it names the curve.
            assertEquals(TransferProtocol.certId(bridge.issuer.programId, accountBytes, TransferProtocol.CURRENCY_XLM, pub, TransferProtocol.CERT_VERSION_P384).hex(), record.certIdHex)
            assertTrue(record.lines().contains("issuer_alg=p384"))
            // The same commands in the same order: only the sizes of parts B and C differ.
            assertEquals(listOf("84 72 01", "84 72 02", "84 72 03"), card.sent.filter { it.startsWith("84 72") })
            assertEquals(Hex.encode(sdk.getAuthKey()!!.publicKey), bridge.authKeys[record.cardId])
        }
        // A bridge from before GET /card-issuer had `alg`: the key's length says it.
        FakeBridge(issuerAlg = "p384", reportAlg = false).use { bridge ->
            val bibo = freshCard()
            ceremony(bibo, bridge).run()
            assertTrue(ImpalaSDK(bibo).getPersonalization().p384Issuer)
        }
    }

    @Test
    fun `a P-384 issuer is refused for a card without P-384, and an alg that contradicts the key before anything is certified`() {
        // The card says no at PERSONALIZE part B (623D); the tool says why. Nothing is committed.
        FakeBridge(issuerAlg = "p384").use { bridge ->
            val bibo = freshCard(CardPlatform.JC305_NO_P384)
            val e = assertFailsWith<CeremonyRefused> { ceremony(bibo, bridge).run() }
            assertTrue(e.message!!.contains("no P-384") && e.message!!.contains("623D"), e.message)
            assertFalse(ImpalaSDK(bibo).getPersonalization().personalized)
        }
        // GET /card-issuer says p256 for a 97-byte key (or the reverse): refused before POST /card.
        for ((alg, lie) in listOf("p384" to "p256", "p256" to "p384")) {
            FakeBridge(issuerAlg = alg).use { bridge ->
                bridge.reportedAlgOverride = lie
                val bibo = freshCard()
                val e = assertFailsWith<CeremonyRefused> { ceremony(bibo, bridge).run() }
                assertTrue(e.message!!.contains("does not match"), e.message)
                assertTrue(bridge.cards.isEmpty() && bridge.certified.isEmpty())
                assertFalse(ImpalaSDK(bibo).getPersonalization().personalized)
            }
        }
    }

    @Test
    fun `test issuer alg p384 issues under a throwaway P-384 issuer and is usage without test issuer`() {
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        val card = freshCard()
        val code = runCli(
            arrayOf("--transport", "simulator", "--account", account, "--test-issuer", "--test-issuer-alg", "p384"),
            cliEnv(null, out, err, transport = card)
        )
        assertEquals(EXIT_OK, code, err.toString())
        assertTrue(out.toString().contains("issuer=TEST (not redeemable)"))
        assertTrue(out.toString().contains("issuer_alg=p384"))
        assertTrue(out.toString().lines().any { it.startsWith("auth_pubkey=04") && it.length == "auth_pubkey=".length + 194 }, out.toString())
        val p = ImpalaSDK(card).getPersonalization()
        assertTrue(p.personalized && p.p384Issuer)
        // The default is P-256, and the option means nothing for a bridge issuer.
        val out256 = ByteArrayOutputStream()
        assertEquals(EXIT_OK, runCli(arrayOf("--transport", "simulator", "--account", account, "--test-issuer"), cliEnv(null, out256, err, transport = freshCard())))
        assertTrue(out256.toString().contains("issuer_alg=p256"))
        assertEquals(EXIT_USAGE, runCli(arrayOf("--transport", "simulator", "--account", account, "--test-issuer", "--test-issuer-alg", "p521"), cliEnv(null, out, err, transport = freshCard())))
        FakeBridge().use { bridge ->
            assertEquals(EXIT_USAGE, runCli(arrayOf("--transport", "simulator", "--account", account, "--bridge", bridge.url, "--test-issuer-alg", "p384"), cliEnv(bridge, out, err, transport = freshCard())))
        }
    }

    @Test
    fun `a card without a Stellar key is issued exactly as before`() {
        FakeBridge().use { bridge ->
            val bibo = SimulatorBibo(
                installParams = PersonalizationProtocol.installParams(enforce = true, keys = null, pins = null, program = null),
                ed25519 = SimulatorBibo.ED25519_NONE
            )
            val record = ceremony(bibo, bridge).run()
            assertTrue(ImpalaSDK(bibo).getPersonalization().personalized)
            assertEquals(null, record.stellarAddress)
            assertFalse(record.lines().any { it.startsWith("stellar_address=") })
            assertTrue(bridge.stellarKeys.isEmpty())
            assertFalse(bridge.requests.any { it.path == "/card/stellar-key" })
        }
    }

    @Test
    fun `a lost Stellar key registration does not fail the issuance and a re-run finishes it`() {
        FakeBridge().use { bridge ->
            val bibo = freshCard()
            bridge.stellarKeyFailure = 503
            val notices = mutableListOf<String>()
            val first = ceremony(bibo, bridge, notices).run()
            assertFalse(first.alreadyIssued)
            assertTrue(ImpalaSDK(bibo).getPersonalization().personalized, "the card is fully issued")
            assertTrue(bridge.stellarKeys.isEmpty())
            assertTrue(notices.any { it.contains("PUT /card/stellar-key refused (HTTP 503") }, notices.joinToString())

            // The re-run changes nothing on the card and registers the key.
            bridge.stellarKeyFailure = null
            val second = ceremony(bibo, bridge).run()
            assertTrue(second.alreadyIssued)
            assertEquals(first.stellarAddress, second.stellarAddress)
            assertEquals(second.stellarAddress, bridge.stellarKeys[second.cardId])
            // And once more: the bridge answers the repeat with success.
            ceremony(bibo, bridge).run()
            assertEquals(1, bridge.stellarKeys.size)
        }
    }

    @Test
    fun `re-running on a personalized card is a no-op exit 0`() {
        FakeBridge().use { bridge ->
            val bibo = freshCard()
            val first = ceremony(bibo, bridge).run()
            val before = bridge.requests.size
            val notices = mutableListOf<String>()
            val second = ceremony(bibo, bridge, notices).run()
            assertTrue(second.alreadyIssued)
            assertEquals(first.certIdHex, second.certIdHex)
            // The two calls of a re-run: the idempotent registrations of the Stellar key
            // (step 9) and of the P-384 authentication key (step 10).
            assertEquals(
                listOf("PUT /card/stellar-key", "PUT /card/auth-key"),
                bridge.requests.drop(before).map { "${it.method} ${it.path}" },
                "a no-op re-run only repeats the two key registrations"
            )
            assertTrue(notices.any { it.contains("already personalized") })

            // And through the CLI: exit 0, record on stdout.
            val out = ByteArrayOutputStream()
            val code = runCli(
                arrayOf("--transport", "simulator", "--account", account, "--bridge", bridge.url),
                cliEnv(bridge, out, ByteArrayOutputStream(), transport = bibo)
            )
            assertEquals(EXIT_OK, code)
            assertTrue(out.toString().contains("status=already-issued"))
        }
    }

    /** Fails the first PERSONALIZE part C exchange (CLA 84 INS 72 P1 03) as if the card were pulled. */
    private class TearPartC(private val inner: BIBO) : BIBO {
        var tore = false
        override fun transceive(bytes: ByteArray?): ByteArray? {
            val b = bytes!!
            if (!tore && b.size > 3 && b[1] == 0x72.toByte() && b[2] == 0x03.toByte()) {
                tore = true
                throw BIBOException("card removed")
            }
            return inner.transceive(b)
        }
        override fun close() {}
    }

    @Test
    fun `a torn personalize (fail after part A) re-runs from part A on the next invocation`() {
        FakeBridge().use { bridge ->
            val card = freshCard()
            val torn = TearPartC(card)
            assertFailsWith<BIBOException> { ceremony(torn, bridge).run() }
            assertTrue(torn.tore)
            val p = ImpalaSDK(card).getPersonalization()
            assertFalse(p.personalized, "nothing committed before part C")

            val notices = mutableListOf<String>()
            val record = ceremony(card, bridge, notices).run()
            assertFalse(record.alreadyIssued)
            assertTrue(ImpalaSDK(card).getPersonalization().personalized)
            assertTrue(notices.any { it.contains("per-card keys") })
            assertTrue(notices.any { it.contains("recertifying") })
        }
    }

    /** Fails the first PROVISION_PIN exchange (CLA 84 INS 70) as if the card were pulled after PERSONALIZE. */
    private class TearBeforePins(private val inner: BIBO) : BIBO {
        var tore = false
        override fun transceive(bytes: ByteArray?): ByteArray? {
            val b = bytes!!
            if (!tore && b.size > 3 && b[0] == 0x84.toByte() && b[1] == 0x70.toByte()) {
                tore = true
                throw BIBOException("card removed")
            }
            return inner.transceive(b)
        }
        override fun close() {}
    }

    @Test
    fun `a ceremony that stopped between PERSONALIZE and the PINs is finished by the next run, not called a no-op`() {
        FakeBridge().use { bridge ->
            val card = freshCard()
            val torn = TearBeforePins(card)
            assertFailsWith<BIBOException> { ceremony(torn, bridge).run() }
            assertTrue(torn.tore)
            val sdk = ImpalaSDK(card)
            val stopped = sdk.getPersonalization()
            assertTrue(stopped.personalized && !stopped.pinProvisioned, "personalized, and no PIN yet: $stopped")
            // Under ENFORCE that card cannot sign: this is why "already personalized" is not "issued".
            val refusal = assertFailsWith<com.impala.sdk.flows.CardFlowException> { CardAuthFlow.sign(sdk, "11".repeat(32)) }
            assertTrue(refusal.message!!.contains("6985"), refusal.message)

            val before = bridge.requests.size
            val notices = mutableListOf<String>()
            val record = ceremony(card, bridge, notices).run()
            assertFalse(record.alreadyIssued, "this run finished the issuance")
            assertTrue(notices.any { it.contains("finishing a ceremony that stopped after PERSONALIZE") }, notices.joinToString())
            assertTrue(sdk.getPersonalization().pinProvisioned)
            // The provisioned PIN is the configured one, and the card signs now.
            sdk.verifyUserPin("2580")
            CardAuthFlow.sign(sdk, "11".repeat(32))
            // Nothing is certified twice: the finishing run only registers the card's two keys.
            assertEquals(listOf("PUT /card/stellar-key", "PUT /card/auth-key"), bridge.requests.drop(before).map { "${it.method} ${it.path}" })

            // And the run after that is the ordinary no-op.
            assertTrue(ceremony(card, bridge).run().alreadyIssued)
        }
    }

    @Test
    fun `bearer tokens never appear in argv, stdout or the trace hook`() {
        FakeBridge().use { bridge ->
            val trace = ByteArrayOutputStream()
            val card = freshCard().apply { debugTrace = { c, r -> trace.write(c); trace.write(r) } }
            val out = ByteArrayOutputStream()
            val err = ByteArrayOutputStream()
            val args = arrayOf("--transport", "simulator", "--account", account, "--bridge", bridge.url)
            val code = runCli(args, cliEnv(bridge, out, err, transport = card))
            assertEquals(EXIT_OK, code, err.toString())
            for (secret in listOf(bridge.holderToken, bridge.operatorToken, Hex.encode(kmk), "2580", "14117298")) {
                assertFalse(args.any { it.contains(secret) })
                assertFalse(out.toString().contains(secret), "stdout leaks $secret")
                assertFalse(err.toString().contains(secret), "stderr leaks $secret")
                assertFalse(trace.toString(Charsets.ISO_8859_1).contains(secret), "trace leaks $secret")
            }
            // A token-looking argument is refused as usage, not parsed.
            assertEquals(EXIT_USAGE, runCli(arrayOf("--holder-token", "x"), cliEnv(bridge, out, err, transport = card)))
        }
    }

    @Test
    fun `account id on card equals the bridge account UUID bytes`() {
        FakeBridge().use { bridge ->
            val bibo = freshCard()
            ceremony(bibo, bridge).run()
            val user: ImpalaUser = ImpalaSDK(bibo).getUserData()
            assertEquals(account, user.accountId)
        }
    }

    @Test
    fun `test issuer mode is refused against a pubnet bridge and prints the banner otherwise`() {
        FakeBridge(network = "pubnet").use { bridge ->
            val err = ByteArrayOutputStream()
            val code = runCli(
                arrayOf("--transport", "simulator", "--account", account, "--bridge", bridge.url, "--test-issuer"),
                cliEnv(bridge, ByteArrayOutputStream(), err, transport = freshCard())
            )
            assertEquals(EXIT_REFUSED, code)
            assertTrue(err.toString().contains("pubnet"))
        }
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        val code = runCli(
            arrayOf("--transport", "simulator", "--account", account, "--test-issuer"),
            cliEnv(null, out, err, transport = freshCard())
        )
        assertEquals(EXIT_OK, code, err.toString())
        assertTrue(err.toString().contains("TEST ISSUER"))
        assertTrue(out.toString().contains("issuer=TEST (not redeemable)"))
    }

    @Test
    fun `usage errors exit 2`() {
        val err = ByteArrayOutputStream()
        val env = CliEnv(env = emptyMap(), out = PrintStream(ByteArrayOutputStream()), err = PrintStream(err), readSecret = { null })
        assertEquals(EXIT_USAGE, runCli(arrayOf("--bogus"), env))
        assertEquals(EXIT_USAGE, runCli(arrayOf("--account", account, "--test-issuer", "--transport", "simulator"), env)) // no KMK
        assertEquals(EXIT_USAGE, runCli(arrayOf("--account", "not-a-uuid"), env))
        assertEquals(EXIT_USAGE, runCli(arrayOf("--terminate"), env))
    }

    @Test
    fun `terminate prints the card's holdings and requires the matching card id`() {
        FakeBridge().use { bridge ->
            val bibo = freshCard()
            val record = ceremony(bibo, bridge).run()
            val out = ByteArrayOutputStream()
            val err = ByteArrayOutputStream()
            assertEquals(EXIT_USAGE, runCli(arrayOf("--transport", "simulator", "--terminate", "--yes-terminate", "00".repeat(16)), cliEnv(bridge, out, err, transport = bibo)))
            assertFalse(ImpalaSDK(bibo).getPersonalization().terminated)
            assertEquals(EXIT_OK, runCli(arrayOf("--transport", "simulator", "--terminate", "--yes-terminate", record.cardId), cliEnv(bridge, out, err, transport = bibo)), err.toString())
            assertTrue(out.toString().contains("balance=0"))
            assertTrue(out.toString().contains("status=terminated"))
            assertTrue(ImpalaSDK(bibo).getPersonalization().terminated)
        }
    }

    private fun cliEnv(bridge: FakeBridge?, out: ByteArrayOutputStream, err: ByteArrayOutputStream, transport: BIBO): CliEnv = CliEnv(
        env = buildMap {
            put("IMPALA_ISSUE_KMK", Hex.encode(kmk))
            put("IMPALA_USER_PIN", "2580")
            put("IMPALA_MASTER_PIN", "14117298")
            if (bridge != null) {
                put("IMPALA_HOLDER_TOKEN", bridge.holderToken)
                put("IMPALA_OPERATOR_TOKEN", bridge.operatorToken)
            }
        },
        out = PrintStream(out, true),
        err = PrintStream(err, true),
        readSecret = { null },
        openTransport = { _, _, _ -> object : BIBO by transport { override fun close() {} } }
    )
}

class RecordCurrencyTest {
    @Test
    fun `the record names a currency by its bridge code, not by the card's tag`() {
        for (code in listOf("XLM", "USDC", "USDT0")) {
            assertEquals(code, currencyCodeOf(TransferProtocol.currencyTag(code)))
        }
        // USDT0 is the one whose tag differs from its code: the card holds "UST0".
        assertEquals("USDT0", currencyCodeOf("UST0".encodeToByteArray()))
        // A tag no code maps to is shown as its text.
        assertEquals("ABC", currencyCodeOf(byteArrayOf(0x41, 0x42, 0x43, 0x00)))
    }
}

class CardKeysTest {
    @Test
    fun `per-card keys are deterministic, distinct per card and per label, never the GP default`() {
        val kmk = ByteArray(16) { it.toByte() }
        val a = CardKeys.derive(kmk, ByteArray(16) { 1 })
        val b = CardKeys.derive(kmk, ByteArray(16) { 2 })
        assertContentEquals(a.first, CardKeys.derive(kmk, ByteArray(16) { 1 }).first)
        assertFalse(a.first.contentEquals(b.first))
        assertFalse(a.first.contentEquals(a.second) || a.second.contentEquals(a.third))
        for (k in listOf(a.first, a.second, a.third)) assertFalse(k.contentEquals(CardKeys.GP_DEFAULT))
    }
}
