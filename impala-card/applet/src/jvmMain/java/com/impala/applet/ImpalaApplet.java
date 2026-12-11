package com.impala.applet;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacard.security.CryptoException;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyPair;
import javacard.security.MessageDigest;
import javacard.security.PublicKey;
import javacard.security.RandomData;
import javacard.security.Signature;

import static com.impala.applet.ArrayUtil.isNegative;
import static com.impala.applet.BuildConfig.GIT_HASH_SHORT;
import static com.impala.applet.BuildConfig.GIT_REV_LIST;
import static com.impala.applet.BuildConfig.MAJOR_VERSION;
import static com.impala.applet.BuildConfig.MINOR_VERSION;
import static com.impala.applet.Constants.AKEY_BINDING_MESSAGE_LENGTH;
import static com.impala.applet.Constants.AKEY_BINDING_VERSION;
import static com.impala.applet.Constants.AKEY_PROOF_MESSAGE_LENGTH;
import static com.impala.applet.Constants.AKEY_PROOF_VERSION;
import static com.impala.applet.Constants.AUTH_KEY_FORMAT;
import static com.impala.applet.Constants.AUTH_KEY_RESPONSE_LENGTH;
import static com.impala.applet.Constants.CERT_MESSAGE_LENGTH;
import static com.impala.applet.Constants.CERT_VERSION;
import static com.impala.applet.Constants.CERT_VERSION_P384;
import static com.impala.applet.Constants.CURRENCY_LENGTH;
import static com.impala.applet.Constants.DOMAIN_TAG_LENGTH;
import static com.impala.applet.Constants.ED25519_PUB_KEY_LENGTH;
import static com.impala.applet.Constants.ED25519_SIG_LENGTH;
import static com.impala.applet.Constants.HASH_LENGTH;
import static com.impala.applet.Constants.INS_CHANGE_USER_PIN;
import static com.impala.applet.Constants.INS_GET_ACCOUNT_ID;
import static com.impala.applet.Constants.INS_GET_AUTH_KEY;
import static com.impala.applet.Constants.INS_GET_BALANCE;
import static com.impala.applet.Constants.INS_GET_EC_PUB_KEY;
import static com.impala.applet.Constants.INS_GET_FULL_NAME;
import static com.impala.applet.Constants.INS_GET_GENDER;
import static com.impala.applet.Constants.INS_GET_LAST_TRANSFER;
import static com.impala.applet.Constants.INS_GET_PERSONALIZATION;
import static com.impala.applet.Constants.INS_GET_RECEIVE_STATE;
import static com.impala.applet.Constants.INS_GET_STELLAR_KEY;
import static com.impala.applet.Constants.INS_GET_USER_DATA;
import static com.impala.applet.Constants.INS_GET_USER_VERIFICATION;
import static com.impala.applet.Constants.INS_GET_VERSION;
import static com.impala.applet.Constants.INS_INITIALIZE;
import static com.impala.applet.Constants.INS_IS_CARD_ALIVE;
import static com.impala.applet.Constants.INS_NOP;
import static com.impala.applet.Constants.INS_SCP03_APPLET_UPDATE;
import static com.impala.applet.Constants.INS_SCP03_PERSONALIZE;
import static com.impala.applet.Constants.INS_SCP03_PROVISION_PIN;
import static com.impala.applet.Constants.INS_SCP03_TERMINATE;
import static com.impala.applet.Constants.INS_SET_FULL_NAME;
import static com.impala.applet.Constants.INS_SET_GENDER;
import static com.impala.applet.Constants.INS_SET_SIGN_IN_POLICY;
import static com.impala.applet.Constants.INS_SIGN_AUTH;
import static com.impala.applet.Constants.INS_SIGN_AUTH_384;
import static com.impala.applet.Constants.INS_SIGN_SEP10;
import static com.impala.applet.Constants.INS_SIGN_TRANSFER_V2;
import static com.impala.applet.Constants.INS_UPDATE_USER_PIN;
import static com.impala.applet.Constants.INS_VERIFY_PIN;
import static com.impala.applet.Constants.INS_VERIFY_TRANSFER_V2;
import static com.impala.applet.Constants.INT32_LENGTH;
import static com.impala.applet.Constants.INT64_LENGTH;
import static com.impala.applet.Constants.ISSUER_ALG_NONE;
import static com.impala.applet.Constants.ISSUER_ALG_P256;
import static com.impala.applet.Constants.ISSUER_ALG_P384;
import static com.impala.applet.Constants.LAST_TRANSFER_LENGTH;
import static com.impala.applet.Constants.MAX_COUNTER_JUMP;
import static com.impala.applet.Constants.MAX_SIG_LENGTH;
import static com.impala.applet.Constants.MAX_SIG_LENGTH_384;
import static com.impala.applet.Constants.MIN_DER_SIG_LENGTH;
import static com.impala.applet.Constants.NETWORK_ID_LENGTH;
import static com.impala.applet.Constants.P1_AUTH_KEY_KEY;
import static com.impala.applet.Constants.P1_AUTH_KEY_PROOF;
import static com.impala.applet.Constants.P1_PERSONALIZATION_WIDE;
import static com.impala.applet.Constants.P1_PERSONALIZE_CERTIFICATE;
import static com.impala.applet.Constants.P1_PERSONALIZE_IDENTITY;
import static com.impala.applet.Constants.P1_PERSONALIZE_ISSUER_KEY;
import static com.impala.applet.Constants.P1_SEP10_BEGIN;
import static com.impala.applet.Constants.P1_SEP10_CONTINUE;
import static com.impala.applet.Constants.P1_SEP10_FINISH;
import static com.impala.applet.Constants.P1_SIGN_AUTH_PIN_PROOF;
import static com.impala.applet.Constants.P1_SIGN_AUTH_PLAIN;
import static com.impala.applet.Constants.P1_SIGN_IN_PIN_OFF;
import static com.impala.applet.Constants.P1_SIGN_IN_PIN_ON;
import static com.impala.applet.Constants.P2_MASTER_PIN;
import static com.impala.applet.Constants.P384_PUB_KEY_LENGTH;
import static com.impala.applet.Constants.P2_USER_PIN;
import static com.impala.applet.Constants.PERSONALIZATION_LENGTH;
import static com.impala.applet.Constants.PERSONALIZATION_STATE_BLANK;
import static com.impala.applet.Constants.PERSONALIZATION_STATE_INITIALIZED;
import static com.impala.applet.Constants.PERSONALIZATION_STATE_PERSONALIZED;
import static com.impala.applet.Constants.PERSONALIZATION_STATE_TERMINATED;
import static com.impala.applet.Constants.PERSONALIZATION_WIDE_LENGTH;
import static com.impala.applet.Constants.PERSONALIZE_IDENTITY_LENGTH;
import static com.impala.applet.Constants.PERSONALIZE_STAGE_LENGTH;
import static com.impala.applet.Constants.PFLAG_INITIALIZED;
import static com.impala.applet.Constants.PFLAG_PERSONALIZED;
import static com.impala.applet.Constants.PFLAG_PIN_PROVISIONED;
import static com.impala.applet.Constants.PFLAG_PROGRAM_BOUND;
import static com.impala.applet.Constants.PFLAG_PROVISIONING_ENFORCED;
import static com.impala.applet.Constants.PFLAG_SCP03_KEYS_DEFAULT;
import static com.impala.applet.Constants.PFLAG_STELLAR_KEY;
import static com.impala.applet.Constants.PFLAG_TERMINATED;
import static com.impala.applet.Constants.PROGRAM_BLOCK_LENGTH;
import static com.impala.applet.Constants.PROGRAM_BLOCK_LENGTH_P384;
import static com.impala.applet.Constants.PROGRAM_ID_LENGTH;
import static com.impala.applet.Constants.PUB_KEY_LENGTH;
import static com.impala.applet.Constants.RECEIVE_STATE_LENGTH;
import static com.impala.applet.Constants.SEP10_MAX_TX_LENGTH;
import static com.impala.applet.Constants.SIGNABLE_LENGTH;
import static com.impala.applet.Constants.SKEY_BINDING_MESSAGE_LENGTH;
import static com.impala.applet.Constants.SKEY_BINDING_VERSION;
import static com.impala.applet.Constants.SKEY_PROOF_MESSAGE_LENGTH;
import static com.impala.applet.Constants.SKEY_PROOF_VERSION;
import static com.impala.applet.Constants.STELLAR_KEY_RESPONSE_LENGTH;
import static com.impala.applet.Constants.SW_ERROR_ALREADY_PERSONALIZED;
import static com.impala.applet.Constants.SW_ERROR_AUTH_KEY_MISSING;
import static com.impala.applet.Constants.SW_ERROR_CRYPTO_EXCEPTION;
import static com.impala.applet.Constants.SW_ERROR_DEFAULT_SCP03_KEYS;
import static com.impala.applet.Constants.SW_ERROR_INVALID_AES_KEY;
import static com.impala.applet.Constants.SW_ERROR_KEY_VERIFICATION_FAILED;
import static com.impala.applet.Constants.SW_ERROR_NOT_PERSONALIZED;
import static com.impala.applet.Constants.SW_ERROR_PERSONALIZE_SEQUENCE;
import static com.impala.applet.Constants.SW_ERROR_PROGRAM_ALREADY_BOUND;
import static com.impala.applet.Constants.SW_ERROR_SEND_SEQUENCE_INVALID;
import static com.impala.applet.Constants.SW_ERROR_STELLAR_KEY_MISSING;
import static com.impala.applet.Constants.SW_ERROR_TRANSFER_COUNTER_INVALID;
import static com.impala.applet.Constants.SW_ERROR_TRANSFER_COUNTER_JUMP;
import static com.impala.applet.Constants.SW_ERROR_ZERO_AMOUNT;
import static com.impala.applet.Constants.TAG_LENGTH_LENGTH;
import static com.impala.applet.Constants.TRANSFER_PROTOCOL_VERSION;
import static com.impala.applet.Constants.TRANSFER_RESPONSE_LENGTH;
import static com.impala.applet.Constants.TRANSFER_RESPONSE_LENGTH_P384;
import static com.impala.applet.Constants.USER_VERIFICATION_FORMAT;
import static com.impala.applet.Constants.USER_VERIFICATION_LENGTH;
import static com.impala.applet.Constants.UUID_LENGTH;
import static com.impala.applet.Constants.UV_POLICY_AUTH_KEY;
import static com.impala.applet.Constants.UV_POLICY_PIN_PROVISIONED;
import static com.impala.applet.Constants.UV_POLICY_SIGN_IN_PIN;
import static com.impala.applet.Constants.UV_POLICY_SIGN_IN_PIN_FIXED;
import static com.impala.applet.Constants.UV_SESSION_PIN_VERIFIED;
import static com.impala.applet.Constants.XFER_MESSAGE_LENGTH;
import static com.impala.applet.Constants.ZERO;

/**
 * Main JavaCard applet for the Impala payment card (applet 0.5: transfer
 * protocol v1, the Stellar key, cardholder verification for sign-in, and the
 * P-384 authentication key and issuer).
 *
 * <p>Handles APDU commands for account management, PIN verification, the
 * issuer-certified offline transfer protocol (SIGN_TRANSFER_V2 /
 * VERIFY_TRANSFER_V2), sign-in with either the card's P-256 key (SIGN_AUTH)
 * or its Stellar key (SIGN_SEP10), personalization over SCP03, and card
 * lifecycle.</p>
 *
 * <p>Target property: after personalization, a card signs nothing without an
 * issuer-certified identity, credits nothing that is not signed by an
 * issuer-certified key of the same program bound to the signable's sender and
 * currency, and no command reachable with card-management (SCP03) keys can
 * alter that trust root.</p>
 *
 * <p>The Stellar key (docs/sep10-card-keys.md) signs exactly two things: once,
 * at personalization, a fixed proof-of-possession message; and, on request,
 * the hash of a transaction the card has parsed itself and found to be a
 * SEP-10 challenge (sequence number zero, manage-data operations only,
 * addressed to this key). It never signs a hash or message supplied by the
 * host, so it cannot authorize a ledger transaction.</p>
 *
 * <p>Cardholder verification (docs/mfa-card-pin-biometrics.md): "the user PIN
 * is verified" means a PIN the issuer provisioned (never a factory value, and
 * never while the factory master PIN could still replace it) was checked
 * since the applet was selected. A card can require that before it signs in
 * at all, and SIGN_AUTH can state it in what it signs: the PIN proof, a
 * message under its own tag that the applet signs in no other state.</p>
 *
 * <p>P-384 (docs/pqc-p384.md) is optional per platform and asked for once, at
 * install. A card that has it holds a second EC key, the authentication key:
 * generated at INITIALIZE, it signs the SIGN_AUTH messages (SIGN_AUTH_384),
 * once at personalization the proof message that binds it to the card, and
 * one fixed self-test message that never leaves the card. It never signs a
 * transfer or a value chosen by the host alone. Such a card also accepts a
 * P-384 issuer key, whose certificates carry version 0x02 and are verified
 * with ECDSA/SHA-384; the certified key and every transfer signature stay
 * P-256. A card without P-384 behaves exactly like applet 0.4.</p>
 */
public class ImpalaApplet extends Applet {
    // --- Status word constants for APDU error responses (applet-local names;
    //     the cross-stream registry is Constants.java / docs/apdu.md) ---
    public static final short SW_ERROR_SIGNATURE_VERIFICATION_FAILED = 0x0023;
    public static final short SW_INSUFFICIENT_FUNDS = 0x6224;
    public static final short SW_ERROR_WRONG_SIGNABLE_LENGTH = 0x6226;
    public static final short SW_ERROR_INIT_SIGNER = 0x6227;
    public static final short SW_ERROR_EC_CARD_KEY_MISSING = 0x6230;
    public static final short SW_ERROR_WRONG_SENDER = 0x6231;
    public static final short SW_ERROR_WRONG_RECIPIENT = 0x6232;
    public static final short SW_WRONG_PIN_CARD_BLOCKED = 0x6201;
    public static final short SW_WRONG_PIN_TWO_RETRIES_LEFT = 0x6302;
    public static final short SW_WRONG_PIN_ONE_RETRY_LEFT = 0x6301;
    public static final short SW_ERROR_WRONG_TAIL_LENGTH = 0x6C02;
    public static final short SW_SET_FULL_NAME_FAILED = 0x6C03;
    public static final short SW_SET_GENDER_FAILED = 0x6C04;
    public static final short SW_PIN_FAILED = 0x69C0; // SW bytes for PIN Failed condition
    public static final short SW_ERROR_ALREADY_INITIALIZED = 0x6686;
    public static final short SW_ERROR_CARD_TERMINATED = 0x6687;
    public static final short SW_ERROR_NULL_POINTER_EXCEPTION = 0x6688;
    public static final short SW_ERROR_ARRAY_INDEX_OUT_OF_BOUNDS_EXCEPTION = 0x6689;
    public static final short SW_ERROR_PIN_REQUIRED = 0x6690;
    public static final short SW_ERROR_PIN_REJECTED = 0x6691;

    private static final byte USER_PIN_LENGTH = 4;
    private static final byte MASTER_PIN_LENGTH = 8;
    // In SIGN_TRANSFER_V2, the signable data starts after the 4-byte user PIN
    private static final short OFFSET_SIGNABLE = ISO7816.OFFSET_CDATA + USER_PIN_LENGTH;

    private static final short MAX_PINLESS_TRANSFERS = 4; // max consecutive transfers without PIN
    private static final short MAX_FULL_NAME_LENGTH = 128;
    private static final short MAX_GENDER_LENGTH = 16;

    // --- Domain separation tags (pinned cross-stream contracts) ---
    // ASCII "IMPALA-AUTH:" — must match CARD_AUTH_DOMAIN_PREFIX in
    // impala-bridge/src/constants.rs. The bridge /auth/card verifier checks
    // ECDSA-SHA256 over AUTH_DOMAIN_TAG || accountId(16) || challenge(8..=64).
    private static final byte[] AUTH_DOMAIN_TAG = {
            (byte) 0x49, (byte) 0x4D, (byte) 0x50, (byte) 0x41, // "IMPA"
            (byte) 0x4C, (byte) 0x41, (byte) 0x2D, (byte) 0x41, // "LA-A"
            (byte) 0x55, (byte) 0x54, (byte) 0x48, (byte) 0x3A  // "UTH:"
    };
    // ASCII "IMPALA-APIN:" — the PIN proof: SIGN_AUTH P1=0x01 signs
    // AUTH_PIN_DOMAIN_TAG || accountId(16) || challenge(8..=64), and only while
    // the user PIN is verified. Must match CARD_PIN_PROOF_DOMAIN_PREFIX in
    // impala-bridge/src/constants.rs (docs/mfa-card-pin-biometrics.md §3.3).
    private static final byte[] AUTH_PIN_DOMAIN_TAG = {
            (byte) 0x49, (byte) 0x4D, (byte) 0x50, (byte) 0x41, // "IMPA"
            (byte) 0x4C, (byte) 0x41, (byte) 0x2D, (byte) 0x41, // "LA-A"
            (byte) 0x50, (byte) 0x49, (byte) 0x4E, (byte) 0x3A  // "PIN:"
    };
    // ASCII "IMPALA-XFER:" — the transfer message a card signs is
    // XFER_DOMAIN_TAG || 0x01 || programId(16) || signable(60) (89 bytes).
    private static final byte[] XFER_DOMAIN_TAG = {
            (byte) 0x49, (byte) 0x4D, (byte) 0x50, (byte) 0x41, // "IMPA"
            (byte) 0x4C, (byte) 0x41, (byte) 0x2D, (byte) 0x58, // "LA-X"
            (byte) 0x46, (byte) 0x45, (byte) 0x52, (byte) 0x3A  // "FER:"
    };
    // ASCII "IMPALA-CERT:" — the certificate message an issuer signs is
    // CERT_DOMAIN_TAG || 0x01 || programId(16) || accountId(16) || currency(4) || cardPubKey(65) (114 bytes).
    private static final byte[] CERT_DOMAIN_TAG = {
            (byte) 0x49, (byte) 0x4D, (byte) 0x50, (byte) 0x41, // "IMPA"
            (byte) 0x4C, (byte) 0x41, (byte) 0x2D, (byte) 0x43, // "LA-C"
            (byte) 0x45, (byte) 0x52, (byte) 0x54, (byte) 0x3A  // "ERT:"
    };
    // ASCII "IMPALA-SKEY:" — the two cross-signatures that bind the card's P-256
    // key and its Stellar key to each other, to the account and to the card
    // (docs/sep10-card-keys.md, section 3.2):
    //   SKEY_DOMAIN_TAG || 0x01 || accountId(16) || cardId(16) || ed25519Pub(32), ECDSA by the P-256 key
    //   SKEY_DOMAIN_TAG || 0x02 || accountId(16) || cardId(16) || ecPub(65), Ed25519 by the Stellar key
    private static final byte[] SKEY_DOMAIN_TAG = {
            (byte) 0x49, (byte) 0x4D, (byte) 0x50, (byte) 0x41, // "IMPA"
            (byte) 0x4C, (byte) 0x41, (byte) 0x2D, (byte) 0x53, // "LA-S"
            (byte) 0x4B, (byte) 0x45, (byte) 0x59, (byte) 0x3A  // "KEY:"
    };
    // ASCII "IMPALA-AKEY:" — the two cross-signatures that bind the card's P-256
    // key and its P-384 authentication key to each other, to the account and
    // to the card (docs/pqc-p384.md, section 4.3):
    //   AKEY_DOMAIN_TAG || 0x01 || accountId(16) || cardId(16) || authPub(97), ECDSA/SHA-256 by the P-256 key
    //   AKEY_DOMAIN_TAG || 0x02 || accountId(16) || cardId(16) || ecPub(65), ECDSA/SHA-384 by the authentication key
    private static final byte[] AKEY_DOMAIN_TAG = {
            (byte) 0x49, (byte) 0x4D, (byte) 0x50, (byte) 0x41, // "IMPA"
            (byte) 0x4C, (byte) 0x41, (byte) 0x2D, (byte) 0x41, // "LA-A"
            (byte) 0x4B, (byte) 0x45, (byte) 0x59, (byte) 0x3A  // "KEY:"
    };
    // The EnvelopeType a Stellar transaction signature covers: ENVELOPE_TYPE_TX = 2.
    private static final byte[] ENVELOPE_TYPE_TX = {
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x02
    };
    private static final short AUTH_DOMAIN_TAG_LENGTH = 12;
    // sep10Stage: networkId(32) then the transaction; sep10State: [0] 1 while a
    // BEGIN is staged, [1] the number of transaction bytes staged so far.
    private static final short SEP10_STAGE_LENGTH = (short) (NETWORK_ID_LENGTH + SEP10_MAX_TX_LENGTH);
    private static final short SEP10_STATE_ACTIVE = 0;
    private static final short SEP10_STATE_LENGTH = 1;
    // Where a signature is produced in the scratchpad when its message is there
    // too: the Stellar key's proof in PERSONALIZE part C (the SKEY message
    // occupies the first 110 bytes) and every signature of the P-384 key (a
    // message of at most 110 bytes, a signature of at most 104: 232 of 255).
    private static final short OFFSET_PROOF_SCRATCH = 128;
    // The header shared by the SKEY and AKEY messages: tag(12) ‖ version(1) ‖ accountId(16) ‖ cardId(16).
    private static final short KEY_MESSAGE_HEADER_LENGTH = 45;
    // stageState bits: part A received, part B received, the staged issuer key is P-384.
    private static final byte STAGE_IDENTITY = (byte) 0x01;
    private static final byte STAGE_ISSUER_KEY = (byte) 0x02;
    private static final byte STAGE_ISSUER_P384 = (byte) 0x04;
    private static final short MIN_AUTH_CHALLENGE_LENGTH = 8;
    private static final short MAX_AUTH_CHALLENGE_LENGTH = 64;

    // --- Install-parameter TLV (the applet data / GP "C9" parameter value) ---
    // [TAG_INSTALL_PROVISIONING][flags]
    //   [ENC(16) | MAC(16) | DEK(16)      if flags & FLAG_INSTALL_KEYS]
    //   [masterPIN(8) | userPIN(4)        if flags & FLAG_INSTALL_PINS]
    //   [programId(16) | issuerPubKey(65, or 97 for a P-384 issuer) if flags & FLAG_INSTALL_PROGRAM (requires FLAG_INSTALL_KEYS)]
    // FLAG_INSTALL_SIGN_IN_PIN carries no data: it fixes the sign-in policy.
    private static final byte TAG_INSTALL_PROVISIONING = (byte) 0x01;
    private static final byte FLAG_INSTALL_ENFORCE = (byte) 0x01;
    private static final byte FLAG_INSTALL_KEYS = (byte) 0x02;
    private static final byte FLAG_INSTALL_PINS = (byte) 0x04;
    private static final byte FLAG_INSTALL_PROGRAM = (byte) 0x08;
    private static final byte FLAG_INSTALL_SIGN_IN_PIN = (byte) 0x10;
    private static final short SCP03_KEY_SET_LENGTH = 48;
    private static final short INSTALL_PIN_BLOCK_LENGTH = 12;

    // GlobalPlatform test key 0x40..0x4F (gp-master.jar default). Installed by
    // the constructor; refused as an install / APPLET_UPDATE key value so a
    // personalized card can never run on it. NOTE: this flag is a policy
    // tripwire, not a cryptographic barrier — whoever holds the current SCP03
    // keys can rotate them.
    private static final byte[] DEFAULT_SCP03_KEY = {
            (byte) 0x40, (byte) 0x41, (byte) 0x42, (byte) 0x43,
            (byte) 0x44, (byte) 0x45, (byte) 0x46, (byte) 0x47,
            (byte) 0x48, (byte) 0x49, (byte) 0x4A, (byte) 0x4B,
            (byte) 0x4C, (byte) 0x4D, (byte) 0x4E, (byte) 0x4F
    };

    // Maximum amount (200 in lowest denomination) allowed for PIN-less transfers
    private static final byte[] PINLESS_LIMIT = new byte[] {
            0, 0, 0, 0, 0, 0, 0, (byte) 0xc8
    };

    private static final byte[] FOUR_ZERO_PIN = new byte[] {
            0, 0, 0, 0
    };

    // --- Cryptographic engines ---
    private MessageDigest messageDigest; // SHA-256 for the transfer id digest
    private RandomData randomData;     // Secure RNG for card ID and SCP03 challenges
    private Signature signer;          // ECDSA-SHA256 signing with card key
    private Signature verifier;        // ECDSA-SHA256 verification (issuer key, sender key)
    private Signature ecdsa384;        // ECDSA-SHA384, signing and verifying; null: no P-384 on this platform

    // --- Card lifecycle state ---
    private boolean initialized;       // True after INS_INITIALIZE generates keys
    private boolean personalized;      // True after PERSONALIZE part C commits (LAST write of that transaction)
    private boolean terminated;        // True after TERMINATE; card becomes inoperable (irreversible)

    // --- Account and balance data (persisted in EEPROM) ---
    private byte[] accountId;          // 16-byte UUID linking to Payala account (PERSONALIZE part A)
    private byte[] cardId;             // 16-byte UUID unique to this card, randomly generated
    private byte[] currency;           // 4-byte currency code (PERSONALIZE part A)
    private byte[] myBalance;          // 8-byte (int64) on-card balance in lowest denomination
    private byte[] lastReceiveCounter; // 4-byte last accepted incoming-transfer counter (replay guard)
    private byte[] lastReceiveDigest;  // 32-byte SHA-256 of the last accepted XFER message (= transfer id)

    // --- Program / issuer trust root (immutable once personalized) ---
    private byte[] programId;          // 16-byte issuer-allocated program id
    private ECPublicKey issuerPubKey;  // P-256 program (issuer) public key — THE receive-side trust root when issuerAlg is P-256
    private ECPublicKey issuerPubKey384; // the same for a P-384 issuer; meaningful ONLY while issuerAlg is P-384 (see personalizeIssuerKey)
    private byte issuerAlg;            // ISSUER_ALG_*: which of the two is the trust root; set in the write that sets programBound
    private boolean programBound;      // programId + issuer key set (install flag 0x08 or PERSONALIZE part C)
    private byte[] cardCert;           // 104-byte slot: issuer's DER signature over this card's CERT message (72 used under a P-256 issuer)

    // --- Send-side idempotency record ---
    private byte[] lastSentSignable;   // 60 bytes; [0..8) is the send sequence; sender all-zero == never sent
    private byte[] lastSentSig;        // 72-byte slot: DER signature of the last committed debit

    // --- Cryptographic keys ---
    private ECPrivateKey cardECPrivateKey;   // Card's EC private key (secp256r1) for signing
    private ECPublicKey cardECPublicKey;     // Card's EC public key (secp256r1)

    // --- Stellar key (SEP-10 sign-in) ---
    private Ed25519 stellarKey;              // null: this build or platform has no Ed25519 engine (legacy card)
    private byte[] stellarBindingSig;        // 72-byte slot: the P-256 key's DER signature over SKEY message 0x01
    private byte[] stellarProofSig;          // 64 bytes: the Stellar key's signature over SKEY message 0x02

    // --- P-384 authentication key (docs/pqc-p384.md; all null on a platform without P-384) ---
    private KeyPair authKeyPair;             // the key objects, built at install; generated at INITIALIZE
    private ECPrivateKey authPrivateKey;     // null until INITIALIZE generated and self-tested the key
    private ECPublicKey authPublicKey;       // null: this card has no authentication key
    private byte[] authBindingSig;           // 72-byte slot: the P-256 key's DER signature over AKEY message 0x01
    private byte[] authProofSig;             // 104-byte slot: the authentication key's DER signature over AKEY message 0x02

    // --- Cardholder data ---
    private byte[] fullName;
    private short fullNameLength;
    private byte[] gender;
    private short genderLength;
    private OwnerPIN masterPIN;        // Administrative PIN (10 retries, 8 digits)
    private OwnerPIN userPIN;          // Cardholder PIN (5 retries, 4 digits)
    private byte howManyPINless;       // Counter for consecutive PIN-less transfers

    // --- Install-time provisioning policy ---
    private boolean provisioningEnforced; // FLAG_INSTALL_ENFORCE: gate signing until a user PIN is provisioned
    private boolean pinProvisioned;       // set by install-time PIN injection or SCP03 PROVISION_PIN
    private boolean scp03KeysCustom;      // static SCP03 keys are not the GP defaults (install keys or APPLET_UPDATE)

    // --- Sign-in policy (cardholder verification) ---
    private boolean signInPinRequired;    // SIGN_AUTH and SIGN_SEP10 need the user PIN verified
    private boolean signInPinFixed;       // FLAG_INSTALL_SIGN_IN_PIN: the requirement can never be turned off

    // --- Transient working buffers ---
    private byte[] scratchpad;         // General-purpose transient buffer (255 bytes, CLEAR_ON_RESET)
    private byte[] sigBuffer;          // Holds signature output from signing operations
    private byte[] signableBuffer;     // Holds signable data during two-phase verify
    private byte[] tempAmount;         // Temporary buffer for parsed transaction amount
    private byte[] tempCounter;        // Temporary buffer for parsed transaction counter
    private byte[] tempLimit;          // Counter bound arithmetic (L + MAX_COUNTER_JUMP)
    private byte[] tempBalance;        // Overflow-checked credit computed BEFORE the transaction
    private byte[] hashBuffer;         // SHA-256 output
    private ECPublicKey tempPubKey;    // Reusable EC public key for transfer / certificate verification
    private byte[] personalizeStage;   // PERSONALIZE parts A(40)@0 and B(65 or 97)@40, staged across APDUs (CLEAR_ON_DESELECT)
    private byte[] stageState;         // STAGE_* bits: part A received, part B received, B is a P-384 key (CLEAR_ON_DESELECT)
    private byte[] verifyStage;        // 1 after a successful VERIFY_TRANSFER_V2 P1=0x00 (CLEAR_ON_DESELECT)
    private byte[] sep10Stage;         // SIGN_SEP10: networkId(32) ‖ transaction, staged across APDUs (CLEAR_ON_DESELECT)
    private short[] sep10State;        // SIGN_SEP10: [0] staged flag, [1] staged transaction length (CLEAR_ON_DESELECT)

    // --- SCP03 secure channel ---
    private SCP03 scp03;

    /**
     * Private constructor called during applet installation.
     * Initializes all crypto engines, allocates persistent and transient buffers,
     * sets default PINs, and generates a random card ID.
     */
    private ImpalaApplet(byte[] bArray, short bOffset, byte bLength) {
        messageDigest = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        randomData = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);

        signer = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);
        verifier = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);

        initialized = false;
        personalized = false;
        terminated = false;

        accountId = new byte[UUID_LENGTH];
        cardId = new byte[UUID_LENGTH];

        randomData.generateData(cardId, ZERO, UUID_LENGTH);

        currency = new byte[CURRENCY_LENGTH];
        myBalance = new byte[INT64_LENGTH];
        lastReceiveCounter = new byte[INT32_LENGTH];
        lastReceiveDigest = new byte[HASH_LENGTH];

        programId = new byte[PROGRAM_ID_LENGTH];
        issuerPubKey = SecP256r1.newPubKey();
        issuerAlg = ISSUER_ALG_NONE;
        programBound = false;
        cardCert = new byte[MAX_SIG_LENGTH_384];

        lastSentSignable = new byte[SIGNABLE_LENGTH];
        lastSentSig = new byte[MAX_SIG_LENGTH];

        cardECPrivateKey = null;
        cardECPublicKey = null;

        fullName = new byte[MAX_FULL_NAME_LENGTH];
        fullNameLength = 0;
        gender = new byte[MAX_GENDER_LENGTH];
        genderLength = 0;
        masterPIN = new OwnerPIN((byte) 10, (byte) 8); // retries:10 and length:8
        masterPIN.update(new byte[] { 1, 4, 1, 1, 7, 2, 9, 8 }, ZERO, (byte) 8);
        userPIN = new OwnerPIN((byte) 5, (byte) 5); // retries:5 and length:5
        userPIN.update(new byte[] { 1, 1, 1, 1 }, ZERO, USER_PIN_LENGTH);
        howManyPINless = 0;
        provisioningEnforced = false;
        pinProvisioned = false;
        scp03KeysCustom = false;
        signInPinRequired = false;
        signInPinFixed = false;

        scratchpad = JCSystem.makeTransientByteArray((short) 255, JCSystem.CLEAR_ON_RESET);
        sigBuffer = JCSystem.makeTransientByteArray(MAX_SIG_LENGTH, JCSystem.CLEAR_ON_RESET);
        signableBuffer = JCSystem.makeTransientByteArray(SIGNABLE_LENGTH, JCSystem.CLEAR_ON_RESET);
        tempAmount = JCSystem.makeTransientByteArray(INT64_LENGTH, JCSystem.CLEAR_ON_RESET);
        tempCounter = JCSystem.makeTransientByteArray(INT32_LENGTH, JCSystem.CLEAR_ON_RESET);
        tempLimit = JCSystem.makeTransientByteArray(INT32_LENGTH, JCSystem.CLEAR_ON_RESET);
        tempBalance = JCSystem.makeTransientByteArray(INT64_LENGTH, JCSystem.CLEAR_ON_RESET);
        hashBuffer = JCSystem.makeTransientByteArray(HASH_LENGTH, JCSystem.CLEAR_ON_RESET);
        tempPubKey = SecP256r1.newPubKey();
        personalizeStage = JCSystem.makeTransientByteArray(PERSONALIZE_STAGE_LENGTH, JCSystem.CLEAR_ON_DESELECT);
        stageState = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_DESELECT);
        verifyStage = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_DESELECT);

        // SCP03 secure channel — default static keys (matches gp-master.jar defaults: 0x40..0x4F).
        // INITIALIZE UPDATE reports cardId[0..10) as key diversification data; the
        // reference stays valid because INITIALIZE regenerates cardId in place.
        scp03 = new SCP03(randomData);
        scp03.setDiversificationSource(cardId);
        scp03.setStaticKeys(DEFAULT_SCP03_KEY, ZERO, DEFAULT_SCP03_KEY, ZERO, DEFAULT_SCP03_KEY, ZERO);

        // The Stellar key is optional by construction: a build without an engine,
        // a platform that lacks one of its primitives, or a card without the
        // memory for the challenge stage installs as a legacy card. It is the
        // LAST thing allocated: everything the card needs without it (the
        // buffers above, the secure channel) already has its memory, so running
        // out here can only cost the Stellar key, never the install. Nothing
        // allocated in a constructor can be given back, so a card that fits the
        // engine but not the stage keeps the engine's work area unused.
        stellarKey = Ed25519Provider.create();
        if (stellarKey != null) {
            try {
                stellarBindingSig = new byte[MAX_SIG_LENGTH];
                stellarProofSig = new byte[ED25519_SIG_LENGTH];
                sep10Stage = JCSystem.makeTransientByteArray(SEP10_STAGE_LENGTH, JCSystem.CLEAR_ON_DESELECT);
                sep10State = JCSystem.makeTransientShortArray((short) 2, JCSystem.CLEAR_ON_DESELECT);
            } catch (SystemException e) {
                stellarKey = null;
            }
        }

        // P-384 is optional in the same way, and asked for after the Stellar
        // key: a card that had room for everything applet 0.4 allocates keeps
        // all of it, and running out here can only cost P-384. The platform is
        // asked for the signature algorithm and for 384-bit EC key objects;
        // one refusal (or no memory for them) and the card has neither an
        // authentication key nor P-384 issuer support, and is an applet 0.4
        // card in every other respect. `ecdsa384` is the marker and is set
        // last, so a partial allocation is never mistaken for support.
        try {
            Signature p384 = Signature.getInstance(Signature.ALG_ECDSA_SHA_384, false);
            authKeyPair = SecP384r1.newKeyPair();
            issuerPubKey384 = SecP384r1.newPubKey();
            authBindingSig = new byte[MAX_SIG_LENGTH];
            authProofSig = new byte[MAX_SIG_LENGTH_384];
            ecdsa384 = p384;
        } catch (CryptoException e) {
            ecdsa384 = null;
        } catch (SystemException e) {
            ecdsa384 = null;
        }

        // Install parameters may override the SCP03 keys / PINs, bind the program
        // and enable the provisioning gate. Throws on malformed input, failing the
        // install cleanly before register() — never with partially-applied state.
        applyInstallParameters(bArray, bOffset, bLength);

        register();
    }

    /**
     * Installs this applet.
     *
     * @param bArray  the array containing installation parameters
     * @param bOffset the starting offset in bArray
     * @param bLength the length in bytes of the parameter data in bArray
     */
    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new ImpalaApplet(bArray, bOffset, bLength);
    }

    /**
     * Called by the JCRE to inform this applet that it has been selected.
     *
     * @return If this method returns false, it indicates to the JCRE
     *         that this Applet declines to be selected.
     */
    @Override
    public boolean select() {
        return true;
    }

    /**
     * Performs the session finalization.
     */
    @Override
    public void deselect() {
        userPIN.reset();
        masterPIN.reset();
        // Tear down SCP03 secure channel
        scp03.reset();
    }

    /**
     * Processes an incoming APDU.
     *
     * <p><b>Access control requirements per INS code:</b></p>
     * <ul>
     *   <li><b>No auth required (public reads):</b>
     *       INS_NOP (0x02), INS_GET_BALANCE (0x04), INS_GET_ACCOUNT_ID (0x16),
     *       INS_GET_VERSION (0x64), INS_GET_EC_PUB_KEY (0x24, 0x6230 before INITIALIZE),
     *       INS_GET_FULL_NAME (0x20), INS_GET_GENDER (0x21), INS_GET_USER_DATA (0x1E),
     *       INS_GET_PERSONALIZATION (0x34), INS_GET_RECEIVE_STATE (0x35),
     *       INS_GET_LAST_TRANSFER (0x36), INS_GET_STELLAR_KEY (0x37, 0x623C without a
     *       Stellar key), INS_GET_USER_VERIFICATION (0x39), INS_GET_AUTH_KEY (0x3C,
     *       0x623D without a P-384 key) — readable in every state, TERMINATED included</li>
     *   <li><b>Card must not be terminated:</b>
     *       INS_INITIALIZE (0x2C), INS_VERIFY_PIN (0x18), INS_SET_FULL_NAME (0x1F),
     *       INS_SET_GENDER (0x22), INS_SIGN_AUTH (0x25), INS_SIGN_AUTH_384 (0x3D), INS_SIGN_SEP10 (0x38),
     *       INS_SIGN_TRANSFER_V2 (0x30), INS_VERIFY_TRANSFER_V2 (0x31),
     *       INS_UPDATE_USER_PIN (0x19), INS_IS_CARD_ALIVE (0x2E), INS_SET_SIGN_IN_POLICY (0x3A),
     *       INS_CHANGE_USER_PIN (0x3B), and every SCP03 command</li>
     *   <li><b>Card must be personalized (0x6234 otherwise):</b>
     *       INS_SIGN_AUTH, INS_SIGN_AUTH_384, INS_SIGN_SEP10, INS_SIGN_TRANSFER_V2, INS_VERIFY_TRANSFER_V2</li>
     *   <li><b>CLA 0x00 only (0x6E00 when secured):</b>
     *       INS_SIGN_TRANSFER_V2, INS_VERIFY_TRANSFER_V2, INS_GET_PERSONALIZATION,
     *       INS_GET_LAST_TRANSFER, INS_GET_STELLAR_KEY, INS_SIGN_SEP10, INS_GET_AUTH_KEY — their
     *       payloads do not fit the SCP03 wrap</li>
     *   <li><b>Master PIN required:</b>
     *       INS_UPDATE_USER_PIN (0x19) — masterPIN.isValidated()</li>
     *   <li><b>User PIN required (or PIN-less within limits):</b>
     *       INS_SIGN_TRANSFER_V2 (0x30) — userPIN verified via validatePIN() or isPINlessEligible()</li>
     *   <li><b>SCP03 secure channel required (CLA 0x84, C-MAC wrapped):</b>
     *       INS_SCP03_PROVISION_PIN (0x70), INS_SCP03_APPLET_UPDATE (0x71),
     *       INS_SCP03_PERSONALIZE (0x72, C-DEC required), INS_SCP03_TERMINATE (0x73, C-DEC required)
     *       — only reachable through scp03.unwrapCommand(); the plain CLA 0x80
     *       dispatch path was removed (per-command MACs are mandatory).
     *       PERSONALIZE / TERMINATE (and PROVISION_PIN under ENFORCE) are refused
     *       over the GP default keys (0x6236)</li>
     *   <li><b>Provisioning gate (install-time FLAG_INSTALL_ENFORCE):</b>
     *       INS_SIGN_TRANSFER_V2 (0x30), INS_SIGN_AUTH (0x25), INS_SIGN_AUTH_384 (0x3D),
     *       INS_SIGN_SEP10 (0x38) answer 0x6985 until a user PIN has been provisioned</li>
     *   <li><b>User PIN verified in this session (0x6690; 0x6985 when no user
     *       PIN was provisioned):</b> INS_SET_SIGN_IN_POLICY, INS_CHANGE_USER_PIN,
     *       INS_SIGN_AUTH and INS_SIGN_AUTH_384 with P1=0x01 (the PIN proof), and,
     *       on a card whose sign-in policy requires the PIN, INS_SIGN_AUTH,
     *       INS_SIGN_AUTH_384 and INS_SIGN_SEP10 in every form</li>
     *   <li><b>No PIN unless the sign-in policy asks for one:</b>
     *       INS_SIGN_AUTH and INS_SIGN_AUTH_384 (plain), INS_SIGN_SEP10 — the Stellar key signs only
     *       what the card's own parser accepts as a SEP-10 challenge for its
     *       key; see {@link Sep10}</li>
     * </ul>
     *
     * @param apdu the incoming APDU
     * @throws ISOException with the response bytes per ISO 7816-4
     * @see APDU
     */
    @Override
    public void process(APDU apdu) {
        try {
            if (apdu.isISOInterindustryCLA()) {
                if (this.selectingApplet()) {
                    return;
                }
            }

            byte[] buffer = apdu.getBuffer();
            short dataLength = (short) (buffer[ISO7816.OFFSET_LC] & 0xff);

            // A staged SEP-10 challenge survives exactly one thing: the next
            // SIGN_SEP10 part being accepted. It is taken out of service here,
            // before any check can refuse this command, and only a BEGIN or
            // CONTINUE that succeeds puts it back. Every other command, every
            // refusal (wrong CLA, a short data field, a guard) and every error
            // therefore leaves nothing staged.
            short sep10Pending = ZERO;
            if (sep10State != null) {
                sep10Pending = sep10State[SEP10_STATE_ACTIVE];
                sep10State[SEP10_STATE_ACTIVE] = 0;
            }

            // --- SCP03 dispatch (CLA 0x80 = GP plain, CLA 0x84 = GP secured) ---
            byte cla = buffer[ISO7816.OFFSET_CLA];
            byte ins = buffer[ISO7816.OFFSET_INS];

            scp03.clearSecuredCommand();

            if (cla == (byte) 0x80) {
                // GlobalPlatform channel setup. PROVISION_PIN / APPLET_UPDATE /
                // PERSONALIZE / TERMINATE are deliberately NOT dispatched here:
                // without per-command C-MACs the plain CLA 0x80 path would accept
                // unauthenticated payloads on an open session — they are only
                // reachable via the secured CLA 0x84 path below.
                switch (ins) {
                    case (byte) 0x50: { // INITIALIZE UPDATE
                        // A new SCP03 session discards half-staged PERSONALIZE / VERIFY state
                        stageState[0] = 0;
                        verifyStage[0] = 0;
                        apdu.setIncomingAndReceive();
                        short respLen = scp03.processInitializeUpdate(buffer, ISO7816.OFFSET_CDATA, dataLength);
                        sendBytes(apdu, buffer, ZERO, respLen);
                        return;
                    }
                    case (byte) 0x82: { // EXTERNAL AUTHENTICATE
                        apdu.setIncomingAndReceive();
                        scp03.processExternalAuthenticate(buffer, ISO7816.OFFSET_CDATA, dataLength,
                                buffer[ISO7816.OFFSET_P1]);
                        return;
                    }
                    default:
                        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
                        return;
                }
            }

            if (cla == (byte) 0x84) {
                apdu.setIncomingAndReceive();
                if (ins == (byte) 0x82) {
                    // EXTERNAL AUTHENTICATE arrives with the secured CLA (its C-MAC
                    // is verified inside processExternalAuthenticate, not unwrapped)
                    scp03.processExternalAuthenticate(buffer, ISO7816.OFFSET_CDATA, dataLength,
                            buffer[ISO7816.OFFSET_P1]);
                    return;
                }
                // Secured APDU — unwrap, then fall through to normal dispatch
                dataLength = scp03.unwrapCommand(buffer, ISO7816.OFFSET_CDATA, dataLength);
                if (ins == INS_SCP03_PROVISION_PIN) {
                    failIfCardIsTerminated();
                    processProvisionPIN(buffer, dataLength);
                    return;
                }
                if (ins == INS_SCP03_APPLET_UPDATE) {
                    failIfCardIsTerminated();
                    processAppletUpdate(buffer, dataLength);
                    return;
                }
                if (ins == INS_SCP03_PERSONALIZE) {
                    failIfCardIsTerminated();
                    processPersonalize(buffer, dataLength);
                    return;
                }
                if (ins == INS_SCP03_TERMINATE) {
                    failIfCardIsTerminated();
                    processTerminate(buffer, dataLength);
                    return;
                }
            } else if (dataLength > 0) {
                // Plain command: receive the data field once, here, for every INS.
                // On a physical card only the header is guaranteed in the buffer
                // before this call; calling it twice throws APDUException, so no
                // handler below may call it again.
                short received = apdu.setIncomingAndReceive();
                if (received < dataLength) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
            }

            // --- Standard INS dispatch (CLA 0x00 or unwrapped CLA 0x84) ---
            switch (ins) {
                case INS_INITIALIZE: {
                    failIfCardIsTerminated();
                    if (!initialized) {
                        // Host-provided entropy only SUPPLEMENTS this RandomData
                        // instance (per the JavaCard spec, setSeed on a secure RNG
                        // mixes seed material in — a malicious host cannot reduce
                        // its entropy). It influences only cardId generation and
                        // SCP03 card challenges; EC keypair generation below does
                        // NOT consume it (see createECKeypair).
                        randomData.setSeed(buffer, ISO7816.OFFSET_CDATA, dataLength);

                        randomData.generateData(cardId, ZERO, UUID_LENGTH);

                        createECKeypair();
                        createStellarKey();
                        createAuthKey();

                        initialized = true;
                    } else {
                        ISOException.throwIt(SW_ERROR_ALREADY_INITIALIZED);
                    }
                    break;
                }
                case INS_UPDATE_USER_PIN: {
                    failIfCardIsTerminated();
                    if (masterPIN.isValidated()) {
                        processUpdateUserPIN(buffer, dataLength);
                    } else {
                        ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED); // 0x6985
                    }
                    break;
                }
                case INS_VERIFY_PIN: {
                    failIfCardIsTerminated();
                    processVerifyPIN(buffer, dataLength);
                    break;
                }
                case INS_NOP: {
                    break;
                }
                case INS_GET_BALANCE: {
                    sendBytes(apdu, myBalance, ZERO, INT64_LENGTH);
                    break;
                }
                case INS_GET_ACCOUNT_ID: {
                    sendBytes(apdu, accountId, ZERO, UUID_LENGTH);
                    break;
                }
                case INS_GET_VERSION: {
                    sendVersion(apdu);
                    break;
                }
                case INS_SIGN_AUTH: {
                    failIfCardIsTerminated();
                    failIfProvisioningRequired();
                    failIfNotPersonalized();
                    boolean pinProof = buffer[ISO7816.OFFSET_P1] == P1_SIGN_AUTH_PIN_PROOF;
                    if (pinProof) {
                        failIfUserPinNotVerified();
                    } else {
                        failIfSignInPinMissing();
                    }
                    signAuth(apdu, buffer, dataLength, pinProof, false);
                    break;
                }
                case INS_SIGN_AUTH_384: {
                    // SIGN_AUTH with the P-384 key: the same guards, the same two
                    // messages. P1 is checked here (SIGN_AUTH cannot: applets
                    // before 0.4 ignored it), so an unknown form is never signed
                    // as the plain one.
                    failIfCardIsTerminated();
                    failIfProvisioningRequired();
                    failIfNotPersonalized();
                    failIfNoAuthKey();
                    byte form = buffer[ISO7816.OFFSET_P1];
                    if (form == P1_SIGN_AUTH_PIN_PROOF) {
                        failIfUserPinNotVerified();
                    } else if (form == P1_SIGN_AUTH_PLAIN) {
                        failIfSignInPinMissing();
                    } else {
                        ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);  // 0x6A86
                    }
                    signAuth(apdu, buffer, dataLength, form == P1_SIGN_AUTH_PIN_PROOF, true);
                    break;
                }
                case INS_GET_AUTH_KEY: {
                    failIfSecured();
                    failIfNoAuthKey();
                    // The two slots mean something only once PERSONALIZE part C has
                    // committed (see signAuthBinding); until then both read as zero.
                    if (buffer[ISO7816.OFFSET_P1] == P1_AUTH_KEY_KEY) {
                        Util.arrayFillNonAtomic(scratchpad, ZERO, AUTH_KEY_RESPONSE_LENGTH, (byte) 0);
                        scratchpad[0] = AUTH_KEY_FORMAT;
                        authPublicKey.getW(scratchpad, (short) 1);
                        if (personalized) {
                            Util.arrayCopyNonAtomic(authBindingSig, ZERO, scratchpad,
                                    (short) (1 + P384_PUB_KEY_LENGTH), MAX_SIG_LENGTH);
                        }
                        sendBytes(apdu, scratchpad, ZERO, AUTH_KEY_RESPONSE_LENGTH);
                    } else if (buffer[ISO7816.OFFSET_P1] == P1_AUTH_KEY_PROOF) {
                        Util.arrayFillNonAtomic(scratchpad, ZERO, MAX_SIG_LENGTH_384, (byte) 0);
                        if (personalized) {
                            Util.arrayCopyNonAtomic(authProofSig, ZERO, scratchpad, ZERO, MAX_SIG_LENGTH_384);
                        }
                        sendBytes(apdu, scratchpad, ZERO, MAX_SIG_LENGTH_384);
                    } else {
                        ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);  // 0x6A86
                    }
                    break;
                }
                case INS_SIGN_TRANSFER_V2: {
                    failIfSecured();
                    failIfCardIsTerminated();
                    failIfProvisioningRequired();
                    failIfNotPersonalized();
                    if (dataLength != (short) (USER_PIN_LENGTH + SIGNABLE_LENGTH)) {
                        ISOException.throwIt(SW_ERROR_WRONG_SIGNABLE_LENGTH); // 0x6226
                    }
                    // Idempotent retry: a byte-identical signable to the last committed
                    // debit replays the identical response — no PIN check, no debit,
                    // no PIN-less budget burn (torn-response recovery).
                    if (!isAllZero(lastSentSignable, TransactionParser.OFFSET_SENDER, UUID_LENGTH)
                            && Util.arrayCompare(buffer, OFFSET_SIGNABLE,
                                    lastSentSignable, ZERO, SIGNABLE_LENGTH) == 0) {
                        buildTransferResponse(lastSentSig);
                        sendBytes(apdu, scratchpad, ZERO, transferResponseLength());
                        break;
                    }
                    boolean pinless = isPINlessEligible(buffer);
                    if (pinless || validatePIN(buffer, ISO7816.OFFSET_CDATA, USER_PIN_LENGTH)) {
                        signTransferV2(buffer, pinless);
                        sendBytes(apdu, scratchpad, ZERO, transferResponseLength());
                    }
                    break;
                }
                case INS_VERIFY_TRANSFER_V2: {
                    failIfSecured();
                    failIfCardIsTerminated();
                    failIfNotPersonalized();
                    verifyTransferV2(buffer, dataLength);
                    break;
                }
                case INS_GET_PERSONALIZATION: {
                    failIfSecured();
                    // P1 0x02 asks for the wide layout, which has room for a P-384
                    // issuer. Every other P1 is the legacy 159 bytes (applets
                    // before 0.5 ignored P1), in which a P-384 issuer's key and
                    // certificate do not fit and read as zero.
                    boolean wide = buffer[ISO7816.OFFSET_P1] == P1_PERSONALIZATION_WIDE;
                    Util.arrayFillNonAtomic(scratchpad, ZERO, PERSONALIZATION_WIDE_LENGTH, (byte) 0);
                    scratchpad[0] = terminated ? PERSONALIZATION_STATE_TERMINATED
                            : personalized ? PERSONALIZATION_STATE_PERSONALIZED
                            : initialized ? PERSONALIZATION_STATE_INITIALIZED
                            : PERSONALIZATION_STATE_BLANK;
                    scratchpad[1] = personalizationFlags();
                    Util.arrayCopyNonAtomic(programId, ZERO, scratchpad, (short) 2, PROGRAM_ID_LENGTH);
                    Util.arrayCopyNonAtomic(currency, ZERO, scratchpad, (short) 18, CURRENCY_LENGTH);
                    if (wide) {
                        scratchpad[22] = issuerAlg;
                        if (issuerAlg == ISSUER_ALG_P384) {
                            issuerPubKey384.getW(scratchpad, (short) 23);
                        } else if (issuerAlg == ISSUER_ALG_P256) {
                            issuerPubKey.getW(scratchpad, (short) 23);
                        }
                        Util.arrayCopyNonAtomic(cardCert, ZERO, scratchpad,
                                (short) (23 + P384_PUB_KEY_LENGTH), MAX_SIG_LENGTH_384);
                        sendBytes(apdu, scratchpad, ZERO, PERSONALIZATION_WIDE_LENGTH);
                        break;
                    }
                    if (issuerAlg == ISSUER_ALG_P256) {
                        issuerPubKey.getW(scratchpad, (short) 22);
                    }
                    if (issuerAlg != ISSUER_ALG_P384) {
                        Util.arrayCopyNonAtomic(cardCert, ZERO, scratchpad, (short) 87, MAX_SIG_LENGTH);
                    }
                    sendBytes(apdu, scratchpad, ZERO, PERSONALIZATION_LENGTH);
                    break;
                }
                case INS_GET_RECEIVE_STATE: {
                    Util.arrayCopyNonAtomic(lastReceiveCounter, ZERO, scratchpad, ZERO, INT32_LENGTH);
                    Util.arrayCopyNonAtomic(lastReceiveDigest, ZERO, scratchpad, INT32_LENGTH, HASH_LENGTH);
                    sendBytes(apdu, scratchpad, ZERO, RECEIVE_STATE_LENGTH);
                    break;
                }
                case INS_GET_LAST_TRANSFER: {
                    failIfSecured();
                    if (isAllZero(lastSentSignable, TransactionParser.OFFSET_SENDER, UUID_LENGTH)) {
                        ISOException.throwIt(ISO7816.SW_RECORD_NOT_FOUND); // 0x6A83: never sent
                    }
                    Util.arrayCopyNonAtomic(lastSentSignable, ZERO, scratchpad, ZERO, SIGNABLE_LENGTH);
                    Util.arrayCopyNonAtomic(lastSentSig, ZERO, scratchpad, SIGNABLE_LENGTH, MAX_SIG_LENGTH);
                    sendBytes(apdu, scratchpad, ZERO, LAST_TRANSFER_LENGTH);
                    break;
                }
                case INS_GET_EC_PUB_KEY: {
                    if (cardECPublicKey == null) {
                        ISOException.throwIt(SW_ERROR_EC_CARD_KEY_MISSING); // 0x6230 before INITIALIZE
                    }
                    cardECPublicKey.getW(scratchpad, ZERO);
                    sendBytes(apdu, scratchpad, ZERO, PUB_KEY_LENGTH);
                    break;
                }
                case INS_GET_STELLAR_KEY: {
                    failIfSecured();
                    failIfNoStellarKey();
                    Util.arrayFillNonAtomic(scratchpad, ZERO, STELLAR_KEY_RESPONSE_LENGTH, (byte) 0);
                    scratchpad[0] = stellarKey.engineId();
                    stellarKey.getPublicKey(scratchpad, (short) 1);
                    // The two slots mean something only once PERSONALIZE part C has
                    // committed (see signStellarBinding); until then both read as zero.
                    if (personalized) {
                        Util.arrayCopyNonAtomic(stellarBindingSig, ZERO, scratchpad,
                                (short) (1 + ED25519_PUB_KEY_LENGTH), MAX_SIG_LENGTH);
                        Util.arrayCopyNonAtomic(stellarProofSig, ZERO, scratchpad,
                                (short) (1 + ED25519_PUB_KEY_LENGTH + MAX_SIG_LENGTH), ED25519_SIG_LENGTH);
                    }
                    sendBytes(apdu, scratchpad, ZERO, STELLAR_KEY_RESPONSE_LENGTH);
                    break;
                }
                case INS_SIGN_SEP10: {
                    failIfSecured();
                    failIfCardIsTerminated();
                    failIfProvisioningRequired();
                    failIfNotPersonalized();
                    failIfNoStellarKey();
                    failIfSignInPinMissing();
                    signSep10(apdu, buffer, dataLength, sep10Pending == (short) 1);
                    break;
                }
                case INS_GET_USER_VERIFICATION: {
                    scratchpad[0] = USER_VERIFICATION_FORMAT;
                    scratchpad[1] = signInPolicyFlags();
                    scratchpad[2] = userPIN.getTriesRemaining();
                    scratchpad[3] = userPinVerified() ? UV_SESSION_PIN_VERIFIED : (byte) 0;
                    sendBytes(apdu, scratchpad, ZERO, USER_VERIFICATION_LENGTH);
                    break;
                }
                case INS_SET_SIGN_IN_POLICY: {
                    failIfCardIsTerminated();
                    processSetSignInPolicy(buffer, dataLength);
                    break;
                }
                case INS_CHANGE_USER_PIN: {
                    failIfCardIsTerminated();
                    processChangeUserPIN(buffer, dataLength);
                    break;
                }
                case INS_GET_FULL_NAME: {
                    sendBytes(apdu, fullName, ZERO, fullNameLength);
                    break;
                }
                case INS_SET_FULL_NAME: {
                    failIfCardIsTerminated();
                    if (dataLength > MAX_FULL_NAME_LENGTH) {
                        ISOException.throwIt(SW_SET_FULL_NAME_FAILED);
                    }

                    JCSystem.beginTransaction();

                    Util.arrayCopy(buffer, ISO7816.OFFSET_CDATA, fullName, ZERO, dataLength);
                    fullNameLength = dataLength;

                    JCSystem.commitTransaction();
                    break;
                }
                case INS_GET_GENDER: {
                    sendBytes(apdu, gender, ZERO, genderLength);
                    break;
                }
                case INS_SET_GENDER: {
                    failIfCardIsTerminated();
                    if (dataLength > MAX_GENDER_LENGTH) {
                        ISOException.throwIt(SW_SET_GENDER_FAILED);
                    }

                    JCSystem.beginTransaction();

                    Util.arrayCopy(buffer, ISO7816.OFFSET_CDATA, gender, ZERO, dataLength);
                    genderLength = dataLength;

                    JCSystem.commitTransaction();
                    break;
                }
                case INS_GET_USER_DATA: {
                    Util.arrayCopyNonAtomic(accountId, ZERO, scratchpad, ZERO, UUID_LENGTH);
                    Util.arrayCopyNonAtomic(cardId, ZERO, scratchpad, UUID_LENGTH, UUID_LENGTH);
                    Util.arrayCopyNonAtomic(fullName, ZERO,
                            scratchpad, (short) (UUID_LENGTH + UUID_LENGTH), fullNameLength);
                    sendBytes(apdu, scratchpad, ZERO,
                            (short) (UUID_LENGTH + UUID_LENGTH + fullNameLength));
                    break;
                }
                case INS_IS_CARD_ALIVE: {
                    failIfCardIsTerminated();
                    break;
                }
                default: {
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED); // 0x6d00
                }
            }
        } catch (ArrayIndexOutOfBoundsException e) {
            ISOException.throwIt(SW_ERROR_ARRAY_INDEX_OUT_OF_BOUNDS_EXCEPTION);
        } catch (NullPointerException e) {
            ISOException.throwIt(SW_ERROR_NULL_POINTER_EXCEPTION);
        } catch (CryptoException e) {
            // e.g. an invalid EC point handed to tempPubKey.setW / verifier.init.
            // Every value check in this applet runs BEFORE beginTransaction, so
            // no transaction is ever open when an exception leaves process().
            ISOException.throwIt(SW_ERROR_CRYPTO_EXCEPTION); // 0x6683
        }
    }

    // ------------------------------------------------------------------
    // Guards
    // ------------------------------------------------------------------

    /** Throws an exception if the card has been permanently terminated. */
    private void failIfCardIsTerminated() {
        if (terminated) {
            ISOException.throwIt(SW_ERROR_CARD_TERMINATED);
        }
    }

    /**
     * Throws 0x6985 when install-time policy (FLAG_INSTALL_ENFORCE) requires a
     * provisioned user PIN before the card may sign (SIGN_TRANSFER_V2 / SIGN_AUTH).
     * The gate is lifted by install-time PIN injection (FLAG_INSTALL_PINS) or
     * by provisioning a user PIN over the SCP03 channel.
     */
    private void failIfProvisioningRequired() {
        if (provisioningEnforced && !pinProvisioned) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
    }

    /**
     * True while the cardholder is verified: a user PIN the issuer provisioned
     * (never the factory default, which has {@code pinProvisioned} clear) was
     * checked since the applet was selected. The applet states exactly this in
     * a PIN proof; whether to trust that statement as a factor is the bridge's
     * decision (it credits the PIN factor only for an issuer-certified card,
     * whose issuance always replaced the factory master PIN, so no factory
     * master PIN could have reset the user PIN — docs/mfa-card-pin-biometrics.md
     * §3.3).
     */
    private boolean userPinVerified() {
        return pinProvisioned && userPIN.isValidated();
    }

    /**
     * Throws unless the cardholder is verified: 0x6985 on a card without a
     * provisioned user PIN (there is nothing a holder could verify), 0x6690
     * when the provisioned user PIN has not been verified in this session.
     */
    private void failIfUserPinNotVerified() {
        if (!pinProvisioned) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if (!userPIN.isValidated()) {
            ISOException.throwIt(SW_ERROR_PIN_REQUIRED);
        }
    }

    /** On a card whose sign-in policy requires the user PIN: {@link #failIfUserPinNotVerified}. */
    private void failIfSignInPinMissing() {
        if (signInPinRequired) {
            failIfUserPinNotVerified();
        }
    }

    /** GET_USER_VERIFICATION policy byte. */
    private byte signInPolicyFlags() {
        byte f = 0;
        if (signInPinRequired) {
            f |= UV_POLICY_SIGN_IN_PIN;
        }
        if (signInPinFixed) {
            f |= UV_POLICY_SIGN_IN_PIN_FIXED;
        }
        if (pinProvisioned) {
            f |= UV_POLICY_PIN_PROVISIONED;
        }
        if (authPublicKey != null) {
            f |= UV_POLICY_AUTH_KEY;
        }
        return f;
    }

    /** Throws 0x6234 until PERSONALIZE part C has committed the card's identity and certificate. */
    private void failIfNotPersonalized() {
        if (!personalized) {
            ISOException.throwIt(SW_ERROR_NOT_PERSONALIZED);
        }
    }

    /** Throws 0x623C on a card without a Stellar key (legacy build, or a platform without the primitives). */
    private void failIfNoStellarKey() {
        if (stellarKey == null || !stellarKey.hasPublicKey()) {
            ISOException.throwIt(SW_ERROR_STELLAR_KEY_MISSING);
        }
    }

    /** Throws 0x623D on a card without a P-384 authentication key (a platform without P-384, or before INITIALIZE). */
    private void failIfNoAuthKey() {
        if (authPublicKey == null) {
            ISOException.throwIt(SW_ERROR_AUTH_KEY_MISSING);
        }
    }

    /** Throws 0x623D on a platform without P-384: it cannot take a P-384 issuer key. */
    private void failIfNoP384() {
        if (ecdsa384 == null) {
            ISOException.throwIt(SW_ERROR_AUTH_KEY_MISSING);
        }
    }

    /** Throws 0x6E00 for commands whose payload cannot ride the SCP03 wrap (CLA 0x00 only). */
    private void failIfSecured() {
        if (scp03.isSecuredCommand()) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
    }

    /** Throws 0x6236 while the static SCP03 keys are still the GP defaults. */
    private void failIfDefaultKeys() {
        if (!scp03KeysCustom) {
            ISOException.throwIt(SW_ERROR_DEFAULT_SCP03_KEYS);
        }
    }

    /** Throws 0x6982 unless the current SCP03 session carries C-DEC (encrypted commands). */
    private void failIfNoCdec() {
        if ((scp03.getSecurityLevel() & SCP03.SEC_CDEC) == 0) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    // ------------------------------------------------------------------
    // Install parameters
    // ------------------------------------------------------------------

    /**
     * Parses the JavaCard install parameter array:
     * [instanceAIDLength][instanceAID][controlInfoLength][controlInfo][appletDataLength][appletData].
     * The applet data (the GlobalPlatform "C9" parameter value, gp --params)
     * carries the optional provisioning TLV; absent or empty applet data leaves
     * all defaults in place. Malformed structures throw (clean install failure)
     * after defensive bounds checks — never an out-of-bounds access.
     */
    private void applyInstallParameters(byte[] bArray, short bOffset, short bLength) {
        if (bLength == 0) {
            return; // no install parameters (e.g. jcardsim's parameterless install)
        }
        short end = (short) (bOffset + (short) (bLength & 0xFF));
        short cursor = bOffset;

        // [instanceAIDLength][instanceAID], then [controlInfoLength][controlInfo]
        cursor = skipLengthPrefixedField(bArray, cursor, end);
        cursor = skipLengthPrefixedField(bArray, cursor, end);

        // [appletDataLength][appletData]
        if (cursor >= end) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        short appletDataLength = (short) (bArray[cursor] & 0xFF);
        cursor++;
        if ((short) (cursor + appletDataLength) > end) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (appletDataLength == 0) {
            return; // empty parameters — defaults
        }
        applyProvisioningParameters(bArray, cursor, appletDataLength);
    }

    /** Skips a length-prefixed install parameter field, with bounds checks. */
    private short skipLengthPrefixedField(byte[] bArray, short cursor, short end) {
        if (cursor >= end) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        short fieldLength = (short) (bArray[cursor] & 0xFF);
        cursor = (short) (cursor + 1 + fieldLength);
        if (cursor > end) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        return cursor;
    }

    /**
     * Applies the provisioning TLV from the applet data field:
     * [0x01][flags] [ENC|MAC|DEK if flags&amp;0x02] [masterPIN|userPIN if flags&amp;0x04]
     * [programId(16)|issuerPubKey(65 or 97) if flags&amp;0x08]. A 97-byte issuer key
     * is a P-384 one and needs P-384 on the platform (0x623D without it).
     * FLAG_INSTALL_SIGN_IN_PIN (0x10, no data) makes every sign-in need the user
     * PIN verified, for the life of the card.
     * FLAG_INSTALL_ENFORCE (0x01) gates SIGN_TRANSFER_V2 and SIGN_AUTH with 0x6985
     * until a user PIN is provisioned. FLAG_INSTALL_PROGRAM (0x08) requires
     * FLAG_INSTALL_KEYS (a bound card must never run on default keys); any key
     * equal to the GP default is refused (0x6684). The whole TLV is validated
     * before any state is mutated.
     */
    private void applyProvisioningParameters(byte[] bArray, short offset, short length) {
        if (length < 2 || bArray[offset] != TAG_INSTALL_PROVISIONING) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        byte flags = bArray[(short) (offset + 1)];
        if ((byte) (flags & ~(FLAG_INSTALL_ENFORCE | FLAG_INSTALL_KEYS
                | FLAG_INSTALL_PINS | FLAG_INSTALL_PROGRAM | FLAG_INSTALL_SIGN_IN_PIN)) != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA); // unknown flag bits
        }
        if ((flags & FLAG_INSTALL_PROGRAM) != 0 && (flags & FLAG_INSTALL_KEYS) == 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA); // program binding needs custom keys
        }

        short expectedLength = 2;
        if ((flags & FLAG_INSTALL_KEYS) != 0) {
            expectedLength += SCP03_KEY_SET_LENGTH;
        }
        if ((flags & FLAG_INSTALL_PINS) != 0) {
            expectedLength += INSTALL_PIN_BLOCK_LENGTH;
        }
        // The program block is the last one and comes in two sizes: its
        // length says whether the issuer key is P-256 (65) or P-384 (97).
        boolean programP384 = false;
        if ((flags & FLAG_INSTALL_PROGRAM) != 0) {
            if (length == (short) (expectedLength + PROGRAM_BLOCK_LENGTH_P384)) {
                programP384 = true;
                expectedLength += PROGRAM_BLOCK_LENGTH_P384;
            } else {
                expectedLength += PROGRAM_BLOCK_LENGTH;
            }
        }
        if (length != expectedLength) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }

        short cursor = (short) (offset + 2);
        short keysOffset = -1;
        short pinsOffset = -1;
        short programOffset = -1;
        if ((flags & FLAG_INSTALL_KEYS) != 0) {
            keysOffset = cursor;
            cursor += SCP03_KEY_SET_LENGTH;
            if (containsDefaultScp03Key(bArray, keysOffset)) {
                ISOException.throwIt(SW_ERROR_INVALID_AES_KEY); // 0x6684
            }
        }
        if ((flags & FLAG_INSTALL_PINS) != 0) {
            pinsOffset = cursor;
            cursor += INSTALL_PIN_BLOCK_LENGTH;
            // The all-zeros user PIN is reserved for PIN-less transfers
            if (Util.arrayCompare(bArray, (short) (pinsOffset + MASTER_PIN_LENGTH),
                    FOUR_ZERO_PIN, ZERO, USER_PIN_LENGTH) == 0) {
                ISOException.throwIt(SW_ERROR_PIN_REJECTED);
            }
        }
        if ((flags & FLAG_INSTALL_PROGRAM) != 0) {
            programOffset = cursor;
            if (isAllZero(bArray, programOffset, PROGRAM_ID_LENGTH)
                    || bArray[(short) (programOffset + PROGRAM_ID_LENGTH)] != (byte) 0x04) {
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            }
            if (programP384) {
                failIfNoP384(); // 0x623D: this card cannot verify under a P-384 issuer
            }
        }

        // All validation passed — apply
        if (keysOffset >= 0) {
            scp03.setStaticKeys(bArray, keysOffset,
                    bArray, (short) (keysOffset + 16),
                    bArray, (short) (keysOffset + 32));
            scp03KeysCustom = true;
        }
        if (pinsOffset >= 0) {
            masterPIN.update(bArray, pinsOffset, MASTER_PIN_LENGTH);
            userPIN.update(bArray, (short) (pinsOffset + MASTER_PIN_LENGTH), USER_PIN_LENGTH);
            pinProvisioned = true;
        }
        if ((flags & FLAG_INSTALL_ENFORCE) != 0) {
            provisioningEnforced = true;
        }
        if ((flags & FLAG_INSTALL_SIGN_IN_PIN) != 0) {
            signInPinRequired = true;
            signInPinFixed = true;
        }
        if (programOffset >= 0) {
            // A CryptoException here (invalid point) propagates = clean install failure
            if (programP384) {
                issuerPubKey384.setW(bArray, (short) (programOffset + PROGRAM_ID_LENGTH), P384_PUB_KEY_LENGTH);
                issuerAlg = ISSUER_ALG_P384;
            } else {
                issuerPubKey.setW(bArray, (short) (programOffset + PROGRAM_ID_LENGTH), PUB_KEY_LENGTH);
                issuerAlg = ISSUER_ALG_P256;
            }
            Util.arrayCopyNonAtomic(bArray, programOffset, programId, ZERO, PROGRAM_ID_LENGTH);
            programBound = true;
        }
    }

    // ------------------------------------------------------------------
    // SCP03-only commands (CLA 0x84)
    // ------------------------------------------------------------------

    /**
     * Processes a PIN provisioning command received over the SCP03 secure channel.
     * Payload: [PIN_TYPE (1B)] [PIN_LENGTH (1B)] [PIN_DATA (var)].
     * PIN_TYPE 0x81 = master PIN (8 digits), 0x82 = user PIN (4 digits).
     * Under FLAG_INSTALL_ENFORCE the command is refused over the GP default
     * keys (0x6236): the ENFORCE gate must not be liftable with a public key set.
     */
    private void processProvisionPIN(byte[] buffer, short dataLength) {
        if (provisioningEnforced && !scp03KeysCustom) {
            ISOException.throwIt(SW_ERROR_DEFAULT_SCP03_KEYS);
        }
        if (dataLength < 3) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        byte pinType = buffer[ISO7816.OFFSET_CDATA];
        byte pinLength = buffer[(short) (ISO7816.OFFSET_CDATA + 1)];
        short pinDataOffset = (short) (ISO7816.OFFSET_CDATA + 2);

        if ((short) (2 + pinLength) > dataLength) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        switch (pinType) {
            case P2_MASTER_PIN: // 0x81
                if (pinLength != 8) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                masterPIN.update(buffer, pinDataOffset, pinLength);
                break;
            case P2_USER_PIN: // 0x82
                if (pinLength != 4) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                if (Util.arrayCompare(buffer, pinDataOffset, FOUR_ZERO_PIN, ZERO, pinLength) == 0) {
                    ISOException.throwIt(SW_ERROR_PIN_REJECTED);
                }
                userPIN.update(buffer, pinDataOffset, pinLength);
                // A provisioned user PIN lifts the install-time signing gate
                // (a master-PIN-only update does not — signing is user-PIN bound)
                pinProvisioned = true;
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
    }

    /**
     * Processes an applet data update command received over the SCP03 secure channel.
     * Payload: [SEQ (2B)] [LEN (2B)] [DATA (var)].
     * Sequence 0x0001 (48 bytes) rotates the static SCP03 keys atomically; the GP
     * default key value is refused (0x6684). Any other (seq, len) answers 0x6A86.
     * Remains reachable over default keys — it is how a stock card leaves them.
     */
    private void processAppletUpdate(byte[] buffer, short dataLength) {
        if (dataLength < 4) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        short seq = Util.getShort(buffer, ISO7816.OFFSET_CDATA);
        short len = Util.getShort(buffer, (short) (ISO7816.OFFSET_CDATA + 2));
        short updateDataOffset = (short) (ISO7816.OFFSET_CDATA + 4);

        if ((short) (4 + len) > dataLength) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        // Sequence 0x0001: SCP03 key rotation — data = newENC(16) + newMAC(16) + newDEK(16)
        if (seq == (short) 0x0001 && len == (short) SCP03_KEY_SET_LENGTH) {
            if (containsDefaultScp03Key(buffer, updateDataOffset)) {
                ISOException.throwIt(SW_ERROR_INVALID_AES_KEY); // 0x6684
            }
            JCSystem.beginTransaction();
            scp03.setStaticKeys(
                    buffer, updateDataOffset,
                    buffer, (short) (updateDataOffset + 16),
                    buffer, (short) (updateDataOffset + 32));
            scp03KeysCustom = true;
            JCSystem.commitTransaction();
            return;
        }
        ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2); // 0x6A86: unknown (seq, len) is never a silent 0x9000
    }

    /**
     * PERSONALIZE (CLA 0x84, INS 0x72): three C-DEC-protected parts.
     * <ul>
     *   <li>P1=0x01 A identity: accountId(16) ‖ currency(4) ‖ programId(16) ‖ initialReceiveCounter(4)</li>
     *   <li>P1=0x02 B issuer key: issuerPubKey, 65 bytes (P-256) or 97 (P-384, 0x623D on a
     *       platform without it) — omitted when program-bound at install</li>
     *   <li>P1=0x03 C certificate: DER ECDSA signature over the CERT message, verified
     *       under the issuer key: 8..72 bytes over version 0x01 with SHA-256 for a P-256
     *       issuer, 8..104 bytes over version 0x02 with SHA-384 for a P-384 one; commits
     *       everything in one transaction with {@code personalized} as the last write. A
     *       card with a Stellar key, and one with an authentication key, first makes that
     *       key's two cross-signatures over the identity being committed (see
     *       signStellarBinding, signAuthBinding)</li>
     * </ul>
     * Any failure of a part clears the stage: the ceremony restarts from part A.
     */
    private void processPersonalize(byte[] buffer, short dataLength) {
        failIfNoCdec();                                                    // 0x6982
        if (!initialized) {
            ISOException.throwIt(SW_ERROR_EC_CARD_KEY_MISSING);            // 0x6230
        }
        if (personalized) {
            ISOException.throwIt(SW_ERROR_ALREADY_PERSONALIZED);           // 0x6235
        }
        failIfDefaultKeys();                                               // 0x6236
        if (buffer[ISO7816.OFFSET_P2] != (byte) 0x00) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);              // 0x6A86
        }
        try {
            switch (buffer[ISO7816.OFFSET_P1]) {
                case P1_PERSONALIZE_IDENTITY:
                    personalizeIdentity(buffer, dataLength);
                    break;
                case P1_PERSONALIZE_ISSUER_KEY:
                    personalizeIssuerKey(buffer, dataLength);
                    break;
                case P1_PERSONALIZE_CERTIFICATE:
                    personalizeCertificate(buffer, dataLength);
                    break;
                default:
                    ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            }
        } catch (ISOException e) {
            stageState[0] = 0;
            ISOException.throwIt(e.getReason());
        } catch (CryptoException e) {
            stageState[0] = 0;
            ISOException.throwIt(SW_ERROR_CRYPTO_EXCEPTION);
        }
    }

    /** PERSONALIZE part A: stages the identity; a repeated A discards a staged B. */
    private void personalizeIdentity(byte[] buffer, short dataLength) {
        if (dataLength != PERSONALIZE_IDENTITY_LENGTH) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        short d = ISO7816.OFFSET_CDATA;
        if (isAllZero(buffer, d, UUID_LENGTH)
                || isAllZero(buffer, (short) (d + UUID_LENGTH), CURRENCY_LENGTH)
                || isAllZero(buffer, (short) (d + UUID_LENGTH + CURRENCY_LENGTH), PROGRAM_ID_LENGTH)
                || (buffer[(short) (d + UUID_LENGTH + CURRENCY_LENGTH + PROGRAM_ID_LENGTH)] & 0x80) != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (programBound && Util.arrayCompare(buffer, (short) (d + UUID_LENGTH + CURRENCY_LENGTH),
                programId, ZERO, PROGRAM_ID_LENGTH) != 0) {
            ISOException.throwIt(SW_ERROR_PROGRAM_ALREADY_BOUND);
        }
        Util.arrayCopyNonAtomic(buffer, d, personalizeStage, ZERO, PERSONALIZE_IDENTITY_LENGTH);
        stageState[0] = STAGE_IDENTITY;
    }

    /** PERSONALIZE part B: stages the issuer public key (only for cards not bound at install). */
    private void personalizeIssuerKey(byte[] buffer, short dataLength) {
        // programBound wins over the stage check: a card bound at install refuses
        // an issuer key outright (0x623B), even before any part A (spec §8.3 P8).
        if (programBound) {
            ISOException.throwIt(SW_ERROR_PROGRAM_ALREADY_BOUND);
        }
        if ((stageState[0] & STAGE_IDENTITY) == 0) {
            ISOException.throwIt(SW_ERROR_PERSONALIZE_SEQUENCE);
        }
        if (dataLength != PUB_KEY_LENGTH && dataLength != P384_PUB_KEY_LENGTH) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        boolean p384 = dataLength == P384_PUB_KEY_LENGTH;
        if (p384) {
            failIfNoP384();                                                // 0x623D
        }
        if (buffer[ISO7816.OFFSET_CDATA] != (byte) 0x04) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (p384) {
            // The P-384 issuer key object doubles as the place a staged key is
            // checked and verified against: it is read as the trust root only
            // while issuerAlg says P-384, which is written with programBound,
            // and part B never runs on a bound card. Until then its content is
            // whatever the last ceremony staged, and nothing uses it.
            issuerPubKey384.setW(buffer, ISO7816.OFFSET_CDATA, P384_PUB_KEY_LENGTH); // CryptoException -> 0x6683
        } else {
            tempPubKey.setW(buffer, ISO7816.OFFSET_CDATA, PUB_KEY_LENGTH); // CryptoException -> 0x6683
        }
        Util.arrayCopyNonAtomic(buffer, ISO7816.OFFSET_CDATA, personalizeStage,
                PERSONALIZE_IDENTITY_LENGTH, dataLength);
        // A repeated part B replaces the staged key, and its kind with it
        stageState[0] = p384 ? (byte) (STAGE_IDENTITY | STAGE_ISSUER_KEY | STAGE_ISSUER_P384)
                : (byte) (STAGE_IDENTITY | STAGE_ISSUER_KEY);
    }

    /** PERSONALIZE part C: verifies the certificate over the staged identity and commits. */
    private void personalizeCertificate(byte[] buffer, short dataLength) {
        if ((stageState[0] & STAGE_IDENTITY) == 0
                || (!programBound && (stageState[0] & STAGE_ISSUER_KEY) == 0)) {
            ISOException.throwIt(SW_ERROR_PERSONALIZE_SEQUENCE);
        }
        // The issuer's curve decides the certificate: its size, the version
        // byte of the message and the hash. A certificate of the other kind
        // does not verify (0x6677).
        boolean p384 = programBound ? issuerAlg == ISSUER_ALG_P384
                : (stageState[0] & STAGE_ISSUER_P384) != 0;
        short maxCertLength = p384 ? MAX_SIG_LENGTH_384 : MAX_SIG_LENGTH;
        if (dataLength < MIN_DER_SIG_LENGTH || dataLength > maxCertLength) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if (derSigLength(buffer, ISO7816.OFFSET_CDATA, maxCertLength) != dataLength) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        // CERT message over the staged identity and the card's OWN public key
        buildCertMessage(p384 ? CERT_VERSION_P384 : CERT_VERSION,
                personalizeStage, (short) (UUID_LENGTH + CURRENCY_LENGTH),
                personalizeStage, ZERO,
                personalizeStage, UUID_LENGTH,
                null, ZERO);
        boolean certified;
        if (p384) {
            if (!programBound) {
                // Always re-set from the stage (see personalizeIssuerKey)
                issuerPubKey384.setW(personalizeStage, PERSONALIZE_IDENTITY_LENGTH, P384_PUB_KEY_LENGTH);
            }
            certified = verifySig384(scratchpad, ZERO, CERT_MESSAGE_LENGTH,
                    buffer, ISO7816.OFFSET_CDATA, dataLength, issuerPubKey384);
        } else {
            PublicKey issuer;
            if (programBound) {
                issuer = issuerPubKey;
            } else {
                // Always re-set from the stage: tempPubKey is shared with VERIFY_TRANSFER_V2
                tempPubKey.setW(personalizeStage, PERSONALIZE_IDENTITY_LENGTH, PUB_KEY_LENGTH);
                issuer = tempPubKey;
            }
            certified = verifySig(scratchpad, ZERO, CERT_MESSAGE_LENGTH,
                    buffer, ISO7816.OFFSET_CDATA, dataLength, issuer);
        }
        if (!certified) {
            ISOException.throwIt(Constants.SW_ERROR_CARD_DATA_SIGNATURE_INVALID); // 0x6677
        }

        // Cross-signatures of the two card keys over the identity about to be
        // committed, made and stored BEFORE the transaction: signing is slow, and
        // the two slots stay out of the commit buffer. They are not part of the
        // atomic commit and do not need to be: GET_STELLAR_KEY reports them only
        // once `personalized` is set, part C cannot run again after that, and a
        // ceremony that fails or tears here leaves slots the next one overwrites.
        // A signing failure fails part C (0x6683): the card is never personalized
        // with a Stellar key it cannot prove.
        if (stellarKey != null && stellarKey.isKeyReady()) {
            signStellarBinding();
        }
        // The same for the P-384 authentication key, under the same rule:
        // GET_AUTH_KEY reports its two slots only once `personalized` is set,
        // so they become visible with the identity they were made over or not
        // at all, and a failure here fails part C.
        if (authPublicKey != null) {
            signAuthBinding();
        }

        JCSystem.beginTransaction();
        Util.arrayCopy(personalizeStage, ZERO, accountId, ZERO, UUID_LENGTH);
        Util.arrayCopy(personalizeStage, UUID_LENGTH, currency, ZERO, CURRENCY_LENGTH);
        Util.arrayCopy(personalizeStage, (short) (UUID_LENGTH + CURRENCY_LENGTH),
                programId, ZERO, PROGRAM_ID_LENGTH);
        // Replacement floor: envelopes the lost card already accepted can never re-verify here
        Util.arrayCopy(personalizeStage, (short) (UUID_LENGTH + CURRENCY_LENGTH + PROGRAM_ID_LENGTH),
                lastReceiveCounter, ZERO, INT32_LENGTH);
        if (!programBound) {
            if (p384) {
                // issuerPubKey384 already holds the staged key the certificate
                // verified under; this byte is what makes it the trust root.
                issuerAlg = ISSUER_ALG_P384;
            } else {
                issuerPubKey.setW(personalizeStage, PERSONALIZE_IDENTITY_LENGTH, PUB_KEY_LENGTH);
                issuerAlg = ISSUER_ALG_P256;
            }
            programBound = true;
        }
        Util.arrayFillNonAtomic(cardCert, ZERO, MAX_SIG_LENGTH_384, (byte) 0);
        Util.arrayCopy(buffer, ISO7816.OFFSET_CDATA, cardCert, ZERO, dataLength);
        personalized = true; // LAST write: a tear before this leaves the card unpersonalized
        JCSystem.commitTransaction();

        stageState[0] = 0;
        Util.arrayFillNonAtomic(personalizeStage, ZERO, PERSONALIZE_STAGE_LENGTH, (byte) 0);
    }

    /**
     * TERMINATE (CLA 0x84, INS 0x73, C-DEC required): irreversibly disables the
     * card. The 16-byte payload must equal the card's accountId (binds the
     * operator to the card in the reader). Every signing key (P-256, Stellar
     * and P-384) is cleared so signing is impossible even if a guard were missed;
     * public reads stay available.
     */
    private void processTerminate(byte[] buffer, short dataLength) {
        failIfNoCdec();                                                    // 0x6982
        failIfDefaultKeys();                                               // 0x6236
        if (dataLength != UUID_LENGTH) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if (Util.arrayCompare(buffer, ISO7816.OFFSET_CDATA, accountId, ZERO, UUID_LENGTH) != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);                  // 0x6A80
        }
        JCSystem.beginTransaction();
        terminated = true;
        JCSystem.commitTransaction();
        if (cardECPrivateKey != null) {
            cardECPrivateKey.clearKey();
        }
        if (stellarKey != null) {
            stellarKey.clearKey();
        }
        if (authPrivateKey != null) {
            authPrivateKey.clearKey();
        }
    }

    // ------------------------------------------------------------------
    // Transfers
    // ------------------------------------------------------------------

    /**
     * Read-only eligibility check for PIN-less transfers: true when the PIN field
     * is all zeros, the amount is within the PIN-less limit, and the consecutive
     * PIN-less counter has headroom. Deliberately does NOT increment the counter —
     * signTransferV2() commits the increment atomically with the balance mutation,
     * so failed or torn transfers never burn PIN-less budget.
     */
    private boolean isPINlessEligible(byte[] buffer) {
        if (Util.arrayCompare(buffer, ISO7816.OFFSET_CDATA, FOUR_ZERO_PIN, ZERO, USER_PIN_LENGTH) == 0) {
            TransactionParser.getAmount(buffer, OFFSET_SIGNABLE, tempAmount);
            if (ArrayUtil.unsignedByteArrayCompare(tempAmount, ZERO, PINLESS_LIMIT, ZERO, INT64_LENGTH) <= 0 &&
                    howManyPINless < MAX_PINLESS_TRANSFERS) {
                return true;
            }
            // an all-zero PIN field outside the PIN-less limits requires a real PIN
            ISOException.throwIt(SW_ERROR_PIN_REQUIRED);
        }
        return false;
    }

    /** Sends the applet version (major, minor, git rev count, git hash) as response bytes. */
    private void sendVersion(APDU apdu) {
        scratchpad[0] = (byte) ((MAJOR_VERSION >> 8) & 0xff);
        scratchpad[1] = (byte) (MAJOR_VERSION & 0xff);

        scratchpad[2] = (byte) ((MINOR_VERSION >> 8) & 0xff);
        scratchpad[3] = (byte) (MINOR_VERSION & 0xff);

        scratchpad[4] = (byte) ((GIT_REV_LIST >> 8) & 0xff);
        scratchpad[5] = (byte) (GIT_REV_LIST & 0xff);

        Util.arrayCopy(GIT_HASH_SHORT, ZERO, scratchpad, (short) 6, (short) GIT_HASH_SHORT.length);
        sendBytes(apdu, scratchpad, ZERO, (short) (2 + 2 + 2 + GIT_HASH_SHORT.length));
    }

    /**
     * Validates the user PIN from the APDU buffer. On failure, throws an ISOException
     * encoding the number of remaining tries in the status word. On success, resets
     * the PIN-less transfer counter.
     */
    private boolean validatePIN(byte[] buffer, short offset, byte length) {
        if (!userPIN.check(buffer, offset, length)) {
            short triesRemaining = userPIN.getTriesRemaining();
            // The last nibble of return code is number of remaining tries
            ISOException.throwIt((short) (SW_PIN_FAILED + triesRemaining));
        }
        // reset howManyPINless
        howManyPINless = 0;
        return true;
    }

    /**
     * Signs a bridge-issued authentication challenge with the card's EC key.
     * The signed message is AUTH_DOMAIN_TAG ("IMPALA-AUTH:", 12 bytes) ||
     * accountId(16) || challenge(8..=64) — the pinned card-auth contract; the
     * bridge /auth/card verifier (CARD_AUTH_DOMAIN_PREFIX in
     * impala-bridge/src/constants.rs) checks exactly those bytes.
     * Challenges outside 8..=64 bytes are rejected with 0x6700.
     *
     * <p>With {@code pinProof} (P1=0x01) the tag is AUTH_PIN_DOMAIN_TAG
     * ("IMPALA-APIN:") instead: the same layout, a different statement. The
     * dispatcher lets that form through only while the user PIN is verified,
     * so a signature under that tag says so (CARD_PIN_PROOF_DOMAIN_PREFIX on
     * the bridge). The two tags differ in their bytes, so neither signature
     * can stand in for the other.</p>
     *
     * <p>With {@code p384} (SIGN_AUTH_384) the same message is signed with the
     * card's P-384 authentication key and SHA-384 instead. The message is
     * always built here, from a tag, the card's account id and the challenge:
     * neither key signs a value the host supplies whole.</p>
     */
    private void signAuth(APDU apdu, byte[] buffer, short dataLength, boolean pinProof, boolean p384) {
        if (dataLength < MIN_AUTH_CHALLENGE_LENGTH || dataLength > MAX_AUTH_CHALLENGE_LENGTH) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        Util.arrayCopyNonAtomic(pinProof ? AUTH_PIN_DOMAIN_TAG : AUTH_DOMAIN_TAG, ZERO,
                scratchpad, ZERO, AUTH_DOMAIN_TAG_LENGTH);
        Util.arrayCopyNonAtomic(accountId, ZERO, scratchpad, AUTH_DOMAIN_TAG_LENGTH, UUID_LENGTH);
        Util.arrayCopyNonAtomic(buffer, ISO7816.OFFSET_CDATA, scratchpad,
                (short) (AUTH_DOMAIN_TAG_LENGTH + UUID_LENGTH), dataLength);
        short messageLength = (short) (AUTH_DOMAIN_TAG_LENGTH + UUID_LENGTH + dataLength);
        if (p384) {
            // At most 92 message bytes: the signature goes behind them
            short sigLength = signWithAuthKey(scratchpad, ZERO, messageLength, scratchpad, OFFSET_PROOF_SCRATCH);
            sendBytes(apdu, scratchpad, OFFSET_PROOF_SCRATCH, sigLength);
            return;
        }
        short sigLength = signWithMyKey(scratchpad, ZERO, messageLength);
        sendBytes(apdu, sigBuffer, ZERO, sigLength);
    }

    /**
     * SIGN_SEP10 (CLA 0x00, INS 0x38): signs a SEP-10 challenge transaction with
     * the card's Stellar key. The transaction arrives in parts because it does
     * not fit one APDU:
     * <ul>
     *   <li>P1=0x00 BEGIN: networkId(32) ‖ first transaction bytes; discards any
     *       earlier stage</li>
     *   <li>P1=0x01 CONTINUE: more transaction bytes</li>
     *   <li>P1=0x02 FINISH: the last bytes (may be none); validates the whole
     *       transaction ({@link Sep10#validate}), computes
     *       SHA-256(networkId ‖ ENVELOPE_TYPE_TX ‖ transaction) and returns the
     *       64-byte Ed25519 signature of that hash</li>
     * </ul>
     * 0x6985 for CONTINUE / FINISH without BEGIN; 0x6700 for a BEGIN without a
     * full network id or more than 640 transaction bytes; 0x6A86 for another P1
     * or a non-zero P2. The card hashes what it validated: the host never
     * supplies the value that is signed. Any failure discards the stage, and a
     * signature consumes it.
     */
    private void signSep10(APDU apdu, byte[] buffer, short dataLength, boolean staging) {
        // process() has already taken the stage out of service (`staging` says
        // whether one was in progress): whatever this method throws, nothing
        // stays staged. Only the two successful returns below put it back.
        byte p1 = buffer[ISO7816.OFFSET_P1];
        if (buffer[ISO7816.OFFSET_P2] != (byte) 0x00
                || (p1 != P1_SEP10_BEGIN && p1 != P1_SEP10_CONTINUE && p1 != P1_SEP10_FINISH)) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);              // 0x6A86
        }
        short staged;
        if (p1 == P1_SEP10_BEGIN) {
            if (dataLength <= NETWORK_ID_LENGTH) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);            // 0x6700
            }
            // One APDU carries at most 255 bytes: this cannot exceed the stage
            Util.arrayCopyNonAtomic(buffer, ISO7816.OFFSET_CDATA, sep10Stage, ZERO, dataLength);
            sep10State[SEP10_STATE_LENGTH] = (short) (dataLength - NETWORK_ID_LENGTH);
            sep10State[SEP10_STATE_ACTIVE] = 1;
            return;
        }
        if (!staging) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);     // 0x6985: no BEGIN
        }
        staged = sep10State[SEP10_STATE_LENGTH];
        if (dataLength > (short) (SEP10_MAX_TX_LENGTH - staged)) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);                // 0x6700
        }
        Util.arrayCopyNonAtomic(buffer, ISO7816.OFFSET_CDATA, sep10Stage,
                (short) (NETWORK_ID_LENGTH + staged), dataLength);
        staged += dataLength;
        if (p1 == P1_SEP10_CONTINUE) {
            sep10State[SEP10_STATE_LENGTH] = staged;
            sep10State[SEP10_STATE_ACTIVE] = 1;
            return;
        }

        // FINISH: the card's own verdict on the bytes, then its own hash of them.
        // The stage is not put back: one challenge, at most one signature.
        stellarKey.getPublicKey(scratchpad, ZERO);
        Sep10.validate(sep10Stage, NETWORK_ID_LENGTH, staged, scratchpad, ZERO);
        messageDigest.reset();
        messageDigest.update(sep10Stage, ZERO, NETWORK_ID_LENGTH);
        messageDigest.update(ENVELOPE_TYPE_TX, ZERO, (short) 4);
        messageDigest.doFinal(sep10Stage, NETWORK_ID_LENGTH, staged, hashBuffer, ZERO);
        stellarKey.sign(hashBuffer, ZERO, HASH_LENGTH, scratchpad, ZERO);
        sendBytes(apdu, scratchpad, ZERO, ED25519_SIG_LENGTH);
    }

    /**
     * Makes and stores the two cross-signatures over the identity staged by
     * PERSONALIZE part A (the account id about to be committed) and this card's
     * id and keys: stellarProofSig is the Stellar key's signature over SKEY
     * message 0x02, and stellarBindingSig the P-256 key's DER signature over
     * SKEY message 0x01 in a zero-padded 72-byte slot. The second says "this
     * card vouches for this Stellar key"; the first is proof of possession of
     * the Stellar key, bound to the account and the card, so the address
     * cannot be registered under another account or card.
     */
    private void signStellarBinding() {
        buildKeyMessageHeader(SKEY_DOMAIN_TAG, SKEY_PROOF_VERSION);
        cardECPublicKey.getW(scratchpad, KEY_MESSAGE_HEADER_LENGTH);
        stellarKey.sign(scratchpad, ZERO, SKEY_PROOF_MESSAGE_LENGTH, scratchpad, OFFSET_PROOF_SCRATCH);
        Util.arrayCopyNonAtomic(scratchpad, OFFSET_PROOF_SCRATCH, stellarProofSig, ZERO, ED25519_SIG_LENGTH);

        buildKeyMessageHeader(SKEY_DOMAIN_TAG, SKEY_BINDING_VERSION);
        stellarKey.getPublicKey(scratchpad, KEY_MESSAGE_HEADER_LENGTH);
        Util.arrayFillNonAtomic(sigBuffer, ZERO, MAX_SIG_LENGTH, (byte) 0);
        signWithMyKey(scratchpad, ZERO, SKEY_BINDING_MESSAGE_LENGTH);
        Util.arrayCopyNonAtomic(sigBuffer, ZERO, stellarBindingSig, ZERO, MAX_SIG_LENGTH);
    }

    /**
     * Makes and stores the two cross-signatures of the P-384 authentication
     * key (docs/pqc-p384.md, section 4.3), over the identity staged by
     * PERSONALIZE part A and this card's id and keys: authProofSig is the
     * authentication key's DER signature over AKEY message 0x02 (ECDSA /
     * SHA-384, zero-padded 104-byte slot) and authBindingSig the P-256 key's
     * DER signature over AKEY message 0x01 (ECDSA / SHA-256, zero-padded
     * 72-byte slot). The second is the certified key vouching for the
     * authentication key; the first is proof of possession, bound to the
     * account and the card, so the key cannot be registered under another.
     */
    private void signAuthBinding() {
        buildKeyMessageHeader(AKEY_DOMAIN_TAG, AKEY_PROOF_VERSION);
        cardECPublicKey.getW(scratchpad, KEY_MESSAGE_HEADER_LENGTH);
        short proofLength = signWithAuthKey(scratchpad, ZERO, AKEY_PROOF_MESSAGE_LENGTH,
                scratchpad, OFFSET_PROOF_SCRATCH);
        Util.arrayFillNonAtomic(authProofSig, ZERO, MAX_SIG_LENGTH_384, (byte) 0);
        Util.arrayCopyNonAtomic(scratchpad, OFFSET_PROOF_SCRATCH, authProofSig, ZERO, proofLength);

        buildKeyMessageHeader(AKEY_DOMAIN_TAG, AKEY_BINDING_VERSION);
        authPublicKey.getW(scratchpad, KEY_MESSAGE_HEADER_LENGTH);
        Util.arrayFillNonAtomic(sigBuffer, ZERO, MAX_SIG_LENGTH, (byte) 0);
        signWithMyKey(scratchpad, ZERO, AKEY_BINDING_MESSAGE_LENGTH);
        Util.arrayCopyNonAtomic(sigBuffer, ZERO, authBindingSig, ZERO, MAX_SIG_LENGTH);
    }

    /** scratchpad[0..45) := tag ‖ version ‖ staged accountId ‖ cardId (the SKEY and AKEY messages). */
    private void buildKeyMessageHeader(byte[] tag, byte version) {
        Util.arrayCopyNonAtomic(tag, ZERO, scratchpad, ZERO, DOMAIN_TAG_LENGTH);
        scratchpad[DOMAIN_TAG_LENGTH] = version;
        Util.arrayCopyNonAtomic(personalizeStage, ZERO, scratchpad, (short) (DOMAIN_TAG_LENGTH + 1), UUID_LENGTH);
        Util.arrayCopyNonAtomic(cardId, ZERO, scratchpad,
                (short) (DOMAIN_TAG_LENGTH + 1 + UUID_LENGTH), UUID_LENGTH);
    }

    /**
     * Signs an outgoing transfer (SIGN_TRANSFER_V2). The card signs the 89-byte
     * XFER message ("IMPALA-XFER:" ‖ 0x01 ‖ programId ‖ signable) — never the bare
     * signable — and debits atomically with the idempotency record. The
     * response is sig(72 slot) ‖ pubkey(65) ‖ cardCert slot, assembled into a
     * zero-filled scratchpad: 209 bytes with the 72-byte certificate slot of a
     * P-256 issuer, 241 with the 104-byte slot of a P-384 one. The signature is
     * the P-256 key's under either issuer.
     *
     * Checks, in order: sender is me (0x6231); recipient is not me (0x6232);
     * currency matches unconditionally (0x6229); amount non-zero (0x6239) and
     * covered (0x6224); counter positive (0x6233); send sequence (dateTime) MSB
     * clear and strictly greater than the last committed one (0x6238).
     *
     * @param pinless true when this transfer was authorized PIN-less; the
     *                PIN-less counter is then incremented atomically with the
     *                balance mutation (tearing-safe)
     */
    private void signTransferV2(byte[] buffer, boolean pinless) {
        if (Util.arrayCompare(buffer, (short) (OFFSET_SIGNABLE + TransactionParser.OFFSET_SENDER),
                accountId, ZERO, UUID_LENGTH) != 0) {
            ISOException.throwIt(SW_ERROR_WRONG_SENDER);
        }
        if (Util.arrayCompare(buffer, (short) (OFFSET_SIGNABLE + TransactionParser.OFFSET_RECIPIENT),
                accountId, ZERO, UUID_LENGTH) == 0) {
            ISOException.throwIt(SW_ERROR_WRONG_RECIPIENT);
        }
        if (Util.arrayCompare(buffer, (short) (OFFSET_SIGNABLE + TransactionParser.OFFSET_CURRENCY),
                currency, ZERO, CURRENCY_LENGTH) != 0) {
            ISOException.throwIt(Constants.SW_ERROR_WRONG_CURRENCY);
        }

        TransactionParser.getAmount(buffer, OFFSET_SIGNABLE, tempAmount);
        if (isAllZero(tempAmount, ZERO, INT64_LENGTH)) {
            ISOException.throwIt(SW_ERROR_ZERO_AMOUNT);
        }
        if (!checkAmount(tempAmount)) {
            ISOException.throwIt(SW_INSUFFICIENT_FUNDS); // 0x6224
        }

        // The card never chooses the recipient counter, but refuses one no receiver
        // could ever accept (it would only burn a debit).
        TransactionParser.getCounter(buffer, OFFSET_SIGNABLE, tempCounter);
        if (isNegative(tempCounter) || ArrayUtil.isZero(tempCounter)) {
            ISOException.throwIt(SW_ERROR_TRANSFER_COUNTER_INVALID);
        }

        // Send sequence: dateTime is a strictly increasing 63-bit per-sender
        // sequence, never a trusted timestamp.
        if ((buffer[OFFSET_SIGNABLE] & 0x80) != 0
                || ArrayUtil.unsignedByteArrayCompare(buffer, OFFSET_SIGNABLE,
                        lastSentSignable, ZERO, INT64_LENGTH) <= 0) {
            ISOException.throwIt(SW_ERROR_SEND_SEQUENCE_INVALID);
        }

        buildXferMessage(buffer, OFFSET_SIGNABLE);
        Util.arrayFillNonAtomic(sigBuffer, ZERO, MAX_SIG_LENGTH, (byte) 0);
        signWithMyKey(scratchpad, ZERO, XFER_MESSAGE_LENGTH);

        JCSystem.beginTransaction();
        subtractFromBalance(tempAmount);
        if (pinless) {
            // Committed atomically with the balance mutation: a torn or failed
            // transfer burns no PIN-less budget (see isPINlessEligible)
            howManyPINless++;
        }
        Util.arrayCopy(buffer, OFFSET_SIGNABLE, lastSentSignable, ZERO, SIGNABLE_LENGTH);
        Util.arrayCopy(sigBuffer, ZERO, lastSentSig, ZERO, MAX_SIG_LENGTH);
        JCSystem.commitTransaction();

        buildTransferResponse(sigBuffer);
    }

    /**
     * Verifies and accepts an incoming transfer (VERIFY_TRANSFER_V2) in two phases:
     * <ul>
     *   <li>P1=0x00: stages the 60-byte signable</li>
     *   <li>P1=0x01: takes the tail (sig ‖ pubkey ‖ certificate) in the size of this
     *       card's own issuer: 209 bytes under a P-256 issuer, 241 under a P-384
     *       one (0x6C02 for the other; cards of the two do not transact). Cheap
     *       checks first (lengths, DER headers, identities, currency, amount,
     *       counter rule, overflow-checked credit), then the certificate under
     *       the card's OWN issuer key over the CERT message rebuilt from its own
     *       programId, the signable's sender and currency, and the tail pubkey
     *       (0x0022), then the transfer signature over the XFER message under
     *       the tail pubkey (0x0023). Nothing mutates before the transaction;
     *       the credit, the counter and the transfer digest commit together.</li>
     * </ul>
     * No PIN is required to receive; the trust root is issuerPubKey, not the holder.
     */
    private void verifyTransferV2(byte[] buffer, short dataLength) {
        byte p1 = buffer[ISO7816.OFFSET_P1];
        if (p1 == (byte) 0x00) {
            if (dataLength != SIGNABLE_LENGTH) {
                ISOException.throwIt(SW_ERROR_WRONG_SIGNABLE_LENGTH); // 0x6226
            }
            Util.arrayCopyNonAtomic(buffer, ISO7816.OFFSET_CDATA, signableBuffer, ZERO, SIGNABLE_LENGTH);
            verifyStage[0] = 1;
            return;
        }
        if (p1 != (byte) 0x01) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2); // 0x6A86
        }

        boolean p384 = issuerAlg == ISSUER_ALG_P384;
        if (dataLength != transferResponseLength()) {
            ISOException.throwIt(SW_ERROR_WRONG_TAIL_LENGTH); // 0x6C02
        }
        if (verifyStage[0] != 1) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED); // 0x6985: no staged signable
        }
        short sigOffset = ISO7816.OFFSET_CDATA;
        short pubOffset = (short) (ISO7816.OFFSET_CDATA + MAX_SIG_LENGTH);
        short certOffset = (short) (pubOffset + PUB_KEY_LENGTH);
        short sigLength = derSigLength(buffer, sigOffset, MAX_SIG_LENGTH);
        short certLength = derSigLength(buffer, certOffset, p384 ? MAX_SIG_LENGTH_384 : MAX_SIG_LENGTH);
        if (buffer[pubOffset] != (byte) 0x04) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }

        // Identities: the sender is NOT this card, the recipient IS this card
        if (Util.arrayCompare(signableBuffer, TransactionParser.OFFSET_SENDER,
                accountId, ZERO, UUID_LENGTH) == 0) {
            ISOException.throwIt(SW_ERROR_WRONG_SENDER);
        }
        if (Util.arrayCompare(signableBuffer, TransactionParser.OFFSET_RECIPIENT,
                accountId, ZERO, UUID_LENGTH) != 0) {
            ISOException.throwIt(SW_ERROR_WRONG_RECIPIENT);
        }
        if (Util.arrayCompare(signableBuffer, TransactionParser.OFFSET_CURRENCY,
                currency, ZERO, CURRENCY_LENGTH) != 0) {
            ISOException.throwIt(Constants.SW_ERROR_WRONG_CURRENCY);
        }

        TransactionParser.getAmount(signableBuffer, ZERO, tempAmount);
        if (isAllZero(tempAmount, ZERO, INT64_LENGTH)) {
            ISOException.throwIt(SW_ERROR_ZERO_AMOUNT);
        }

        // Replay protection: ONE strictly increasing counter stream per receiving
        // card (all senders), bounded forward jump. See checkReceiveCounter.
        TransactionParser.getCounter(signableBuffer, ZERO, tempCounter);
        checkReceiveCounter();

        // Overflow-checked credit BEFORE the transaction (jcardsim never rolls back)
        computeCredit(tempAmount);

        tempPubKey.setW(buffer, pubOffset, PUB_KEY_LENGTH); // CryptoException -> 0x6683

        // Certificate first: the issuer certified THIS key for THIS program, for
        // exactly the signable's sender UUID and currency.
        buildCertMessage(p384 ? CERT_VERSION_P384 : CERT_VERSION,
                programId, ZERO,
                signableBuffer, TransactionParser.OFFSET_SENDER,
                signableBuffer, TransactionParser.OFFSET_CURRENCY,
                buffer, pubOffset);
        if (!(p384
                ? verifySig384(scratchpad, ZERO, CERT_MESSAGE_LENGTH,
                        buffer, certOffset, certLength, issuerPubKey384)
                : verifySig(scratchpad, ZERO, CERT_MESSAGE_LENGTH,
                        buffer, certOffset, certLength, issuerPubKey))) {
            ISOException.throwIt(SW_ERROR_KEY_VERIFICATION_FAILED); // 0x0022
        }

        // Then the transfer signature over the tagged XFER message
        buildXferMessage(signableBuffer, ZERO);
        if (!verifySig(scratchpad, ZERO, XFER_MESSAGE_LENGTH,
                buffer, sigOffset, sigLength, tempPubKey)) {
            ISOException.throwIt(SW_ERROR_SIGNATURE_VERIFICATION_FAILED); // 0x0023
        }
        messageDigest.doFinal(scratchpad, ZERO, XFER_MESSAGE_LENGTH, hashBuffer, ZERO);

        // Credit, counter and transfer digest advance in ONE transaction: a tear
        // can never credit without consuming the counter (or vice versa).
        JCSystem.beginTransaction();
        Util.arrayCopy(tempBalance, ZERO, myBalance, ZERO, INT64_LENGTH);
        Util.arrayCopy(tempCounter, ZERO, lastReceiveCounter, ZERO, INT32_LENGTH);
        Util.arrayCopy(hashBuffer, ZERO, lastReceiveDigest, ZERO, HASH_LENGTH);
        JCSystem.commitTransaction();

        // Consume the staged signable: a repeated P1=0x01 tail must not be able
        // to re-verify against it within the same session.
        Util.arrayFillNonAtomic(signableBuffer, ZERO, SIGNABLE_LENGTH, (byte) 0);
        verifyStage[0] = 0;
    }

    /**
     * Exact receive accept rule on tempCounter vs lastReceiveCounter (L, J = 1024):
     * accept iff MSB clear, c != 0, c > L and c <= min(L + J, 0x7FFFFFFF).
     * c <= 0 or c <= L -> 0x6233 (stale / replay); c - L > J -> 0x623A (allocator
     * ahead: the terminal must re-read GET_RECEIVE_STATE).
     */
    private void checkReceiveCounter() {
        if (isNegative(tempCounter) || ArrayUtil.isZero(tempCounter)
                || ArrayUtil.unsignedByteArrayCompare(tempCounter, ZERO,
                        lastReceiveCounter, ZERO, INT32_LENGTH) <= 0) {
            ISOException.throwIt(SW_ERROR_TRANSFER_COUNTER_INVALID);
        }
        Util.arrayCopyNonAtomic(lastReceiveCounter, ZERO, tempLimit, ZERO, INT32_LENGTH);
        ArrayUtil.addUnsignedShort(tempLimit, MAX_COUNTER_JUMP); // L + 1024, carry propagated
        if (isNegative(tempLimit)) {
            // clamp to 0x7FFFFFFF
            tempLimit[0] = (byte) 0x7F;
            tempLimit[1] = (byte) 0xFF;
            tempLimit[2] = (byte) 0xFF;
            tempLimit[3] = (byte) 0xFF;
        }
        if (ArrayUtil.unsignedByteArrayCompare(tempCounter, ZERO, tempLimit, ZERO, INT32_LENGTH) > 0) {
            ISOException.throwIt(SW_ERROR_TRANSFER_COUNTER_JUMP);
        }
    }

    /** tempBalance := myBalance + amount; 0x6984 on carry-out. Called BEFORE beginTransaction. */
    private void computeCredit(byte[] amount) {
        short carry = 0;
        for (short i = (short) (INT64_LENGTH - 1); i >= 0; i--) {
            short r = (short) ((myBalance[i] & 0xFF) + (amount[i] & 0xFF) + carry);
            tempBalance[i] = (byte) r;
            carry = (short) ((r >> 8) & 1);
        }
        if (carry != 0) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID); // balance overflow
        }
    }

    // ------------------------------------------------------------------
    // Message builders / parsers
    // ------------------------------------------------------------------

    /**
     * 0x30 LL ...; returns the total DER length; 0x6A80 unless 8 <= len <= max
     * (72 for a P-256 signature, 104 for a P-384 one: LL is a single byte in
     * both). The slot check is the caller's.
     */
    private short derSigLength(byte[] b, short off, short max) {
        if (b[off] != (byte) 0x30) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        short len = (short) ((b[(short) (off + 1)] & 0xFF) + TAG_LENGTH_LENGTH);
        if (len < MIN_DER_SIG_LENGTH || len > max) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        return len;
    }

    private static boolean isAllZero(byte[] b, short off, short len) {
        for (short i = 0; i < len; i++) {
            if (b[(short) (off + i)] != 0) {
                return false;
            }
        }
        return true;
    }

    /** True when any of ENC/MAC/DEK at b[off..off+48) equals the GP default key. */
    private static boolean containsDefaultScp03Key(byte[] b, short off) {
        return Util.arrayCompare(b, off, DEFAULT_SCP03_KEY, ZERO, (short) 16) == 0
                || Util.arrayCompare(b, (short) (off + 16), DEFAULT_SCP03_KEY, ZERO, (short) 16) == 0
                || Util.arrayCompare(b, (short) (off + 32), DEFAULT_SCP03_KEY, ZERO, (short) 16) == 0;
    }

    /** scratchpad[0..89) := XFER_DOMAIN_TAG ‖ 0x01 ‖ programId ‖ src[srcOff..+60). */
    private void buildXferMessage(byte[] src, short srcOff) {
        Util.arrayCopyNonAtomic(XFER_DOMAIN_TAG, ZERO, scratchpad, ZERO, DOMAIN_TAG_LENGTH);
        scratchpad[DOMAIN_TAG_LENGTH] = TRANSFER_PROTOCOL_VERSION;
        Util.arrayCopyNonAtomic(programId, ZERO, scratchpad, (short) (DOMAIN_TAG_LENGTH + 1), PROGRAM_ID_LENGTH);
        Util.arrayCopyNonAtomic(src, srcOff, scratchpad,
                (short) (DOMAIN_TAG_LENGTH + 1 + PROGRAM_ID_LENGTH), SIGNABLE_LENGTH);
    }

    /**
     * scratchpad[0..114) := CERT_DOMAIN_TAG ‖ version ‖ prog ‖ acct ‖ cur ‖ pub65.
     * The version follows the issuer's curve: 0x01 for P-256, 0x02 for P-384.
     * {@code pub == null} uses the card's OWN public key (PERSONALIZE part C).
     */
    private void buildCertMessage(byte version, byte[] prog, short progOff,
            byte[] acct, short acctOff,
            byte[] cur, short curOff,
            byte[] pub, short pubOff) {
        Util.arrayCopyNonAtomic(CERT_DOMAIN_TAG, ZERO, scratchpad, ZERO, DOMAIN_TAG_LENGTH);
        scratchpad[DOMAIN_TAG_LENGTH] = version;
        Util.arrayCopyNonAtomic(prog, progOff, scratchpad, (short) 13, PROGRAM_ID_LENGTH);
        Util.arrayCopyNonAtomic(acct, acctOff, scratchpad, (short) 29, UUID_LENGTH);
        Util.arrayCopyNonAtomic(cur, curOff, scratchpad, (short) 45, CURRENCY_LENGTH);
        if (pub == null) {
            cardECPublicKey.getW(scratchpad, (short) 49);
        } else {
            Util.arrayCopyNonAtomic(pub, pubOff, scratchpad, (short) 49, PUB_KEY_LENGTH);
        }
    }

    /** The SIGN_TRANSFER_V2 response and VERIFY_TRANSFER_V2 tail of this card: 209 bytes, or 241 under a P-384 issuer. */
    private short transferResponseLength() {
        return issuerAlg == ISSUER_ALG_P384 ? TRANSFER_RESPONSE_LENGTH_P384 : TRANSFER_RESPONSE_LENGTH;
    }

    /** scratchpad[0..209 or 241) := sig72 ‖ pubkey65 ‖ cardCert slot (72 or 104), zero-filled first (no stale bytes). */
    private void buildTransferResponse(byte[] sig72) {
        Util.arrayFillNonAtomic(scratchpad, ZERO, TRANSFER_RESPONSE_LENGTH_P384, (byte) 0);
        Util.arrayCopyNonAtomic(sig72, ZERO, scratchpad, ZERO, MAX_SIG_LENGTH);
        cardECPublicKey.getW(scratchpad, MAX_SIG_LENGTH);
        Util.arrayCopyNonAtomic(cardCert, ZERO, scratchpad, (short) (MAX_SIG_LENGTH + PUB_KEY_LENGTH),
                issuerAlg == ISSUER_ALG_P384 ? MAX_SIG_LENGTH_384 : MAX_SIG_LENGTH);
    }

    /** GET_PERSONALIZATION flags byte. */
    private byte personalizationFlags() {
        byte f = 0;
        if (initialized) {
            f |= PFLAG_INITIALIZED;
        }
        if (programBound) {
            f |= PFLAG_PROGRAM_BOUND;
        }
        if (personalized) {
            f |= PFLAG_PERSONALIZED;
        }
        if (!scp03KeysCustom) {
            f |= PFLAG_SCP03_KEYS_DEFAULT;
        }
        if (pinProvisioned) {
            f |= PFLAG_PIN_PROVISIONED;
        }
        if (provisioningEnforced) {
            f |= PFLAG_PROVISIONING_ENFORCED;
        }
        if (terminated) {
            f |= PFLAG_TERMINATED;
        }
        if (stellarKey != null && stellarKey.hasPublicKey()) {
            f |= PFLAG_STELLAR_KEY;
        }
        return f;
    }

    // ------------------------------------------------------------------
    // PINs
    // ------------------------------------------------------------------

    /**
     * Updates the user PIN. Requires prior master PIN verification.
     * Rejects the all-zeros PIN (0000) as it is reserved for PIN-less transfers.
     */
    private void processUpdateUserPIN(byte[] buffer, short dataLength) {
        // SIGN_TRANSFER_V2 always checks exactly USER_PIN_LENGTH digits, so a PIN
        // stored with any other length could never verify again — every attempt
        // would burn a retry until the user PIN blocks. Enforce the same fixed
        // length the SCP03 provisioning path does.
        if (dataLength != USER_PIN_LENGTH) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if (Util.arrayCompare(buffer, ISO7816.OFFSET_CDATA, FOUR_ZERO_PIN, ZERO, USER_PIN_LENGTH) == 0) {
            ISOException.throwIt(SW_ERROR_PIN_REJECTED);
        }
        userPIN.update(buffer, ISO7816.OFFSET_CDATA, USER_PIN_LENGTH);
    }

    /**
     * SET_SIGN_IN_POLICY (INS 0x3A): the cardholder decides whether this card
     * needs the user PIN before it signs in (SIGN_AUTH, SIGN_SEP10). P1=0x01
     * turns the requirement on, P1=0x00 off; no data. Only a verified
     * cardholder may change it (0x6690, or 0x6985 without provisioned PINs),
     * and a requirement fixed at install (FLAG_INSTALL_SIGN_IN_PIN) is never
     * turned off (0x6985). One persistent byte: nothing to tear.
     */
    private void processSetSignInPolicy(byte[] buffer, short dataLength) {
        byte p1 = buffer[ISO7816.OFFSET_P1];
        if (buffer[ISO7816.OFFSET_P2] != (byte) 0x00
                || (p1 != P1_SIGN_IN_PIN_OFF && p1 != P1_SIGN_IN_PIN_ON)) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        if (dataLength != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        failIfUserPinNotVerified();
        if (p1 == P1_SIGN_IN_PIN_OFF && signInPinFixed) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        signInPinRequired = p1 == P1_SIGN_IN_PIN_ON;
    }

    /**
     * CHANGE_USER_PIN (INS 0x3B): the verified cardholder sets a new user PIN
     * (4 digit values 0..9; 0000 is refused, it is the PIN-less marker of
     * SIGN_TRANSFER_V2). The new PIN is not verified by having been set: the
     * session goes back to "not verified" and the try counter to its limit.
     */
    private void processChangeUserPIN(byte[] buffer, short dataLength) {
        if (buffer[ISO7816.OFFSET_P1] != (byte) 0x00 || buffer[ISO7816.OFFSET_P2] != (byte) 0x00) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        if (dataLength != USER_PIN_LENGTH) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        failIfUserPinNotVerified();
        for (short i = 0; i < USER_PIN_LENGTH; i++) {
            byte digit = buffer[(short) (ISO7816.OFFSET_CDATA + i)];
            if (digit < 0 || digit > 9) {
                ISOException.throwIt(SW_ERROR_PIN_REJECTED);
            }
        }
        if (Util.arrayCompare(buffer, ISO7816.OFFSET_CDATA, FOUR_ZERO_PIN, ZERO, USER_PIN_LENGTH) == 0) {
            ISOException.throwIt(SW_ERROR_PIN_REJECTED);
        }
        userPIN.update(buffer, ISO7816.OFFSET_CDATA, USER_PIN_LENGTH);
        // update() resets the validated flag on a conforming platform; reset()
        // makes it so on any other.
        userPIN.reset();
    }

    /**
     * Handles Verify Pin APDU (P2 selects the PIN; the data field is the PIN digits).
     */
    private void processVerifyPIN(byte[] buffer, short dataLength) {
        byte pinLength = (byte) dataLength;
        byte triesRemaining;
        byte pinType = buffer[ISO7816.OFFSET_P2];

        switch (pinType) {
            case P2_MASTER_PIN:
                if (!masterPIN.check(buffer, ISO7816.OFFSET_CDATA, pinLength)) {
                    triesRemaining = masterPIN.getTriesRemaining();
                    // The last nibble of return code is number of remaining tries
                    ISOException.throwIt((short) (SW_PIN_FAILED + triesRemaining));
                }
                break;
            case P2_USER_PIN:
                if (!userPIN.check(buffer, ISO7816.OFFSET_CDATA, pinLength)) {
                    triesRemaining = userPIN.getTriesRemaining();
                    // The last nibble of return code is number of remaining tries
                    ISOException.throwIt((short) (SW_PIN_FAILED + triesRemaining));
                }
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
    }

    // ------------------------------------------------------------------
    // Balance arithmetic
    // ------------------------------------------------------------------

    /** Returns true if the given amount is less than or equal to the current balance. */
    private boolean checkAmount(byte[] amount) {
        return ArrayUtil.unsignedByteArrayCompare(amount, ZERO, myBalance, ZERO, INT64_LENGTH) <= ZERO;
    }

    /** Subtracts an 8-byte unsigned amount from the on-card balance using byte-level arithmetic. */
    private void subtractFromBalance(byte[] amount) {
        short borrow = 0;
        for (short i = INT64_LENGTH - 1; i >= 0; i--) {
            short x = (short) (this.myBalance[i] & 0xFF);
            short y = (short) (amount[i] & 0xFF);
            short result = (short) (x - y - borrow);
            this.myBalance[i] = (byte) result;
            borrow = (short) ((result >> 8) & 1);
        }
        if (borrow != 0) {
            ISOException.throwIt(SW_INSUFFICIENT_FUNDS); // balance underflow
        }
    }

    // ------------------------------------------------------------------
    // Keys / crypto
    // ------------------------------------------------------------------

    /**
     * Generates a new secp256r1 EC key pair and stores it as the card's signing key.
     *
     * Keygen entropy is card-internal: per the JavaCard API, KeyPair.genKeyPair()
     * draws its randomness from the platform's own secure random source (TRNG/DRBG).
     * It does not — and cannot — consume the applet's host-seeded {@code randomData}
     * instance, so the INS_INITIALIZE host seed has no influence over the generated
     * private key.
     */
    private void createECKeypair() {
        KeyPair keyPair = SecP256r1.newKeyPair();
        keyPair.genKeyPair();

        cardECPrivateKey = (ECPrivateKey) keyPair.getPrivate();
        cardECPublicKey = (ECPublicKey) keyPair.getPublic();
    }

    /**
     * Generates the card's Stellar (Ed25519) key where the build and the
     * platform provide an engine. Like the P-256 key it is generated on the
     * card from the platform's own randomness and can be neither loaded nor
     * read. A platform that refuses any step leaves the card without a Stellar
     * key (flag 0x80 clear, 0x623C): INITIALIZE still succeeds and the card
     * works as a legacy card.
     */
    private void createStellarKey() {
        if (stellarKey == null) {
            return;
        }
        boolean generated = false;
        try {
            generated = stellarKey.generateKeyPair();
        } catch (Exception e) {
            generated = false;
        }
        if (!generated) {
            stellarKey = null;
        }
    }

    /**
     * Generates the card's P-384 authentication key where the platform has the
     * curve (docs/pqc-p384.md, section 4.1). Like the other two it is generated
     * on the card from the platform's own randomness and can be neither loaded
     * nor read. The new key signs and verifies one fixed message before the
     * card relies on it; the signature is discarded. A platform that refuses
     * any step, or whose two directions disagree, leaves the card without an
     * authentication key (policy bit 0x08 clear, 0x623D): INITIALIZE still
     * succeeds, and the card signs in with its P-256 key.
     */
    private void createAuthKey() {
        if (ecdsa384 == null) {
            return;
        }
        boolean usable = false;
        try {
            authKeyPair.genKeyPair();
            // The self-test message is the bare tag: 12 bytes, shorter than
            // every message a verifier accepts, and the signature never leaves
            // the card.
            ecdsa384.init(authKeyPair.getPrivate(), Signature.MODE_SIGN);
            short sigLength = ecdsa384.sign(AKEY_DOMAIN_TAG, ZERO, DOMAIN_TAG_LENGTH, scratchpad, ZERO);
            ecdsa384.init(authKeyPair.getPublic(), Signature.MODE_VERIFY);
            usable = ecdsa384.verify(AKEY_DOMAIN_TAG, ZERO, DOMAIN_TAG_LENGTH, scratchpad, ZERO, sigLength);
        } catch (Exception e) {
            usable = false;
        }
        Util.arrayFillNonAtomic(scratchpad, ZERO, MAX_SIG_LENGTH_384, (byte) 0);
        if (usable) {
            authPrivateKey = (ECPrivateKey) authKeyPair.getPrivate();
            authPublicKey = (ECPublicKey) authKeyPair.getPublic();
            return;
        }
        // A key the card will never use is not kept.
        try {
            authKeyPair.getPrivate().clearKey();
        } catch (Exception e) {
            // nothing to clear, or the platform refuses: the key stays unreachable either way
        }
    }

    /**
     * Signs data with the card's P-384 authentication key (ECDSA-SHA384) and
     * returns the signature length (at most 104). Callers build the message
     * themselves: SIGN_AUTH_384 and the AKEY proof are the only two.
     */
    private short signWithAuthKey(byte[] buffer, short offset, short length, byte[] sig, short sigOffset) {
        if (authPrivateKey == null || !authPrivateKey.isInitialized()) {
            ISOException.throwIt(SW_ERROR_AUTH_KEY_MISSING);
        }
        try {
            ecdsa384.init(authPrivateKey, Signature.MODE_SIGN);
        } catch (Exception e) {
            ISOException.throwIt(SW_ERROR_INIT_SIGNER);
        }
        return ecdsa384.sign(buffer, offset, length, sig, sigOffset);
    }

    /** Verifies an ECDSA-SHA384 signature against the given P-384 public key (a certificate of a P-384 issuer). */
    private boolean verifySig384(byte[] inBuff, short inOffset, short inLength,
            byte[] sig, short sigOffset, short sigLength, PublicKey pubKey) {
        ecdsa384.init(pubKey, Signature.MODE_VERIFY);
        return ecdsa384.verify(inBuff, inOffset, inLength, sig, sigOffset, sigLength);
    }

    /** Signs data with the card's EC private key (ECDSA-SHA256). Returns signature length. */
    private short signWithMyKey(byte[] buffer, short offset, short length) {
        if (cardECPrivateKey == null || !cardECPrivateKey.isInitialized()) {
            ISOException.throwIt(SW_ERROR_EC_CARD_KEY_MISSING);
        }
        try {
            signer.init(cardECPrivateKey, Signature.MODE_SIGN);
        } catch (Exception e) {
            ISOException.throwIt(SW_ERROR_INIT_SIGNER);
        }
        return signer.sign(buffer, offset, length, sigBuffer, ZERO);
    }

    /** Verifies an ECDSA-SHA256 signature against the given public key. */
    private boolean verifySig(byte[] inBuff, short inOffset, short inLength,
            byte[] sig, short sigOffset, short sigLength, PublicKey pubKey) {
        verifier.init(pubKey, Signature.MODE_VERIFY);
        return verifier.verify(inBuff, inOffset, inLength, sig, sigOffset, sigLength);
    }

    /**
     * Sends a byte array as the APDU response. Responses to SCP03-secured
     * commands (CLA 0x84) are wrapped (R-ENC/R-MAC per the session security
     * level) in the APDU buffer before sending. The in-buffer wrap needs
     * roughly 2*paddedLen + 18 bytes of the 260-byte APDU buffer (plaintext
     * responses <= 111 bytes); the commands whose responses do not fit refuse
     * the secured CLA up front (0x6E00) rather than leaking unwrapped data.
     */
    private void sendBytes(APDU apdu, byte[] outData, short bOff, short len) {
        if (scp03.isSecuredCommand()) {
            byte[] buffer = apdu.getBuffer();
            Util.arrayCopyNonAtomic(outData, bOff, buffer, ZERO, len);
            len = scp03.wrapResponse(buffer, ZERO, len, ISO7816.SW_NO_ERROR);
            outData = buffer;
            bOff = ZERO;
        }
        apdu.setOutgoing();
        apdu.setOutgoingLength(len);
        apdu.sendBytesLong(outData, bOff, len);
    }
}
