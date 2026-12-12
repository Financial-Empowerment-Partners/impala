package com.impala.sdk.models

import com.impala.sdk.apdu4j.BIBOException

/**
 * Exception thrown when the response APDU from the card contains unexpected SW
 * or data.
 *
 * @copyright Financial Empowerment Partners
 * @version 1.0
 * @since 01.01.2026
 */
open class ImpalaException : BIBOException {
    val code: Int

    /**
     * The card status word this exception was mapped from by [fromStatusWord],
     * or null when it did not come from a card response (transport failure,
     * malformed response, SDK-side refusal).
     */
    var statusWord: Int? = null
        private set

    /**
     * Creates an exception with SW and message.
     *
     * @param code    the error code
     * @param message a descriptive message of the error
     */
    constructor(code: Int, message: String) : super("$message, $code") {
        this.code = code
    }

    /**
     * Creates an exception with a message.
     *
     * @param message a descriptive message of the error
     */
    constructor(message: String?) : super(message) {
        this.code = 0
    }
    /**
     * Creates an exception based on parent.
     *
     * @param BIBOException
     */
    constructor(message: String = "", e: BIBOException) : super(message, e) {
        this.code = 0
    }

    companion object {
        /**
         * Maps a 2-byte status word to the appropriate ImpalaException subclass.
         * Every row of the status-word table in `docs/apdu.md` has an arm here
         * (pinned by `ExceptionMappingTest` and `ApduNamesDocTest`); the message always carries the hex
         * status word so callers can match on it.
         *
         * @param sw the status word from the card response (e.g. 0x9000, 0x69C3)
         * @return an ImpalaException subclass matching the error condition
         */
        fun fromStatusWord(sw: Int): ImpalaException = mapStatusWord(sw).also { it.statusWord = sw }

        private fun mapStatusWord(sw: Int): ImpalaException {
            // PIN failure range 0x69C0-0x69C9: low nibble = tries remaining
            if (sw in 0x69C0..0x69C9) {
                val tries = sw and 0x0F
                return ImpalaPinException("PIN verification failed, $tries tries remaining", tries)
            }

            return when (sw) {
                // Card terminated
                0x6687 -> ImpalaCardTerminatedException("Card has been terminated (0x6687)")

                // Security / access control
                0x6982 -> ImpalaSecurityException("Security status not satisfied (0x6982)")
                0x6985 -> ImpalaSecurityException("Conditions not satisfied (0x6985)")
                0x6690 -> ImpalaSecurityException("PIN required (0x6690)")
                0x6691 -> ImpalaSecurityException("PIN rejected (0x6691)")
                0x6236 -> ImpalaSecurityException("Default SCP03 keys in use (0x6236)")

                // Wrong length
                0x6700 -> ImpalaWrongLengthException("Wrong length (0x6700)")

                // INS / CLA not supported
                0x6D00 -> ImpalaInstructionNotSupportedException("Instruction not supported (0x6D00)")
                0x6E00 -> ImpalaInstructionNotSupportedException("CLA not supported for this instruction (0x6E00)")

                // Insufficient funds
                0x6224 -> ImpalaInsufficientFundsException("Insufficient funds (0x6224)")

                // Crypto errors
                0x6683 -> ImpalaCryptoException("Crypto exception (0x6683)")
                0x6684 -> ImpalaCryptoException("Invalid AES key (0x6684)")
                0x0022 -> ImpalaCryptoException("Key verification failed (0x0022)")
                0x0023 -> ImpalaCryptoException("Signature verification failed (0x0023)")
                0x6227 -> ImpalaCryptoException("Error initializing signer (0x6227)")
                0x6230 -> ImpalaCryptoException("EC card key missing (0x6230)")
                0x623C -> ImpalaCryptoException("Stellar key missing (0x623C)")
                0x623D -> ImpalaCryptoException("P-384 authentication key missing (0x623D)")

                // SEP-10: the card's own parser refused the challenge transaction
                0x6240 -> ImpalaChallengeException("SEP-10 challenge malformed (0x6240)")
                0x6241 -> ImpalaChallengeException("SEP-10 challenge sequence number is not zero (0x6241)")
                0x6242 -> ImpalaChallengeException("SEP-10 challenge has an operation that is not manage data (0x6242)")
                0x6243 -> ImpalaChallengeException("SEP-10 challenge is not addressed to this card (0x6243)")
                0x6244 -> ImpalaChallengeException("SEP-10 challenge has no auth entry (0x6244)")
                0x6245 -> ImpalaChallengeException("SEP-10 challenge has no time bounds (0x6245)")

                // Transfer errors
                0x6231 -> ImpalaTransferException("Wrong sender (0x6231)")
                0x6232 -> ImpalaTransferException("Wrong recipient (0x6232)")
                0x6226 -> ImpalaTransferException("Error parsing recipient (0x6226)")
                0x6229 -> ImpalaTransferException("Wrong currency (0x6229)")
                0x6233 -> ImpalaTransferException("Transfer counter invalid (0x6233)")
                0x6238 -> ImpalaTransferException("Send sequence invalid (0x6238)")
                0x6239 -> ImpalaTransferException("Zero amount (0x6239)")
                0x623A -> ImpalaTransferException("Transfer counter jump too large (0x623A)")

                // Personalization lifecycle
                0x6234 -> ImpalaPersonalizationException("Card not personalized (0x6234)")
                0x6235 -> ImpalaPersonalizationException("Card already personalized (0x6235)")
                0x6237 -> ImpalaPersonalizationException("Personalization part out of sequence (0x6237)")
                0x623B -> ImpalaPersonalizationException("Program already bound (0x623B)")

                // Card data errors
                0x6677 -> ImpalaCardDataException("Card data signature invalid (0x6677)")
                0x6678 -> ImpalaCardDataException("Card data nonce invalid (0x6678)")
                0x6679 -> ImpalaCardDataException("Wrong card ID (0x6679)")
                0x6688 -> ImpalaCardDataException("Null pointer exception on card (0x6688)")
                0x6689 -> ImpalaCardDataException("Array index out of bounds on card (0x6689)")
                0x6A80 -> ImpalaCardDataException("Wrong data (0x6A80)")
                0x6984 -> ImpalaCardDataException("Data invalid (0x6984)")
                0x6A83 -> ImpalaCardDataException("Record not found (0x6A83)")

                // Set failures
                0x6C01 -> ImpalaCardDataException("Set account ID failed (0x6C01)")
                0x6C02 -> ImpalaCardDataException("Set balance failed (0x6C02)")
                0x6C03 -> ImpalaCardDataException("Full name too long (0x6C03)")
                0x6C04 -> ImpalaCardDataException("Gender too long (0x6C04)")

                // Already initialized / key already set
                0x6685 -> ImpalaSecurityException("Public key already set (0x6685)")
                0x6686 -> ImpalaSecurityException("PRNG already seeded (0x6686)")

                // Incorrect parameters
                0x6A86 -> ImpalaException("Incorrect P1/P2 (0x6A86)")

                // SCP03 auth failed
                0x6300 -> ImpalaSecurityException("SCP03 authentication failed (0x6300)")

                // Tag lost
                0x0000 -> ImpalaTagLostException("Tag lost (0x0000)")

                // Status broken
                0x0001 -> ImpalaCardDataException("Card status broken (0x0001)")

                // Unknown codes
                0x6F00 -> ImpalaException("Unknown error (0x6F00)")
                0x4469 -> ImpalaException("Unknown error (0x4469)")
                0x6F15 -> ImpalaException("Unknown error (0x6F15)")

                else -> {
                    val hex = "0x" + sw.toString(16).uppercase().padStart(4, '0')
                    ImpalaException("Unknown status word: $hex")
                }
            }
        }
    }
}

/**
 * PIN verification failed. [triesRemaining] indicates how many attempts are left
 * before the PIN is blocked.
 */
class ImpalaPinException(message: String, val triesRemaining: Int) : ImpalaException(message)

/** Security or access control violation on the card. */
class ImpalaSecurityException(message: String) : ImpalaException(message)

/** The card balance is insufficient for the requested operation. */
class ImpalaInsufficientFundsException(message: String) : ImpalaException(message)

/** The card has been permanently terminated and is no longer usable. */
class ImpalaCardTerminatedException(message: String) : ImpalaException(message)

/** The APDU data length did not match what the card expected. */
class ImpalaWrongLengthException(message: String) : ImpalaException(message)

/** The instruction byte (INS) is not recognized by the card applet (or not at this CLA). */
class ImpalaInstructionNotSupportedException(message: String) : ImpalaException(message)

/** A cryptographic operation on the card failed. */
class ImpalaCryptoException(message: String) : ImpalaException(message)

/** A transfer operation failed due to invalid sender, recipient, currency, amount, counter or sequence. */
class ImpalaTransferException(message: String) : ImpalaException(message)

/** Card data is corrupt or could not be read/written correctly. */
class ImpalaCardDataException(message: String) : ImpalaException(message)

/**
 * The card refused to sign a transaction with its Stellar key: its own parser
 * did not find a SEP-10 challenge addressed to this card (applet 0.3, status
 * words 0x6240..0x6245). The card signs nothing else with that key.
 */
class ImpalaChallengeException(message: String) : ImpalaException(message)

/** Communication with the card was lost (NFC tag removed). */
class ImpalaTagLostException(message: String) : ImpalaException(message)

/**
 * The card's personalization lifecycle refused the operation: the card is not
 * (or already) personalized, a PERSONALIZE part arrived out of sequence, or the
 * program is already bound (applet 0.2, status words 0x6234/0x6235/0x6237/0x623B).
 */
class ImpalaPersonalizationException(message: String) : ImpalaException(message)
