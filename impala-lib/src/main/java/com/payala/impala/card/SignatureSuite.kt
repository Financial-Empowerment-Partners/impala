package com.payala.impala.card

/**
 * The authentication signature suites (`docs/pqc-p384.md` §2): this library's
 * copy of the table in `impala-bridge/src/sigsuite.rs`. A device key has one
 * suite, chosen when it is enrolled; the suite decides the key's encoding, the
 * signature's, and the message a device assertion signs
 * ([DeviceKeyProtocol.message]).
 *
 * | id | name | public key | signature |
 * |---|---|---|---|
 * | `0x01` | `p256` | SEC1 uncompressed, 65 | DER ECDSA / SHA-256, 8..72 |
 * | `0x02` | `p384` | SEC1 uncompressed, 97 | DER ECDSA / SHA-384, 8..104 |
 * | `0x44` | `p384-mldsa44` | P-384 point ‖ ML-DSA-44 key (1312) | composite |
 * | `0x65` | `p384-mldsa65` | P-384 point ‖ ML-DSA-65 key (1952) | composite |
 * | `0x87` | `p384-mldsa87` | P-384 point ‖ ML-DSA-87 key (2592) | composite |
 *
 * The three hybrid suites are here by id and name only, so that an app can
 * show a key another client enrolled. This library creates and signs with
 * `p256` and `p384` keys ([androidKeystore]): the Android Keystore has no
 * ML-DSA, and a hybrid key whose ML-DSA half lived in software is not offered.
 */
enum class SignatureSuite(
    /** The one-byte id that goes into a version-2 signed message. */
    val id: Byte,
    /** The name on the wire (`alg`) and in the bridge's database. */
    val wireName: String,
    /** The exact length of a public key of this suite, in bytes. */
    val publicKeyLength: Int,
    /** The ML-DSA parameter set of a hybrid suite (44, 65 or 87), or 0. */
    val mlDsaLevel: Int
) {
    P256(0x01, "p256", 65, 0),
    P384(0x02, "p384", 97, 0),
    P384_MLDSA44(0x44, "p384-mldsa44", 97 + 1312, 44),
    P384_MLDSA65(0x65, "p384-mldsa65", 97 + 1952, 65),
    P384_MLDSA87(0x87.toByte(), "p384-mldsa87", 97 + 2592, 87);

    /** ECDSA P-384 and ML-DSA, both required. Post-quantum; not made on a phone. */
    val isHybrid: Boolean get() = mlDsaLevel != 0

    /** True for the suites [DeviceKeys] can hold in the Android Keystore. */
    val androidKeystore: Boolean get() = this == P256 || this == P384

    /** The length of a public key of this suite as hex on the wire. */
    val publicKeyHexLength: Int get() = publicKeyLength * 2

    override fun toString(): String = wireName

    companion object {
        /** Exact match on the wire name; anything else is not a suite. */
        @JvmStatic
        fun fromName(name: String?): SignatureSuite? = values().firstOrNull { it.wireName == name }

        @JvmStatic
        fun fromId(id: Byte): SignatureSuite? = values().firstOrNull { it.id == id }

        /**
         * The suite of a key listed by the bridge: its `alg`, where an absent
         * one is a key from before the suites existed (`p256`). Null for a
         * name this build does not know.
         */
        @JvmStatic
        fun ofListedKey(alg: String?): SignatureSuite? = if (alg == null) P256 else fromName(alg)
    }
}
