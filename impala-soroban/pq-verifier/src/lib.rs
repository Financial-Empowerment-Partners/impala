//! `PqVerifier`: a stateless Soroban contract over the CAP-0087 ML-DSA
//! (FIPS 204) verification host functions of Stellar Protocol 30.
//!
//! Two entry points:
//!
//! - [`PqVerifier::verify`] checks a pure ML-DSA signature (empty context
//!   string) at level 44, 65 or 87.
//! - [`PqVerifier::verify_device_assertion`] rebuilds the version-2 Impala
//!   device assertion message (`docs/pqc-p384.md` §3.2) and checks the ML-DSA
//!   half of a hybrid assertion over it.
//!
//! Both return a typed [`Error`] for an input the contract itself rejects
//! (level, suite, purpose, lengths) and trap in the host when the signature
//! does not verify. Neither ever returns normally for an unverified
//! signature. The contract holds no state and no authority; like the USDC
//! wrapper it is standalone, and the bridge does not call it.
#![no_std]

use soroban_sdk::{contract, contracterror, contractimpl, Bytes, BytesN, Env};

/// ML-DSA-44 public key / signature lengths (FIPS 204, raw encodings).
pub const ML_DSA_44_PUBLIC_KEY_LEN: u32 = 1312;
pub const ML_DSA_44_SIGNATURE_LEN: u32 = 2420;
/// ML-DSA-65 public key / signature lengths.
pub const ML_DSA_65_PUBLIC_KEY_LEN: u32 = 1952;
pub const ML_DSA_65_SIGNATURE_LEN: u32 = 3309;
/// ML-DSA-87 public key / signature lengths.
pub const ML_DSA_87_PUBLIC_KEY_LEN: u32 = 2592;
pub const ML_DSA_87_SIGNATURE_LEN: u32 = 4627;

/// Domain tag of every Impala device assertion.
pub const DEVICE_ASSERTION_TAG: &[u8; 12] = b"IMPALA-DKEY:";
/// Assertion format version signed by every suite other than `p256`.
pub const DEVICE_ASSERTION_VERSION: u8 = 0x02;
/// Length of a version-2 device assertion message.
pub const DEVICE_ASSERTION_LEN: usize = 12 + 1 + 1 + 1 + 48 + 32;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    /// `level` is not 44, 65 or 87.
    UnsupportedLevel = 1,
    /// The public key is not exactly the level's FIPS 204 length.
    BadPublicKeyLength = 2,
    /// The signature is not exactly the level's FIPS 204 length.
    BadSignatureLength = 3,
    /// `suite` is not an Impala hybrid suite id (0x44, 0x65, 0x87).
    UnsupportedSuite = 4,
    /// `purpose` does not fit the assertion's one purpose byte (1..=255).
    BadPurpose = 5,
}

/// The ML-DSA level a hybrid Impala suite id carries, if it is one.
///
/// The ids are the hexadecimal spellings of the levels: `0x44` is
/// `p384-mldsa44`, not level 0x44 = 68. `p256` (0x01) and `p384` (0x02) have
/// no ML-DSA half and are refused.
fn level_for_suite(suite: u32) -> Result<u32, Error> {
    match suite {
        0x44 => Ok(44),
        0x65 => Ok(65),
        0x87 => Ok(87),
        _ => Err(Error::UnsupportedSuite),
    }
}

/// The version-2 device assertion message of `docs/pqc-p384.md` §3.2:
///
/// ```text
/// "IMPALA-DKEY:" (12) ‖ 0x02 ‖ suite id (1) ‖ purpose (1) ‖ account hash (48) ‖ challenge (32)
/// ```
fn device_assertion_message(
    suite: u8,
    purpose: u8,
    account_hash: &[u8; 48],
    challenge: &[u8; 32],
) -> [u8; DEVICE_ASSERTION_LEN] {
    let mut m = [0u8; DEVICE_ASSERTION_LEN];
    m[..12].copy_from_slice(DEVICE_ASSERTION_TAG);
    m[12] = DEVICE_ASSERTION_VERSION;
    m[13] = suite;
    m[14] = purpose;
    m[15..63].copy_from_slice(account_hash);
    m[63..].copy_from_slice(challenge);
    m
}

/// Length checks, then the host function for `level`. The context string is
/// always empty: Impala signs pure ML-DSA and separates domains in the
/// message. The host traps unless the signature verifies.
fn verify_level(
    env: &Env,
    level: u32,
    public_key: &Bytes,
    message: &Bytes,
    signature: &Bytes,
) -> Result<(), Error> {
    let (public_key_len, signature_len) = match level {
        44 => (ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN),
        65 => (ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN),
        87 => (ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN),
        _ => return Err(Error::UnsupportedLevel),
    };
    if public_key.len() != public_key_len {
        return Err(Error::BadPublicKeyLength);
    }
    if signature.len() != signature_len {
        return Err(Error::BadSignatureLength);
    }

    let context = Bytes::new(env);
    let crypto = env.crypto();
    // The conversions cannot fail after the length checks above; they map to
    // the same typed errors rather than to a panic all the same.
    match level {
        44 => crypto.ml_dsa_44_verify(
            &BytesN::try_from(public_key).map_err(|_| Error::BadPublicKeyLength)?,
            message,
            &BytesN::try_from(signature).map_err(|_| Error::BadSignatureLength)?,
            &context,
        ),
        65 => crypto.ml_dsa_65_verify(
            &BytesN::try_from(public_key).map_err(|_| Error::BadPublicKeyLength)?,
            message,
            &BytesN::try_from(signature).map_err(|_| Error::BadSignatureLength)?,
            &context,
        ),
        87 => crypto.ml_dsa_87_verify(
            &BytesN::try_from(public_key).map_err(|_| Error::BadPublicKeyLength)?,
            message,
            &BytesN::try_from(signature).map_err(|_| Error::BadSignatureLength)?,
            &context,
        ),
        _ => return Err(Error::UnsupportedLevel),
    }
    Ok(())
}

#[contract]
pub struct PqVerifier;

#[contractimpl]
impl PqVerifier {
    /// Verifies a pure ML-DSA signature (empty context string).
    ///
    /// `level` is 44, 65 or 87; `public_key` and `signature` are the raw
    /// FIPS 204 encodings and must have the level's exact lengths
    /// (1312/2420, 1952/3309, 2592/4627).
    ///
    /// Returns `Ok(())` only for a signature that verifies. A wrong level or
    /// length is a typed [`Error`]; a signature that does not verify traps in
    /// the host (the invocation fails).
    pub fn verify(
        env: Env,
        level: u32,
        public_key: Bytes,
        message: Bytes,
        signature: Bytes,
    ) -> Result<(), Error> {
        verify_level(&env, level, &public_key, &message, &signature)
    }

    /// Verifies the ML-DSA half of a hybrid Impala device assertion.
    ///
    /// `suite` is the Impala suite id (0x44, 0x65 or 0x87), `purpose` the
    /// assertion purpose byte (1..=255), `account_hash` the SHA-384 of the
    /// account id and `challenge` the 32-byte challenge. The contract
    /// rebuilds the 95-byte version-2 message from them and verifies
    /// `signature` (a raw ML-DSA signature, not the composite) under
    /// `public_key` (a raw ML-DSA public key, not the composite key).
    ///
    /// This checks one half of a hybrid signature. A hybrid assertion is
    /// valid only if its ECDSA P-384 half verifies over the same message
    /// too, which this contract does not check.
    pub fn verify_device_assertion(
        env: Env,
        suite: u32,
        purpose: u32,
        account_hash: BytesN<48>,
        challenge: BytesN<32>,
        public_key: Bytes,
        signature: Bytes,
    ) -> Result<(), Error> {
        let level = level_for_suite(suite)?;
        let purpose = match u8::try_from(purpose) {
            Ok(p) if p != 0 => p,
            _ => return Err(Error::BadPurpose),
        };
        let message = device_assertion_message(
            // level_for_suite accepted it, so it is one of three one-byte ids.
            suite as u8,
            purpose,
            &account_hash.to_array(),
            &challenge.to_array(),
        );
        verify_level(
            &env,
            level,
            &public_key,
            &Bytes::from_array(&env, &message),
            &signature,
        )
    }
}

#[cfg(test)]
mod test;
