//! Multi-factor sign-in: the factor model shared by the sign-in paths, the
//! step-up route and request enforcement (`docs/mfa-card-pin-biometrics.md`).
//!
//! The bridge never takes a factor on a client's word. This module holds the
//! verification each factor's evidence must pass before it is added to a
//! session's `amr`:
//! - a **card PIN proof**: a P-256 signature the applet makes under the
//!   `IMPALA-APIN:` tag only while the user PIN is verified (`sc` is already
//!   proven by the sign-in signature; this adds `pin`);
//! - a **device-key assertion**: a signature by a key registered to the
//!   account, over a bridge challenge (`dev`, plus `bio` when the operator
//!   opted to trust a client's biometric declaration). The key's signature
//!   suite (`crate::sigsuite`: P-256, P-384, or P-384 with ML-DSA) is fixed
//!   at enrollment and stored with it; an assertion is verified under that
//!   suite and no other.
//!
//! `amr` finalization and the kind-based multi-factor test live in
//! `constants.rs` ([`crate::constants::finalize_amr`]); enforcement
//! (`is_session_multi_factor`, `account_requires_mfa`) is here.

use std::collections::HashSet;

use log::warn;
use sqlx::PgPool;
use uuid::Uuid;

use crate::cardkey::CardSigningKey;
use crate::constants::{
    amr_has_mfa, AMR_BIOMETRIC, AMR_CARD_PIN, AMR_DEVICE_KEY, CARD_PIN_PROOF_DOMAIN_PREFIX,
    DEVICE_KEY_DOMAIN_PREFIX, DEVICE_KEY_VERSION, DEVICE_KEY_VERSION_SUITED,
    DEVICE_SIGNATURE_MAX_BYTES, DEVICE_USER_VERIFICATION_BIOMETRIC, MFA_CARD_PIN_TRUST_ANY,
    MFA_DEVICE_BIOMETRIC_CLAIMED,
};
use crate::error::AppError;
use crate::sigsuite::Suite;

pub mod handlers;

/// A card is trusted for the `pin` factor only when its certificate still
/// verifies: it is certified and the issuer key version that signed it has not
/// been revoked.
const CARD_PIN_TRUST_SQL: &str = "SELECT (c.certified_at IS NOT NULL \
     AND k.state IS NOT NULL AND k.state <> 'revoked') \
     FROM card c LEFT JOIN card_issuer_key k ON k.version = c.cert_issuer_version \
     WHERE c.card_id = $1 AND c.is_delete = FALSE";

/// An active device key by `(account, key_id)`: its public key, its signature
/// suite and the biometric declaration. One row (the active-key index is
/// unique). `public_key_hex` is cast: it was `CHAR(130)` before migration 043.
pub(crate) const DEVICE_KEY_LOOKUP_SQL: &str = "SELECT public_key_hex::TEXT, alg, \
     user_verification FROM mfa_device_key \
     WHERE account_id = $1 AND key_id = $2 AND is_delete = FALSE";

/// Resolved MFA policy, carried as shared state (like the admin allowlist).
#[derive(Debug, Clone)]
pub struct MfaConfig {
    /// Roles whose sessions must be multi-factor (`MFA_REQUIRED_ROLES`).
    pub required_roles: HashSet<String>,
    /// How long a multi-factor verification lasts before a step-up is needed.
    pub max_age_secs: i64,
    /// Trust a card PIN proof only from an issuer-certified card.
    pub card_pin_trust_certified: bool,
    /// Credit `bio` for a device key the client declared biometric-bound.
    pub device_biometric_claimed: bool,
    /// Suites a NEW device key may be enrolled with (`MFA_DEVICE_KEY_ALGS`).
    /// Keys already enrolled keep verifying under the suite they were
    /// enrolled with unless it is also missing from `device_accept_algs`.
    pub device_enroll_algs: Vec<Suite>,
    /// Suites an assertion is accepted under (`MFA_DEVICE_KEY_ACCEPT_ALGS`):
    /// removing one turns every key enrolled with it into a key that proves
    /// nothing, without deleting it.
    pub device_accept_algs: Vec<Suite>,
}

impl MfaConfig {
    pub fn from_config(
        config: &crate::config::Config,
        device_keys: &crate::config::DeviceKeyPolicy,
    ) -> Self {
        MfaConfig {
            required_roles: config.mfa_required_roles.clone(),
            max_age_secs: config.mfa_max_age_secs,
            card_pin_trust_certified: config.mfa_card_pin_trust != MFA_CARD_PIN_TRUST_ANY,
            device_biometric_claimed: config.mfa_device_biometric == MFA_DEVICE_BIOMETRIC_CLAIMED,
            device_enroll_algs: device_keys.enroll.clone(),
            device_accept_algs: device_keys.accept.clone(),
        }
    }
}

// ── Factor verification (pure) ─────────────────────────────────────────────

/// Build the card PIN-proof message: `"IMPALA-APIN:" || accountId(16) ||
/// challenge`. The same layout as the sign-in message with a different tag, so
/// a sign-in signature can never pass as a PIN proof and vice versa.
pub fn build_pin_proof_message(account_id: &Uuid, challenge: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(CARD_PIN_PROOF_DOMAIN_PREFIX.len() + 16 + challenge.len());
    msg.extend_from_slice(CARD_PIN_PROOF_DOMAIN_PREFIX);
    msg.extend_from_slice(account_id.as_bytes());
    msg.extend_from_slice(challenge);
    msg
}

/// Verify a card PIN proof: a DER ECDSA signature over the PIN-proof message
/// under the key the card signs in with ([`CardSigningKey::from_row`]: the
/// P-384 authentication key when the card has one, otherwise its P-256 key).
/// Same strict input checks as the sign-in verifier.
pub fn verify_pin_proof(
    card_key: &CardSigningKey,
    account_id: &Uuid,
    challenge: &[u8],
    signature_der: &[u8],
) -> bool {
    let msg = build_pin_proof_message(account_id, challenge);
    card_key.verify(&msg, signature_der)
}

/// Build the device-key assertion message for a key of `suite`.
///
/// A P-256 key signs the layout every key enrolled before migration 043
/// signs, unchanged:
///
/// ```text
/// "IMPALA-DKEY:" ‖ 0x01 ‖ purpose(1) ‖ SHA-256(account_id UTF-8)(32) ‖ challenge(32)
/// ```
///
/// Every other suite signs version 2, which names the suite inside the
/// signed bytes and hashes the account id at the suite's strength:
///
/// ```text
/// "IMPALA-DKEY:" ‖ 0x02 ‖ suite id(1) ‖ purpose(1) ‖ SHA-384(account_id UTF-8)(48) ‖ challenge(32)
/// ```
///
/// The suite id is what makes the components of a hybrid signature worthless
/// on their own: the ECDSA half of a `p384-mldsa65` assertion is a signature
/// over a message that says `0x65`, never a valid `p384` (`0x02`) assertion.
pub fn build_device_assertion_message(
    suite: Suite,
    purpose: u8,
    account_id: &str,
    challenge: &[u8],
) -> Vec<u8> {
    use sha2::{Digest, Sha256, Sha384};
    let mut msg = Vec::with_capacity(DEVICE_KEY_DOMAIN_PREFIX.len() + 3 + 48 + challenge.len());
    msg.extend_from_slice(DEVICE_KEY_DOMAIN_PREFIX);
    if suite == Suite::P256 {
        msg.push(DEVICE_KEY_VERSION);
        msg.push(purpose);
        msg.extend_from_slice(&Sha256::digest(account_id.as_bytes()));
    } else {
        msg.push(DEVICE_KEY_VERSION_SUITED);
        msg.push(suite.id());
        msg.push(purpose);
        msg.extend_from_slice(&Sha384::digest(account_id.as_bytes()));
    }
    msg.extend_from_slice(challenge);
    msg
}

/// Verify a device-key assertion under `pubkey`, a key of `suite`.
pub fn verify_device_assertion(
    suite: Suite,
    pubkey: &[u8],
    purpose: u8,
    account_id: &str,
    challenge: &[u8],
    signature: &[u8],
) -> bool {
    let msg = build_device_assertion_message(suite, purpose, account_id, challenge);
    suite.verify(pubkey, &msg, signature)
}

// ── Enforcement (pure) ─────────────────────────────────────────────────────

/// True when a session is multi-factor *now*: its `amr` carries the derived
/// `mfa` marker and the last verification is within `max_age_secs`.
pub fn is_session_multi_factor(
    amr: &[String],
    auth_time: usize,
    now: i64,
    max_age_secs: i64,
) -> bool {
    amr_has_mfa(amr) && now.saturating_sub(auth_time as i64) <= max_age_secs
}

/// True when the account must be multi-factor: its stamped `mfr` claim, or its
/// role being one the operator requires (`MFA_REQUIRED_ROLES`).
pub fn account_requires_mfa(mfr_claim: bool, role: &str, required_roles: &HashSet<String>) -> bool {
    mfr_claim || required_roles.contains(role)
}

// ── Factor collection for a sign-in (DB-backed) ─────────────────────────────

/// Decode a hex DER signature argument, bounding its size. A present-but-bad
/// encoding is a hard 401: a factor the client claimed must not be silently
/// dropped.
pub(crate) fn decode_signature(hex_str: &str) -> Result<Vec<u8>, AppError> {
    // Bound the hex before decoding it: the largest suite's signature is the
    // most any caller can mean.
    if hex_str.len() > DEVICE_SIGNATURE_MAX_BYTES * 2 {
        return Err(AppError::Unauthorized);
    }
    let bytes = hex::decode(hex_str).map_err(|_| AppError::Unauthorized)?;
    if bytes.is_empty() {
        return Err(AppError::Unauthorized);
    }
    Ok(bytes)
}

/// Verify the optional MFA extras that ride a card / SEP-10 sign-in and append
/// the factors they prove (`pin`, `dev`, and `bio` when configured) to
/// `methods`. The challenge is the value the card signed (the card challenge,
/// or the SEP-10 transaction hash): the PIN proof covers it directly, and the
/// device assertion covers it under `purpose`.
///
/// Any extra that is present and does not verify is a hard failure (401): the
/// whole sign-in is refused, never downgraded to one without that factor.
#[allow(clippy::too_many_arguments)]
pub async fn collect_card_extras(
    pool: &PgPool,
    cfg: &MfaConfig,
    account_uuid: &Uuid,
    account_id: &str,
    card_id: &str,
    card_key: &CardSigningKey,
    challenge: &[u8],
    device_purpose: u8,
    pin_proof: Option<&str>,
    pin_proof_p384: Option<&str>,
    device_key_id: Option<&str>,
    device_signature: Option<&str>,
    methods: &mut Vec<String>,
) -> Result<(), AppError> {
    // The proof for the key this card signs in with (`CardSigningKey::
    // presented`): a proof offered only for the other key refuses the sign-in.
    if let Some(proof_hex) = card_key.presented(pin_proof, pin_proof_p384)? {
        let der = decode_signature(proof_hex)?;
        if !verify_pin_proof(card_key, account_uuid, challenge, &der) {
            warn!("mfa: card PIN proof present but did not verify for card_id={card_id}");
            return Err(AppError::Unauthorized);
        }
        if cfg.card_pin_trust_certified && !card_pin_trusted(pool, card_id).await? {
            warn!("mfa: card PIN proof verified but card_id={card_id} is not issuer-certified");
            return Err(AppError::Unauthorized);
        }
        methods.push(AMR_CARD_PIN.to_string());
    }

    if let Some(key_id) = device_key_id.filter(|s| !s.is_empty()) {
        let sig_hex = device_signature
            .filter(|s| !s.is_empty())
            .ok_or(AppError::Unauthorized)?;
        let der = decode_signature(sig_hex)?;
        collect_device_factor(
            pool,
            cfg,
            account_id,
            key_id,
            device_purpose,
            challenge,
            &der,
            methods,
        )
        .await?;
    }
    Ok(())
}

/// Verify a device-key assertion for one sign-in and append `dev` (+ `bio`).
#[allow(clippy::too_many_arguments)]
pub async fn collect_device_factor(
    pool: &PgPool,
    cfg: &MfaConfig,
    account_id: &str,
    key_id: &str,
    purpose: u8,
    challenge: &[u8],
    signature_der: &[u8],
    methods: &mut Vec<String>,
) -> Result<(), AppError> {
    let key_uuid = Uuid::parse_str(key_id).map_err(|_| AppError::Unauthorized)?;
    let row = sqlx::query_as::<_, (String, String, String)>(DEVICE_KEY_LOOKUP_SQL)
        .bind(account_id)
        .bind(key_uuid)
        .fetch_optional(pool)
        .await
        .map_err(|e| {
            warn!("mfa: device-key lookup error: {e}");
            AppError::InternalError("Database error".to_string())
        })?;
    let Some((public_key_hex, alg, user_verification)) = row else {
        warn!("mfa: device key not found for account (key_id={key_id})");
        return Err(AppError::Unauthorized);
    };
    // Fail closed on a suite this binary does not know (a row written by a
    // newer one) or no longer accepts: the key proves nothing here.
    let Some(suite) = accepted_suite(cfg, alg.trim()) else {
        warn!("mfa: device key suite '{alg}' is not accepted (key_id={key_id})");
        return Err(AppError::Unauthorized);
    };
    // The key's own suite bounds its signature, before the key is decoded
    // or the crypto library is reached.
    if signature_der.len() > suite.signature_max_len() {
        warn!("mfa: device-key assertion is longer than its suite allows (key_id={key_id})");
        return Err(AppError::Unauthorized);
    }
    let pubkey = hex::decode(public_key_hex.trim()).map_err(|_| AppError::Unauthorized)?;
    if !verify_device_assertion(
        suite,
        &pubkey,
        purpose,
        account_id,
        challenge,
        signature_der,
    ) {
        warn!("mfa: device-key assertion did not verify (key_id={key_id})");
        return Err(AppError::Unauthorized);
    }
    methods.push(AMR_DEVICE_KEY.to_string());
    if cfg.device_biometric_claimed && user_verification == DEVICE_USER_VERIFICATION_BIOMETRIC {
        methods.push(AMR_BIOMETRIC.to_string());
    }
    Ok(())
}

/// The suite a stored `alg` names, if this bridge still accepts assertions
/// under it. `None` for an unknown name: never a default.
pub(crate) fn accepted_suite(cfg: &MfaConfig, alg: &str) -> Option<Suite> {
    Suite::from_name(alg).filter(|s| cfg.device_accept_algs.contains(s))
}

/// Whether a card's PIN proof may be trusted as the `pin` factor: the card is
/// issuer-certified and the issuer key version is not revoked.
pub(crate) async fn card_pin_trusted(pool: &PgPool, card_id: &str) -> Result<bool, AppError> {
    let trusted: Option<Option<bool>> = sqlx::query_scalar(CARD_PIN_TRUST_SQL)
        .bind(card_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| {
            warn!("mfa: card certification lookup error: {e}");
            AppError::InternalError("Database error".to_string())
        })?;
    Ok(trusted.flatten().unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{
        DEVICE_KEY_PURPOSE_CARD_SIGN_IN, DEVICE_KEY_PURPOSE_STEP_UP, MFA_MAX_AGE_SECS_DEFAULT,
    };

    #[test]
    fn pin_proof_and_sign_in_messages_differ_only_in_the_tag() {
        let acct = Uuid::parse_str("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let challenge: Vec<u8> = (0u8..32).collect();
        let pin = build_pin_proof_message(&acct, &challenge);
        let auth = crate::handlers::card_auth::build_card_auth_message(&acct, &challenge);
        assert_eq!(pin.len(), auth.len());
        assert_eq!(&pin[..7], &auth[..7]); // "IMPALA-"
        assert_ne!(&pin[7..11], &auth[7..11]); // "APIN" vs "AUTH"
        assert_eq!(&pin[12..], &auth[12..]); // same account id + challenge
    }

    #[test]
    fn device_assertion_message_is_fixed_layout() {
        let msg = build_device_assertion_message(
            Suite::P256,
            DEVICE_KEY_PURPOSE_STEP_UP,
            "acct-1",
            &[7u8; 32],
        );
        assert_eq!(msg.len(), 12 + 1 + 1 + 32 + 32);
        assert_eq!(&msg[..12], DEVICE_KEY_DOMAIN_PREFIX);
        assert_eq!(msg[12], DEVICE_KEY_VERSION);
        assert_eq!(msg[13], DEVICE_KEY_PURPOSE_STEP_UP);
        // The purpose is bound into the signed bytes: a step-up assertion is
        // not a card-sign-in assertion.
        let other = build_device_assertion_message(
            Suite::P256,
            DEVICE_KEY_PURPOSE_CARD_SIGN_IN,
            "acct-1",
            &[7u8; 32],
        );
        assert_ne!(msg, other);
    }

    /// The version-2 layout, byte for byte (`docs/pqc-p384.md` §3.2). The
    /// same literal is pinned in impalactl (`devicekey_test.go`) and the
    /// Soroban verifier.
    #[test]
    fn suited_device_assertion_message_matches_the_shared_vector() {
        let account = "00112233-4455-6677-8899-aabbccddeeff";
        let v1 = build_device_assertion_message(
            Suite::P256,
            DEVICE_KEY_PURPOSE_STEP_UP,
            account,
            &[7u8; 32],
        );
        assert_eq!(
            hex::encode(v1),
            "494d50414c412d444b45593a0102e34f7b59834d35a6dcb646f99b7d856df3ffbc955cece7c90714d1370\
             57036800707070707070707070707070707070707070707070707070707070707070707"
        );
        let v2 = build_device_assertion_message(
            Suite::P384MlDsa(crate::sigsuite::MlDsa::L65),
            DEVICE_KEY_PURPOSE_STEP_UP,
            account,
            &[7u8; 32],
        );
        assert_eq!(v2.len(), 12 + 1 + 1 + 1 + 48 + 32);
        // One line: scripts/check-shared-vectors.sh greps for it verbatim.
        #[rustfmt::skip]
        const SHARED_V2: &str = "494d50414c412d444b45593a026502e742fbe6763496369feafa795060347c187ce29819f57635765d812546e13dfc8215f2fccc2c2b55b155fdffeef73a8a0707070707070707070707070707070707070707070707070707070707070707";
        assert_eq!(hex::encode(&v2), SHARED_V2);
        // Every suite but p256 signs version 2, and names itself in it.
        for suite in crate::sigsuite::ALL_SUITES {
            let msg = build_device_assertion_message(
                suite,
                DEVICE_KEY_PURPOSE_STEP_UP,
                account,
                &[7; 32],
            );
            if suite == Suite::P256 {
                assert_eq!(
                    msg,
                    build_device_assertion_message(Suite::P256, 2, account, &[7; 32])
                );
                assert_eq!(msg[12], DEVICE_KEY_VERSION);
            } else {
                assert_eq!(msg[12], DEVICE_KEY_VERSION_SUITED);
                assert_eq!(msg[13], suite.id());
                assert_eq!(msg[14], DEVICE_KEY_PURPOSE_STEP_UP);
                assert_eq!(msg.len(), v2.len());
            }
        }
    }

    #[test]
    fn a_device_assertion_verifies_only_under_its_own_suite_purpose_and_account() {
        use crate::sigsuite::testkeys::Signer;
        let challenge = [9u8; 32];
        for suite in crate::sigsuite::ALL_SUITES {
            let signer = Signer::generate(suite);
            let key = signer.public_key();
            let sig = signer.sign(&build_device_assertion_message(
                suite,
                DEVICE_KEY_PURPOSE_STEP_UP,
                "acct-1",
                &challenge,
            ));
            let ok = |s: Suite, k: &[u8], purpose: u8, account: &str, ch: &[u8]| {
                verify_device_assertion(s, k, purpose, account, ch, &sig)
            };
            assert!(ok(
                suite,
                &key,
                DEVICE_KEY_PURPOSE_STEP_UP,
                "acct-1",
                &challenge
            ));
            assert!(!ok(
                suite,
                &key,
                DEVICE_KEY_PURPOSE_CARD_SIGN_IN,
                "acct-1",
                &challenge
            ));
            assert!(!ok(
                suite,
                &key,
                DEVICE_KEY_PURPOSE_STEP_UP,
                "acct-2",
                &challenge
            ));
            assert!(!ok(
                suite,
                &key,
                DEVICE_KEY_PURPOSE_STEP_UP,
                "acct-1",
                &[8u8; 32]
            ));
        }
    }

    /// The property the suite id in the message buys: the ECDSA half of a
    /// hybrid assertion, lifted out and presented for a `p384` key holding
    /// the same point, is refused.
    #[test]
    fn the_ecdsa_half_of_a_hybrid_assertion_is_not_a_p384_assertion() {
        use crate::sigsuite::testkeys::Signer;
        use crate::sigsuite::{MlDsa, P384_POINT_LEN};
        let hybrid = Suite::P384MlDsa(MlDsa::L65);
        let signer = Signer::generate(hybrid);
        let key = signer.public_key();
        let sig = signer.sign(&build_device_assertion_message(
            hybrid, 2, "acct-1", &[9; 32],
        ));
        assert!(verify_device_assertion(
            hybrid, &key, 2, "acct-1", &[9; 32], &sig
        ));
        let der_len = usize::from(u16::from_be_bytes([sig[0], sig[1]]));
        let der = &sig[2..2 + der_len];
        let point = &key[..P384_POINT_LEN];
        assert!(!verify_device_assertion(
            Suite::P384,
            point,
            2,
            "acct-1",
            &[9; 32],
            der
        ));
    }

    /// Cross-implementation: a hybrid assertion made by impalactl (Go's
    /// `crypto/ecdsa` and `crypto/mldsa`) verifies here (aws-lc), over the
    /// message this module builds. The fixture is account
    /// `00112233-4455-6677-8899-aabbccddeeff`, purpose 2 (step-up),
    /// challenge `07`×32, suite `p384-mldsa44`.
    #[test]
    fn a_hybrid_assertion_signed_by_impalactl_verifies() {
        use crate::sigsuite::MlDsa;
        let suite = Suite::P384MlDsa(MlDsa::L44);
        let key = hex::decode(include_str!("../testdata/go-p384-mldsa44.pub.hex")).unwrap();
        let sig = hex::decode(include_str!("../testdata/go-p384-mldsa44.sig.hex")).unwrap();
        let account = "00112233-4455-6677-8899-aabbccddeeff";
        assert_eq!(key.len(), suite.public_key_len());
        assert!(verify_device_assertion(
            suite,
            &key,
            DEVICE_KEY_PURPOSE_STEP_UP,
            account,
            &[7u8; 32],
            &sig
        ));
        // And only that: another purpose, challenge or suite id is refused.
        assert!(!verify_device_assertion(
            suite,
            &key,
            DEVICE_KEY_PURPOSE_CARD_SIGN_IN,
            account,
            &[7u8; 32],
            &sig
        ));
        assert!(!verify_device_assertion(
            suite,
            &key,
            DEVICE_KEY_PURPOSE_STEP_UP,
            account,
            &[8u8; 32],
            &sig
        ));
        // Flip one bit in the ML-DSA half: the ECDSA half alone is not enough.
        let mut bad = sig.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(!verify_device_assertion(
            suite,
            &key,
            DEVICE_KEY_PURPOSE_STEP_UP,
            account,
            &[7u8; 32],
            &bad
        ));
    }

    #[test]
    fn the_signature_bound_is_the_largest_suite_and_hex_is_bounded_first() {
        let largest = crate::sigsuite::ALL_SUITES
            .iter()
            .map(|s| s.signature_max_len())
            .max()
            .unwrap();
        assert_eq!(DEVICE_SIGNATURE_MAX_BYTES, largest);
        assert!(decode_signature(&"ab".repeat(largest)).is_ok());
        assert!(decode_signature(&"ab".repeat(largest + 1)).is_err());
        assert!(decode_signature("").is_err());
        assert!(decode_signature("zz").is_err());
        // A SEP-10 sign-in carries the largest assertion inside its body limit
        // with the longest transaction and a PIN proof beside it.
        let body = largest * 2
            + crate::constants::SEP10_TRANSACTION_MAX_CHARS
            + crate::sigsuite::P384_DER_MAX * 2
            + 512;
        assert!(body < crate::constants::SEP10_BODY_LIMIT_BYTES);
    }

    #[test]
    fn a_stored_suite_is_accepted_only_if_known_and_configured() {
        let mut cfg = MfaConfig {
            required_roles: HashSet::new(),
            max_age_secs: MFA_MAX_AGE_SECS_DEFAULT,
            card_pin_trust_certified: true,
            device_biometric_claimed: false,
            device_enroll_algs: crate::sigsuite::ALL_SUITES.to_vec(),
            device_accept_algs: crate::sigsuite::ALL_SUITES.to_vec(),
        };
        assert_eq!(accepted_suite(&cfg, "p256"), Some(Suite::P256));
        assert_eq!(
            accepted_suite(&cfg, "p384-mldsa65").map(|s| s.id()),
            Some(0x65)
        );
        // A row from a newer binary: never a default.
        assert_eq!(accepted_suite(&cfg, "p521"), None);
        assert_eq!(accepted_suite(&cfg, ""), None);
        cfg.device_accept_algs.retain(|s| s.is_post_quantum());
        assert_eq!(accepted_suite(&cfg, "p256"), None);
        assert_eq!(accepted_suite(&cfg, "p384"), None);
        assert!(accepted_suite(&cfg, "p384-mldsa44").is_some());
    }

    /// Migration/constant drift compiles clean and passes every other test:
    /// the CHECK list in 043 is exactly `ALL_SUITES`, and the lookup reads
    /// the column the migration adds.
    #[test]
    fn migration_043_device_key_suites_match_the_suite_table() {
        let ddl = include_str!("../../migrations/043_p384_pq_suites.sql");
        let names: Vec<String> = crate::sigsuite::ALL_SUITES
            .iter()
            .map(|s| format!("'{}'", s.name()))
            .collect();
        let check = format!("CHECK (alg IN\n            ({}))", names.join(", "));
        assert!(ddl.contains(&check), "043 must list exactly: {check}");
        assert!(ddl.contains("ADD COLUMN IF NOT EXISTS alg VARCHAR(16) NOT NULL DEFAULT 'p256'"));
        assert!(crate::sigsuite::ALL_SUITES
            .iter()
            .all(|s| s.name().len() <= 16));
        assert!(ddl.contains("ALTER TABLE mfa_device_key ALTER COLUMN public_key_hex TYPE TEXT"));
        // The digest index exists before the plain one goes.
        let create = ddl.find("uq_mfa_device_key_active_pubhash").unwrap();
        let drop = ddl
            .find("DROP INDEX IF EXISTS uq_mfa_device_key_active_pub;")
            .unwrap();
        assert!(create < drop);
        assert_eq!(
            DEVICE_KEY_LOOKUP_SQL,
            "SELECT public_key_hex::TEXT, alg, user_verification FROM mfa_device_key \
             WHERE account_id = $1 AND key_id = $2 AND is_delete = FALSE"
        );
    }

    #[test]
    fn session_multi_factor_respects_mfa_marker_and_freshness() {
        let now = 1_000_000i64;
        let mfa = vec!["pin".to_string(), "sc".to_string(), "mfa".to_string()];
        assert!(is_session_multi_factor(
            &mfa,
            now as usize,
            now,
            MFA_MAX_AGE_SECS_DEFAULT
        ));
        // Stale: older than max age.
        assert!(!is_session_multi_factor(
            &mfa,
            (now - MFA_MAX_AGE_SECS_DEFAULT - 1) as usize,
            now,
            MFA_MAX_AGE_SECS_DEFAULT
        ));
        // Not multi-factor: no `mfa` marker.
        assert!(!is_session_multi_factor(
            &["sc".to_string()],
            now as usize,
            now,
            MFA_MAX_AGE_SECS_DEFAULT
        ));
    }

    #[test]
    fn required_mfa_from_claim_or_role() {
        let mut roles = HashSet::new();
        roles.insert("treasurer".to_string());
        assert!(account_requires_mfa(true, "view-only", &roles));
        assert!(account_requires_mfa(false, "treasurer", &roles));
        assert!(!account_requires_mfa(false, "view-only", &roles));
    }
}
