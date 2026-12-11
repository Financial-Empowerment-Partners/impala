//! Card challenge-response authentication (`POST /auth/card/challenge` +
//! `POST /auth/card`).
//!
//! Implements the pinned cross-stream card-auth contract (see
//! `CARD_AUTH_DOMAIN_PREFIX` in `constants.rs` and `AUTH_DOMAIN_TAG` in
//! `ImpalaApplet.java`): the bridge issues a random 32-byte challenge, the
//! card signs `"IMPALA-AUTH:" || accountId(16, RFC-4122 big-endian) ||
//! challenge` with ECDSA-SHA256 (secp256r1, ASN.1 DER), and the bridge
//! verifies against the registered card's 65-byte uncompressed SEC1 public
//! key. Each card keeps a SMALL set of outstanding challenges (a card UID is
//! public over NFC, so a single overwritable slot let anyone who knew one
//! clobber or consume the holder's challenge); each expires after 60
//! seconds, the matching one is consumed atomically (Redis `LREM`) exactly
//! once, and challenges are issued unconditionally so the endpoint never
//! reveals whether a card is registered. There is NO auto-provisioning: a
//! registered card implies an existing account (migration 017 FK).

use axum::extract::Extension;
use axum::Json;
use log::{debug, error, info, warn};
use sqlx::PgPool;
use std::sync::Arc;

use crate::cardkey::CardSigningKey;
use crate::client_source::ClientSource;
use crate::constants::{
    CARD_AUTH_DOMAIN_PREFIX, CARD_CHALLENGE_BYTES, CARD_CHALLENGE_MAX_OUTSTANDING,
    CARD_CHALLENGE_TTL_SECS, LOCKOUT_DURATION_SECS, LOCKOUT_THRESHOLD, PREAUTH_SOURCE_MAX_REQUESTS,
    PREAUTH_SOURCE_WINDOW_SECS, RATE_LIMIT_MAX_REQUESTS, RATE_LIMIT_WINDOW_SECS,
};
use crate::error::AppError;
use crate::models::{
    CardChallengeRequest, CardChallengeResponse, CardTokenExchangeRequest, TokenResponse,
};
use crate::telemetry::{token_exchange_outcome, AppMetrics};

/// Applet-enforced challenge length bounds (bytes); the verifier mirrors them.
const MIN_CHALLENGE_LEN: usize = 8;
const MAX_CHALLENGE_LEN: usize = 64;

/// The active card's account and keys, by card id: one bind. `auth_pubkey`
/// (042) is NULL for a card with no P-384 authentication key.
pub(crate) const CARD_SIGN_IN_LOOKUP_SQL: &str = "SELECT account_id, ec_pubkey, \
     auth_pubkey::TEXT FROM card WHERE card_id = $1 AND is_delete = FALSE";

/// Build the exact byte string the card signs:
/// `CARD_AUTH_DOMAIN_PREFIX || accountId(16, RFC-4122 big-endian) || challenge`.
pub(crate) fn build_card_auth_message(account_id: &uuid::Uuid, challenge: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(CARD_AUTH_DOMAIN_PREFIX.len() + 16 + challenge.len());
    msg.extend_from_slice(CARD_AUTH_DOMAIN_PREFIX);
    msg.extend_from_slice(account_id.as_bytes());
    msg.extend_from_slice(challenge);
    msg
}

/// Verify a card's sign-in signature under the key its row names
/// ([`CardSigningKey::from_row`]): the P-384 authentication key
/// (`SIGN_AUTH_384`, SHA-384) when the card has one, otherwise the P-256 key
/// (`SIGN_AUTH`, SHA-256). The message is the same for both.
pub(crate) fn verify_card_signature_with(
    key: &CardSigningKey,
    account_id: &uuid::Uuid,
    challenge: &[u8],
    signature_der: &[u8],
) -> bool {
    if challenge.len() < MIN_CHALLENGE_LEN || challenge.len() > MAX_CHALLENGE_LEN {
        return false;
    }
    let msg = build_card_auth_message(account_id, challenge);
    key.verify(&msg, signature_der)
}

/// Outstanding-challenge entry as stored in the card's Redis list:
/// `{expires_at_unix}:{challenge_hex}`. Expiry rides on the entry because
/// the list key holds several challenges with different issue times.
pub(crate) fn encode_challenge_entry(expires_at: u64, challenge_hex: &str) -> String {
    format!("{expires_at}:{challenge_hex}")
}

/// Parse an entry back into `(expires_at, challenge_hex)`. `None` for
/// anything the bridge did not write (server-side corruption, never input).
pub(crate) fn decode_challenge_entry(entry: &str) -> Option<(u64, &str)> {
    let (expires_at, challenge_hex) = entry.split_once(':')?;
    let expires_at = expires_at.parse::<u64>().ok()?;
    Some((expires_at, challenge_hex))
}

/// The entries still live at `now`, newest first, each with its decoded
/// challenge bytes. Expired or unparseable entries are skipped; they lapse
/// with the list key's TTL.
pub(crate) fn live_challenges(entries: &[String], now: u64) -> Vec<(&str, Vec<u8>)> {
    entries
        .iter()
        .rev()
        .filter_map(|entry| {
            let (expires_at, challenge_hex) = decode_challenge_entry(entry)?;
            if expires_at <= now {
                return None;
            }
            let challenge = hex::decode(challenge_hex).ok()?;
            Some((entry.as_str(), challenge))
        })
        .collect()
}

fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// `POST /auth/card/challenge` — Issue a single-use signing challenge.
///
/// Issued **unconditionally** (no card lookup) so the response never reveals
/// whether a card is registered. The challenge joins the card's bounded
/// outstanding set in Redis (`impala:card_challenges:{card_id}`, at most
/// `CARD_CHALLENGE_MAX_OUTSTANDING`, oldest evicted, 60s TTL each), stored
/// fail-closed, and is consumed atomically by `POST /auth/card`.
pub async fn card_challenge(
    Extension(redis_pool): Extension<Arc<deadpool_redis::Pool>>,
    ClientSource(source): ClientSource,
    Json(payload): Json<CardChallengeRequest>,
) -> Result<Json<CardChallengeResponse>, AppError> {
    debug!("POST /auth/card/challenge: challenge requested");

    crate::validate::validate_card_id(&payload.card_id)?;

    // Per-source budget before any per-card budget is spent, then
    // rate-limit issuance per card id (both fail-closed).
    crate::redis_helpers::check_rate_limit(
        &redis_pool,
        "preauth_src",
        &source,
        PREAUTH_SOURCE_MAX_REQUESTS,
        PREAUTH_SOURCE_WINDOW_SECS,
    )
    .await?;
    crate::redis_helpers::check_rate_limit(
        &redis_pool,
        "card_challenge",
        &payload.card_id,
        RATE_LIMIT_MAX_REQUESTS,
        RATE_LIMIT_WINDOW_SECS,
    )
    .await?;

    let mut challenge = [0u8; CARD_CHALLENGE_BYTES];
    aws_lc_rs::rand::fill(&mut challenge).map_err(|_| {
        error!("card_challenge: CSPRNG failure");
        AppError::InternalError("Failed to generate challenge".to_string())
    })?;
    let challenge_hex = hex::encode(challenge);

    let entry = encode_challenge_entry(unix_now() + CARD_CHALLENGE_TTL_SECS as u64, &challenge_hex);
    crate::redis_helpers::push_card_challenge(
        &redis_pool,
        &payload.card_id,
        &entry,
        CARD_CHALLENGE_MAX_OUTSTANDING,
        CARD_CHALLENGE_TTL_SECS,
    )
    .await?;

    Ok(Json(CardChallengeResponse {
        success: true,
        challenge: challenge_hex,
        expires_in: CARD_CHALLENGE_TTL_SECS as u64,
    }))
}

/// `POST /auth/card` — Exchange a card signature for local JWT tokens.
///
/// Looks up the active registered card, reconstructs the pinned message for
/// each live outstanding challenge, and verifies the DER signature against
/// the card's EC public key; the challenge that verifies is consumed
/// atomically (exactly once). Every failure mode (unknown card, no live
/// challenge, bad signature, replay) returns the same generic 401, but only
/// a bad signature over a live challenge — a real guess — counts toward the
/// `(card, source)` lockout. An empty submission against a card whose UID
/// anyone can read must not be able to spend the holder's budget.
#[allow(clippy::too_many_arguments)]
pub async fn card_token_exchange(
    Extension(pool): Extension<PgPool>,
    Extension(jwt_keys): Extension<Arc<crate::jwt::JwtKeys>>,
    Extension(redis_pool): Extension<Arc<deadpool_redis::Pool>>,
    Extension(admin_ids): Extension<Arc<std::collections::HashSet<String>>>,
    Extension(mfa_cfg): Extension<Arc<crate::mfa::MfaConfig>>,
    Extension(metrics): Extension<Arc<AppMetrics>>,
    ClientSource(source): ClientSource,
    Json(payload): Json<CardTokenExchangeRequest>,
) -> Result<Json<TokenResponse>, AppError> {
    let result = card_token_exchange_inner(
        pool, jwt_keys, redis_pool, admin_ids, mfa_cfg, &source, payload,
    )
    .await;
    metrics.record_token_exchange("card", token_exchange_outcome(&result));
    result
}

async fn card_token_exchange_inner(
    pool: PgPool,
    jwt_keys: Arc<crate::jwt::JwtKeys>,
    redis_pool: Arc<deadpool_redis::Pool>,
    admin_ids: Arc<std::collections::HashSet<String>>,
    mfa_cfg: Arc<crate::mfa::MfaConfig>,
    source: &str,
    payload: CardTokenExchangeRequest,
) -> Result<Json<TokenResponse>, AppError> {
    debug!("POST /auth/card: token exchange request received");

    crate::validate::validate_card_id(&payload.card_id)?;
    crate::validate::validate_hex_signature(&payload.signature)?;
    if let Some(sig) = payload.signature_p384.as_deref().filter(|s| !s.is_empty()) {
        crate::validate::validate_hex_signature_p384(sig)?;
    }

    let card_id = payload.card_id;
    let lockout_id = format!("card:{card_id}");

    // Per-source budget, (card, source) lockout, per-card rate limit — all
    // fail-closed on Redis errors.
    crate::redis_helpers::check_rate_limit(
        &redis_pool,
        "preauth_src",
        source,
        PREAUTH_SOURCE_MAX_REQUESTS,
        PREAUTH_SOURCE_WINDOW_SECS,
    )
    .await?;
    crate::redis_helpers::check_lockout(&redis_pool, &lockout_id, source, LOCKOUT_THRESHOLD)
        .await?;
    crate::redis_helpers::check_rate_limit(
        &redis_pool,
        "card",
        &card_id,
        RATE_LIMIT_MAX_REQUESTS,
        RATE_LIMIT_WINDOW_SECS,
    )
    .await?;

    // Read the outstanding set WITHOUT consuming anything: nothing is
    // removed until a signature has verified against it, so a stranger's
    // submission can no longer burn the holder's challenge.
    let entries = crate::redis_helpers::list_card_challenges(&redis_pool, &card_id).await?;
    let candidates = live_challenges(&entries, unix_now());
    if candidates.is_empty() {
        // Not a guess — there was nothing to sign against — so no lockout
        // increment: counting this let anyone who knew a card UID lock the
        // holder out with empty submissions.
        warn!(
            "card_auth: no live challenge for card_id={} (expired, consumed, or never issued)",
            card_id
        );
        return Err(AppError::Unauthorized);
    }

    // Look up the active registered card (unique per migration 021)
    let card_row = sqlx::query_as::<_, (String, String, Option<String>)>(CARD_SIGN_IN_LOOKUP_SQL)
        .bind(&card_id)
        .fetch_optional(&pool)
        .await
        .map_err(|e| {
            error!("card_auth: database error looking up card: {}", e);
            AppError::InternalError("Database error".to_string())
        })?;

    let (account_id, ec_pubkey_hex, auth_pubkey_hex) = match card_row {
        Some(row) => row,
        None => {
            // Unknown identity: no key to guess against, not counted (same
            // rule as an unknown username on the password paths).
            warn!("card_auth: unknown or deleted card_id={}", card_id);
            return Err(AppError::Unauthorized);
        }
    };

    // The signed message embeds the account id as 16 raw RFC-4122 big-endian
    // bytes (the on-card value from INS_GET_ACCOUNT_ID), so card-auth accounts
    // must use UUID account ids. Non-UUID account ids can never verify.
    let account_uuid = uuid::Uuid::parse_str(&account_id).map_err(|_| {
        error!(
            "card_auth: account_id for card_id={} is not a UUID; card auth unavailable",
            card_id
        );
        AppError::Unauthorized
    })?;

    // The key this card signs in with: its P-384 authentication key when the
    // row has one, and then ONLY that key (no downgrade to P-256).
    let card_key = CardSigningKey::from_row(&ec_pubkey_hex, auth_pubkey_hex.as_deref())
        .ok_or_else(|| {
            error!(
                "card_auth: registered key for card_id={} is not valid hex",
                card_id
            );
            AppError::Unauthorized
        })?;

    // An applet 0.5 card signs the challenge with both keys and the client
    // sends both; this card's row says which one counts. A card with a P-384
    // key and no `signature_p384` offered nothing to verify: 401, and (like
    // a missing challenge) not a guess, so no lockout increment.
    let Some(signature_hex) = card_key.presented(
        Some(payload.signature.as_str()),
        payload.signature_p384.as_deref(),
    )?
    else {
        warn!(
            "card_auth: no signature for the key card_id={} signs in with",
            card_id
        );
        return Err(AppError::Unauthorized);
    };
    let signature = hex::decode(signature_hex)
        .map_err(|_| AppError::BadRequest("Invalid signature encoding".to_string()))?;

    // The card signed exactly one of the live challenges (newest first — the
    // one it was most likely just handed). One signature can verify against
    // at most one 32-byte random challenge, so the match is unambiguous.
    let matched = candidates
        .iter()
        .find(|(_, challenge)| {
            verify_card_signature_with(&card_key, &account_uuid, challenge, &signature)
        })
        .map(|(entry, challenge)| (*entry, challenge.clone()));

    let Some((entry, challenge)) = matched else {
        // A real guess: a signature that verifies against no live challenge.
        // This is the ONLY card-path failure that counts toward lockout.
        warn!(
            "card_auth: signature verification failed for card_id={}",
            card_id
        );
        crate::redis_helpers::increment_lockout(
            &redis_pool,
            &lockout_id,
            source,
            LOCKOUT_DURATION_SECS,
        )
        .await;
        return Err(AppError::Unauthorized);
    };

    // Consume exactly the challenge that verified, atomically: of two
    // concurrent presentations of the same valid signature, exactly one
    // removes the entry; the other finds it gone and is a replay.
    if !crate::redis_helpers::consume_card_challenge(&redis_pool, &card_id, entry).await? {
        warn!(
            "card_auth: challenge for card_id={} was already consumed (replay)",
            card_id
        );
        return Err(AppError::Unauthorized);
    }

    // Success — reset the failure counter for this source
    crate::redis_helpers::clear_lockout(&redis_pool, &lockout_id, source).await;

    info!(
        "card_auth: signature verified for card_id={} account_id={}",
        card_id, account_id
    );

    // The factors verified in this exchange become the session's `amr`: card
    // possession always, plus a PIN proof and/or a device-key assertion when
    // the client sent them (verified against the challenge the card signed).
    let mut methods = vec![crate::constants::AMR_CARD.to_string()];
    crate::mfa::collect_card_extras(
        &pool,
        &mfa_cfg,
        &account_uuid,
        &account_id,
        &card_id,
        &card_key,
        &challenge,
        crate::constants::DEVICE_KEY_PURPOSE_CARD_SIGN_IN,
        payload.pin_proof.as_deref(),
        payload.pin_proof_p384.as_deref(),
        payload.device_key_id.as_deref(),
        payload.device_signature.as_deref(),
        &mut methods,
    )
    .await?;

    // Issue local JWT tokens (role derived from DB + allowlist at issuance).
    // No auto-provisioning: the card FK guarantees the account exists.
    let (role, assurance) =
        crate::auth::issue_session(&pool, &admin_ids, &account_id, methods).await;
    let (refresh_token, temporal_token) =
        crate::jwt::encode_token_pair(&jwt_keys, &account_id, &role, &assurance)?;

    info!("card_auth: tokens issued for account_id={}", account_id);

    Ok(Json(TokenResponse {
        success: true,
        message: "Card authentication successful".to_string(),
        refresh_token: Some(refresh_token),
        temporal_token: Some(temporal_token),
    }))
}

#[cfg(test)]
mod tests {
    /// Verify a card's ECDSA-SHA256 signature over the pinned card-auth message
    /// under its P-256 key (`SIGN_AUTH`): the form of every card that has no
    /// authentication key.
    ///
    /// Pure function (unit-testable without Redis/Postgres). Rejects anything
    /// that is not a 65-byte uncompressed SEC1 point (compressed keys included —
    /// the card table stores 130-hex uncompressed keys per the contract), an
    /// out-of-bounds challenge, or an oversized DER signature.
    fn verify_card_signature(
        ec_pubkey: &[u8],
        account_id: &uuid::Uuid,
        challenge: &[u8],
        signature_der: &[u8],
    ) -> bool {
        verify_card_signature_with(
            &CardSigningKey::p256(ec_pubkey),
            account_id,
            challenge,
            signature_der,
        )
    }

    /// Applet 0.5: a card with a P-384 authentication key signs in with
    /// `SIGN_AUTH_384` (same message, SHA-384) and with nothing else.
    #[test]
    fn a_card_with_an_authentication_key_signs_in_with_it_only() {
        use crate::cardkey::tests::{test_card, ACCOUNT, CARD_ID};
        let card = test_card(ACCOUNT, CARD_ID);
        let account = uuid::Uuid::parse_str(ACCOUNT).unwrap();
        let challenge = [0x5au8; 32];
        let msg = build_card_auth_message(&account, &challenge);
        let by_auth = card.auth.sign(&msg);
        let by_ec = card.ec.sign(&msg);

        let upgraded = CardSigningKey::from_row(&card.ec_hex, Some(&card.auth_hex)).unwrap();
        assert!(verify_card_signature_with(
            &upgraded, &account, &challenge, &by_auth
        ));
        assert!(!verify_card_signature_with(
            &upgraded, &account, &challenge, &by_ec
        ));
        assert!(!verify_card_signature_with(
            &upgraded,
            &account,
            &[0x5bu8; 32],
            &by_auth
        ));
        // Challenge bounds are the applet's, whatever the key.
        let short = [1u8; 7];
        let sig = card.auth.sign(&build_card_auth_message(&account, &short));
        assert!(!verify_card_signature_with(
            &upgraded, &account, &short, &sig
        ));

        // The same card before its key was registered: P-256, as ever.
        let legacy = CardSigningKey::from_row(&card.ec_hex, None).unwrap();
        assert!(verify_card_signature_with(
            &legacy, &account, &challenge, &by_ec
        ));
        assert!(!verify_card_signature_with(
            &legacy, &account, &challenge, &by_auth
        ));

        // A PIN proof follows the same key, and is not a sign-in signature.
        let pin_msg = crate::mfa::build_pin_proof_message(&account, &challenge);
        let pin_by_auth = card.auth.sign(&pin_msg);
        let pin_by_ec = card.ec.sign(&pin_msg);
        assert!(crate::mfa::verify_pin_proof(
            &upgraded,
            &account,
            &challenge,
            &pin_by_auth
        ));
        assert!(!crate::mfa::verify_pin_proof(
            &upgraded, &account, &challenge, &pin_by_ec
        ));
        assert!(!crate::mfa::verify_pin_proof(
            &upgraded, &account, &challenge, &by_auth
        ));
        assert!(!verify_card_signature_with(
            &upgraded,
            &account,
            &challenge,
            &pin_by_auth
        ));
        assert!(crate::mfa::verify_pin_proof(
            &legacy, &account, &challenge, &pin_by_ec
        ));
    }

    /// Every path that verifies a card's signature reads `auth_pubkey` next
    /// to `ec_pubkey` and builds its key through `CardSigningKey::from_row`:
    /// a path that read `ec_pubkey` alone would be the downgrade.
    #[test]
    fn every_card_verification_path_reads_the_authentication_key() {
        assert_eq!(
            CARD_SIGN_IN_LOOKUP_SQL,
            "SELECT account_id, ec_pubkey, auth_pubkey::TEXT FROM card \
             WHERE card_id = $1 AND is_delete = FALSE"
        );
        assert_eq!(
            crate::mfa::handlers::STEP_UP_CARD_LOOKUP_SQL,
            "SELECT ec_pubkey, auth_pubkey::TEXT FROM card \
             WHERE card_id = $1 AND account_id = $2 AND is_delete = FALSE"
        );
        assert_eq!(
            crate::sep10::backend::CARD_KEYS_BY_STELLAR_ADDRESS_SQL,
            "SELECT card_id, ec_pubkey, auth_pubkey::TEXT FROM card \
             WHERE stellar_address = $1::bpchar AND is_delete = FALSE"
        );
        for (name, src) in [
            ("card_auth.rs", include_str!("card_auth.rs")),
            ("mfa/handlers.rs", include_str!("../mfa/handlers.rs")),
            ("sep10/backend.rs", include_str!("../sep10/backend.rs")),
            ("mfa/mod.rs", include_str!("../mfa/mod.rs")),
        ] {
            let body = src.split("#[cfg(test)]\nmod tests").next().unwrap();
            assert!(
                !body.contains("ECDSA_P256_SHA256_ASN1"),
                "{name} names a curve: verification goes through sigsuite"
            );
            assert!(
                !body.contains("CardSigningKey::p256("),
                "{name} builds a P-256 card key outside from_row"
            );
        }
        for src in [
            include_str!("card_auth.rs"),
            include_str!("../mfa/handlers.rs"),
            include_str!("../sep10/backend.rs"),
        ] {
            assert!(src.contains("CardSigningKey::from_row("));
        }
        // Which of the two signatures a client sent counts is decided by
        // `CardSigningKey::presented` and nowhere else: the sign-in signature
        // (card_auth, step-up) and every PIN proof (the shared collector,
        // step-up).
        let non_test = |src: &'static str| src.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert_eq!(
            non_test(include_str!("card_auth.rs"))
                .matches(".presented(")
                .count(),
            1
        );
        assert_eq!(
            non_test(include_str!("../mfa/handlers.rs"))
                .matches(".presented(")
                .count(),
            2
        );
        assert_eq!(
            non_test(include_str!("../mfa/mod.rs"))
                .matches(".presented(")
                .count(),
            1
        );
        for src in [
            non_test(include_str!("card_auth.rs")),
            non_test(include_str!("../mfa/handlers.rs")),
            non_test(include_str!("../mfa/mod.rs")),
            non_test(include_str!("../sep10/backend.rs")),
        ] {
            // No path reads a PIN proof field directly.
            assert!(!src.contains("pin_proof.filter("));
            assert!(!src.contains("pin_proof.as_deref().filter("));
            assert!(!src.contains("hex::decode(&payload.signature)"));
        }
    }

    /// The wire: a client that knows nothing of P-384 sends what it always
    /// sent; an applet 0.5 client adds the `_p384` twins.
    #[test]
    fn sign_in_requests_take_both_signatures_and_old_bodies_still_parse() {
        let old: CardTokenExchangeRequest =
            serde_json::from_str(r#"{"card_id":"00","signature":"3044"}"#).unwrap();
        assert!(old.signature_p384.is_none() && old.pin_proof_p384.is_none());
        let new: CardTokenExchangeRequest = serde_json::from_str(
            r#"{"card_id":"00","signature":"3044","signature_p384":"3064",
                "pin_proof":"3045","pin_proof_p384":"3065"}"#,
        )
        .unwrap();
        assert_eq!(new.signature_p384.as_deref(), Some("3064"));
        assert_eq!(new.pin_proof_p384.as_deref(), Some("3065"));
        let sep10: crate::models::Sep10TokenRequest =
            serde_json::from_str(r#"{"transaction":"AAAA","pin_proof_p384":"3065"}"#).unwrap();
        assert_eq!(sep10.pin_proof_p384.as_deref(), Some("3065"));
        let step: crate::mfa::handlers::StepUpRequest = serde_json::from_str(
            r#"{"mfa_type":"card","signature":"3044","signature_p384":"3064"}"#,
        )
        .unwrap();
        assert_eq!(step.signature_p384.as_deref(), Some("3064"));
        assert!(step.pin_proof_p384.is_none());
    }

    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    fn test_uuid() -> uuid::Uuid {
        uuid::Uuid::parse_str("00112233-4455-6677-8899-aabbccddeeff").unwrap()
    }

    /// Golden byte-layout test — pins the same bytes as the applet-side
    /// golden test (`AppletInteropTest.kt`: "sign auth signature verifies
    /// host-side over the pinned domain-tagged message").
    #[test]
    fn golden_domain_prefix_bytes() {
        let pinned: [u8; 12] = [
            0x49, 0x4D, 0x50, 0x41, // "IMPA"
            0x4C, 0x41, 0x2D, 0x41, // "LA-A"
            0x55, 0x54, 0x48, 0x3A, // "UTH:"
        ];
        assert_eq!(CARD_AUTH_DOMAIN_PREFIX, &pinned);
        assert_eq!(CARD_AUTH_DOMAIN_PREFIX, b"IMPALA-AUTH:");
    }

    #[test]
    fn golden_message_layout() {
        let challenge: Vec<u8> = (0u8..32).collect();
        let msg = build_card_auth_message(&test_uuid(), &challenge);

        assert_eq!(msg.len(), 12 + 16 + 32);
        assert_eq!(
            hex::encode(&msg),
            // "IMPALA-AUTH:"            account uuid (RFC-4122 big-endian)
            format!(
                "494d50414c412d415554483a00112233445566778899aabbccddeeff{}",
                hex::encode(&challenge)
            )
        );
    }

    /// Shared card/bridge golden vectors (impala-card/docs/transfer-protocol.md
    /// §4; contract-addendum.md §A.11). The SDK's TransferProtocolGoldenTest
    /// embeds the same four literals; scripts/check-shared-vectors.sh fails CI
    /// if either side loses one.
    const GOLDEN_CERT_HEX: &str = "494d50414c412d434552543a01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00112233445566778899aabbccddeeff55534443046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    const GOLDEN_XFER_HEX: &str = "494d50414c412d584645523a01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf000000000000000100112233445566778899aabbccddeeffffeeddccbbaa9988776655443322110055534443000003e8000000000000000000000001";
    const GOLDEN_TRANSFER_ID: &str =
        "6b3c272189bde62d55636e21b345929c1c077d008bb533af44f813adf56b67b9";
    const GOLDEN_CERT_ID: &str = "82cb580b058873f2554b100cfee07bc7ef7fa5def3ddc477e333f2f60258b77b";

    #[test]
    fn golden_cert_message_layout() {
        use crate::offline::signable::{card_cert_message, cert_id_hex, currency_tag, tests as v};
        let point: [u8; 65] = hex::decode(v::G_POINT_HEX).unwrap().try_into().unwrap();
        let msg = card_cert_message(
            crate::constants::CARD_CERT_VERSION,
            &v::PROGRAM,
            &uuid::Uuid::parse_str(v::ACCOUNT).unwrap(),
            currency_tag("USDC").unwrap(),
            &point,
        );
        assert_eq!(msg.len(), 114);
        assert_eq!(hex::encode(msg), GOLDEN_CERT_HEX);
        assert_eq!(cert_id_hex(&msg), GOLDEN_CERT_ID);
    }

    #[test]
    fn golden_xfer_message_layout() {
        use crate::offline::signable::{tests as v, transfer_id_hex, xfer_message};
        let signable = v::golden_signable();
        let msg = xfer_message(&v::PROGRAM, &signable);
        assert_eq!(msg.len(), 89);
        assert_eq!(hex::encode(msg), GOLDEN_XFER_HEX);
        assert_eq!(transfer_id_hex(&v::PROGRAM, &signable), GOLDEN_TRANSFER_ID);
        // The AUTH, CERT and XFER domains never collide at equal length.
        assert_eq!(&msg[..7], &CARD_AUTH_DOMAIN_PREFIX[..7]);
        assert_ne!(&msg[..12], CARD_AUTH_DOMAIN_PREFIX);
    }

    fn keypair() -> (EcdsaKeyPair, Vec<u8>) {
        let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
            .expect("P-256 keypair generation");
        let pubkey = key_pair.public_key().as_ref().to_vec();
        assert_eq!(pubkey.len(), 65, "expected uncompressed SEC1 point");
        (key_pair, pubkey)
    }

    fn sign(key_pair: &EcdsaKeyPair, msg: &[u8]) -> Vec<u8> {
        key_pair
            .sign(&SystemRandom::new(), msg)
            .expect("signing")
            .as_ref()
            .to_vec()
    }

    #[test]
    fn round_trip_signature_verifies() {
        let (key_pair, pubkey) = keypair();
        let uuid = test_uuid();
        let challenge = [0xA5u8; 32];

        let sig = sign(&key_pair, &build_card_auth_message(&uuid, &challenge));
        assert!(verify_card_signature(&pubkey, &uuid, &challenge, &sig));
    }

    #[test]
    fn untagged_message_fails() {
        // A signature over the pre-contract format (no domain prefix) must not verify
        let (key_pair, pubkey) = keypair();
        let uuid = test_uuid();
        let challenge = [0x42u8; 32];

        let mut untagged = uuid.as_bytes().to_vec();
        untagged.extend_from_slice(&challenge);
        let sig = sign(&key_pair, &untagged);

        assert!(!verify_card_signature(&pubkey, &uuid, &challenge, &sig));
    }

    #[test]
    fn wrong_account_uuid_fails() {
        let (key_pair, pubkey) = keypair();
        let uuid = test_uuid();
        let challenge = [0x42u8; 32];
        let sig = sign(&key_pair, &build_card_auth_message(&uuid, &challenge));

        let other = uuid::Uuid::parse_str("ffeeddcc-bbaa-9988-7766-554433221100").unwrap();
        assert!(!verify_card_signature(&pubkey, &other, &challenge, &sig));
    }

    #[test]
    fn wrong_challenge_fails() {
        let (key_pair, pubkey) = keypair();
        let uuid = test_uuid();
        let sig = sign(&key_pair, &build_card_auth_message(&uuid, &[0x42u8; 32]));

        assert!(!verify_card_signature(&pubkey, &uuid, &[0x43u8; 32], &sig));
    }

    #[test]
    fn mutated_signature_fails() {
        let (key_pair, pubkey) = keypair();
        let uuid = test_uuid();
        let challenge = [0x42u8; 32];
        let mut sig = sign(&key_pair, &build_card_auth_message(&uuid, &challenge));

        let last = sig.len() - 1;
        sig[last] ^= 0x01;
        assert!(!verify_card_signature(&pubkey, &uuid, &challenge, &sig));
    }

    #[test]
    fn compressed_public_key_is_rejected() {
        let (key_pair, pubkey) = keypair();
        let uuid = test_uuid();
        let challenge = [0x42u8; 32];
        let sig = sign(&key_pair, &build_card_auth_message(&uuid, &challenge));

        // Compressed SEC1 form of the same point: parity prefix || X
        let mut compressed = Vec::with_capacity(33);
        compressed.push(if pubkey[64] & 1 == 1 { 0x03 } else { 0x02 });
        compressed.extend_from_slice(&pubkey[1..33]);

        assert!(!verify_card_signature(&compressed, &uuid, &challenge, &sig));
    }

    // ── Outstanding-challenge set ──────────────────────────────────────

    #[test]
    fn challenge_entry_round_trips() {
        let hex = hex::encode([0xA5u8; 32]);
        let entry = encode_challenge_entry(1_700_000_060, &hex);
        assert_eq!(entry, format!("1700000060:{hex}"));
        assert_eq!(
            decode_challenge_entry(&entry),
            Some((1_700_000_060, hex.as_str()))
        );
    }

    #[test]
    fn decode_rejects_anything_the_bridge_did_not_write() {
        assert!(decode_challenge_entry("").is_none());
        assert!(decode_challenge_entry("deadbeef").is_none());
        assert!(decode_challenge_entry("soon:deadbeef").is_none());
        assert!(decode_challenge_entry("-5:deadbeef").is_none());
    }

    /// Expired entries are invisible, live ones come newest-first, and an
    /// entry that will not parse is skipped rather than failing the lot.
    #[test]
    fn live_challenges_filters_expired_and_orders_newest_first() {
        let old = hex::encode([0x01u8; 32]);
        let mid = hex::encode([0x02u8; 32]);
        let new = hex::encode([0x03u8; 32]);
        let entries = vec![
            encode_challenge_entry(100, &old), // expired at now=100 (<=)
            encode_challenge_entry(150, &mid),
            "garbage".to_string(),
            encode_challenge_entry(160, &new),
        ];
        let live = live_challenges(&entries, 100);
        let order: Vec<&str> = live.iter().map(|(e, _)| *e).collect();
        assert_eq!(order, vec![entries[3].as_str(), entries[1].as_str()]);
        assert_eq!(live[0].1, vec![0x03u8; 32]);
        assert!(live_challenges(&entries, 160).is_empty());
    }

    /// With several challenges outstanding, the signature verifies against
    /// exactly the one the card signed — never a neighbour — so the handler
    /// consumes the right entry and leaves the rest for their holders.
    #[test]
    fn signature_matches_exactly_one_live_challenge() {
        let (key_pair, pubkey) = keypair();
        let uuid = test_uuid();
        let challenges: Vec<[u8; 32]> = (1u8..=5).map(|i| [i; 32]).collect();
        let entries: Vec<String> = challenges
            .iter()
            .enumerate()
            .map(|(i, c)| encode_challenge_entry(1_000 + i as u64, &hex::encode(c)))
            .collect();
        let sig = sign(&key_pair, &build_card_auth_message(&uuid, &challenges[2]));

        let live = live_challenges(&entries, 0);
        let matched: Vec<&str> = live
            .iter()
            .filter(|(_, c)| verify_card_signature(&pubkey, &uuid, c, &sig))
            .map(|(e, _)| *e)
            .collect();
        assert_eq!(matched, vec![entries[2].as_str()]);
    }

    #[test]
    fn challenge_length_bounds_enforced() {
        let (key_pair, pubkey) = keypair();
        let uuid = test_uuid();

        for len in [7usize, 65] {
            let challenge = vec![0x11u8; len];
            let sig = sign(&key_pair, &build_card_auth_message(&uuid, &challenge));
            assert!(
                !verify_card_signature(&pubkey, &uuid, &challenge, &sig),
                "challenge of {} bytes must be rejected",
                len
            );
        }

        for len in [8usize, 64] {
            let challenge = vec![0x11u8; len];
            let sig = sign(&key_pair, &build_card_auth_message(&uuid, &challenge));
            assert!(
                verify_card_signature(&pubkey, &uuid, &challenge, &sig),
                "challenge of {} bytes must verify",
                len
            );
        }
    }
}
