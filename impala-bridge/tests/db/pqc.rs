//! Migration 042 (`docs/pqc-p384.md` §7): device-key suites, the card's
//! P-384 authentication key and P-384 issuer keys — the constraints and the
//! statements the handlers run, against a real Postgres.

use uuid::Uuid;

use crate::harness::{self, sql_const, unique_violation};

const MFA_SRC: &str = include_str!("../../src/mfa/mod.rs");
const MFA_HANDLERS_SRC: &str = include_str!("../../src/mfa/handlers.rs");
const CARD_SRC: &str = include_str!("../../src/handlers/card.rs");
const CARD_AUTH_SRC: &str = include_str!("../../src/handlers/card_auth.rs");
const SEP10_BACKEND_SRC: &str = include_str!("../../src/sep10/backend.rs");
const ISSUER_SRC: &str = include_str!("../../src/offline/issuer.rs");
const PUBLIC_SRC: &str = include_str!("../../src/handlers/card_issuer.rs");

/// A check-constraint violation's constraint name.
fn check_violation(e: &sqlx::Error) -> String {
    match e {
        sqlx::Error::Database(db) if db.code().as_deref() == Some("23514") => db
            .constraint()
            .map(str::to_string)
            .unwrap_or_else(|| "23514 without a constraint name".to_string()),
        other => panic!("expected a check violation, got {:?}", other),
    }
}

/// `bytes` bytes of lowercase hex starting `04`, distinct per `tag`.
fn key_hex(bytes: usize, tag: u8) -> String {
    format!("04{}", format!("{:02x}", tag).repeat(bytes - 1))
}

async fn enroll(
    pool: &sqlx::PgPool,
    account: &str,
    key: &str,
    alg: &str,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(&sql_const(MFA_HANDLERS_SRC, "DEVICE_KEY_INSERT_SQL"))
        .bind(account)
        .bind(key)
        .bind(alg)
        .bind(Some("label"))
        .bind(Some("test"))
        .bind("none")
        .fetch_one(pool)
        .await
}

#[tokio::test]
#[ignore]
async fn device_keys_of_every_suite_store_look_up_and_stay_unique() {
    let Some(db) = harness::fresh().await else {
        return;
    };
    let pool = &db.pool;
    let account = Uuid::new_v4().to_string();
    harness::seed_account(pool, &account).await;
    let lookup = sql_const(MFA_SRC, "DEVICE_KEY_LOOKUP_SQL");

    // Every suite's exact public key length, the largest being 2689 bytes
    // (5378 hex characters): more than a b-tree entry could index directly.
    for (i, (alg, bytes)) in [
        ("p256", 65usize),
        ("p384", 97),
        ("p384-mldsa44", 97 + 1312),
        ("p384-mldsa65", 97 + 1952),
        ("p384-mldsa87", 97 + 2592),
    ]
    .into_iter()
    .enumerate()
    {
        let key = key_hex(bytes, 0x10 + i as u8);
        let key_id = enroll(pool, &account, &key, alg).await.unwrap();
        let (stored, stored_alg, uv): (String, String, String) = sqlx::query_as(&lookup)
            .bind(&account)
            .bind(key_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(stored, key, "{alg}: stored without padding or truncation");
        assert_eq!(stored_alg, alg);
        assert_eq!(uv, "none");

        // The same key again, for this or any account, while it is active.
        let e = enroll(pool, &account, &key, alg).await.unwrap_err();
        assert_eq!(unique_violation(&e), "uq_mfa_device_key_active_pubhash");
    }

    // A suite the table does not know is refused by the CHECK, not stored.
    let e = enroll(pool, &account, &key_hex(65, 0x77), "p521")
        .await
        .unwrap_err();
    assert_eq!(check_violation(&e), "chk_mfa_device_key_alg");

    // A revoked key frees its public key for a new enrollment.
    let key = key_hex(97, 0x55);
    let first = enroll(pool, &account, &key, "p384").await.unwrap();
    sqlx::query("UPDATE mfa_device_key SET is_delete = TRUE WHERE key_id = $1")
        .bind(first)
        .execute(pool)
        .await
        .unwrap();
    let second = enroll(pool, &account, &key, "p384").await.unwrap();
    assert_ne!(first, second);
    let gone: Option<(String, String, String)> = sqlx::query_as(&lookup)
        .bind(&account)
        .bind(first)
        .fetch_optional(pool)
        .await
        .unwrap();
    assert!(gone.is_none(), "a revoked key is not looked up");

    // What the binary before 042 runs: no `alg` column named. The row is a
    // p256 key.
    let legacy = key_hex(65, 0x66);
    let key_id: Uuid = sqlx::query_scalar(
        "INSERT INTO mfa_device_key (account_id, public_key_hex, label, platform, user_verification) \
         VALUES ($1, $2, $3, $4, $5) RETURNING key_id",
    )
    .bind(&account)
    .bind(&legacy)
    .bind(Option::<&str>::None)
    .bind(Option::<&str>::None)
    .bind("none")
    .fetch_one(pool)
    .await
    .unwrap();
    let (_, alg, _): (String, String, String) = sqlx::query_as(&lookup)
        .bind(&account)
        .bind(key_id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(alg, "p256");

    // The list projection the handlers use reads the new column.
    let columns = sql_const(MFA_HANDLERS_SRC, "DEVICE_KEY_COLUMNS");
    let rows: Vec<(Uuid, String, Option<String>, Option<String>, String, i64)> =
        sqlx::query_as(&format!(
            "SELECT {columns} FROM mfa_device_key WHERE account_id = $1 AND is_delete = FALSE \
             ORDER BY created_at"
        ))
        .bind(&account)
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(rows.len(), 7);
    db.finish().await;
}

#[tokio::test]
#[ignore]
async fn a_card_gets_one_authentication_key_and_every_lookup_reads_it() {
    let Some(db) = harness::fresh().await else {
        return;
    };
    let pool = &db.pool;
    let account = Uuid::new_v4().to_string();
    harness::seed_account(pool, &account).await;
    let insert = sql_const(CARD_SRC, "CARD_INSERT_SQL");
    let card_a = "00112233445566778899aabbccddeeff";
    let card_b = "00112233445566778899aabbccddee00";
    for (card, tag) in [(card_a, 1u8), (card_b, 2u8)] {
        sqlx::query(&insert)
            .bind(&account)
            .bind(card)
            .bind(key_hex(65, tag))
            .bind(Option::<&str>::None)
            .execute(pool)
            .await
            .unwrap();
    }
    let lookup = sql_const(CARD_SRC, "CARD_AUTH_KEY_LOOKUP_SQL");
    let before: (String, Option<String>) = sqlx::query_as(&lookup)
        .bind(card_a)
        .bind(&account)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(before, (key_hex(65, 1), None));

    let set = sql_const(CARD_SRC, "CARD_SET_AUTH_KEY_SQL");
    let attach = |card: &'static str, key: String| {
        let set = set.clone();
        let account = account.clone();
        async move {
            sqlx::query(&set)
                .bind(key)
                .bind("3006020101020101")
                .bind("3006020101020102")
                .bind(card)
                .bind(account)
                .execute(pool)
                .await
                .map(|r| r.rows_affected())
        }
    };
    let auth = key_hex(97, 0xa1);
    assert_eq!(attach(card_a, auth.clone()).await.unwrap(), 1);
    // A card keeps the key it has: the guarded statement matches nothing.
    assert_eq!(attach(card_a, key_hex(97, 0xa2)).await.unwrap(), 0);
    // The same key on another active card is refused by the index the
    // handler names.
    let e = attach(card_b, auth.clone()).await.unwrap_err();
    assert_eq!(unique_violation(&e), "uq_card_active_auth_pubkey");
    // Uppercase hex is not the stored form (the uniqueness key is the text).
    let e = attach(card_b, key_hex(97, 0xa3).to_uppercase())
        .await
        .unwrap_err();
    assert_eq!(check_violation(&e), "chk_card_auth_pubkey");
    // A P-256 point is not a P-384 key.
    assert!(attach(card_b, key_hex(65, 0xa4)).await.is_err());

    // Each verification path's lookup returns the key, unpadded.
    let after: (String, Option<String>) = sqlx::query_as(&lookup)
        .bind(card_a)
        .bind(&account)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(after.1.as_deref(), Some(auth.as_str()));
    let sign_in: (String, String, Option<String>) =
        sqlx::query_as(&sql_const(CARD_AUTH_SRC, "CARD_SIGN_IN_LOOKUP_SQL"))
            .bind(card_a)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        sign_in,
        (account.clone(), key_hex(65, 1), Some(auth.clone()))
    );
    let step_up: (String, Option<String>) =
        sqlx::query_as(&sql_const(MFA_HANDLERS_SRC, "STEP_UP_CARD_LOOKUP_SQL"))
            .bind(card_b)
            .bind(&account)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(step_up, (key_hex(65, 2), None));
    sqlx::query("UPDATE card SET stellar_address = $1, stellar_binding_sig = 'aa', stellar_proof_sig = $2 WHERE card_id = $3")
        .bind(harness::g_addr(3))
        .bind("ab".repeat(64))
        .bind(card_a)
        .execute(pool)
        .await
        .unwrap();
    let by_address: (String, String, Option<String>) = sqlx::query_as(&sql_const(
        SEP10_BACKEND_SRC,
        "CARD_KEYS_BY_STELLAR_ADDRESS_SQL",
    ))
    .bind(harness::g_addr(3))
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        by_address,
        (card_a.to_string(), key_hex(65, 1), Some(auth.clone()))
    );

    // A key without its cross-signatures is not a state the table holds.
    let e = sqlx::query("UPDATE card SET auth_pubkey = $1 WHERE card_id = $2")
        .bind(key_hex(97, 0xa5))
        .bind(card_b)
        .execute(pool)
        .await
        .unwrap_err();
    assert_eq!(check_violation(&e), "chk_card_auth_key_complete");

    // A deleted card frees its key.
    sqlx::query("UPDATE card SET is_delete = TRUE WHERE card_id = $1")
        .bind(card_a)
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(attach(card_b, auth).await.unwrap(), 1);
    db.finish().await;
}

#[tokio::test]
#[ignore]
async fn issuer_keys_carry_their_curve_and_p384_certificates_fit() {
    let Some(db) = harness::fresh().await else {
        return;
    };
    let pool = &db.pool;
    let insert = sql_const(ISSUER_SRC, "ISSUER_INSERT_SQL");
    let issue = |version: i32, key: String, alg: &'static str| {
        let insert = insert.clone();
        async move {
            sqlx::query(&insert)
                .bind(version)
                .bind("vault")
                .bind(vec![version as u8])
                .bind(Option::<Vec<u8>>::None)
                .bind(Option::<Vec<u8>>::None)
                .bind("impala-seeds")
                .bind(Some("1"))
                .bind(key)
                .bind(format!("fp{version}"))
                .bind("admin")
                .bind(alg)
                .execute(pool)
                .await
                .map(|r| r.rows_affected())
        }
    };
    // The key's length must match its curve, both ways.
    let e = issue(1, key_hex(65, 1), "p384").await.unwrap_err();
    assert_eq!(check_violation(&e), "chk_cik_public_key_shape");
    let e = issue(1, key_hex(97, 1), "p256").await.unwrap_err();
    assert_eq!(check_violation(&e), "chk_cik_public_key_shape");
    let e = issue(1, key_hex(97, 1), "p384-mldsa65").await.unwrap_err();
    assert_eq!(check_violation(&e), "chk_cik_alg");

    assert_eq!(issue(1, key_hex(97, 1), "p384").await.unwrap(), 1);
    type Loaded = (
        i32,
        String,
        String,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<String>,
        Option<String>,
        String,
        String,
    );
    let loaded: Loaded = sqlx::query_as(&sql_const(ISSUER_SRC, "ISSUER_LOAD_SQL"))
        .bind(Option::<i32>::None)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(loaded.0, 1);
    assert_eq!(loaded.8, key_hex(97, 1), "unpadded");
    assert_eq!(loaded.9, "p384");

    // The public read needs the program identity the generate transaction mints.
    sqlx::query(&sql_const(ISSUER_SRC, "POLICY_MINT_IDENTITY_SQL"))
        .bind(Uuid::new_v4().as_bytes().as_slice())
        .bind("admin")
        .execute(pool)
        .await
        .unwrap();
    type Public = (i32, String, String, String, Option<Uuid>, Option<Vec<u8>>);
    let public: Public = sqlx::query_as(&sql_const(PUBLIC_SRC, "CARD_ISSUER_PUBLIC_SQL"))
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!((public.0, public.1.as_str()), (1, "p384"));
    assert_eq!(public.2, key_hex(97, 1));

    // A certificate under this key: a DER signature of up to 104 bytes.
    let account = Uuid::new_v4().to_string();
    harness::seed_account(pool, &account).await;
    let card = "aabbccddeeff00112233445566778899";
    sqlx::query(&sql_const(CARD_SRC, "CARD_INSERT_SQL"))
        .bind(&account)
        .bind(card)
        .bind(key_hex(65, 9))
        .bind(Option::<&str>::None)
        .execute(pool)
        .await
        .unwrap();
    let cert = format!("3066{}", "ab".repeat(102));
    assert_eq!(cert.len(), 208);
    let certified = sqlx::query(&sql_const(ISSUER_SRC, "CERTIFY_SQL"))
        .bind(card)
        .bind(&cert)
        .bind(1i32)
        .bind("XLM")
        .bind(7i16)
        .bind(false)
        .execute(pool)
        .await
        .unwrap()
        .rows_affected();
    assert_eq!(certified, 1);
    let stored: String = sqlx::query_scalar("SELECT issuer_cert_hex FROM card WHERE card_id = $1")
        .bind(card)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(stored, cert);
    db.finish().await;
}
