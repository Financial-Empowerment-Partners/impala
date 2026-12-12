/// Minimum password length for authentication.
pub const MIN_PASSWORD_LENGTH: usize = 8;

/// Maximum length for name fields (first_name, last_name, etc.).
pub const MAX_NAME_LENGTH: usize = 64;

/// Refresh token time-to-live: 14 days in seconds.
///
/// This value is the source of truth for the refresh-token lifetime. Any
/// documentation (README, SECURITY.md, client SDK kdoc) that quotes a
/// different duration is stale — update the docs, not this constant,
/// unless you mean to change the actual TTL. The compile-time assert below
/// prevents silent drift of the multiplier.
pub const REFRESH_TOKEN_TTL_SECS: usize = 14 * 24 * 3600;
const _: () = assert!(REFRESH_TOKEN_TTL_SECS == 1_209_600);

/// Temporal token time-to-live: 1 hour in seconds.
pub const TEMPORAL_TOKEN_TTL_SECS: usize = 3600;

/// Default database connection pool size.
pub const DEFAULT_DB_MAX_CONNECTIONS: u32 = 20;

/// Database pool: acquire timeout in seconds.
pub const DB_ACQUIRE_TIMEOUT_SECS: u64 = 5;

/// Database pool: idle connection timeout in seconds (10 minutes).
pub const DB_IDLE_TIMEOUT_SECS: u64 = 600;

/// Database pool: maximum connection lifetime in seconds (30 minutes).
pub const DB_MAX_LIFETIME_SECS: u64 = 1800;

/// Default Redis connection pool size.
#[allow(dead_code)] // documents the default; pool size is configured elsewhere
pub const DEFAULT_REDIS_POOL_SIZE: usize = 16;

/// Request timeout in seconds (applied globally via middleware).
pub const REQUEST_TIMEOUT_SECS: u64 = 30;

/// Maximum time (seconds) to wait, after a SIGTERM / Ctrl-C, for in-flight
/// requests AND the background loops to drain. If exceeded the process
/// force-exits so the container orchestrator doesn't have to SIGKILL us.
///
/// Raised from 25: the reserve watcher's in-flight unit of work is a Horizon
/// submit (up to `DEFAULT_HTTP_CLIENT_TIMEOUT_SECS` = 30s) whose outcome must
/// be RECORDED — a payout torn down after Horizon accepted the transaction
/// otherwise recovers only through the 600s stale sweep and a human. 25s
/// could not cover one such POST plus its bookkeeping. The orchestrator's
/// stop timeout must exceed this value for the watchdog to matter: ECS
/// `stopTimeout` defaults to 30s (max 120s) and Kubernetes
/// `terminationGracePeriodSeconds` to 30s — set them to at least 60s, or a
/// SIGKILL lands before this deadline and the drain is cut short exactly as
/// it was before.
pub const SHUTDOWN_DRAIN_DEADLINE_SECS: u64 = 55;
const _: () = assert!(SHUTDOWN_DRAIN_DEADLINE_SECS > DEFAULT_HTTP_CLIENT_TIMEOUT_SECS);

/// Rate limit: maximum requests per window.
pub const RATE_LIMIT_MAX_REQUESTS: u64 = 10;

/// Rate limit: window duration in seconds.
pub const RATE_LIMIT_WINDOW_SECS: usize = 60;

/// Per-account API rate limit on authenticated endpoints (requests per window).
pub const API_RATE_LIMIT_MAX_REQUESTS: u64 = 100;

/// Per-account API rate limit window in seconds.
pub const API_RATE_LIMIT_WINDOW_SECS: usize = 60;

/// Cron sync: max callback rows fetched per tick.
pub const CRON_SYNC_BATCH_LIMIT: i64 = 500;

/// Cron sync: max concurrent in-flight callback deliveries.
pub const CRON_SYNC_CONCURRENCY: usize = 10;

/// Rate limit for the custodial sign+submit endpoint: max requests per window.
/// Deliberately tighter than the default `RATE_LIMIT_MAX_REQUESTS` because each
/// call decrypts a seed and moves real funds.
pub const SIGN_RATE_LIMIT_MAX_REQUESTS: u64 = 5;

/// Rate-limit window (seconds) for the custodial sign+submit endpoint.
pub const SIGN_RATE_LIMIT_WINDOW_SECS: usize = 60;

/// Account lockout: number of failed login attempts before lockout.
///
/// Counted per `(identity, client source)` — see `client_source.rs` — so a
/// guesser locks the identity only for its own source, and only real guesses
/// (a wrong password against a stored one, a bad signature over a live
/// challenge, a wrong MFA code) count. Unknown identities never count: doing
/// so let anyone pre-lock an identity that had not been provisioned yet.
pub const LOCKOUT_THRESHOLD: u64 = 5;

/// Account lockout: duration in seconds (15 minutes).
pub const LOCKOUT_DURATION_SECS: usize = 15 * 60;

/// Per-client-source budget shared by every pre-auth endpoint (`/token`
/// password flow, `/session/login`, `/authenticate`, `/auth/card/challenge`,
/// `/auth/card`, `/mfa/verify`): requests per `PREAUTH_SOURCE_WINDOW_SECS`.
/// The per-identity limits above bound a distributed guesser; this bounds
/// how many identities one source can touch, which the WAF's coarse
/// per-IP rule (thousands per 5 minutes) does not.
pub const PREAUTH_SOURCE_MAX_REQUESTS: u64 = 30;

/// Window (seconds) for `PREAUTH_SOURCE_MAX_REQUESTS`.
pub const PREAUTH_SOURCE_WINDOW_SECS: usize = 60;

/// Default `TRUSTED_PROXY_HOPS`: one — the ALB, which appends the client
/// address to `X-Forwarded-For`. Deployments that expose the bridge directly
/// (local docker-compose included) must set 0 so the header is ignored.
pub const DEFAULT_TRUSTED_PROXY_HOPS: u32 = 1;

/// Maximum argon2 runs in flight at once, process-wide. Each run pins ~19 MiB
/// (argon2 0.5 defaults, m=19456 KiB) for ~10 ms; 8 permits bound the
/// pre-auth surface to ~150 MiB on the smallest (512 MiB) task while still
/// clearing hundreds of logins per second. Beyond the bound, requests are
/// shed with 503 after a short queue wait — the alternative is an
/// unauthenticated caller OOMing the task by rotating usernames.
pub const ARGON2_MAX_CONCURRENT: usize = 8;
/// How long a request waits for an argon2 permit before being shed.
pub const ARGON2_QUEUE_WAIT_SECS: u64 = 2;

/// How long a consumed MFA code stays marked used, blocking replay. Covers a
/// TOTP code's full acceptance window: the 30s step plus one step of skew on
/// each side (90s), rounded up.
pub const MFA_CODE_REPLAY_WINDOW_SECS: usize = 120;

/// Maximum Stellar account ID length.
pub const STELLAR_ACCOUNT_ID_LENGTH: usize = 56;

/// Maximum SSE buffer size in bytes (1 MB).
pub const MAX_SSE_BUFFER_SIZE: usize = 1_048_576;

/// Cron sync polling interval in seconds.
pub const CRON_SYNC_INTERVAL_SECS: u64 = 60;

/// Default HTTP client timeout in seconds.
pub const DEFAULT_HTTP_CLIENT_TIMEOUT_SECS: u64 = 30;

/// SSE stream: max seconds without receiving any bytes before the
/// connection is considered stale and torn down for reconnect.
/// Horizon emits a ledger roughly every 5–6 seconds, so 90s of silence
/// means the connection is dead even if TCP hasn't noticed.
pub const SSE_READ_TIMEOUT_SECS: u64 = 90;

/// Payala TCP listener: max seconds an accepted connection may stay
/// silent before it is closed (prevents idle-socket leaks).
pub const PAYALA_READ_TIMEOUT_SECS: u64 = 300;

/// Stream supervisor: initial reconnect backoff in seconds.
pub const STREAM_BACKOFF_INITIAL_SECS: u64 = 1;

/// Stream supervisor: maximum reconnect backoff in seconds.
pub const STREAM_BACKOFF_MAX_SECS: u64 = 300;

/// Stream supervisor: a connection that stayed healthy for at least this
/// long resets the exponential backoff to its initial value.
pub const STREAM_HEALTHY_RESET_SECS: u64 = 60;

/// Maximum email address length per RFC 5321.
pub const MAX_EMAIL_LENGTH: usize = 254;

/// Token type string for refresh tokens.
pub const TOKEN_TYPE_REFRESH: &str = "refresh";

/// Token type string for temporal tokens.
pub const TOKEN_TYPE_TEMPORAL: &str = "temporal";

/// Default JWKS refresh interval in seconds (1 hour).
pub const DEFAULT_JWKS_REFRESH_SECS: u64 = 3600;

/// Minimum spacing between *on-demand* JWKS refetches (the "unknown kid" path).
///
/// That path is reachable unauthenticated: the `kid` comes from an unverified
/// JWT header, and federated token validation runs before any rate limit (the
/// per-account limit keys on an account id that a bogus token never yields).
/// Without spacing, each junk token forces one outbound fetch to the IdP —
/// amplification that can get the bridge throttled by the IdP and take down
/// SSO for everyone. Scheduled rotations are still picked up by the background
/// refresh task, so a short cooldown costs nothing operationally.
pub const JWKS_ON_DEMAND_COOLDOWN_SECS: u64 = 60;

// Canonical OIDC provider identifiers. Provider names are config-driven
// (`SSO_PROVIDERS`), so the SSO handler binds the configured name directly;
// these constants document the well-known vocabulary and are referenced by the
// Duo 2FA path and docs.
/// Auth provider identifier for Okta users.
#[allow(dead_code)]
pub const AUTH_PROVIDER_OKTA: &str = "okta";

/// Auth provider identifier for Google users.
pub const AUTH_PROVIDER_GOOGLE: &str = "google";

/// Auth provider identifier for GitHub users.
pub const AUTH_PROVIDER_GITHUB: &str = "github";

/// Auth provider identifier for Auth0 users.
#[allow(dead_code)]
pub const AUTH_PROVIDER_AUTH0: &str = "auth0";

/// Auth provider identifier for Duo (SSO) users.
#[allow(dead_code)]
pub const AUTH_PROVIDER_DUO: &str = "duo";

/// Auth provider identifier for local (password-based) users.
pub const AUTH_PROVIDER_LOCAL: &str = "local";

/// Google ID-token JWKS endpoint (RS256 signing keys).
pub const GOOGLE_JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";

/// Accepted `iss` values for Google ID tokens. Google emits both forms.
pub const GOOGLE_TOKEN_ISSUERS: [&str; 2] = ["https://accounts.google.com", "accounts.google.com"];

/// Default GitHub REST API base URL (override with GITHUB_API_URL for GHES).
pub const DEFAULT_GITHUB_API_URL: &str = "https://api.github.com";

/// Default GitHub OAuth token endpoint for the server-side code exchange
/// (override with GITHUB_OAUTH_TOKEN_URL for GHES or tests).
pub const DEFAULT_GITHUB_OAUTH_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";

/// Card-auth signed-message domain prefix (pinned cross-stream contract).
///
/// ASCII "IMPALA-AUTH:" — 12 bytes: 49 4D 50 41 4C 41 2D 41 55 54 48 3A.
/// Must match `AUTH_DOMAIN_TAG` in
/// `impala-card/applet/src/jvmMain/java/com/impala/applet/ImpalaApplet.java`.
/// The applet signs ECDSA-SHA256 (secp256r1, ASN.1 DER) over exactly
/// `CARD_AUTH_DOMAIN_PREFIX || accountId(16, RFC-4122 big-endian) ||
/// challenge(8..=64)`, so an auth signature can never be replayed as a
/// transfer signature.
pub const CARD_AUTH_DOMAIN_PREFIX: &[u8; 12] = b"IMPALA-AUTH:";

/// Card authentication-key cross-signature domain prefix (applet 0.5,
/// `docs/pqc-p384.md` §4.3). ASCII "IMPALA-AKEY:" — 12 bytes. Must match
/// `AKEY_DOMAIN_TAG` in the applet. Kind `0x01` is the message the card's
/// P-256 key signs (it names the P-384 key), `0x02` the one the P-384 key
/// signs (it names the P-256 key).
pub const CARD_AKEY_DOMAIN_PREFIX: &[u8; 12] = b"IMPALA-AKEY:";
pub const CARD_AKEY_KIND_BINDING: u8 = 0x01;
pub const CARD_AKEY_KIND_PROOF: u8 = 0x02;
/// `tag(12) ‖ kind(1) ‖ accountId(16) ‖ cardId(16) ‖ authPub(97)`.
pub const CARD_AKEY_A_LEN: usize = 142;
/// `tag(12) ‖ kind(1) ‖ accountId(16) ‖ cardId(16) ‖ ecPub(65)`.
pub const CARD_AKEY_B_LEN: usize = 110;

/// Card PIN-proof signed-message domain prefix (pinned cross-stream contract).
///
/// ASCII "IMPALA-APIN:" — 12 bytes. Must match `AUTH_PIN_DOMAIN_TAG` in the
/// applet. The applet produces a signature over
/// `CARD_PIN_PROOF_DOMAIN_PREFIX || accountId(16) || challenge(8..=64)`
/// (`SIGN_AUTH` P1=0x01) only while the cardholder's provisioned user PIN is
/// verified, so a valid proof is evidence the PIN was entered. The tag differs
/// from `CARD_AUTH_DOMAIN_PREFIX` in bytes 7..11, so neither signature can
/// stand in for the other (`docs/mfa-card-pin-biometrics.md` §3.3).
pub const CARD_PIN_PROOF_DOMAIN_PREFIX: &[u8; 12] = b"IMPALA-APIN:";

/// Device-key assertion domain prefix (phone-held P-256 MFA factor).
///
/// ASCII "IMPALA-DKEY:" — 12 bytes. The phone's keystore key signs
/// `DEVICE_KEY_DOMAIN_PREFIX || 0x01 || purpose(1) || sha256(account_id)(32) ||
/// challenge(32)` (`docs/mfa-card-pin-biometrics.md` §4.2).
pub const DEVICE_KEY_DOMAIN_PREFIX: &[u8; 12] = b"IMPALA-DKEY:";

/// Device-key assertion version byte and purposes.
pub const DEVICE_KEY_VERSION: u8 = 0x01;
/// Version byte of the assertion every suite but P-256 signs: the layout
/// that names the suite (`mfa::build_device_assertion_message`,
/// `docs/pqc-p384.md` §3.2).
pub const DEVICE_KEY_VERSION_SUITED: u8 = 0x02;
pub const DEVICE_KEY_PURPOSE_ENROLL: u8 = 0x01;
pub const DEVICE_KEY_PURPOSE_STEP_UP: u8 = 0x02;
pub const DEVICE_KEY_PURPOSE_CARD_SIGN_IN: u8 = 0x03;
pub const DEVICE_KEY_PURPOSE_SEP10_SIGN_IN: u8 = 0x04;

/// Card-auth challenge size in raw bytes (64 hex chars on the wire).
pub const CARD_CHALLENGE_BYTES: usize = 32;

/// Card-auth challenge time-to-live in seconds (also `expires_in` on the wire).
pub const CARD_CHALLENGE_TTL_SECS: usize = 60;

/// Outstanding challenges kept per card. Card UIDs are public (readable over
/// NFC), so a single slot let anyone who knew a UID overwrite or consume the
/// legitimate holder's challenge; a small set lets several be live at once,
/// each with its own TTL. Issuance beyond the cap evicts the oldest.
pub const CARD_CHALLENGE_MAX_OUTSTANDING: usize = 5;

/// Maximum DER-encoded ECDSA P-256 signature length in bytes (144 hex chars):
/// the transfer protocol's slot and the Stellar-key binding signature.
pub const CARD_SIGNATURE_MAX_BYTES: usize = 72;

/// Longest P-384 card signature on the wire (`signature_p384`,
/// `pin_proof_p384`): DER ECDSA P-384, 208 hex chars, what an applet 0.5
/// card's authentication key produces (`SIGN_AUTH_384`).
pub const CARD_AUTH_SIGNATURE_MAX_BYTES: usize = 104;

/// Digits in an SMS notification-enrollment verification code.
///
/// Six digits is ~20 bits, which is only safe because
/// `NOTIFY_VERIFY_MAX_ATTEMPTS` destroys the code long before the space can be
/// walked. Raising the attempt ceiling without widening this is a downgrade.
pub const NOTIFY_VERIFY_CODE_DIGITS: u32 = 6;

/// Upper bound (exclusive) of the verification code space: 10^6.
pub const NOTIFY_VERIFY_CODE_SPACE: u32 = 1_000_000;

/// How long an issued SMS notification-enrollment code stays valid.
pub const NOTIFY_VERIFY_CODE_TTL_SECS: usize = 10 * 60;

/// Wrong codes tolerated for one pending verification before the code is
/// discarded and the recipient has to request a new one.
pub const NOTIFY_VERIFY_MAX_ATTEMPTS: u64 = 5;

/// Verification sends allowed per notify row per `NOTIFY_VERIFY_SEND_WINDOW_SECS`.
///
/// Deliberately tighter than `RATE_LIMIT_MAX_REQUESTS`: every send is a billed
/// Twilio message to a number the caller chose, so this endpoint is an SMS
/// pump if it is not held down.
pub const NOTIFY_VERIFY_SEND_MAX: u64 = 3;

/// Window for `NOTIFY_VERIFY_SEND_MAX`.
pub const NOTIFY_VERIFY_SEND_WINDOW_SECS: usize = 10 * 60;

/// Verification sends allowed per *account* per `NOTIFY_VERIFY_SEND_WINDOW_SECS`,
/// across every notify row it owns. The per-row limit alone would let one
/// account cycle rows to keep sending.
pub const NOTIFY_VERIFY_SEND_ACCOUNT_MAX: u64 = 10;

/// Rate-limit scope for verification-code sends.
pub const NOTIFY_VERIFY_SEND_SCOPE: &str = "notifyverify";

/// Rate-limit scope for verification-code submissions. Separate from the send
/// scope so a burst of guesses cannot exhaust the (much tighter) send budget
/// and lock the recipient out of requesting a fresh code.
pub const NOTIFY_VERIFY_SUBMIT_SCOPE: &str = "notifyverifysubmit";

/// Account role: read-only access. Default for any account without an explicit role.
pub const ROLE_VIEW_ONLY: &str = "view-only";

/// Account role: device — can create transactions and manage cards.
pub const ROLE_DEVICE: &str = "device";

/// Account role: token — can manage accounts and MFA.
pub const ROLE_TOKEN: &str = "token";

/// Account role: treasurer — reserve and replenishment money operations
/// (disbursement, refunds, write-offs, policy). Lateral: no key custody, no
/// governance.
pub const ROLE_TREASURER: &str = "treasurer";

/// Account role: key custodian — bridge provider credentials and custodial
/// Stellar seeds. Lateral: no treasury operations, no governance.
pub const ROLE_KEY_CUSTODIAN: &str = "key-custodian";

/// Account role: auditor — read-only access to the privileged surfaces
/// (accounts list, reserve ledgers, key inventory, event feed) for
/// compliance/reconciliation. Holds no privileged mutation capability; on its
/// own account it remains an ordinary self-scoped user, like `view-only`.
pub const ROLE_AUDITOR: &str = "auditor";

/// Account role: admin — full access including role management and the admin console.
pub const ROLE_ADMIN: &str = "admin";

/// All valid account roles. The hyphenated names mirror the UI's role keys
/// (`impala-ui/html/js/roles.js`) so the UI can read the role straight from
/// the JWT. The first four are the original ladder; treasurer, key-custodian
/// and auditor are LATERAL specializations of the admin surface (none
/// includes another; admin remains the superset). Must stay in sync with the
/// CHECK constraint in migrations/035_add_privileged_roles.sql — a tripwire
/// test in auth.rs pins that.
pub const ALL_ROLES: &[&str] = &[
    ROLE_VIEW_ONLY,
    ROLE_DEVICE,
    ROLE_TOKEN,
    ROLE_TREASURER,
    ROLE_KEY_CUSTODIAN,
    ROLE_AUDITOR,
    ROLE_ADMIN,
];

/// Valid transaction review statuses (mirrors the `chk_review_status` DB CHECK).
pub const VALID_REVIEW_STATUSES: &[&str] = &["unreviewed", "cleared", "flagged", "escalated"];

// ── Multi-factor authentication (docs/mfa-card-pin-biometrics.md) ──────────

/// Authentication-method-reference (`amr`) values the bridge stamps into a
/// session. Each is backed by evidence the bridge itself verified; `AMR_MFA`
/// is derived (two different factor kinds), never an input.
pub const AMR_PASSWORD: &str = "pwd";
pub const AMR_FEDERATED: &str = "fed";
pub const AMR_CARD: &str = "sc";
pub const AMR_CARD_PIN: &str = "pin";
pub const AMR_TOTP: &str = "otp";
pub const AMR_DEVICE_KEY: &str = "dev";
pub const AMR_BIOMETRIC: &str = "bio";
pub const AMR_MFA: &str = "mfa";

/// Every `amr` value the bridge may stamp (used to drop unknown values from a
/// presented token before `amr` is recomputed). `AMR_MFA` is derived here, not
/// listed as an input.
pub const ALL_AMR: &[&str] = &[
    AMR_PASSWORD,
    AMR_FEDERATED,
    AMR_CARD,
    AMR_CARD_PIN,
    AMR_TOTP,
    AMR_DEVICE_KEY,
    AMR_BIOMETRIC,
];

/// Step-up challenge: raw bytes (64 hex on the wire), TTL, and how many may be
/// outstanding for one account at once.
pub const MFA_CHALLENGE_BYTES: usize = 32;
pub const MFA_CHALLENGE_TTL_SECS: usize = 120;
pub const MFA_CHALLENGE_MAX_OUTSTANDING: usize = 3;

/// The longest signature any MFA factor presents: a device-key assertion
/// under the largest suite (`p384-mldsa87`: a 2-byte length, a DER P-384
/// signature and an ML-DSA-87 signature). Pinned against
/// `sigsuite::ALL_SUITES` by a test; each verifier then applies its own
/// suite's exact bound.
pub const DEVICE_SIGNATURE_MAX_BYTES: usize = 2 + 104 + 4627;

/// Default `MFA_MAX_AGE_SECS`: how long a multi-factor verification keeps a
/// session multi-factor before a step-up is needed (12 h).
pub const MFA_MAX_AGE_SECS_DEFAULT: i64 = 43_200;

/// Default freshness window for a factor change under a required-MFA account
/// (`mfa_reauth_required` otherwise): 15 minutes.
pub const MFA_REAUTH_MAX_AGE_SECS: i64 = 900;

/// `MFA_CARD_PIN_TRUST` values: trust a PIN proof only from an issuer-certified
/// card (default), or from any registered card (test rigs).
pub const MFA_CARD_PIN_TRUST_CERTIFIED: &str = "certified";
pub const MFA_CARD_PIN_TRUST_ANY: &str = "any";

/// `MFA_DEVICE_BIOMETRIC` values: never credit `bio` (default), or credit it
/// for a device key the client declared biometric-bound at enrollment.
pub const MFA_DEVICE_BIOMETRIC_OFF: &str = "off";
pub const MFA_DEVICE_BIOMETRIC_CLAIMED: &str = "claimed";

/// Device-key `user_verification` declarations (stored verbatim; §4.3).
pub const DEVICE_USER_VERIFICATION_BIOMETRIC: &str = "biometric";
pub const DEVICE_USER_VERIFICATION_NONE: &str = "none";

/// Step-up factor types accepted at `POST /mfa/step-up`.
pub const MFA_STEP_UP_TOTP: &str = "totp";
pub const MFA_STEP_UP_CARD: &str = "card";
pub const MFA_STEP_UP_DEVICE: &str = "device";

/// The two factor kinds knowledge/possession/inherence/federated, used to
/// decide whether `amr` is multi-factor (two DIFFERENT kinds).
pub fn amr_is_multi_factor(amr: &[String]) -> bool {
    let mut kinds = 0u8;
    for m in amr {
        let bit = match m.as_str() {
            AMR_PASSWORD | AMR_CARD_PIN => 0b0001,          // knowledge
            AMR_FEDERATED => 0b0010,                        // federated
            AMR_CARD | AMR_TOTP | AMR_DEVICE_KEY => 0b0100, // possession
            AMR_BIOMETRIC => 0b1000,                        // inherence
            _ => 0,
        };
        kinds |= bit;
    }
    kinds.count_ones() >= 2
}

/// Canonicalize an `amr` list for a token: drop anything not in [`ALL_AMR`]
/// (unknown values, and a presented derived `mfa`), sort, dedup, then append
/// the derived [`AMR_MFA`] when the remaining factors are multi-factor. The
/// single place `amr` is built, so every issuance path agrees and `mfa` is
/// always recomputed rather than trusted from a presented token.
pub fn finalize_amr(mut methods: Vec<String>) -> Vec<String> {
    methods.retain(|m| ALL_AMR.contains(&m.as_str()));
    methods.sort();
    methods.dedup();
    if amr_is_multi_factor(&methods) {
        methods.push(AMR_MFA.to_string());
    }
    methods
}

/// Whether a finalized `amr` carries the derived multi-factor marker.
pub fn amr_has_mfa(amr: &[String]) -> bool {
    amr.iter().any(|m| m == AMR_MFA)
}

/// Payala sync mode: batches are aggregated into a single per-currency
/// reserve-balance update.
pub const SYNC_MODE_RESERVE: &str = "reserve";

/// Payala sync mode: every batch item is mirrored 1:1 as a `transaction` row.
pub const SYNC_MODE_MIRROR: &str = "mirror";

/// Valid per-account Payala sync modes (mirrors the `chk_impala_account_sync_mode` DB CHECK).
pub const VALID_SYNC_MODES: &[&str] = &[SYNC_MODE_RESERVE, SYNC_MODE_MIRROR];

/// Max items per `POST /sync/payala` batch. The effective ceilings are the 30s
/// request timeout and the 60s per-statement timeout, not the 1 MB body limit.
pub const MAX_SYNC_BATCH_ITEMS: usize = 500;

/// Max distinct currencies per `POST /sync/payala` batch (bounds junk reserve rows).
pub const MAX_SYNC_BATCH_CURRENCIES: usize = 10;

/// Max length for a Payala currency code (mirrors the VARCHAR(16) columns).
pub const MAX_PAYALA_CURRENCY_LENGTH: usize = 16;

/// `transaction.origin` for rows created via `POST /transaction`. Applied by
/// the column's DB default rather than bound in an INSERT; documents the
/// vocabulary alongside `TX_ORIGIN_PAYALA_SYNC`.
#[allow(dead_code)]
pub const TX_ORIGIN_MANUAL: &str = "manual";

/// `transaction.origin` for rows created by mirror-mode Payala sync.
/// Server-set only — never accepted from a request body.
pub const TX_ORIGIN_PAYALA_SYNC: &str = "payala_sync";

/// `transaction.origin` for conversion-reserve payout settlements (031).
/// Written as a literal by the reserve watcher; documents the vocabulary.
#[allow(dead_code)]
pub const TX_ORIGIN_CONVERSION_RESERVE: &str = "conversion_reserve";

/// `transaction.origin` for settlements of `POST /managed-account/sign`
/// custodial payments recorded through a write-ahead intent (037).
pub const TX_ORIGIN_CUSTODIAL_SIGN: &str = "custodial_sign";

/// `transaction.origin` for offline-redemption payouts (038). Pre-declared
/// in 037's CHECK so 038 needs no second CHECK cycle; nothing writes it
/// before the redemption driver exists.
#[allow(dead_code)]
pub const TX_ORIGIN_OFFLINE_REDEMPTION: &str = "offline_redemption";

/// Every `transaction.origin` value (mirrors `chk_transaction_origin` after
/// 037, in DDL order). A models.rs drift test pins it.
/// Vocabulary-only: pinned against the 037 DDL by a models.rs drift test.
#[allow(dead_code)]
pub const VALID_TX_ORIGINS: &[&str] = &[
    TX_ORIGIN_MANUAL,
    TX_ORIGIN_PAYALA_SYNC,
    TX_ORIGIN_CONVERSION_RESERVE,
    TX_ORIGIN_CUSTODIAL_SIGN,
    TX_ORIGIN_OFFLINE_REDEMPTION,
];

/// Minimum length for JWT_SECRET (256 bits).
pub const JWT_SECRET_MIN_LENGTH: usize = 32;

/// JWT issuer claim value for locally-issued tokens.
pub const JWT_ISSUER: &str = "impala-bridge";

/// JWT audience claim value, stamped at issuance and validated on decode.
pub const JWT_AUDIENCE: &str = "impala-bridge-api";

/// Length of the `kid` header fingerprint (hex chars of sha256(secret)).
pub const JWT_KID_LEN: usize = 16;

// ── Browser cookie sessions ────────────────────────────────────────────

/// Session id entropy in raw bytes (hex-encoded on the wire).
pub const SESSION_ID_BYTES: usize = 32;

/// CSRF synchronizer-token entropy in raw bytes (hex-encoded on the wire).
pub const CSRF_TOKEN_BYTES: usize = 32;

/// Session sliding idle TTL in seconds (30 minutes).
pub const SESSION_IDLE_TTL_SECS: usize = 30 * 60;

/// Session absolute lifetime cap in seconds (12 hours).
pub const SESSION_ABSOLUTE_TTL_SECS: usize = 12 * 3600;

/// Session cookie name when `SESSION_COOKIE_SECURE` is on (the `__Host-`
/// prefix requires `Secure` + `Path=/` and pins the cookie to the host).
pub const SESSION_COOKIE_NAME: &str = "__Host-impala_session";

/// Session cookie name for plain-HTTP local development.
pub const SESSION_COOKIE_NAME_INSECURE: &str = "impala_session";

/// Header carrying the CSRF synchronizer token on cookie-authenticated
/// unsafe-method requests.
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Default worker concurrency (max in-flight SQS messages).
pub const DEFAULT_WORKER_CONCURRENCY: usize = 10;

/// Default SQS long-poll wait time in seconds.
pub const DEFAULT_SQS_WAIT_TIME_SECONDS: i32 = 20;

/// Default SQS visibility timeout in seconds (5 minutes).
pub const DEFAULT_SQS_VISIBILITY_TIMEOUT: i32 = 300;

/// Admin webhook: max delivery attempts before a delivery is marked failed.
pub const DEFAULT_ADMIN_WEBHOOK_MAX_ATTEMPTS: u32 = 6;

/// Admin webhook: consecutive failures before a webhook is auto-disabled.
pub const DEFAULT_ADMIN_WEBHOOK_DISABLE_THRESHOLD: i64 = 10;

/// Admin webhook: delivery worker poll interval in seconds.
pub const DEFAULT_ADMIN_WEBHOOK_POLL_SECS: u64 = 5;

/// Admin webhook: lease (seconds) a worker takes on the pending deliveries it
/// claims. Every server task runs the delivery loop, so the claim pushes
/// `next_attempt_at` this far out under `FOR UPDATE ... SKIP LOCKED`; a
/// second task cannot re-select a row while its holder is delivering it, and
/// if the holder dies mid-flight the lease simply expires and the row is
/// retried as if never claimed. No new status, no sweep.
pub const ADMIN_WEBHOOK_DELIVERY_LEASE_SECS: i64 = 120;

/// Admin webhook: per-POST deadline (seconds). Each delivery gets its own
/// timeout so one black-holed receiver costs at most this much per attempt
/// instead of the whole HTTP client timeout multiplied by the batch.
pub const ADMIN_WEBHOOK_POST_TIMEOUT_SECS: u64 = 20;

/// Admin webhook: most deliveries attempted per webhook per tick. Bounds the
/// burst one receiver sees, and how fast a flood of events can march a
/// receiver toward `ADMIN_WEBHOOK_DISABLE_THRESHOLD`. Deliveries within one
/// webhook are sequential (id order); different webhooks run concurrently.
pub const ADMIN_WEBHOOK_MAX_PER_WEBHOOK_PER_TICK: i64 = 5;

/// Admin webhook: webhooks delivered to concurrently within one tick.
pub const ADMIN_WEBHOOK_DELIVERY_CONCURRENCY: usize = 8;

/// Admin webhook: most deliveries claimed per tick across all webhooks.
pub const ADMIN_WEBHOOK_CLAIM_LIMIT: i64 = 200;

// The lease must outlast the worst case a holder can spend on one webhook's
// claimed rows (sequential POSTs, each bounded by its own timeout), or a
// slow receiver reopens the duplicate-delivery window the lease closes. The
// worker also refuses to START a POST that could outlast its lease.
const _: () = assert!(
    (ADMIN_WEBHOOK_MAX_PER_WEBHOOK_PER_TICK as u64) * ADMIN_WEBHOOK_POST_TIMEOUT_SECS
        < ADMIN_WEBHOOK_DELIVERY_LEASE_SECS as u64
);

/// Retention (seconds; 90 days) for DISPATCHED `event_outbox` rows. The
/// outbox is the pull/replay feed (`GET /admin/events`) and the source of
/// webhook deliveries; an undispatched row, or one that still has a pending
/// delivery, is never pruned whatever its age. Money tables are never pruned.
pub const EVENT_OUTBOX_RETENTION_SECS: i64 = 90 * 86_400;

/// Retention (seconds; 30 days) for TERMINAL (`delivered` / `failed`)
/// `admin_webhook_delivery` rows. Pending rows are never pruned.
pub const ADMIN_WEBHOOK_DELIVERY_RETENTION_SECS: i64 = 30 * 86_400;

/// Rows deleted per prune statement, so a backlog never turns one tick into
/// a table-wide delete under the 60s statement timeout.
pub const EVENT_OUTBOX_PRUNE_BATCH: i64 = 1_000;

/// How often (seconds) the delivery worker runs the age-based prune.
pub const EVENT_OUTBOX_PRUNE_INTERVAL_SECS: u64 = 3_600;

/// Most prune batches per table per run, so a backlog drains over a few
/// hours rather than in one long-running statement.
pub const EVENT_OUTBOX_PRUNE_MAX_ROUNDS: usize = 10;
const _: () = assert!(ADMIN_WEBHOOK_DELIVERY_RETENTION_SECS <= EVENT_OUTBOX_RETENTION_SECS);

/// Stellar testnet Horizon API URL.
pub const STELLAR_TESTNET_HORIZON_URL: &str = "https://horizon-testnet.stellar.org";

/// Stellar testnet Soroban RPC URL.
pub const STELLAR_TESTNET_RPC_URL: &str = "https://soroban-testnet.stellar.org";

/// Stellar testnet network passphrase.
pub const STELLAR_TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

/// Stellar public network (mainnet) Horizon API URL.
pub const STELLAR_PUBNET_HORIZON_URL: &str = "https://horizon.stellar.org";

/// Stellar public network (mainnet) Soroban RPC URL.
pub const STELLAR_PUBNET_RPC_URL: &str = "https://soroban-rpc.stellar.org";

/// Stellar public network (mainnet) passphrase.
pub const STELLAR_PUBNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";

// ── Exchange (OwlPay / Changelly) ──────────────────────────────────────

/// Exchange provider identifier: OwlPay Harbor (fiat<->USDC on/off-ramp).
pub const EXCHANGE_PROVIDER_OWLPAY: &str = "owlpay";

/// Exchange provider identifier: Changelly Exchange API v2 (crypto->crypto
/// swaps, e.g. XLM -> usdcxlm).
pub const EXCHANGE_PROVIDER_CHANGELLY_CRYPTO: &str = "changelly_crypto";

/// Exchange provider identifier: Changelly Fiat API (fiat<->crypto through
/// aggregated on/off-ramp providers such as MoonPay).
pub const EXCHANGE_PROVIDER_CHANGELLY_FIAT: &str = "changelly_fiat";

/// Valid exchange providers (mirrors the `chk_exchange_order_provider` DB CHECK).
pub const VALID_EXCHANGE_PROVIDERS: &[&str] = &[
    EXCHANGE_PROVIDER_OWLPAY,
    EXCHANGE_PROVIDER_CHANGELLY_CRYPTO,
    EXCHANGE_PROVIDER_CHANGELLY_FIAT,
];

/// Exchange direction: fiat in, crypto out (on-ramp).
pub const EXCHANGE_DIRECTION_FIAT_TO_CRYPTO: &str = "fiat_to_crypto";

/// Exchange direction: crypto in, fiat out (off-ramp).
pub const EXCHANGE_DIRECTION_CRYPTO_TO_FIAT: &str = "crypto_to_fiat";

/// Exchange direction: crypto in, crypto out (swap).
pub const EXCHANGE_DIRECTION_CRYPTO_TO_CRYPTO: &str = "crypto_to_crypto";

/// Valid exchange directions (mirrors the `chk_exchange_order_direction` DB CHECK).
pub const VALID_EXCHANGE_DIRECTIONS: &[&str] = &[
    EXCHANGE_DIRECTION_FIAT_TO_CRYPTO,
    EXCHANGE_DIRECTION_CRYPTO_TO_FIAT,
    EXCHANGE_DIRECTION_CRYPTO_TO_CRYPTO,
];

// Internal exchange-order lifecycle vocabulary. Provider-specific raw statuses
// are mapped onto these eight (the map_* fns in src/exchange/) and the raw
// string is preserved in exchange_order.provider_status.
/// Order accepted by the provider; nothing has moved yet.
pub const EXCHANGE_STATUS_CREATED: &str = "created";

/// Waiting for the customer's pay-in (crypto deposit / wire) to arrive.
pub const EXCHANGE_STATUS_AWAITING_DEPOSIT: &str = "awaiting_deposit";

/// Provider is confirming / exchanging / sending.
pub const EXCHANGE_STATUS_PROCESSING: &str = "processing";

/// Held by the provider (KYC/AML review); may still complete or refund.
pub const EXCHANGE_STATUS_ON_HOLD: &str = "on_hold";

/// Terminal: payout delivered.
pub const EXCHANGE_STATUS_COMPLETED: &str = "completed";

/// Terminal: order failed.
pub const EXCHANGE_STATUS_FAILED: &str = "failed";

/// Terminal: pay-in returned to the customer.
pub const EXCHANGE_STATUS_REFUNDED: &str = "refunded";

/// Terminal: pay-in window elapsed without a deposit.
pub const EXCHANGE_STATUS_EXPIRED: &str = "expired";

/// Valid exchange-order statuses (mirrors the `chk_exchange_order_status` DB
/// CHECK, in DDL order).
pub const VALID_EXCHANGE_STATUSES: &[&str] = &[
    EXCHANGE_STATUS_CREATED,
    EXCHANGE_STATUS_AWAITING_DEPOSIT,
    EXCHANGE_STATUS_PROCESSING,
    EXCHANGE_STATUS_ON_HOLD,
    EXCHANGE_STATUS_COMPLETED,
    EXCHANGE_STATUS_FAILED,
    EXCHANGE_STATUS_REFUNDED,
    EXCHANGE_STATUS_EXPIRED,
];

/// Terminal exchange-order statuses. Webhooks and the reconcile poller must
/// never regress an order out of these (guard: `AND NOT (status = ANY(...))`).
pub const TERMINAL_EXCHANGE_STATUSES: &[&str] = &[
    EXCHANGE_STATUS_COMPLETED,
    EXCHANGE_STATUS_FAILED,
    EXCHANGE_STATUS_REFUNDED,
    EXCHANGE_STATUS_EXPIRED,
];

/// Default OwlPay Harbor API base URL (sandbox). Production base URLs are
/// issued per-tenant by OwlPay — set OWLPAY_API_URL to yours.
pub const DEFAULT_OWLPAY_API_URL: &str = "https://harbor-sandbox.owlpay.com";

/// Default Changelly Exchange API v2 (crypto swap) base URL.
pub const DEFAULT_CHANGELLY_API_URL: &str = "https://api.changelly.com/v2";

/// Default Changelly Fiat API base URL.
pub const DEFAULT_CHANGELLY_FIAT_API_URL: &str = "https://fiat-api.changelly.com/v1";

/// Default poll interval (seconds) for the exchange-order reconcile loop.
pub const DEFAULT_EXCHANGE_POLL_SECS: u64 = 60;

/// Reconcile loop: max due orders refreshed per tick.
pub const EXCHANGE_POLL_BATCH_LIMIT: i64 = 50;

/// Inbound exchange webhooks: max signed-timestamp skew (seconds) before a
/// delivery is rejected as a replay.
pub const EXCHANGE_WEBHOOK_REPLAY_WINDOW_SECS: i64 = 300;

/// Inbound exchange webhooks: max requests per `RATE_LIMIT_WINDOW_SECS`.
/// Global scope per provider — the webhook endpoints are unauthenticated.
pub const EXCHANGE_WEBHOOK_RATE_LIMIT_MAX: u64 = 120;

/// Max length for an exchange currency/ticker code (mirrors the VARCHAR(24) columns).
pub const MAX_EXCHANGE_CURRENCY_LEN: usize = 24;

/// Max length for a decimal amount string (mirrors the VARCHAR(40) columns).
pub const MAX_EXCHANGE_AMOUNT_LEN: usize = 40;

/// Max length for a payout/refund address.
pub const MAX_EXCHANGE_ADDRESS_LEN: usize = 128;

/// Max length for a payout/refund extra id (destination tag / memo).
pub const MAX_EXCHANGE_EXTRA_ID_LEN: usize = 64;

/// Max length of a push device token. FCM registration tokens run ~160–200
/// characters; the cap is generous but bounds what a client can make the
/// worker store, send, and log.
pub const MAX_DEVICE_TOKEN_LEN: usize = 4096;

// ── Conversion reserve (bridge service reserve for small orders) ───────

/// Internal exchange "provider" for orders fulfilled from the bridge's own
/// conversion reserve instead of an external provider. Row/filter vocabulary
/// only — never accepted in create/quote requests.
pub const EXCHANGE_PROVIDER_RESERVE: &str = "reserve";

/// Every provider value an `exchange_order` ROW may carry (mirrors the
/// `chk_exchange_order_provider` DB CHECK after 031). Superset of
/// [`VALID_EXCHANGE_PROVIDERS`], which stays request-side only so clients
/// cannot request `reserve` directly.
pub const EXCHANGE_ORDER_ROW_PROVIDERS: &[&str] = &[
    EXCHANGE_PROVIDER_OWLPAY,
    EXCHANGE_PROVIDER_CHANGELLY_CRYPTO,
    EXCHANGE_PROVIDER_CHANGELLY_FIAT,
    EXCHANGE_PROVIDER_RESERVE,
];

/// Providers whose orders have a buildable reserve-fulfillment path and may
/// therefore have their policy enabled: changelly_crypto (automatic on-chain
/// USDC payout) and owlpay (USDC pay-in + admin fiat disbursement queue).
/// changelly_fiat orders carry no payout coordinates the bridge could serve
/// (bank details live on the provider's hosted page), so enabling it is
/// refused rather than silently doing nothing.
pub const RESERVE_SUPPORTED_POLICY_PROVIDERS: &[&str] =
    &[EXCHANGE_PROVIDER_CHANGELLY_CRYPTO, EXCHANGE_PROVIDER_OWLPAY];

/// Reserve threshold band in USD cents — the "$20 to $200" requirement.
/// Mirrors the `threshold_usd_cents` CHECK in 031.
pub const RESERVE_THRESHOLD_MIN_USD_CENTS: i64 = 2_000;
/// Upper bound of the reserve threshold band (USD cents).
pub const RESERVE_THRESHOLD_MAX_USD_CENTS: i64 = 20_000;

/// Reserve bucket keys (canonical uppercase; mirrors the 031 seed rows).
pub const RESERVE_CURRENCY_USDC: &str = "USDC";
/// USD float bucket for admin fiat disbursements.
pub const RESERVE_CURRENCY_USD: &str = "USD";
/// Accumulated pay-in inventory bucket (native XLM).
pub const RESERVE_CURRENCY_XLM: &str = "XLM";
/// Second Stellar stablecoin bucket: Tether's USDT0 (LayerZero OFT, issued
/// natively on Stellar since 2026-09-02). Seeded by migration 036; ACTIVE only
/// when `RESERVE_USDT0_ISSUER` is configured — the bucket key is fixed, the
/// on-chain identity `(code, issuer)` is operator-supplied and pinned, never
/// hardcoded (issuers differ per network and are the whole trust anchor: a
/// "USDT0" from any other issuer is a foreign token, not money).
pub const RESERVE_CURRENCY_USDT0: &str = "USDT0";
/// Default asset code for the USDT0 bucket (`RESERVE_USDT0_CODE` overrides).
/// Five characters, so on the wire it is a `credit_alphanum12` asset — every
/// asset match in the reserve compares `(code, issuer)` and never the
/// `credit_alphanum4`/`credit_alphanum12` type tag, which is why that is safe.
pub const RESERVE_DEFAULT_USDT0_CODE: &str = "USDT0";

/// Minor-unit scale for Stellar-native asset buckets (USDC/XLM, 7 dp).
pub const RESERVE_SCALE_STELLAR: u8 = 7;
/// Minor-unit scale for the USD bucket (cents).
pub const RESERVE_SCALE_USD: u8 = 2;

/// Exchange ticker for native XLM pay-ins (compared case-insensitively).
pub const RESERVE_TICKER_XLM: &str = "xlm";
/// Exchange tickers meaning "USDC on Stellar" — the only USDC forms the
/// reserve can serve. Bare "usdc" is deliberately absent: on Changelly it
/// commonly denotes ERC-20 USDC with a non-Stellar payout address.
pub const RESERVE_STELLAR_USDC_TICKERS: &[&str] = &["usdcxlm"];
/// Exchange tickers meaning US dollars for the owlpay disbursement path.
pub const RESERVE_USD_TICKERS: &[&str] = &["usd"];

/// Conversion-reserve journal entry kinds (mirrors
/// `chk_conversion_reserve_entry_kind` after 032, in DDL order).
///
/// `kind` is VARCHAR(24): an over-long name fails at RUNTIME (SQLSTATE
/// 22001) on a money path, not at compile time. A models.rs drift test
/// asserts both the exact list and the length bound.
pub const VALID_RESERVE_ENTRY_KINDS: &[&str] = &[
    "hold",
    "hold_release",
    "deposit",
    "unmatched_deposit",
    "payout_attempt",
    "fulfillment",
    "disbursement",
    "topup",
    "withdrawal",
    "adjustment",
    "held_adjustment",
    // Reserved price quotes (032).
    "quote_hold",
    "quote_release",
    "quote_consume",
    // Automated replenishment (032).
    "replenish_hold",
    "replenish_attempt",
    "replenish_sent",
    "replenish_credit",
    "replenish_refund",
    "replenish_release",
    "offramp_hold",
    "offramp_attempt",
    "offramp_sent",
    "offramp_refund",
    "fiat_in_transit",
    "fiat_confirmed",
    "fiat_written_off",
    // Automated refunds (032).
    "refund_intent",
    "refund_sent",
    "refund_reversal",
    // Sub-threshold lumen inflows (042).
    "dust_deposit",
];

/// Max length of a journal `kind` (mirrors the VARCHAR(24) column).
/// Vocabulary-only: values are written as literals by the code that owns
/// them and pinned against the DDL by a models.rs drift-guard test.
#[allow(dead_code)]
pub const MAX_RESERVE_ENTRY_KIND_LEN: usize = 24;

/// Treasury entry kinds: the bridge moving its OWN inventory between assets,
/// never customer flow.
///
/// These are excluded from the utilization/forecast aggregates. Including
/// them would be a runaway loop: `offramp_sent` (USDC leaving to be sold for
/// fiat) reads as USDC outflow, which inflates the EWMA, which inflates the
/// suggested top-up, which buys USDC to replace the USDC the bridge
/// deliberately spent. The same applies to `replenish_sent` on XLM.
pub const RESERVE_INTERNAL_ENTRY_KINDS: &[&str] = &[
    "replenish_hold",
    "replenish_attempt",
    "replenish_sent",
    "replenish_credit",
    "replenish_refund",
    "replenish_release",
    "offramp_hold",
    "offramp_attempt",
    "offramp_sent",
    "offramp_refund",
    "fiat_in_transit",
    "fiat_confirmed",
    "fiat_written_off",
];

/// Entry kinds an admin may write via POST /admin/exchange-reserve/entries.
pub const RESERVE_ADMIN_ENTRY_KINDS: &[&str] =
    &["topup", "withdrawal", "adjustment", "held_adjustment"];

/// Stray-inflow reasons (mirrors `chk_conversion_reserve_unmatched_reason`).
/// Vocabulary-only: values are written as literals by the watcher and pinned
/// against the DDL by a models.rs drift-guard test.
#[allow(dead_code)]
pub const VALID_RESERVE_UNMATCHED_REASONS: &[&str] =
    &["late", "underpaid", "wrong_asset", "no_match"];

/// Default deposit window for reserve orders (seconds). Doubles as the
/// price-validity window: the order-time quote is honored only within it, so
/// a long TTL would hand out a free price option on the whole pool (deposit
/// only when the market moved your way, walk away otherwise). 30 minutes
/// mirrors provider payTill windows; clamped to [300, 7200] at load.
pub const DEFAULT_RESERVE_DEPOSIT_TTL_SECS: u64 = 1_800;
/// Lower clamp for RESERVE_DEPOSIT_TTL_SECS.
pub const RESERVE_DEPOSIT_TTL_MIN_SECS: u64 = 300;
/// Upper clamp for RESERVE_DEPOSIT_TTL_SECS.
pub const RESERVE_DEPOSIT_TTL_MAX_SECS: u64 = 7_200;

/// Default reserve watcher cadence (seconds); clamped to >= 5 at load.
pub const DEFAULT_RESERVE_WATCH_SECS: u64 = 30;

/// Max Horizon payment records per watcher page.
pub const RESERVE_WATCH_PAGE_LIMIT: u32 = 200;

/// Max pages an admin-resolve on-chain search walks backward before declaring
/// the result inconclusive (and the caller fails closed). 200 records/page x
/// 50 pages = 10,000 records — comfortably deeper than any plausible feed
/// backlog since an order was created, while bounding a resolve request's
/// Horizon fan-out. The time floor (the order/refund creation time) normally
/// stops the walk far sooner.
pub const RESERVE_ONCHAIN_SEARCH_MAX_PAGES: usize = 50;

/// Safety margin subtracted from an order/refund's own timestamp to form the
/// backward-search floor, absorbing bridge/ledger clock skew so the walk can
/// never stop just short of the settling payment.
pub const RESERVE_ONCHAIN_SEARCH_SKEW_SECS: i64 = 600;
/// Maximum Horizon ingestion lag (seconds, from the root document's
/// `history_latest_ledger_closed_at`) under which an on-chain ABSENCE is
/// accepted as proven, and under which the deposit scan counts as "chain
/// current". Horizon ingests ledgers in order, so a lagging head lacks the
/// newest payout while older records still exist — a walk that only sees
/// those would "prove" absence and release a hold for money that landed.
/// Must stay well inside the 600s resolve wait minus the 300s transaction
/// validity window; 90s leaves margin for a slow but honest Horizon.
pub const HORIZON_MAX_LAG_SECS: i64 = 90;

/// Max concurrently open (non-terminal) reserve orders per account — with
/// the hold-fraction guard, bounds how much of the pool one actor can lock.
pub const RESERVE_MAX_OPEN_ORDERS_PER_ACCOUNT: i64 = 3;

/// Max on-chain payout submissions per order under one write-ahead intent.
/// Only definitively-rejected submissions (Horizon 400 with result codes —
/// the tx provably did not land) are retried; ambiguous outcomes freeze the
/// order for admin resolution instead.
pub const RESERVE_MAX_PAYOUT_ATTEMPTS: i32 = 5;

/// Min age of a payout_attempt intent before `resolve {action: fail}` is
/// accepted: the signed tx is valid for 300s (signer TX_TIMEOUT_SECS), so an
/// earlier fail could release a hold that an in-flight payment then spends.
pub const RESERVE_RESOLVE_FAIL_MIN_INTENT_AGE_SECS: i64 = 600;

/// Admin fat-finger bound: a fiat disbursement may not exceed this multiple
/// of the order's recorded hold.
pub const RESERVE_DISBURSE_MAX_MULTIPLE: i64 = 2;

/// Advisory-lock key serializing the reserve watcher tick across instances
/// (pg_try_advisory_lock; losers skip the tick). Arbitrary but stable.
pub const RESERVE_WATCHER_LOCK_KEY: i64 = 0x494d_5052_5352_5645;
/// Advisory lock key for the exchange reconcile poller ("IMPRRCNC"): one
/// instance polls providers per tick, so N tasks do not N× the provider
/// budget and the poll backoff.
pub const EXCHANGE_RECONCILE_LOCK_KEY: i64 = 0x494d_5052_5243_4e43;
/// Advisory lock key for the custodial-intent sweep ("IMPCUSTY"). Work dedup
/// only: every sweep write is a compare-and-swap, so correctness never
/// depends on the lock.
pub const CUSTODIAL_SWEEP_LOCK_KEY: i64 = 0x494d_5043_5553_5459;
/// Advisory lock key for the daily reconciliation snapshot job ("IMPRECON").
/// The partial unique index on `(snapshot_date) WHERE kind = 'daily'` is the
/// idempotency anchor; the lock only stops two instances computing the same
/// report at once.
pub const RECONCILIATION_LOCK_KEY: i64 = 0x494d_5052_4543_4f4e;
/// Every cross-instance advisory lock key. A test asserts they are pairwise
/// distinct: two loops sharing a key would silently serialize against each
/// other (or worse, one would skip its pass forever while the other runs).
#[allow(dead_code)] // consumed by the distinctness test
pub const ADVISORY_LOCK_KEYS: &[i64] = &[
    RESERVE_WATCHER_LOCK_KEY,
    EXCHANGE_RECONCILE_LOCK_KEY,
    CUSTODIAL_SWEEP_LOCK_KEY,
    RECONCILIATION_LOCK_KEY,
];

/// Default per-operation fee BID in stroops for every bridge-signed
/// transaction (`STELLAR_MAX_FEE_STROOPS`). A Stellar fee bid is a maximum:
/// the network charges the ledger's effective fee, so bidding 10,000 stroops
/// (0.001 XLM) costs 100 in a quiet ledger and buys inclusion through the
/// surge pricing that made a 100-stroop bid fail with tx_insufficient_fee
/// for hours at a time — which froze payouts and terminally failed refunds.
pub const DEFAULT_STELLAR_MAX_FEE_STROOPS: u32 = 10_000;
/// Clamp for `STELLAR_MAX_FEE_STROOPS`: never below the network minimum,
/// never above 0.1 XLM per operation.
pub const STELLAR_MAX_FEE_STROOPS_MIN: u32 = 100;
pub const STELLAR_MAX_FEE_STROOPS_MAX: u32 = 1_000_000;

// ── Reserved price quotes (032) ────────────────────────────────────────

/// Quote lifecycle statuses (mirrors `chk_conversion_reserve_quote_status`).
/// Vocabulary-only: values are written as literals by the code that owns
/// them and pinned against the DDL by a models.rs drift-guard test.
#[allow(dead_code)]
pub const VALID_RESERVE_QUOTE_STATUSES: &[&str] = &["open", "consumed", "expired"];

/// Divertable order shapes (mirrors `chk_conversion_reserve_quote_shape` and
/// the `provider_payload.shape` literals the reserve writes).
/// Vocabulary-only: values are written as literals by the code that owns
/// them and pinned against the DDL by a models.rs drift-guard test.
#[allow(dead_code)]
pub const RESERVE_QUOTE_SHAPES: &[&str] = &["auto_swap", "disburse"];

/// Default price-lock window (seconds).
///
/// Deliberately an order of magnitude shorter than the deposit window: a
/// quote hold delivers nothing to the customer while it waits (no pay-in is
/// in flight), so it is pure optionality against the pool and earns the
/// tightest window of the three.
pub const DEFAULT_RESERVE_QUOTE_TTL_SECS: u64 = 300;
/// Lower clamp for RESERVE_QUOTE_TTL_SECS (below this a lock is useless).
pub const RESERVE_QUOTE_TTL_MIN_SECS: u64 = 60;
/// Upper clamp for RESERVE_QUOTE_TTL_SECS.
pub const RESERVE_QUOTE_TTL_MAX_SECS: u64 = 900;

/// Ceiling on TOTAL price-option exposure: the quote lock plus the deposit
/// window. A client holds a fixed `amount_to` for that whole span and may
/// walk away for free, so this is a free at-the-money option written against
/// the pool. Capped at the value 031 already sanctioned for the deposit
/// window alone, so adding locks cannot widen the option beyond what was
/// reviewed. Enforced at startup against the CONFIGURED pair — the maxima
/// alone would sum to 8100.
pub const RESERVE_TOTAL_PRICE_WINDOW_MAX_SECS: u64 = 7_200;

/// Max reserve quotes expired per watcher tick.
pub const RESERVE_QUOTE_EXPIRE_BATCH: i64 = 100;

// ── Automated replenishment (032) ──────────────────────────────────────

/// Replenishment kind: sell accumulated XLM for USDC (Changelly swap).
pub const REPLENISH_KIND_XLM_TO_USDC: &str = "xlm_to_usdc";

/// Replenishment kind: off-ramp USDC to the bridge's own bank (OwlPay).
///
/// NOT BUILDABLE YET: the fiat leg needs the bridge's own treasury
/// beneficiary, and no such configuration exists, so
/// `replenish::create_provider_leg` aborts every cycle of this kind at
/// creation. `replenish::kind_has_provider_leg` is the one predicate for
/// that, and the admin policy/run endpoints refuse to enable or run a kind
/// it rejects — an enabled policy would otherwise churn a
/// `replenish_hold`/`replenish_release` journal pair every cooldown.
pub const REPLENISH_KIND_USDC_TO_USD: &str = "usdc_to_usd";

/// Replenishment cycle kinds (mirrors `chk_crr_kind`).
pub const VALID_REPLENISH_KINDS: &[&str] =
    &[REPLENISH_KIND_XLM_TO_USDC, REPLENISH_KIND_USDC_TO_USD];

/// Cycle states (mirrors `chk_crr_state`, in DDL order).
/// Vocabulary-only: values are written as literals by the code that owns
/// them and pinned against the DDL by a models.rs drift-guard test.
#[allow(dead_code)]
pub const VALID_REPLENISH_STATES: &[&str] = &[
    "planned",
    "creating",
    "created",
    "sending",
    "sent",
    "settled",
    "in_transit",
    "completed",
    "refunded",
    "failed",
    "frozen",
];

/// States that free the single-in-flight slot. MUST stay identical to the
/// `uq_crr_inflight` partial-index predicate in 032 — a drift test asserts
/// it, because a mismatch silently breaks the one-cycle-at-a-time guarantee.
/// Note `frozen` and `in_transit` are deliberately absent: unknown on-chain
/// state and unverified fiat must both keep blocking new spending.
/// Vocabulary-only: values are written as literals by the code that owns
/// them and pinned against the DDL by a models.rs drift-guard test.
#[allow(dead_code)]
pub const RESERVE_TERMINAL_CYCLE_STATES: &[&str] = &["completed", "failed", "refunded"];

/// Reference notional (whole XLM) used to price a cycle before its real size
/// is known, and to detect slippage once it is.
pub const RESERVE_REPLENISH_REFERENCE_XLM: &str = "100";

/// Max cycles advanced per watcher tick (each is provider + chain I/O held
/// under the tick's advisory lock).
pub const RESERVE_REPLENISH_MAX_PER_TICK: i64 = 2;

/// Age at which a cycle stuck mid-submit is frozen for admin resolution.
/// Must exceed the signed transaction's validity window (signer
/// TX_TIMEOUT_SECS = 300) so "still in flight" is never mistaken for
/// "crashed".
pub const RESERVE_REPLENISH_STALE_SECS: i64 = 600;
const _: () = assert!(RESERVE_REPLENISH_STALE_SECS >= 2 * 300);

// ── Automated refunds (032) ────────────────────────────────────────────

/// Refund obligation statuses (mirrors `chk_crr_refund_status`).
pub const VALID_RESERVE_REFUND_STATUSES: &[&str] = &[
    "needs_review",
    "queued",
    "inflight",
    "sent",
    "failed",
    "frozen",
    "cancelled",
];

/// Refund reasons (mirrors `chk_crr_refund_reason`).
/// Vocabulary-only: values are written as literals by the code that owns
/// them and pinned against the DDL by a models.rs drift-guard test.
#[allow(dead_code)]
pub const VALID_RESERVE_REFUND_REASONS: &[&str] = &["late", "underpaid", "order_failed", "manual"];

/// Reasons the driver queues WITHOUT a human. `manual` is excluded by
/// construction, and so are `no_match`/`wrong_asset` stray inflows: an
/// unmemoed deposit is exactly how ops tops the pool up, so auto-refunding
/// one would wire the float back to ops.
pub const RESERVE_AUTO_REFUND_REASONS: &[&str] = &["late", "underpaid", "order_failed"];

/// Max on-chain refund submissions per obligation. Only definitive
/// rejections are retried; ambiguous outcomes freeze instead.
pub const RESERVE_REFUND_MAX_ATTEMPTS: i32 = 3;

/// Grace before a queued refund becomes eligible — an ops window to cancel a
/// wrong auto-refund before value leaves the pool.
pub const RESERVE_REFUND_COOLDOWN_SECS: i64 = 300;

/// Refunds attempted per watcher tick. Small on purpose: each is two Horizon
/// round-trips under the tick's advisory lock.
pub const RESERVE_REFUND_MAX_PER_TICK: i64 = 5;

/// Dust floor (0.1 unit at 7dp). Below it NO refund obligation is minted and
/// no `reserve.refund_queued` event fires: the inflow is still recorded in
/// the unmatched queue (with `refund_skip_reason = 'dust'`) and credited in
/// the journal — dust is never silently absorbed — but a flood of 101-stroop
/// payments carrying harvested order memos must not mint a review-queue row
/// and a feed event apiece. An admin can still return dust by hand through
/// `POST /admin/exchange-reserve/refunds`.
pub const RESERVE_REFUND_MIN_MINOR: i64 = 1_000_000;

/// Smallest native (XLM) inflow the reserve treats as a deposit, as a decimal
/// XLM string (`RESERVE_MIN_XLM_DEPOSIT`). A native payment below it is
/// credited to the XLM bucket with one `dust_deposit` journal line, so the
/// ledger still equals the chain, and nothing else: no unmatched-queue row,
/// no feed event, no refund obligation, and it can never match an order or
/// a replenishment cycle. "0" turns the rule off. The default equals
/// [`RESERVE_REFUND_MIN_MINOR`]: what already earned no refund.
pub const DEFAULT_RESERVE_MIN_XLM_DEPOSIT: &str = "0.1";

/// Ceiling on `RESERVE_MIN_XLM_DEPOSIT` (1000 XLM at 7dp). A threshold above
/// it is far more likely a units mistake than a policy, and it would make
/// every ordinary top-up vanish from the unmatched queue.
pub const RESERVE_MIN_XLM_DEPOSIT_MAX_MINOR: i64 = 10_000_000_000;

/// The lumens the reserve keeps for fees and its own minimum balance,
/// whatever it holds (`RESERVE_GAS_MIN_XLM`, decimal XLM). The operator
/// sizes it to cover the account's minimum balance (1 XLM plus 0.5 XLM per
/// trustline) with fee headroom on top.
pub const DEFAULT_RESERVE_GAS_MIN_XLM: &str = "5";

/// Lumens kept per ONE whole unit of stablecoin held, across every
/// configured stablecoin (`RESERVE_GAS_XLM_PER_STABLECOIN`, decimal XLM).
/// The gas reserve is the LARGER of this product and the fixed minimum.
/// A fixed ratio, not a market price: the requirement must never move or
/// become unknowable because a price provider is down. "0" leaves only the
/// minimum.
pub const DEFAULT_RESERVE_GAS_XLM_PER_STABLECOIN: &str = "0";

/// Ceilings on the two gas settings (1,000,000 XLM and 100 XLM per unit).
/// Past them the value is a units mistake that would silently stop every
/// reserve order.
pub const RESERVE_GAS_MIN_XLM_MAX_MINOR: i64 = 10_000_000_000_000;
pub const RESERVE_GAS_RATIO_MAX_MINOR: i64 = 1_000_000_000;

/// `reserve.unmatched_deposit` events emitted per SENDER per watcher tick.
/// Rows past the budget still land in the unmatched queue and the journal
/// (money is never throttled — the per-payment paging_token there is the
/// replay anchor); only their feed events fold into one
/// `reserve.unmatched_deposit_summary` per currency at the end of the tick's
/// deposit scan. Without this a dust flood mints one outbox row — and one
/// webhook delivery per registered webhook — per payment.
pub const RESERVE_UNMATCHED_EVENTS_PER_SENDER_PER_TICK: u32 = 3;

/// Refund memo prefix.
///
/// The refund memo MUST NOT equal an order ref: `find_onchain_payout` treats
/// any outgoing payment carrying the order ref as proof the payout landed,
/// so a refund wearing that memo would make `resolve fail` refuse and
/// `resolve complete` record the refund's hash as the fulfillment.
pub const RESERVE_REFUND_MEMO_PREFIX: &str = "RF";
const _: () = assert!(RESERVE_REFUND_MEMO_PREFIX.len() + 8 <= 28);

// ── Custodial conservation controls (037) ──────────────────────────────

/// `custodial_payment_intent.origin`: a `POST /managed-account/sign` payment
/// from the owner's custodial seed.
pub const CUSTODIAL_INTENT_ORIGIN_SIGN: &str = "sign";
/// `custodial_payment_intent.origin`: an offline-redemption payout from the
/// reserve seed, driven by the reserve watcher (038).
#[allow(dead_code)]
pub const CUSTODIAL_INTENT_ORIGIN_REDEMPTION: &str = "redemption";
/// Intent origins (mirrors `chk_cpi_origin`, in DDL order).
pub const VALID_CUSTODIAL_INTENT_ORIGINS: &[&str] = &[
    CUSTODIAL_INTENT_ORIGIN_SIGN,
    CUSTODIAL_INTENT_ORIGIN_REDEMPTION,
];
/// Intent statuses (mirrors `chk_cpi_status`, in DDL order). `prepared` =
/// claimed, nothing signed; `submitted` = hash persisted, submit may have
/// happened; `settled` / `rejected` are terminal; `ambiguous` = submit
/// outcome unknown, resolved by hash (sweep or admin), never resubmitted.
pub const VALID_CUSTODIAL_INTENT_STATUSES: &[&str] =
    &["prepared", "submitted", "settled", "rejected", "ambiguous"];
/// Non-terminal intent statuses — the ones a sweep, a delete guard, or a
/// resume check has to care about.
pub const CUSTODIAL_INTENT_OPEN_STATUSES: &[&str] = &["prepared", "submitted", "ambiguous"];
/// Where an intent's idempotency key came from (mirrors `chk_cpi_key_source`).
pub const CUSTODIAL_KEY_SOURCE_CLIENT: &str = "client";
pub const CUSTODIAL_KEY_SOURCE_SERVER: &str = "server";
/// Vocabulary-only: pinned against the DDL by a models.rs drift test.
#[allow(dead_code)]
pub const VALID_CUSTODIAL_KEY_SOURCES: &[&str] =
    &[CUSTODIAL_KEY_SOURCE_CLIENT, CUSTODIAL_KEY_SOURCE_SERVER];
/// How an intent reached its terminal status (mirrors `chk_cpi_resolution`,
/// in DDL order).
#[allow(dead_code)] // vocabulary pinned against the DDL by a models.rs drift test
pub const VALID_CUSTODIAL_INTENT_RESOLUTIONS: &[&str] = &[
    "submit_ok",
    "submit_rejected",
    "prepare_rejected",
    "arm_failed",
    "sweep_settled",
    "sweep_failed",
    "sweep_expired",
    "sweep_abandoned",
    "admin_complete",
    "admin_fail",
];
/// Client idempotency key bounds; charset `[A-Za-z0-9._:-]`.
pub const CUSTODIAL_IDEMPOTENCY_KEY_MIN_LEN: usize = 1;
pub const CUSTODIAL_IDEMPOTENCY_KEY_MAX_LEN: usize = 64;
/// Stellar MEMO_TEXT ceiling in bytes.
pub const MEMO_TEXT_MAX_BYTES: usize = 28;
/// Domain separator for custodial request fingerprints. Versioned, never
/// edited: changing it makes every stored fingerprint mismatch its replay.
pub const CUSTODIAL_INTENT_FP_DOMAIN: &str = "impala-custodial-intent-v1";
/// Age (from `armed_at`) after which an unresolved submitted/ambiguous intent
/// is resolved by hash. Must exceed the signed transaction's validity window
/// (signer TX_TIMEOUT_SECS = 300) so "still in flight" is never mistaken for
/// "did not land".
pub const CUSTODIAL_STALE_INTENT_SECS: i64 = 600;
const _: () = assert!(CUSTODIAL_STALE_INTENT_SECS >= 2 * 300);
/// Age (from `created_at`) after which a `prepared` row with no hash is
/// rejected as abandoned. Liveness only: the arm CAS makes a late arm fail
/// regardless of timing (no hash ⇒ no submit ever happened).
pub const CUSTODIAL_INTENT_ABANDON_SECS: i64 = 120;
const _: () = assert!(
    CUSTODIAL_INTENT_ABANDON_SECS as u64 > REQUEST_TIMEOUT_SECS + DEFAULT_HTTP_CLIENT_TIMEOUT_SECS
);
/// Custodial sweep cadence (seconds) and rows resolved per pass.
pub const CUSTODIAL_SWEEP_INTERVAL_SECS: u64 = 60;
pub const CUSTODIAL_SWEEP_BATCH: i64 = 25;
/// Rolling window for the per-account daily custodial spend cap.
pub const CUSTODIAL_DAILY_WINDOW_SECS: i64 = 86_400;
/// Rate-limit scope for the mutating custody-admin endpoints (5/60s via
/// `SIGN_RATE_LIMIT_*` — each one can pull or release the money brake).
pub const CUSTODY_ADMIN_RATE_LIMIT_SCOPE: &str = "custody_admin";
/// Refusal codes on the custodial paths (openapi and impalactl pin this
/// list; clients branch on `error.code`, never on message text).
#[allow(dead_code)] // pinned by custody::policy tests and the API contract
pub const CUSTODIAL_REFUSAL_CODES: &[&str] = &[
    "custodial_paused",
    "custodial_unconfigured",
    "custodial_tx_limit",
    "custodial_daily_limit",
    "custodial_account_frozen",
    "idempotency_conflict",
    "idempotency_key_required",
    "payment_in_flight",
    "payment_rejected",
];

// ── Reconciliation positions + daily snapshot (037 part C) ─────────────

/// `PositionsResponse.schema_version` — append-only contract.
pub const RECONCILIATION_SCHEMA_VERSION: i32 = 1;
/// Snapshot kinds (mirrors `chk_reconciliation_snapshot_kind`).
pub const RECONCILIATION_SNAPSHOT_DAILY: &str = "daily";
pub const RECONCILIATION_SNAPSHOT_MANUAL: &str = "manual";
#[allow(dead_code)] // vocabulary pinned against the DDL by a models.rs drift test
pub const VALID_RECONCILIATION_SNAPSHOT_KINDS: &[&str] = &[
    RECONCILIATION_SNAPSHOT_DAILY,
    RECONCILIATION_SNAPSHOT_MANUAL,
];
/// Daily snapshot job: UTC hour after which today's snapshot is due
/// (`RECONCILIATION_SNAPSHOT_UTC_HOUR`), how many custodial addresses a full
/// report may read (`RECONCILIATION_MAX_ACCOUNTS`), and its wall-clock budget
/// (`RECONCILIATION_DEADLINE_SECS`). Exceeding either budget records the
/// snapshot with `complete = false` rather than skipping the day.
pub const DEFAULT_RECONCILIATION_SNAPSHOT_UTC_HOUR: u32 = 0;
pub const DEFAULT_RECONCILIATION_MAX_ACCOUNTS: i64 = 10_000;
pub const DEFAULT_RECONCILIATION_DEADLINE_SECS: u64 = 600;
/// How often the job checks whether today's daily snapshot exists.
pub const RECONCILIATION_JOB_INTERVAL_SECS: u64 = 60;
/// Concurrent Horizon account reads while walking custodial addresses.
pub const RECONCILIATION_HORIZON_CONCURRENCY: usize = 8;
/// Custodial page size for `GET /admin/reconciliation/positions` and the
/// custody accounts list when the client names none (clamped to 1..=100).
pub const CUSTODIAL_POSITIONS_DEFAULT_PER_PAGE: u64 = 25;

// ── Admin key import ──────────────────────────────────────────────────

/// Credential sets an admin can import. Deliberately the same vocabulary as
/// [`VALID_EXCHANGE_PROVIDERS`] — a credential set exists to build exactly one
/// provider client — and pinned to it by a test so the two cannot drift.
pub const VALID_CREDENTIAL_KINDS: &[&str] = &[
    EXCHANGE_PROVIDER_OWLPAY,
    EXCHANGE_PROVIDER_CHANGELLY_CRYPTO,
    EXCHANGE_PROVIDER_CHANGELLY_FIAT,
];

/// States of a `bridge_credential` row (mirrors `chk_bridge_credential_state`).
/// Vocabulary-only: the states are written as literals by the statements that
/// own them and pinned against the DDL by a models.rs drift-guard test.
#[allow(dead_code)]
pub const VALID_CREDENTIAL_STATES: &[&str] = &["active", "superseded", "revoked"];

/// Where an effective credential came from, as reported by `GET /admin/keys`.
pub const CREDENTIAL_SOURCE_DB: &str = "db";
pub const CREDENTIAL_SOURCE_ENV: &str = "env";
pub const CREDENTIAL_SOURCE_UNCONFIGURED: &str = "unconfigured";

/// Domain separator for credential fingerprints. Changing it invalidates every
/// stored fingerprint, so it is versioned rather than edited.
pub const CREDENTIAL_FP_DOMAIN: &str = "impala-key-fp-v1";

/// Displayed/compared fingerprint length in hex characters (80 bits). Long
/// enough that two live credentials never collide, short enough to read aloud.
pub const CREDENTIAL_FP_HEX_LEN: usize = 20;

/// Bound-header magic sealed inside a credential ciphertext. Verified on
/// decrypt so a blob cannot be replayed into a different row.
pub const CREDENTIAL_HEADER_MAGIC: &str = "impala-cred-v1";

/// Bound-header magic sealed inside a custodial seed ciphertext
/// (`managed_seed.format_version = 1`).
pub const SEED_HEADER_MAGIC: &str = "impala-seed-v1";

/// `managed_seed.format_version` for a ciphertext carrying the bound header.
pub const SEED_FORMAT_BOUND: i16 = 1;

/// How long a superseded credential stays decryptable before it is scrubbed.
/// The window exists so inbound webhooks signed with the previous secret still
/// verify and in-flight orders can still be reconciled; past it, keeping the
/// old key recoverable only grows the blast radius of a database compromise.
pub const CREDENTIAL_SUPERSEDE_GRACE_SECS: i64 = 604_800;
// Long enough for provider webhook retries and in-flight reconciliation, short
// enough that a database snapshot does not hand over every key the bridge has
// ever held. Never unbounded.
const _: () = assert!(CREDENTIAL_SUPERSEDE_GRACE_SECS > 0);
const _: () = assert!(CREDENTIAL_SUPERSEDE_GRACE_SECS <= 30 * 86_400);

/// Max length of an operator note on a credential row.
pub const CREDENTIAL_NOTE_MAX_LEN: usize = 256;

/// Max accepted length of a single imported secret part. Comfortably fits a
/// 4096-bit RSA PEM; anything larger is a paste error, not a key.
pub const CREDENTIAL_PART_MAX_LEN: usize = 16_384;

/// Rate-limit scope for the mutating key-management endpoints. They reuse the
/// tighter custodial-sign budget (`SIGN_RATE_LIMIT_*`) because each one can
/// re-point a money path.
pub const KEY_IMPORT_RATE_LIMIT_SCOPE: &str = "keyimport";

// ── Startup / dependency resilience ────────────────────────────────────────

/// LDAP TCP/TLS connect timeout. ldap3 defaults to *no* connect timeout, so a
/// black-holed directory would otherwise hang whichever task dials it.
pub const LDAP_CONNECT_TIMEOUT_SECS: u64 = 10;

/// Per-operation LDAP timeout (bind, each search, unbind). ldap3 consumes the
/// timeout on the next operation only, so it is re-armed before every call.
pub const LDAP_OP_TIMEOUT_SECS: u64 = 10;

/// Request timeout for the startup Horizon network-passphrase check.
pub const HORIZON_NETWORK_CHECK_TIMEOUT_SECS: u64 = 10;

/// Attempts made to reach Horizon for the passphrase check before the process
/// fails closed. A mismatch never retries; only "unreachable" does.
pub const HORIZON_NETWORK_CHECK_ATTEMPTS: u32 = 5;

/// Delay between Horizon passphrase-check attempts.
pub const HORIZON_NETWORK_CHECK_RETRY_SECS: u64 = 3;

/// Longest wait between attempts while an SSO provider is still PENDING
/// (discovery/JWKS not yet loaded). Each attempt logs at ERROR, so this also
/// bounds how quiet a broken IdP can be in the logs.
pub const SSO_PENDING_RETRY_MAX_SECS: u64 = 60;

/// Google OAuth2 scope that authorizes FCM HTTP v1 sends.
pub const FCM_OAUTH_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";

/// Lifetime requested for the service-account assertion JWT (Google caps it
/// at one hour).
pub const FCM_ASSERTION_TTL_SECS: u64 = 3600;

/// Safety margin subtracted from a Google access token's `expires_in` when
/// caching it: a 3600s token is reused for ~55 minutes, never right up to
/// its expiry.
pub const FCM_TOKEN_REFRESH_MARGIN_SECS: u64 = 300;

// ── Card issuer / certified transfer protocol v1 (039; handoff lane C1) ──
// Byte formats are the CARD's (impala-card/docs/transfer-protocol.md §2-3,
// contract-addendum.md §A): the bridge adopts them verbatim, and the golden
// vectors in handlers/card_auth.rs tests are the same literals the SDK's
// TransferProtocolGoldenTest pins (scripts/check-shared-vectors.sh).

/// ASCII "IMPALA-CERT:" — the issuer certifies `CERT = tag ‖ 0x01 ‖
/// programId(16) ‖ accountId(16) ‖ currency(4) ‖ cardPubKey(65)` (114 bytes).
pub const CARD_CERT_DOMAIN_PREFIX: &[u8; 12] = b"IMPALA-CERT:";
/// ASCII "IMPALA-XFER:" — every transfer signature is over `XFER = tag ‖ 0x01
/// ‖ programId(16) ‖ signable(60)` (89 bytes), never the bare signable.
#[allow(dead_code)] // consumed by offline issuance/redemption (lane C2); pinned by tests now
pub const CARD_XFER_DOMAIN_PREFIX: &[u8; 12] = b"IMPALA-XFER:";
/// CERT message version byte under a P-256 issuer key.
pub const CARD_CERT_VERSION: u8 = 0x01;
/// CERT message version byte under a P-384 issuer key (043,
/// `docs/pqc-p384.md` §5.2): the same layout, signed ECDSA P-384 / SHA-384.
/// The version follows the issuer key's curve and nothing else
/// (`offline::issuer::IssuerAlg::cert_version`).
pub const CARD_CERT_VERSION_P384: u8 = 0x02;
/// XFER message version byte (`format_version = 1` means the tagged message).
#[allow(dead_code)] // consumed by offline issuance/redemption (lane C2); pinned by tests now
pub const CARD_TRANSFER_PROTOCOL_VERSION: u8 = 0x01;
pub const CARD_PROGRAM_ID_LEN: usize = 16;
#[allow(dead_code)] // consumed by offline issuance/redemption (lane C2); pinned by tests now
pub const CARD_SIGNABLE_LEN: usize = 60;
pub const CARD_CERT_MESSAGE_LEN: usize = 114;
#[allow(dead_code)] // consumed by offline issuance/redemption (lane C2); pinned by tests now
pub const CARD_XFER_MESSAGE_LEN: usize = 89;
/// Largest forward jump a receiving card accepts over its last counter
/// (card spec §6.1 `J`); shared by every bridge counter rule.
#[allow(dead_code)] // consumed by offline issuance/redemption (lane C2); pinned by tests now
pub const CARD_RECEIVE_COUNTER_MAX_JUMP: i32 = 1024;
/// Bucket currency → the 4-byte tag a card carries (explicit, no truncation).
pub const CARD_CURRENCY_TAGS: &[(&str, [u8; 4])] =
    &[("XLM", *b"XLM\0"), ("USDC", *b"USDC"), ("USDT0", *b"UST0")];
/// Bound-header magic sealed inside a card-issuer-key ciphertext, ahead of
/// the version line and the PKCS#8 document.
pub const ISSUER_KEY_HEADER_MAGIC: &str = "impala-issuer-v1";
/// `card_issuer_key.state` vocabulary (mirrors `chk_cik_state`).
#[allow(dead_code)] // consumed by offline issuance/redemption (lane C2); pinned by tests now
pub const VALID_CARD_ISSUER_STATES: &[&str] = &["active", "superseded", "revoked"];
/// Fingerprint kind/part for the issuer public key (`keys::fingerprint`).
pub const CARD_ISSUER_FP_KIND: &str = "card_issuer";
pub const CARD_ISSUER_FP_PART: &str = "public_key";

// ── SEP-10 web authentication with card-held keys (040) ────────────────
// docs/sep10-card-keys.md (binding) and docs/sep10-authentication.md §4, §7-9.

/// Domain tag of the two card cross-signature messages (contract §3.2).
pub const STELLAR_SKEY_DOMAIN_PREFIX: &[u8; 12] = b"IMPALA-SKEY:";
/// `SKEY_A` kind byte: the card EC key vouches for the Stellar key.
pub const STELLAR_SKEY_KIND_BINDING: u8 = 0x01;
/// `SKEY_B` kind byte: the Stellar key proves possession, bound to the card.
pub const STELLAR_SKEY_KIND_PROOF: u8 = 0x02;
/// `"IMPALA-SKEY:" ‖ 0x01 ‖ accountId(16) ‖ cardId(16) ‖ ed25519Pub(32)`.
pub const STELLAR_SKEY_A_LEN: usize = 77;
/// `"IMPALA-SKEY:" ‖ 0x02 ‖ accountId(16) ‖ cardId(16) ‖ ecPub(65)`.
pub const STELLAR_SKEY_B_LEN: usize = 110;
/// Hex bounds of `stellar_binding_sig` (trimmed DER ECDSA, 8..=72 bytes).
pub const STELLAR_BINDING_SIG_HEX_MIN: usize = 16;
pub const STELLAR_BINDING_SIG_HEX_MAX: usize = 144;
/// Hex length of `stellar_proof_sig` (a 64-byte Ed25519 signature).
pub const STELLAR_PROOF_SIG_HEX_LEN: usize = 128;

/// Bound-header magic sealed inside a SEP-10 signing-key ciphertext, ahead
/// of the version line, the 32-byte Ed25519 seed and the 32-byte MAC key.
pub const SEP10_KEY_HEADER_MAGIC: &str = "impala-sep10-v1";
/// `sep10_signing_key.state` vocabulary (mirrors `chk_ssk_state`).
#[allow(dead_code)] // pinned against migration 040 by tests
pub const VALID_SEP10_KEY_STATES: &[&str] = &["pending", "active", "superseded", "revoked"];
/// Fingerprint kind/part for the signing public key (`keys::fingerprint`).
pub const SEP10_FP_KIND: &str = "sep10_signing";
pub const SEP10_FP_PART: &str = "public_key";

/// The only path a configured `SEP10_WEB_AUTH_ENDPOINT` may name.
pub const SEP10_AUTH_PATH: &str = "/auth/sep10";
/// Hosts allowed on plain `http` (CI, local stack, Android emulator).
pub const SEP10_LOOPBACK_HOSTS: &[&str] = &["localhost", "127.0.0.1", "10.0.2.2"];
/// Longest home domain (`host[:port]`): `"<home> auth"` must fit in 64 bytes.
pub const SEP10_HOME_DOMAIN_MAX_LEN: usize = 59;
/// Body limit and deadline of the public SEP-10 sub-router. 24 KiB: the
/// longest `transaction` (8192 characters) beside the largest device-key
/// assertion a sign-in can carry (`p384-mldsa87`, 9466 hex characters) and a
/// P-384 PIN proof; pinned by a test in `mfa`.
pub const SEP10_BODY_LIMIT_BYTES: usize = 24 * 1024;
pub const SEP10_TIMEOUT_SECS: u64 = 10;
/// Longest accepted `transaction` field (base64 characters).
pub const SEP10_TRANSACTION_MAX_CHARS: usize = 8192;
/// `stellar.toml` `Cache-Control: max-age`.
pub const SEP10_TOML_MAX_AGE_SECS: u64 = 60;

/// Challenge lifetime: `maxTime - minTime` (`SEP10_CHALLENGE_TTL_SECS`).
pub const DEFAULT_SEP10_CHALLENGE_TTL_SECS: u64 = 300;
pub const SEP10_CHALLENGE_TTL_MIN_SECS: u64 = 60;
pub const SEP10_CHALLENGE_TTL_MAX_SECS: u64 = 900;
/// Server-side grace before `minTime` (replica clock skew).
pub const SEP10_MIN_TIME_GRACE_SECS: i64 = 30;
/// The single-use claim outlives `maxTime` by this much (replica skew).
pub const SEP10_CLAIM_MARGIN_SECS: i64 = 120;
/// A superseded key still verifies its own challenges for TTL + this.
pub const SEP10_SUPERSEDED_GRACE_MARGIN_SECS: i64 = 120;
/// How long after its grace a superseded signing key keeps its sealed
/// material before the ring's housekeeping scrubs it. The ring stops
/// accepting (and decrypting) the key at the end of the grace; the delay
/// only covers a replica that polled just before.
pub const SEP10_SUPERSEDED_SCRUB_DELAY_SECS: i64 = 3600;
/// Base fee per operation; a login challenge has two operations.
pub const SEP10_FEE_PER_OP: u32 = 100;
/// Most decorated signatures a POSTed envelope may carry.
pub const SEP10_MAX_SIGNATURES: usize = 20;
/// Login challenge nonce: 16 random bytes ‖ 32-byte HMAC = 48 bytes, 64 base64 chars.
pub const SEP10_NONCE_RANDOM_BYTES: usize = 16;
pub const SEP10_NONCE_DECODED_LEN: usize = 48;
pub const SEP10_NONCE_B64_LEN: usize = 64;
/// HMAC domain of the nonce MAC and the purpose of a login challenge.
pub const SEP10_NONCE_DOMAIN: &[u8] = b"impala-sep10-chal-v1";
pub const SEP10_PURPOSE_LOGIN: &[u8] = b"login";
/// Name of the second (server-sourced) challenge operation.
pub const SEP10_WEB_AUTH_DOMAIN_KEY: &str = "web_auth_domain";

/// `activate` schedules the swap this far ahead (`SEP10_KEY_ACTIVATION_DELAY_SECS`).
/// The floor covers two ring polls plus the toml max-age.
pub const DEFAULT_SEP10_KEY_ACTIVATION_DELAY_SECS: u64 = 120;
pub const SEP10_KEY_ACTIVATION_DELAY_MIN_SECS: u64 = 120;
pub const SEP10_KEY_ACTIVATION_DELAY_MAX_SECS: u64 = 86_400;
/// Background ring: DB poll cadence, staleness cut-off, decrypt backoff.
pub const SEP10_KEY_POLL_SECS: u64 = 30;
pub const SEP10_RING_STALE_SECS: i64 = 300;
pub const SEP10_DECRYPT_BACKOFF_MIN_SECS: i64 = 5;
pub const SEP10_DECRYPT_BACKOFF_MAX_SECS: i64 = 60;

/// Rate-limit scopes. `sep10` is charged per G only after a verified master
/// signature; the global challenge ceiling is one shared key.
pub const SEP10_RATE_LIMIT_SCOPE: &str = "sep10";
pub const SEP10_CHALLENGE_GLOBAL_SCOPE: &str = "sep10_challenge_global";
pub const DEFAULT_SEP10_CHALLENGE_GLOBAL_MAX: u64 = 600;
pub const SEP10_CHALLENGE_GLOBAL_WINDOW_SECS: usize = 60;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finalize_amr_sorts_dedups_drops_unknowns_and_appends_mfa() {
        // Single factor: sorted, no `mfa`.
        assert_eq!(finalize_amr(vec!["sc".into()]), vec!["sc"]);
        // Two of the same kind (both possession): not multi-factor.
        assert_eq!(
            finalize_amr(vec!["dev".into(), "sc".into()]),
            vec!["dev", "sc"]
        );
        // Two different kinds: `mfa` appended, input sorted and de-duplicated.
        assert_eq!(
            finalize_amr(vec!["sc".into(), "pin".into(), "sc".into()]),
            vec!["pin", "sc", "mfa"]
        );
        // Unknown values (and a presented `mfa`) are dropped, then `mfa` is
        // recomputed from what remains.
        assert_eq!(
            finalize_amr(vec![
                "mfa".into(),
                "pwd".into(),
                "bogus".into(),
                "otp".into()
            ]),
            vec!["otp", "pwd", "mfa"]
        );
        assert!(!amr_has_mfa(&finalize_amr(vec!["pwd".into()])));
        assert!(amr_has_mfa(&finalize_amr(vec!["pwd".into(), "otp".into()])));
    }

    #[test]
    fn card_pin_proof_tag_differs_from_sign_in_tag_only_in_the_middle() {
        // Same "IMPALA-" prefix and ":" terminator; the 4 middle bytes differ,
        // so a sign-in signature can never pass as a PIN proof.
        assert_eq!(
            &CARD_PIN_PROOF_DOMAIN_PREFIX[..7],
            &CARD_AUTH_DOMAIN_PREFIX[..7]
        );
        assert_eq!(
            CARD_PIN_PROOF_DOMAIN_PREFIX[11],
            CARD_AUTH_DOMAIN_PREFIX[11]
        );
        assert_ne!(
            &CARD_PIN_PROOF_DOMAIN_PREFIX[7..11],
            &CARD_AUTH_DOMAIN_PREFIX[7..11]
        );
        assert_eq!(CARD_PIN_PROOF_DOMAIN_PREFIX, b"IMPALA-APIN:");
        assert_eq!(DEVICE_KEY_DOMAIN_PREFIX, b"IMPALA-DKEY:");
        // Shared card/bridge vectors (scripts/check-shared-vectors.sh): the hex
        // of the two MFA domain tags must match the card side byte for byte.
        assert_eq!(
            hex::encode(CARD_PIN_PROOF_DOMAIN_PREFIX),
            "494d50414c412d4150494e3a"
        );
        assert_eq!(
            hex::encode(DEVICE_KEY_DOMAIN_PREFIX),
            "494d50414c412d444b45593a"
        );
    }

    /// Two loops sharing a key would silently serialize against each other
    /// (or one would skip its pass forever while the other runs).
    #[test]
    fn advisory_lock_keys_are_distinct() {
        assert_eq!(ADVISORY_LOCK_KEYS.len(), 4);
        for (i, a) in ADVISORY_LOCK_KEYS.iter().enumerate() {
            for (j, b) in ADVISORY_LOCK_KEYS.iter().enumerate() {
                assert!(
                    i == j || a != b,
                    "advisory lock keys {} and {} collide",
                    i,
                    j
                );
            }
        }
        assert!(ADVISORY_LOCK_KEYS.contains(&CUSTODIAL_SWEEP_LOCK_KEY));
        assert!(ADVISORY_LOCK_KEYS.contains(&RECONCILIATION_LOCK_KEY));
    }

    #[test]
    fn custodial_refusal_codes_are_unique_and_snake_case() {
        let mut seen = std::collections::HashSet::new();
        for code in CUSTODIAL_REFUSAL_CODES {
            assert!(seen.insert(*code), "duplicate refusal code {}", code);
            assert!(
                code.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "refusal code {} must be snake_case",
                code
            );
        }
    }

    #[test]
    fn open_intent_statuses_are_the_non_terminal_subset() {
        for s in CUSTODIAL_INTENT_OPEN_STATUSES {
            assert!(VALID_CUSTODIAL_INTENT_STATUSES.contains(s));
        }
        for terminal in ["settled", "rejected"] {
            assert!(!CUSTODIAL_INTENT_OPEN_STATUSES.contains(&terminal));
        }
        assert_eq!(
            CUSTODIAL_INTENT_OPEN_STATUSES.len() + 2,
            VALID_CUSTODIAL_INTENT_STATUSES.len()
        );
    }

    #[test]
    fn card_domain_tags_differ_from_auth_only_in_their_last_four_bytes() {
        // "IMPALA-" ‖ AUTH|CERT|XFER ‖ ":" — equal length, distinct domains.
        for tag in [CARD_CERT_DOMAIN_PREFIX, CARD_XFER_DOMAIN_PREFIX] {
            assert_eq!(&tag[..7], &CARD_AUTH_DOMAIN_PREFIX[..7]);
            assert_eq!(tag[11], CARD_AUTH_DOMAIN_PREFIX[11]);
            assert_ne!(&tag[7..11], &CARD_AUTH_DOMAIN_PREFIX[7..11]);
        }
        assert_ne!(CARD_CERT_DOMAIN_PREFIX, CARD_XFER_DOMAIN_PREFIX);
        assert_eq!(
            CARD_CERT_MESSAGE_LEN,
            12 + 1 + CARD_PROGRAM_ID_LEN + 16 + 4 + 65
        );
        assert_eq!(
            CARD_XFER_MESSAGE_LEN,
            12 + 1 + CARD_PROGRAM_ID_LEN + CARD_SIGNABLE_LEN
        );
    }

    #[test]
    fn card_currency_tags_are_pinned() {
        assert_eq!(
            CARD_CURRENCY_TAGS,
            &[
                ("XLM", [0x58, 0x4C, 0x4D, 0x00]),
                ("USDC", *b"USDC"),
                ("USDT0", *b"UST0")
            ]
        );
    }

    #[test]
    fn header_magics_are_pairwise_distinct_and_versioned() {
        let magics = [
            CREDENTIAL_HEADER_MAGIC,
            SEED_HEADER_MAGIC,
            ISSUER_KEY_HEADER_MAGIC,
            SEP10_KEY_HEADER_MAGIC,
        ];
        for (i, a) in magics.iter().enumerate() {
            assert!(a.ends_with("-v1"), "{a} must be -v1 suffixed");
            for b in &magics[i + 1..] {
                assert!(!a.starts_with(b) && !b.starts_with(a), "{a} vs {b}");
            }
        }
    }

    #[test]
    fn sep10_key_states_match_migration_040() {
        let ddl = include_str!("../migrations/040_sep10_card_keys.sql");
        let quoted: Vec<String> = VALID_SEP10_KEY_STATES
            .iter()
            .map(|s| format!("'{s}'"))
            .collect();
        assert!(ddl.contains(&format!(
            "CONSTRAINT chk_ssk_state CHECK (state IN ({}))",
            quoted.join(", ")
        )));
    }

    /// The SEP-10 sizes are arithmetic, not taste: pin the arithmetic.
    #[test]
    fn sep10_sizes_are_consistent() {
        assert_eq!(STELLAR_SKEY_A_LEN, 12 + 1 + 16 + 16 + 32);
        assert_eq!(STELLAR_SKEY_B_LEN, 12 + 1 + 16 + 16 + 65);
        assert_eq!(
            SEP10_NONCE_DECODED_LEN,
            SEP10_NONCE_RANDOM_BYTES + 32,
            "r16 ‖ HMAC-SHA256"
        );
        assert_eq!(SEP10_NONCE_B64_LEN, SEP10_NONCE_DECODED_LEN / 3 * 4);
        // "<home> auth" fits a 64-byte manage-data name.
        assert_eq!(SEP10_HOME_DOMAIN_MAX_LEN + " auth".len(), 64);
        assert_eq!(STELLAR_BINDING_SIG_HEX_MAX, CARD_SIGNATURE_MAX_BYTES * 2);
        // The activation fence covers two ring polls plus the toml max-age.
        const {
            assert!(
                SEP10_KEY_ACTIVATION_DELAY_MIN_SECS
                    >= 2 * SEP10_KEY_POLL_SECS + SEP10_TOML_MAX_AGE_SECS
            )
        };
        const { assert!(DEFAULT_SEP10_KEY_ACTIVATION_DELAY_SECS >= SEP10_KEY_ACTIVATION_DELAY_MIN_SECS) };
        const {
            assert!(
                SEP10_CHALLENGE_TTL_MIN_SECS <= DEFAULT_SEP10_CHALLENGE_TTL_SECS
                    && DEFAULT_SEP10_CHALLENGE_TTL_SECS <= SEP10_CHALLENGE_TTL_MAX_SECS
            )
        };
        const { assert!(SEP10_TIMEOUT_SECS < REQUEST_TIMEOUT_SECS) };
    }

    #[test]
    fn card_issuer_states_match_migration_039() {
        let ddl = include_str!("../migrations/039_card_issuer.sql");
        let quoted: Vec<String> = VALID_CARD_ISSUER_STATES
            .iter()
            .map(|s| format!("'{s}'"))
            .collect();
        assert!(ddl.contains(&format!("CHECK (state IN ({}))", quoted.join(", "))));
        assert!(ddl.contains(&format!(
            "CHECK (counter_max_jump BETWEEN 1 AND {})",
            CARD_RECEIVE_COUNTER_MAX_JUMP
        )));
    }
}
