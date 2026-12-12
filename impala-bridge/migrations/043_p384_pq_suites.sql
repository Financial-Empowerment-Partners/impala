-- 043: 384-bit EC and post-quantum signature suites for authentication
-- (docs/pqc-p384.md §7).
--
-- Additive. Run before rolling the binary that enrolls device keys with a
-- suite (`alg`), registers card authentication keys (/card/auth-key) and
-- generates P-384 issuer keys (RUN_MODE=migrate). The previous binary keeps
-- working afterwards: it never names the new columns, and its inserts take
-- the defaults ('p256'), which is what it writes.

-- ── Device keys: a signature suite per key ────────────────────────────────
-- The names are sigsuite::ALL_SUITES (pinned by a test). A row written by a
-- newer binary with a suite this one does not know is refused at
-- verification, never treated as p256.
ALTER TABLE mfa_device_key
    ADD COLUMN IF NOT EXISTS alg VARCHAR(16) NOT NULL DEFAULT 'p256'
        CONSTRAINT chk_mfa_device_key_alg CHECK (alg IN
            ('p256', 'p384', 'p384-mldsa44', 'p384-mldsa65', 'p384-mldsa87'));

-- A hybrid public key is a P-384 point followed by an ML-DSA key: up to
-- 5378 hex characters. CHAR(130) rows are exactly 130 characters, so the
-- conversion pads and trims nothing.
ALTER TABLE mfa_device_key ALTER COLUMN public_key_hex TYPE TEXT;

-- Uniqueness among active keys moves to a digest of the key BYTES: a hybrid
-- key's hex exceeds what a b-tree entry can hold. decode(…, 'hex') is
-- IMMUTABLE (convert_to is only STABLE and cannot be indexed) and makes the
-- constraint independent of hex case; every stored value is valid hex (the
-- bridge decodes a key before it stores it). Create the new index before
-- dropping the old one so there is no moment without the constraint.
CREATE UNIQUE INDEX IF NOT EXISTS uq_mfa_device_key_active_pubhash
    ON mfa_device_key (sha256(decode(public_key_hex, 'hex')))
    WHERE is_delete = FALSE;
DROP INDEX IF EXISTS uq_mfa_device_key_active_pub;

-- ── Cards: the P-384 authentication key (applet 0.5) ──────────────────────
-- The key and the two cross-signatures made at personalization (§4.3). All
-- three NULL for a card registered without them (an applet before 0.5, a
-- platform without P-384, or an older client). Once set, sign-in and PIN
-- proofs for the card verify under this key only.
ALTER TABLE card ADD COLUMN IF NOT EXISTS auth_pubkey CHAR(194)
    CONSTRAINT chk_card_auth_pubkey CHECK (auth_pubkey IS NULL OR auth_pubkey ~ '^04[0-9a-f]{192}$');
ALTER TABLE card ADD COLUMN IF NOT EXISTS auth_binding_sig VARCHAR(144);
ALTER TABLE card ADD COLUMN IF NOT EXISTS auth_proof_sig VARCHAR(208);
ALTER TABLE card DROP CONSTRAINT IF EXISTS chk_card_auth_key_complete;
ALTER TABLE card ADD CONSTRAINT chk_card_auth_key_complete CHECK (
    (auth_pubkey IS NULL AND auth_binding_sig IS NULL AND auth_proof_sig IS NULL)
    OR (auth_pubkey IS NOT NULL AND auth_binding_sig IS NOT NULL AND auth_proof_sig IS NOT NULL));
CREATE UNIQUE INDEX IF NOT EXISTS uq_card_active_auth_pubkey
    ON card(auth_pubkey) WHERE is_delete = FALSE AND auth_pubkey IS NOT NULL;

-- A certificate under a P-384 issuer key is a DER signature of up to 104 bytes.
ALTER TABLE card ALTER COLUMN issuer_cert_hex TYPE VARCHAR(208);

-- ── Issuer key: P-256 or P-384 ────────────────────────────────────────────
ALTER TABLE card_issuer_key
    ADD COLUMN IF NOT EXISTS alg VARCHAR(16) NOT NULL DEFAULT 'p256'
        CONSTRAINT chk_cik_alg CHECK (alg IN ('p256', 'p384'));
-- CHAR(130) pads; VARCHAR does not. Existing rows are exactly 130 characters.
ALTER TABLE card_issuer_key ALTER COLUMN public_key_hex TYPE VARCHAR(194);
ALTER TABLE card_issuer_key DROP CONSTRAINT IF EXISTS chk_cik_public_key_shape;
ALTER TABLE card_issuer_key ADD CONSTRAINT chk_cik_public_key_shape CHECK (
    (alg = 'p256' AND length(public_key_hex) = 130)
    OR (alg = 'p384' AND length(public_key_hex) = 194));
