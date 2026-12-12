# 384-bit EC and post-quantum signatures for authentication

> **Status: implemented on `pqc-dev` (2026-12); verified on the simulator and
> against a real bridge in the demo, not yet on a physical card.** §10 says
> what is implemented and how far each part is verified. This document is the byte-level contract
> between the bridge, the card applet (0.5), the card SDK, impala-lib, the
> Android demo, impalactl and the Soroban verifier. Bytes and names here are
> pinned by tests on each side; change them on every side or not at all.

## 1. What changes, in one page

Every authentication key outside Stellar's own Ed25519 was ECDSA P-256. This
work does three things:

1. **P-384 everywhere a key signs for authentication**: host-held device keys
   (§3), a second EC key on the card for `SIGN_AUTH` and PIN proofs (§4), and
   the card program issuer key and its certificates (§5).
2. **Hybrid post-quantum device keys**: a device key can be ECDSA P-384
   **and** ML-DSA (FIPS 204), both required (§2, §3). ML-DSA at parameter sets
   44, 65 and 87 is what Stellar has shipped toward post-quantum signing:
   CAP-0087 added `verify_sig_ml_dsa_44/65/87` host functions in Protocol 30;
   a post-quantum signer type for classic accounts is planned for 2027 and has
   no specification yet. Nothing here depends on that future signer type.
3. **An on-chain verifier**: a Soroban contract that checks the ML-DSA half of
   a hybrid assertion through the CAP-0087 host functions (§6).

What does **not** change:

- **Stellar keys stay Ed25519.** SEP-10 challenges, the SEP-10 server signing
  key, the card's Stellar key and every ledger signature are Ed25519 because
  the network's are. They become post-quantum when Stellar's signer type does.
- **The card's P-256 key stays**, for the transfer protocol and everything
  Payala relies on. The card gains a key; it does not swap one.
- **Session tokens** are HS256 (symmetric) and are not affected by Shor's
  algorithm.
- **Cards do not run ML-DSA.** A JavaCard 3.0.5–3.2 platform has no lattice
  primitives and the applet's 16-bit arithmetic cannot carry them. A card
  sign-in is made post-quantum by adding a hybrid device key to it (`sc` +
  `dev`), not by the card.

## 2. Signature suites

One table, implemented once per component (`impala-bridge/src/sigsuite.rs` is
the reference; impalactl `internal/sigsuite`, impala-lib `SignatureSuite`).

| id | name | public key (bytes) | signature |
|---|---|---|---|
| `0x01` | `p256` | SEC1 uncompressed `04‖X‖Y`, 65 | DER ECDSA / SHA-256, 8..72 |
| `0x02` | `p384` | SEC1 uncompressed `04‖X‖Y`, 97 | DER ECDSA / SHA-384, 8..104 |
| `0x44` | `p384-mldsa44` | P-384 point (97) ‖ ML-DSA-44 key (1312) = 1409 | composite |
| `0x65` | `p384-mldsa65` | P-384 point (97) ‖ ML-DSA-65 key (1952) = 2049 | composite |
| `0x87` | `p384-mldsa87` | P-384 point (97) ‖ ML-DSA-87 key (2592) = 2689 | composite |

Composite signature:

```
len (2, big-endian) ‖ DER ECDSA P-384/SHA-384 (len bytes) ‖ ML-DSA signature (2420 / 3309 / 4627)
```

- Both components sign **the same message**; **both must verify**. The suite
  holds while either scheme holds.
- ML-DSA is pure ML-DSA (not HashML-DSA) with an **empty context string**:
  the form CAP-0087's host functions verify. Domain separation is in the
  message (a 12-byte tag and, for device keys, the suite id).
- ML-DSA public keys are the raw FIPS 204 encoding, never an X.509
  `SubjectPublicKeyInfo`. Lengths are exact; a verifier checks them before
  the key reaches a crypto library.
- Hex on the wire is lowercase. A stored public key is normalized to
  lowercase: it is the uniqueness key.

## 3. Device keys

Replaces `mfa-card-pin-biometrics.md` §4.1–4.2 for every suite but `p256`.

### 3.1 Key

A device key has one suite, chosen at enrollment and stored with it
(`mfa_device_key.alg`). An assertion is verified under that suite only.
`p256` keys enrolled before migration 043 keep working unchanged.

### 3.2 Assertion

`p256` (unchanged, 78 bytes):

```
"IMPALA-DKEY:" (12) ‖ 0x01 ‖ purpose (1) ‖ SHA-256(account id, UTF-8) (32) ‖ challenge (32)
```

Every other suite (version 2, 95 bytes):

```
"IMPALA-DKEY:" (12) ‖ 0x02 ‖ suite id (1) ‖ purpose (1) ‖ SHA-384(account id, UTF-8) (48) ‖ challenge (32)
```

The suite id inside the signed bytes is what makes the halves of a hybrid
signature worthless alone: the ECDSA half of a `p384-mldsa65` assertion signs
a message that says `0x65` and is never a valid `p384` assertion. Purposes are
unchanged (`0x01` enroll … `0x04` SEP-10 sign-in).

### 3.3 Wire

- `POST /mfa/device-keys` gains optional `alg` (a suite name; absent =
  `p256`). `public_key` and `signature` are hex of the suite's shapes.
  `400 device_key_alg_unknown` / `device_key_alg_not_allowed`.
- `GET /mfa/device-keys` and the admin MFA view append `alg` to each key.
- Assertions (`device_signature`, step-up `signature`) are hex of the suite's
  signature; the bridge knows the suite from the key id.

### 3.4 Policy

| Variable | Default | Meaning |
|---|---|---|
| `MFA_DEVICE_KEY_ACCEPT_ALGS` | every suite | Suites an assertion is accepted under. Removing one makes keys of that suite prove nothing (401), without deleting them. |
| `MFA_DEVICE_KEY_ALGS` | the accepted suites | Suites a new key may be enrolled with. Must be a subset of the accepted suites. |

An unknown name, a duplicate or an empty list stops the bridge at startup.
A deployment that wants post-quantum device factors only sets both to
`p384-mldsa65` (or a list of hybrid suites) once its clients have re-enrolled.

### 3.5 Client keys

- **impalactl** (`mfa device enroll --alg`, default `p384-mldsa65`): the key
  file gains `alg`; a hybrid key stores a PKCS#8 P-384 key and a 32-byte
  ML-DSA seed, in the same `0600` file. Needs Go 1.27 (`crypto/mldsa`).
- **Android** (`DeviceKeys`): `p384` in the Android Keystore
  (`secp384r1`, `SHA384withECDSA`). StrongBox implements P-256 only, so a
  StrongBox-bound key stays `p256`; the suite is the caller's choice. The
  Keystore has no ML-DSA, so a hybrid key on a phone would keep its ML-DSA
  half in software; the app does not offer that yet (§10).

## 4. Card authentication key (applet 0.5)

### 4.1 Key

A second EC key pair, **P-384**, generated on the card at `INITIALIZE`, never
imported, never exported, cleared by `TERMINATE` with the others. It signs
exactly: sign-in challenges, PIN proofs, once at `PERSONALIZE` the proof
message of §4.3, and once at `INITIALIZE` a self-test over the bare 12-byte
tag `IMPALA-AKEY:` whose signature is verified on the card and never leaves
it (a key that fails leaves the card without an authentication key rather
than with one that signs wrongly). It never signs a transfer, and never a
value a host supplies outside those messages.

The key is **optional per platform**: at install the applet probes
`KeyBuilder.LENGTH_EC_FP_384` and `Signature.ALG_ECDSA_SHA_384` (both in the
JavaCard 3.0.1 API, so every CAP variant can ask). A card without them
installs and works exactly like applet 0.4, without the key.

### 4.2 Commands

| INS | Name | P1 | Data | Response |
|---|---|---|---|---|
| `0x3C` | GET_AUTH_KEY | `0x00` key | none | 170 bytes: format `0x01` ‖ authPub (97) ‖ bindingSig slot (72, zero-padded DER; zero until personalized) |
| `0x3C` | GET_AUTH_KEY | `0x01` proof | none | 104 bytes: proofSig slot (zero-padded DER; zero until personalized) |
| `0x3D` | SIGN_AUTH_384 | `0x00` plain, `0x01` PIN proof | challenge (8..64) | DER ECDSA P-384/SHA-384, 8..104 |

- `SIGN_AUTH_384` has the guards of `SIGN_AUTH` (not terminated, provisioning
  gate, personalized, the PIN rules of `mfa-card-pin-biometrics.md` §3.2) and
  signs the same messages with the P-384 key:
  `"IMPALA-AUTH:" ‖ accountId (16) ‖ challenge` and
  `"IMPALA-APIN:" ‖ accountId (16) ‖ challenge`.
- A new INS, not a `SIGN_AUTH` P1 value: applets before 0.4 ignore P1 and
  would answer a P-256 signature to a request for a P-384 one.
- New status word `0x623D` `AUTH_KEY_MISSING`: the card has no P-384 key (the
  platform lacks the primitives). An applet before 0.5 answers `0x6D00`.
- `GET_USER_VERIFICATION` policy byte gains bit `0x08`: the card holds a
  P-384 authentication key. Clients that already read it at sign-in need no
  extra exchange to choose the command.
- `GET_VERSION` reports minor **5**.

### 4.3 Cross-signatures

Made on the card in `PERSONALIZE` part C, like the Stellar key's:

```
AKEY_A = "IMPALA-AKEY:" ‖ 0x01 ‖ accountId (16) ‖ cardId (16) ‖ authPub (97)    142 bytes
AKEY_B = "IMPALA-AKEY:" ‖ 0x02 ‖ accountId (16) ‖ cardId (16) ‖ ecPub (65)      110 bytes
bindingSig = ECDSA P-256/SHA-256 (card EC key,   AKEY_A)   DER, 8..72
proofSig   = ECDSA P-384/SHA-384 (card auth key, AKEY_B)   DER, 8..104
```

`bindingSig` is the certified P-256 key vouching for the P-384 key;
`proofSig` proves possession of the P-384 key, bound to this account and card.

### 4.4 Bridge

- `PUT /card/auth-key` (`card_id`, `auth_pubkey` 194 hex, `auth_binding_sig`,
  `auth_proof_sig`, all lowercase hex, signatures as trimmed DER) attaches the
  key to the caller's own registered card. `POST /card` is unchanged: the
  cross-signatures exist only after personalization, and a card is registered
  before it. The bridge rebuilds both messages from the caller's account, the
  card id and the EC key on the row, and verifies both before the row is
  written; `400 invalid_auth_key_binding` otherwise, `409
  auth_key_already_set` / `auth_key_in_use`. `card.auth_key_registered
  {card_id}` is emitted in the same transaction. A card keeps the key it has
  (same rule as the Stellar key).
- **Both signatures, one counts.** A card that reports the key signs every
  sign-in challenge twice, `SIGN_AUTH` then `SIGN_AUTH_384`, and likewise a
  PIN proof. The client sends the P-256 values in the fields it always sent
  (`signature`, `pin_proof`) and the P-384 values beside them:
  `signature_p384`, `pin_proof_p384` on `POST /auth/card` and the card
  step-up, `pin_proof_p384` on `POST /auth/sep10`. The bridge decides from
  its own card row which one counts (`CardSigningKey::presented`):
  - a row **with** an authentication key: the `_p384` field only. Without
    it the request is refused (401); the P-256 field is not looked at;
  - a row **without** one: the P-256 field, as before; the `_p384` field is
    not looked at.

  A client cannot know which state its card's row is in, and must not be
  told (the challenge endpoint still says nothing about a card): sending both
  is what lets a card whose key is not registered yet, and a card in front
  of a bridge older than this change, keep signing in.
- **No downgrade.** Once a card row has an authentication key, `POST
  /auth/card`, the card step-up and every PIN proof for that card (including
  the one riding a SEP-10 sign-in) are verified under the P-384 key **only**.
  A P-256 signature for such a card proves nothing, and a PIN proof offered
  only under the other key refuses the sign-in rather than being dropped.
- The `pin` factor's trust rule is unchanged (the card is issuer-certified);
  the chain is certificate → P-256 key → `bindingSig` → P-384 key.
- The client rule: a card that reports the key (policy bit `0x08`) signs
  with both commands and sends both; any other card signs with `SIGN_AUTH`
  alone. `SIGN_AUTH_384` answering `0x623D` means no P-384 signature; any
  other refusal is an error. This is inside the legacy mechanism:
  `fallbackFor`'s three cases are untouched.

## 5. Issuer key and certificates

### 5.1 Key

`card_issuer_key.alg` is `p256` or `p384`. `POST /admin/card-issuer/generate`
takes optional `alg` (default `p256` until the fleet is applet 0.5; a P-384
issuer can certify only cards that accept it). `GET /card-issuer`, the admin
list and the generate response append `alg`; the certify response appends
`cert_version` (1 or 2) and `issuer_alg`. Still generate-only. Moving a
program from a P-256 key to a P-384 key is an ordinary rotation, with the
same confirmation, and like every rotation it needs the program key
re-installed on cards and the cards re-certified.

### 5.2 Certificate

```
v1 (p256 issuer): "IMPALA-CERT:" ‖ 0x01 ‖ programId (16) ‖ account (16) ‖ tag (4) ‖ cardPubKey (65)   ECDSA P-256/SHA-256, DER 8..72
v2 (p384 issuer): "IMPALA-CERT:" ‖ 0x02 ‖ programId (16) ‖ account (16) ‖ tag (4) ‖ cardPubKey (65)   ECDSA P-384/SHA-384, DER 8..104
```

The version byte follows the issuer's suite and nothing else; `cert_id` is
SHA-256 of the message for both. The certified key is the P-256 transfer key
in both: a transfer's receiver must verify the sender's certificate inside one
short APDU, and a P-384 subject key would not fit.

### 5.3 Card

- `PERSONALIZE` part B accepts a 65-byte (P-256) or 97-byte (P-384) issuer
  key; a 97-byte key needs the P-384 primitives (`0x623D` without them). Part
  C accepts a certificate up to 72 or 104 bytes accordingly and verifies v1 or
  v2. The install program block likewise carries a 65- or 97-byte key.
- `GET_PERSONALIZATION` P1 `0x00` is unchanged (159 bytes) for a card with a
  P-256 issuer. On a card with a P-384 issuer it answers the same 159 bytes
  with the issuer key and certificate fields zero. P1 `0x02` answers the wide
  layout on every 0.5 card:

  ```
  state ‖ flags ‖ programId (16) ‖ currency (4) ‖ issuerAlg (1: 0x01 p256, 0x02 p384, 0x00 none)
        ‖ issuerPubKey (97 slot, left-aligned, zero-padded) ‖ cardCert (104 slot, zero-padded)      224 bytes
  ```

  An applet before 0.5 ignores P1 and answers 159 bytes: a client tells by
  length.
- Transfers: `SIGN_TRANSFER_V2` answers `sig (72) ‖ pubKey (65) ‖ cert slot`
  with a 72-byte slot (209 bytes) under a P-256 issuer and a 104-byte slot
  (241 bytes) under a P-384 issuer; `VERIFY_TRANSFER_V2` takes the tail that
  matches the receiving card's own issuer. Cards of a P-256 issuer and cards
  of a P-384 issuer do not transact with each other, exactly as cards of two
  different issuer keys never did.

## 6. Soroban verifier

`impala-soroban/pq-verifier` (soroban-sdk 30, Protocol 30): a stateless
contract over the CAP-0087 host functions.

- `verify(level: u32, public_key: Bytes, message: Bytes, signature: Bytes)
  -> Result<(), Error>`: `level` is 44, 65 or 87. A wrong level or a key or
  signature of the wrong length is a typed error (`UnsupportedLevel`,
  `BadPublicKeyLength`, `BadSignatureLength`) before the host is called; a
  signature that does not verify traps (`Error(Crypto, InvalidInput)`).
- `verify_device_assertion(suite: u32, purpose: u32, account_hash: BytesN<48>,
  challenge: BytesN<32>, public_key: Bytes, signature: Bytes) -> Result<(),
  Error>`: `suite` is `0x44`, `0x65` or `0x87` (`UnsupportedSuite`
  otherwise), `purpose` 1..=255 (`BadPurpose`). Rebuilds the §3.2 version-2
  message and verifies the **ML-DSA half** of a hybrid assertion; the ECDSA
  P-384 half must be checked elsewhere.

The host functions take a context string; the contract always passes the
empty one (§2). soroban-sdk 30 builds a contract only through `stellar
contract build` (stellar-cli 30+, target `wasm32v1-none`). The contract is
not deployed anywhere.

Like the USDC wrapper it is standalone: the bridge does not call it. It is
the anchor for anything on-chain that must check an Impala post-quantum
signature, and the place the 2027 signer type will be compared against.

## 7. Database (migration 043)

Additive; run before rolling the binary.

- `mfa_device_key`: `alg VARCHAR(16) NOT NULL DEFAULT 'p256'` with a CHECK
  over the suite names; `public_key_hex` becomes `TEXT`; uniqueness among
  active keys moves to an index over `sha256(decode(public_key_hex, 'hex'))`
  (a hybrid key's hex is too long for a b-tree entry; the digest of the key
  bytes also makes uniqueness independent of hex case).
- `card`: `auth_pubkey CHAR(194)`, `auth_binding_sig VARCHAR(144)`,
  `auth_proof_sig VARCHAR(208)`, unique among active rows;
  `issuer_cert_hex` widens to `VARCHAR(208)`.
- `card_issuer_key`: `alg VARCHAR(16) NOT NULL DEFAULT 'p256'`
  CHECK (`p256`, `p384`); `public_key_hex` widens to `VARCHAR(194)`.

## 8. Security notes

The reasoning behind the move, the current guidance (NIST IR 8547, FIPS 204,
CNSA 2.0, BSI, Stellar) and the operator plan for retiring P-256 are in
[`p256-deprecation.md`](p256-deprecation.md).

- **Harvest-now-forge-later does not apply to signatures.** A signature
  scheme broken in the future cannot forge a sign-in in the past. The value
  of moving now is that keys enrolled today are still trustworthy on the day
  a quantum computer exists, without a fleet-wide re-enrollment under
  pressure.
- **P-384 is not post-quantum.** It raises the classical margin (192-bit
  level, CNSA 1.0) and nothing else. Only the hybrid suites resist a quantum
  adversary.
- **Why 384 bits and not 256 for the classical half.** NSA's guidance of
  2026-12-02 accepts ECDSA and ECDH on P-384 and P-521 only. One reading of
  it (Menezes's conjecture, unproven) is a classical attack costing about
  n^(1/3): roughly 2^85 against a 256-bit curve and 2^128 against P-384. A
  hybrid is as strong against a classical attacker as its classical half, so
  the suites pair ML-DSA with P-384 at every parameter set. Background and
  caveats: [`p256-deprecation.md`](p256-deprecation.md) §3.4.
- **Residual classical links**: the card (P-256 transfer key, P-384
  authentication key, Ed25519 Stellar key), the issuer certificate chain and
  SEP-10. An account that must be post-quantum today needs a hybrid device
  key in every session (`MFA_REQUIRED_ROLES` or the account mandate, with the
  accept list restricted to hybrid suites).
- **A hybrid software key is a software key.** ML-DSA has no hardware
  keystore on phones or cards yet; impalactl's hybrid key is a `0600` file,
  as its P-256 key was.

## 9. Rollout order

1. Migration 043, then the bridge. Nothing changes for existing clients.
2. impalactl / app releases that enroll `p384` or hybrid device keys.
3. Applet 0.5 cards; issuance registers their authentication key.
4. Generate a P-384 issuer key for a program whose cards are all 0.5.
5. Tighten `MFA_DEVICE_KEY_ALGS`, then `MFA_DEVICE_KEY_ACCEPT_ALGS`.

## 10. Implementation status

As of 2026-12-10, on `pqc-dev`.

| Part | State |
|---|---|
| §2 suites, §3 device keys — bridge | implemented, unit-tested, DB lane (043 applied to a fresh schema and to pre-043 rows) |
| §3.5 impalactl | implemented, unit-tested; a hybrid assertion it signs is pinned as a bridge fixture and verifies there |
| §3.5 Android | implemented, unit-tested with JCA keys; a P-384 key in a real Android Keystore has not been exercised |
| §4 card key — applet, SDK, simulator, issuance tools, impala-lib, app | implemented; tested on jcardsim, all four CAP variants convert; **no physical card has run it** |
| §4.4 bridge | implemented, unit-tested, DB lane |
| §5 issuer — bridge, applet, tools | implemented; tested on jcardsim and in the bridge's DB lane; no physical card |
| §6 Soroban verifier | implemented, tested in-process and as a built WASM in the pinned host; not deployed |
