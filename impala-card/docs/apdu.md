# Impala APDU Command Reference

Applet 0.5 / transfer protocol v1 (applet 0.1 = protocol v0, retired). Applet
0.3 added the card's Stellar key and SEP-10 sign-in (`GET_STELLAR_KEY`,
`SIGN_SEP10`); applet 0.4 added cardholder verification for sign-in
(`GET_USER_VERIFICATION`, `SET_SIGN_IN_POLICY`, `CHANGE_USER_PIN`, and
`SIGN_AUTH` P1=0x01, the PIN proof — `docs/mfa-card-pin-biometrics.md`);
applet 0.5 adds P-384 (`docs/pqc-p384.md` in the repository root): a second,
P-384 authentication key (`GET_AUTH_KEY`, `SIGN_AUTH_384`), P-384 issuer keys
with version-2 certificates, and the wide `GET_PERSONALIZATION` layout. P-384
is optional per card: a card whose platform lacks it answers `0x623D` where it
is needed and is otherwise an applet 0.4 card. Nothing of 0.2, 0.3 or 0.4
changed for a card with a P-256 issuer.

Package AID: `0102030405060708`, applet instance AID `01020304050607080102`
(defaults in `applet/build.xml`; live builds override both via
`-Papplet.aid` / `-Papplet.aid.app`). Commands are ISO 7816-4 APDUs.
`0x9000` is success.

This document is derived from the dispatch logic in
`impala-card/applet/src/jvmMain/java/com/impala/applet/ImpalaApplet.java`
(`process()`) and `Constants.java` / SDK `Constants.kt`. When in doubt, the
applet source is authoritative. `ApduDocTest` and `ApduDocDriftTest`
(`sdk/src/jvmTest`) pin this table, the dispatch switch, both `Constants`
files and the status words the applet throws to each other.

<!-- claim-count: apdu-app-ins=27 apdu-scp03-ins=6 apdu-undispatched=5 -->

## Command classes (CLA)

The applet dispatches on CLA before INS:

- **`CLA=0x00`** — all application commands (the table below).
- **`CLA=0x80`** — GlobalPlatform SCP03 channel setup ONLY:
  `INITIALIZE UPDATE` (0x50) and `EXTERNAL AUTHENTICATE` (0x82). Every other
  INS at CLA 0x80 answers `0x6D00`.
- **`CLA=0x84`** — SCP03-secured commands: the C-MAC is verified and the
  payload unwrapped, then the INS is dispatched. `PROVISION_PIN` (0x70),
  `APPLET_UPDATE` (0x71), `PERSONALIZE` (0x72) and `TERMINATE` (0x73) are
  reachable **only** through this path — the plain CLA 0x80 dispatch for them
  was removed (per-command MACs are mandatory). Any application command may
  also be sent secured; its response is then R-MAC/R-ENC wrapped.

**Secured payload caps** (the C-MAC input is built in the 260-byte APDU
buffer): a secured command carries at most **113 plaintext bytes** without
C-DEC and **111 with C-DEC**; secured **responses** are at most **111
plaintext bytes**. `SIGN_TRANSFER_V2` (0x30, 209- or 241-byte response),
`VERIFY_TRANSFER_V2` (0x31, 209- or 241-byte tail), `GET_PERSONALIZATION`
(0x34, 159 or 224 bytes), `GET_LAST_TRANSFER` (0x36, 132 bytes),
`GET_STELLAR_KEY` (0x37, 169 bytes), `SIGN_SEP10` (0x38, parts of up to 255
bytes) and `GET_AUTH_KEY` (0x3C, 170 bytes) therefore refuse the secured CLA
with `0x6E00` — they are **CLA 0x00 only**.

## Application commands (CLA 0x00)

| INS | Name | P1 / P2 | Data | Response | Auth |
|---|---|---|---|---|---|
| `0x02` | NOP | 0/0 | — | — | none |
| `0x04` | GET_BALANCE | 0/0 | — | 8-byte int64 balance (big-endian, lowest denomination) | none |
| `0x16` | GET_ACCOUNT_ID | 0/0 | — | 16-byte account UUID | none |
| `0x18` | VERIFY_PIN | 0/pinType | PIN digits (P2=`0x81`: 8-digit master PIN, P2=`0x82`: 4-digit user PIN) | — (`0x69C0`+tries-remaining on failure) | not terminated |
| `0x19` | UPDATE_USER_PIN | 0/0 | 4-digit new user PIN (all-zeros rejected, `0x6691`) | — | master PIN verified this session (`0x6985` otherwise); not terminated |
| `0x1E` | GET_USER_DATA | 0/0 | — | accountId (16B) ‖ cardId (16B) ‖ full name (UTF-8, variable) | none |
| `0x1F` | SET_FULL_NAME | 0/0 | UTF-8 name, ≤ 128 bytes (`0x6C03` if longer) | — | none (only: not terminated) |
| `0x20` | GET_FULL_NAME | 0/0 | — | UTF-8 name (variable) | none |
| `0x21` | GET_GENDER | 0/0 | — | stored gender bytes (variable, ≤ 16) | none |
| `0x22` | SET_GENDER | 0/0 | free-form bytes, ≤ 16 (`0x6C04` if longer) | — | none (only: not terminated) |
| `0x24` | GET_EC_PUB_KEY | 0/0 | — | 65-byte uncompressed secp256r1 public key (`0x6230` before INITIALIZE) | none |
| `0x25` | SIGN_AUTH | P1 form/0 | bridge challenge, 8–64 raw bytes (`0x6700` outside bounds) | DER ECDSA-SHA256 signature over `"IMPALA-AUTH:" ‖ accountId(16) ‖ challenge`, or, with P1=0x01 (PIN proof), over `"IMPALA-APIN:" ‖ accountId(16) ‖ challenge` | not terminated; provisioning gate; personalized (`0x6234`); P1=0x01 and (on a card whose sign-in policy requires it) P1=0x00 need the user PIN verified (`0x6690`, `0x6985` with no provisioned PIN) |
| `0x2C` | INITIALIZE | 0/0 | host entropy seed (mixed into the RNG; does not determine keys) | — | one-shot: `0x6686` once initialized; not terminated |
| `0x2E` | IS_CARD_ALIVE | 0/0 | — | — (`0x6687` if terminated) | not terminated |
| `0x30` | SIGN_TRANSFER_V2 | 0/0 | 4-byte user PIN (or `0000` PIN-less) + 60-byte signable | 209 bytes: DER transfer signature (72B slot) ‖ EC pubkey (65B) ‖ issuer certificate (72B slot); under a P-384 issuer 241 bytes, the certificate in a 104B slot | user PIN or PIN-less; not terminated; provisioning gate; personalized (`0x6234`); CLA 0x00 only (`0x6E00`) |
| `0x31` | VERIFY_TRANSFER_V2 | phase/0 | P1=0x00: 60-byte signable. P1=0x01: the tail (sig ‖ pubkey ‖ certificate) in the size of the receiving card's own issuer: 209 bytes (P-256), 241 (P-384); the other size is `0x6C02` | — (P1=0x01 credits on success) | not terminated; personalized (`0x6234`); CLA 0x00 only (`0x6E00`) |
| `0x34` | GET_PERSONALIZATION | layout/0 | — | P1=0x02 (applet 0.5): 224 bytes: state(1) ‖ flags(1) ‖ programId(16) ‖ currency(4) ‖ issuerAlg(1: `0x00` none, `0x01` P-256, `0x02` P-384) ‖ issuerPubKey(97B slot, left-aligned, zero-padded) ‖ certificate(104B slot). Any other P1: 159 bytes: state(1) ‖ flags(1) ‖ programId(16) ‖ currency(4) ‖ issuerPubKey(65, zeros if unset) ‖ certificate(72B slot), the last two zero on a card with a P-384 issuer | none; CLA 0x00 only (`0x6E00`) |
| `0x35` | GET_RECEIVE_STATE | 0/0 | — | 36 bytes: lastReceiveCounter(4 BE) ‖ lastReceiveDigest(32) | none |
| `0x36` | GET_LAST_TRANSFER | 0/0 | — | 132 bytes: lastSentSignable(60) ‖ signature(72B slot); `0x6A83` when never sent | none; CLA 0x00 only (`0x6E00`) |
| `0x37` | GET_STELLAR_KEY | 0/0 | — | 169 bytes: engine(1: `0x01` soft, `0x02` native) ‖ Ed25519 public key(32) ‖ binding signature(72B slot) ‖ proof signature(64); both signatures are zeros until personalized; `0x623C` on a card without a Stellar key | none; CLA 0x00 only (`0x6E00`) |
| `0x38` | SIGN_SEP10 | part/0 | P1=0x00 BEGIN: networkId(32) ‖ first transaction bytes. P1=0x01 CONTINUE: more bytes. P1=0x02 FINISH: last bytes (the SDK always sends at least one) | FINISH: 64-byte Ed25519 signature of SHA-256(networkId ‖ `00000002` ‖ transaction) | not terminated; provisioning gate; personalized (`0x6234`); Stellar key (`0x623C`); CLA 0x00 only (`0x6E00`); sign-in PIN policy (`0x6690`) |
| `0x39` | GET_USER_VERIFICATION | 0/0 | — | 4 bytes: format `0x01` ‖ policy(1: `0x01` sign-in PIN, `0x02` fixed, `0x04` PIN provisioned, `0x08` P-384 authentication key) ‖ user-PIN tries left(1) ‖ session(1: `0x01` PIN verified) | none (every state) |
| `0x3A` | SET_SIGN_IN_POLICY | P1 on/off, 0 | — | — | not terminated; user PIN verified (`0x6690`; `0x6985` with no provisioned PIN, or turning off a requirement fixed at install) |
| `0x3B` | CHANGE_USER_PIN | 0/0 | new user PIN: 4 digit values, not `0000` (`0x6691`) | — | not terminated; user PIN verified (`0x6690` / `0x6985`) |
| `0x3C` | GET_AUTH_KEY | part/0 | — | P1=0x00: 170 bytes: format `0x01` ‖ P-384 public key(97, `04 ‖ X ‖ Y`) ‖ binding signature(72B slot). P1=0x01: 104 bytes: proof signature(104B slot). Both signatures are zeros until personalized; `0x623D` on a card without a P-384 authentication key; `0x6A86` for another P1 | none (every state); CLA 0x00 only (`0x6E00`) |
| `0x3D` | SIGN_AUTH_384 | P1 form/0 | bridge challenge, 8–64 raw bytes (`0x6700` outside bounds) | DER ECDSA-SHA384 signature (8–104 bytes) by the P-384 authentication key over `"IMPALA-AUTH:" ‖ accountId(16) ‖ challenge` (P1=0x00), or over `"IMPALA-APIN:" ‖ accountId(16) ‖ challenge` (P1=0x01, PIN proof); `0x6A86` for another P1 | as SIGN_AUTH: not terminated; provisioning gate; personalized (`0x6234`); authentication key (`0x623D`); P1=0x01 and (on a card whose sign-in policy requires it) P1=0x00 need the user PIN verified (`0x6690`, `0x6985` with no provisioned PIN) |
| `0x64` | GET_VERSION | 0/0 | — | major (2B) ‖ minor (2B) ‖ git rev count (2B) ‖ short git hash (4B) | none |

Notes:

- **INITIALIZE (0x2C) is one-shot and irreversible**: it regenerates the
  random 16-byte cardId and generates the card's secp256r1 keypair, where
  the build and the platform provide an Ed25519 engine its Stellar key, and
  where the platform has P-384 its authentication key. A
  second INITIALIZE answers `0x6686`. It also regenerates the SCP03 key
  diversification value (INITIALIZE UPDATE reports `cardId[0..10)`).
- **The Stellar key signs SEP-10 challenges and nothing else.** `SIGN_SEP10`
  takes a Stellar `Transaction` (XDR) in parts of up to 255 bytes, at most 640
  bytes in all. On FINISH the card parses it itself and signs only a
  transaction with sequence number 0, time bounds with an upper limit, no
  memo, 1 to 5 operations that are all `MANAGE_DATA`, the first of them
  sourced by this card's key with a name ending in `" auth"` and a non-empty
  value, and no other operation or the transaction itself sourced by this
  card's key (`0x6240`–`0x6245` name the rule that failed). It then hashes the
  bytes it validated; the host never supplies the value that is signed. A
  sequence number of 0 is valid on no Stellar network, so the signature cannot
  authorize a payment. Staged bytes survive only the next part being
  accepted: any other command, any refusal (also one made before the handler
  runs, such as a wrong CLA or a short data field), any error and a deselect
  discard them, and FINISH consumes them. `0x6985`: CONTINUE or FINISH without
  BEGIN. `0x6700`: BEGIN without
  a full network id plus at least one byte, or more than 640 transaction
  bytes. `0x6A86`: another P1, or a non-zero P2. No PIN is required, as for
  `SIGN_AUTH`. The exact grammar is in `docs/sep10-card-keys.md` (repository
  root), section 3.3.
- **Two cross-signatures bind the Stellar key.** PERSONALIZE part C makes
  them over the identity it commits: the P-256 key signs
  `"IMPALA-SKEY:" ‖ 0x01 ‖ accountId(16) ‖ cardId(16) ‖ ed25519Pub(32)` (DER,
  72-byte slot) and the Stellar key signs
  `"IMPALA-SKEY:" ‖ 0x02 ‖ accountId(16) ‖ cardId(16) ‖ ecPub(65)` (64 bytes,
  pure Ed25519). `GET_STELLAR_KEY` returns both; a verifier that checks them
  knows the two keys live on the same card and belong to that account.
- **A card may have no Stellar key**: a CAP built with `-Papplet.ed25519=none`,
  a platform that lacks the primitives of the chosen engine, or an applet
  older than 0.3 (which answers `0x6D00` to both commands). Such a card clears
  flag `0x80` of GET_PERSONALIZATION, answers `0x623C`, and signs in with
  `SIGN_AUTH` as before.
- **The P-384 authentication key** (applet 0.5, `docs/pqc-p384.md` §4) is a
  second EC key pair, generated on the card at INITIALIZE, never loaded and
  never read. It signs the two `SIGN_AUTH` messages (`SIGN_AUTH_384`), once
  at PERSONALIZE the proof message below, and a fixed self-test message at
  INITIALIZE whose signature never leaves the card. It never signs a transfer
  and never a value the host supplies whole. `SIGN_AUTH_384` is a command of
  its own, not a `SIGN_AUTH` P1 value: applets before 0.4 ignore P1 and would
  answer a P-256 signature to a request for a P-384 one. A card that holds
  the key says so in bit `0x08` of the `GET_USER_VERIFICATION` policy byte,
  and a client then has it sign every sign-in challenge and PIN proof twice,
  `SIGN_AUTH` first and `SIGN_AUTH_384` after it, and sends both signatures:
  a bridge that has the key registered counts the P-384 one and nothing else
  for that card, and any other bridge the P-256 one.
- **Two cross-signatures bind the authentication key**, made in PERSONALIZE
  part C like the Stellar key's: the P-256 key signs
  `"IMPALA-AKEY:" ‖ 0x01 ‖ accountId(16) ‖ cardId(16) ‖ authPub(97)` (142
  bytes; ECDSA/SHA-256, DER, 72-byte slot) and the authentication key signs
  `"IMPALA-AKEY:" ‖ 0x02 ‖ accountId(16) ‖ cardId(16) ‖ ecPub(65)` (110 bytes;
  ECDSA/SHA-384, DER, 104-byte slot). `GET_AUTH_KEY` returns the first with
  the key (P1=0x00) and the second on its own (P1=0x01): together they would
  not fit one short response.
- **A card may have no authentication key and no P-384**: the applet asks the
  platform for 384-bit EC keys and `ALG_ECDSA_SHA_384` at install. Without
  them the card installs and works as applet 0.4 did: policy bit `0x08` is
  clear, `GET_AUTH_KEY` and `SIGN_AUTH_384` answer `0x623D`, and a 97-byte
  issuer key is refused with `0x623D` (PERSONALIZE part B, or the install
  itself for a program block). An applet older than 0.5 answers `0x6D00` to
  both commands.
- **P-384 issuers** (`docs/pqc-p384.md` §5). An issuer key is P-256 (65
  bytes) or P-384 (97 bytes), and its curve decides the certificate: the CERT
  message carries version `0x01` and is signed ECDSA/SHA-256 (DER up to 72
  bytes) under a P-256 issuer, version `0x02` and ECDSA/SHA-384 (DER up to
  104 bytes) under a P-384 one. The certified key is the card's P-256 key in
  both, and the transfer signature stays P-256. Under a P-384 issuer the
  certificate slot of a transfer is 104 bytes, so the `SIGN_TRANSFER_V2`
  response and the `VERIFY_TRANSFER_V2` tail are 241 bytes. Cards of a P-256
  issuer and cards of a P-384 issuer do not transact with each other, exactly
  as cards of two different issuer keys never did.
- **Transfer messages are domain-tagged.** `SIGN_TRANSFER_V2` signs the
  89-byte XFER message `"IMPALA-XFER:" ‖ 0x01 ‖ programId(16) ‖ signable(60)`,
  never the bare signable; `SIGN_AUTH` signs the AUTH message. The three tags
  differ in their last four bytes. See `transfer-protocol.md` for the byte
  formats, golden vectors and the counter model. Transfer rules: the currency
  is checked on send and receive (`0x6229`); the amount must be ≥ 1 minor unit
  (`0x6239`); the receive counter must be positive, strictly greater than the
  last accepted one and within `MAX_COUNTER_JUMP` (1024) forward (`0x6233` /
  `0x623A`); the send sequence (`dateTime`) is a strictly increasing per-sender
  value, **never a timestamp** (`0x6238`), and a byte-identical re-send replays
  the cached response without a second debit.
- **Sender-key trust.** `VERIFY_TRANSFER_V2` accepts a credit only from a key
  the issuer certified for this program, bound to the signable's sender UUID
  and currency: the card verifies the certificate slot (72 bytes, or 104 under
  a P-384 issuer) against its own `issuerPubKey` over the 114-byte CERT message
  of that issuer's version (`0x0022` on failure) before it
  verifies the transfer signature against the tail pubkey (`0x0023`). No PIN is
  required to receive; the trust root is the issuer key, not the holder.
- **Provisioning gate**: when the applet was installed with
  `FLAG_INSTALL_ENFORCE`, SIGN_TRANSFER_V2, SIGN_AUTH, SIGN_AUTH_384 and SIGN_SEP10 answer
  `0x6985` until a user PIN has been provisioned (install-time PIN injection
  or SCP03 PROVISION_PIN).
- **SET_FULL_NAME / SET_GENDER require no PIN** — anyone with the card can
  rewrite them. That is the current behavior of the applet, not an
  intentional guarantee; do not store anything sensitive in these fields.

### Declared but not dispatched

The following INS constants exist in `Constants.java` / `Constants.kt` but
have **no case in the applet's dispatch switch** — sending them returns
`0x6D00`. Do not implement against them:

| INS | Constant |
|---|---|
| `0x07` | INS_GET_RSA_PUB_KEY |
| `0x23` | INS_GET_CARD_NONCE |
| `0x26` | INS_SET_CARD_DATA |
| `0x2B` | INS_UPDATE_MASTER_PIN |
| `0x2D` | INS_SUICIDE |

`0x32` and `0x33` are permanently reserved (historically documented as
Set/Get Ext Pubkey; never dispatched in this repo) and must never be reused.

### Retired — dispatch removed, never reuse

These commands existed in applet 0.1 (the untagged v0 transfer envelope) and
were removed in 0.2. They now answer `0x6D00`; their INS numbers are burned
and must never be reused (a 0.1 receiver never sees a v1 message, and a 0.2
receiver refuses every v0 envelope):

| INS | Constant | Reason |
|---|---|---|
| `0x06` | INS_SIGN_TRANSFER | untagged v0 sign; replaced by SIGN_TRANSFER_V2 (0x30) |
| `0x14` | INS_VERIFY_TRANSFER | untagged v0 verify; replaced by VERIFY_TRANSFER_V2 (0x31) |

### Transfer counter

One strictly increasing counter stream per **receiving** card, allocated
off-card by the transfer coordinator; the sender persists no receive counter.
Gaps are accepted, repeats and lower values are rejected (`0x6233`), zero is
never accepted, a forward jump beyond `MAX_COUNTER_JUMP` (1024) is rejected
distinctly (`0x623A`) so a terminal knows to re-read `GET_RECEIVE_STATE`, and
the maximum is `0x7FFFFFFF`. The credit, the stored counter and the transfer
digest advance in one JavaCard transaction. See `transfer-protocol.md` for the
full model (allocation, stranded transfers, resync, replacement floor).

## SCP03 secure channel

| INS | Name | CLA | P1 / P2 | Data | Notes |
|---|---|---|---|---|---|
| `0x50` | INITIALIZE UPDATE | 0x80 | 0/0 | host challenge | returns keyDiversification = `cardId[0..10)` ‖ keyInfo ‖ card challenge ‖ cryptogram |
| `0x82` | EXTERNAL AUTHENTICATE | 0x80 or 0x84 | secLevel/0 | host cryptogram + C-MAC | `0x6300` on auth failure; C-MAC (bit 0x01) is mandatory |
| `0x70` | PROVISION_PIN | 0x84 only | 0/0 | `[pinType (0x81=master/0x82=user)][len][PIN]` | master=8 digits, user=4; all-zeros user PIN rejected (`0x6691`); a user PIN lifts the signing gate; refused over default keys under ENFORCE (`0x6236`) |
| `0x71` | APPLET_UPDATE | 0x84 only | 0/0 | `[seq (2B)][len (2B)][data]` | seq `0x0001` + 48B atomically rotates the SCP03 ENC/MAC/DEK keys; the GP default key value is refused (`0x6684`); any other (seq,len) → `0x6A86` |
| `0x72` | PERSONALIZE | 0x84 only | part/0 | P1=1 identity(40) ‖ P1=2 issuerPubKey(65, or 97 for a P-384 issuer) ‖ P1=3 certificate DER (up to 72 bytes, or 104 under a P-384 issuer) | C-DEC required (`0x6982`); refused over default keys (`0x6236`); a 97-byte issuer key needs P-384 on the card (`0x623D`); commits identity+issuer key+certificate atomically; part C also makes the cross-signatures of the Stellar key and of the authentication key; see `transfer-protocol.md` |
| `0x73` | TERMINATE | 0x84 only | 0/0 | 16-byte accountId (must match this card, else `0x6A80`) | C-DEC required (`0x6982`); refused over default keys (`0x6236`); irreversible — clears every signing key (P-256, Stellar and P-384) |

Default SCP03 static keys are the GP test keys `0x40..0x4F` unless overridden
by install parameters (`FLAG_INSTALL_KEYS`) or rotated by APPLET_UPDATE. A
program-bound card (install flag `0x08`, +81 bytes: programId ‖ issuerPubKey,
or +113 with the 97-byte key of a P-384 issuer; requires `0x02`) can never
run on the default keys.

**Honesty statement.** The default-keys flag is a policy tripwire, not a
cryptographic barrier — whoever holds the current SCP03 keys can rotate them;
the only cross-card trust is the receiver's issuer key; an issuer-certified
treasury key is unbounded mint authority that the bridge must journal against
a reserve hold before signing; no on-card expiry or revocation exists in v1.

## Common status words

| SW | Meaning |
|---|---|
| `0x9000` | Success |
| `0x0022` | Certificate verification failed (VERIFY_TRANSFER_V2: the tail key is not issuer-certified for this program/sender/currency) |
| `0x0023` | Transfer signature verification failed (VERIFY_TRANSFER_V2: the tagged XFER signature does not verify under the tail key; also a v0 untagged signature) |
| `0x6224` | Insufficient funds (or balance underflow) |
| `0x6226` | Wrong signable length |
| `0x6227` | Signer initialization failed (SIGN_TRANSFER_V2 / SIGN_AUTH / SIGN_AUTH_384: the ECDSA engine refused the card key) |
| `0x6229` | Wrong currency |
| `0x6230` | Card EC key missing (SIGN_TRANSFER_V2 / SIGN_AUTH / GET_EC_PUB_KEY / PERSONALIZE before INITIALIZE) |
| `0x6231` | Wrong sender (SIGN: sender is not this card; VERIFY: sender IS this card) |
| `0x6232` | Wrong recipient (SIGN: recipient IS this card; VERIFY: recipient is not this card) |
| `0x6233` | Transfer counter invalid (VERIFY: zero, negative, or not strictly greater than the last accepted receive counter; SIGN: zero or negative counter) |
| `0x6234` | Not personalized (SIGN_AUTH / SIGN_AUTH_384 / SIGN_SEP10 / SIGN_TRANSFER_V2 / VERIFY_TRANSFER_V2 before PERSONALIZE) |
| `0x6235` | Already personalized (PERSONALIZE on a personalized card) |
| `0x6236` | Default SCP03 keys in use (PERSONALIZE / TERMINATE, or PROVISION_PIN under ENFORCE) |
| `0x6237` | PERSONALIZE part out of sequence |
| `0x6238` | Send sequence invalid (SIGN_TRANSFER_V2: dateTime not strictly increasing, or MSB set) |
| `0x6239` | Zero amount (SIGN_TRANSFER_V2 / VERIFY_TRANSFER_V2) |
| `0x623A` | Transfer counter jump too large (VERIFY: counter more than `MAX_COUNTER_JUMP` beyond the last — re-read GET_RECEIVE_STATE) |
| `0x623B` | Program already bound (PERSONALIZE part B, or part A with a different programId, on an install-bound card) |
| `0x623C` | Stellar key missing (GET_STELLAR_KEY / SIGN_SEP10 on a card built without an Ed25519 engine, or whose platform lacks its primitives) |
| `0x623D` | P-384 authentication key missing (GET_AUTH_KEY / SIGN_AUTH_384 on a card whose platform has no P-384, or before INITIALIZE; also a 97-byte P-384 issuer key offered to such a card, at PERSONALIZE part B or in the install program block) |
| `0x6240` | SEP-10 challenge malformed (SIGN_SEP10: not the accepted XDR shape — truncated, trailing bytes, bad padding or length, muxed or missing source account, a memo, a Soroban extension) |
| `0x6241` | SEP-10 sequence number is not zero (SIGN_SEP10: the transaction could be valid on a network) |
| `0x6242` | SEP-10 operation is not `MANAGE_DATA`, or the operation count is 0 or above 5 (SIGN_SEP10) |
| `0x6243` | SEP-10 wrong account (SIGN_SEP10: the first operation is not sourced by this card's key, a later one is, or the transaction source is this card's key) |
| `0x6244` | SEP-10 first operation is not an auth entry (SIGN_SEP10: its name does not end in `" auth"`, or it has no value) |
| `0x6245` | SEP-10 time bounds missing (SIGN_SEP10: preconditions are not `PRECOND_TIME`, or the upper bound is 0) |
| `0x6300` | SCP03 authentication failed |
| `0x6677` | PERSONALIZE certificate self-check failed (part C DER does not verify under the staged issuer key over the CERT message of that key's version: also a version-1 certificate under a P-384 issuer, or a version-2 one under a P-256 issuer) |
| `0x6683` | Cryptographic exception (e.g. an invalid EC point; PERSONALIZE part C or SIGN_SEP10 when the Stellar key cannot sign; PERSONALIZE part C when the authentication key cannot) |
| `0x6684` | Invalid AES key (install / APPLET_UPDATE supplied the GP default key bytes) |
| `0x6686` | Already initialized |
| `0x6687` | Card terminated |
| `0x6688` | Internal null-pointer error; also the SCP03 C-MAC verification failure on a secured (CLA 0x84) command |
| `0x6689` | Internal array-bounds error |
| `0x6690` | PIN required (all-zero PIN outside PIN-less limits) |
| `0x6691` | PIN rejected (all-zeros PIN is reserved for PIN-less transfers) |
| `0x6700` | Wrong length (also SIGN_SEP10: BEGIN shorter than 33 bytes, or more than 640 transaction bytes) |
| `0x6982` | Security status not satisfied (PERSONALIZE / TERMINATE without C-DEC) |
| `0x6984` | Data invalid (VERIFY_TRANSFER_V2: a credit that would overflow the 8-byte balance) |
| `0x6985` | Conditions not satisfied (master PIN not verified; provisioning gate; VERIFY_TRANSFER_V2 P1=0x01 without a staged signable; SIGN_SEP10 CONTINUE / FINISH without BEGIN) |
| `0x69C0`–`0x69C9` | PIN verification failed; low nibble = tries remaining (`0x69C0` = blocked) |
| `0x6A80` | Wrong data (malformed DER header, non-0x04 point, nil ids, bad initial counter, TERMINATE accountId mismatch, or a malformed install TLV) |
| `0x6A83` | Record not found (GET_LAST_TRANSFER before any signed transfer) |
| `0x6A86` | Incorrect P1/P2 (unknown PIN type; PERSONALIZE bad P1/P2; APPLET_UPDATE unknown (seq,len); SIGN_SEP10 unknown part or non-zero P2; GET_AUTH_KEY / SIGN_AUTH_384 unknown P1) |
| `0x6C02` | Wrong tail length (VERIFY_TRANSFER_V2 phase 2: not the 209 bytes of a P-256 issuer's card, or the 241 of a P-384 issuer's) |
| `0x6C03` / `0x6C04` | Full name / gender too long |
| `0x6D00` | INS not supported (also: any non-SCP03 INS at CLA 0x80; the retired 0x06 / 0x14) |
| `0x6E00` | CLA not supported for this instruction (0x30 / 0x31 / 0x34 / 0x36 / 0x37 / 0x38 / 0x3C arriving at CLA 0x84) |

Note: wrong-PIN failures are `0x69C0`–`0x69C9`, **not** `0x63xx` — `0x6300`
is an SCP03 channel authentication failure. `0x6688` doubles as the SCP03
C-MAC failure code (a deliberate collision retained for host compatibility;
pinned by `Scp03CounterIcvTest`).

## Authentication flow (card-based login)

Bridge card login is a single-use challenge-response — there is no
password derived from the card. The bridge side is implemented in
`impala-bridge/src/handlers/card_auth.rs` (routes `/auth/card/challenge`
and `/auth/card` in `main.rs`).

1. Reader → Bridge: `POST /auth/card/challenge` with `{card_id}`.
   The bridge returns a random 32-byte challenge (64 hex chars) with a
   **60-second TTL, single use** (consumed atomically on exchange). It is
   issued unconditionally, so the response never reveals whether a card is
   registered.
2. Reader → Card: `INS_SIGN_AUTH` (0x25) with the **raw challenge bytes**
   (hex-decode the bridge's value first). The card signs
   `"IMPALA-AUTH:" ‖ accountId(16, RFC-4122 big-endian) ‖ challenge` with
   ECDSA-SHA256 (secp256r1) and returns a DER signature. A card that has not
   been personalized answers `0x6234` (its accountId is the nil UUID).
3. Reader → Bridge: `POST /auth/card` with
   `{card_id, signature: <hex DER>}`. The bridge reconstructs the same
   message from the registered card's account and verifies against the
   card's stored 65-byte uncompressed EC public key, then issues refresh +
   temporal JWTs.

A card with a P-384 authentication key (GET_USER_VERIFICATION policy bit
`0x08`, applet 0.5) signs the challenge twice in step 2: `INS_SIGN_AUTH`
(0x25) as above, then `INS_SIGN_AUTH_384` (0x3D), the same message signed
ECDSA-SHA384 by that key. Step 3 carries both: `signature` (P-256, as ever)
and `signature_p384` (lowercase hex of the trimmed DER). A PIN proof is
doubled the same way (`SIGN_AUTH` and `SIGN_AUTH_384` with P1=0x01:
`pin_proof` and `pin_proof_p384`, on `POST /auth/card`, the card step-up and
`POST /auth/sep10`). The bridge, not the client, decides which signature
counts. For a card row with a registered authentication key (`PUT
/card/auth-key`: the 97-byte `auth_pubkey` and the two `GET_AUTH_KEY`
cross-signatures) it verifies the `_p384` fields against that key and ignores
the P-256 ones, so an absent or bad P-384 signature is a failed sign-in and
there is no downgrade. For a row without one it verifies the P-256 fields as
before and ignores the others, so a card whose key is not registered yet, and
any card against a bridge older than the key, still signs in. A card without
the bit signs once. A card refusal is an error for the client, except `0x623D`
from `SIGN_AUTH_384`, which leaves the P-256 signature alone (`CardAuthFlow.signBoth`,
`signPinProofBoth`).

A card with a Stellar key (GET_PERSONALIZATION flag `0x80`) signs in with
SEP-10 instead when the server offers it: the client fetches a challenge
transaction from `GET /auth/sep10`, checks it, has the card sign it with
`SIGN_SEP10` (0x38) and posts the signed envelope to `POST /auth/sep10`. The
session is the same one `POST /auth/card` issues. See
`docs/sep10-card-keys.md` in the repository root. `SIGN_AUTH` stays available
on every card and is what the client falls back to.

Every failure mode (unknown card, expired/replayed challenge, bad
signature) returns the same generic 401 and counts toward the per-card
lockout. There is no auto-provisioning: a registered card implies an
existing account, and cards are registered via `POST /card` with their
`GET_EC_PUB_KEY` value. The bridge's separate `rsa_pubkey` requirement on
`POST /card` is an unrelated bridge gap, not addressed here.

## Writing new APDUs

If you add an INS code:

1. Declare the constant in `Constants.java` **and** SDK `Constants.kt`.
2. Implement the handler in `ImpalaApplet.java` — including a case in the
   `process()` dispatch switch (a constant without a dispatch case is dead;
   see "Declared but not dispatched").
3. Wrap it in a typed method on `ImpalaSDK.kt` (commonMain).
4. Add a unit test in `ImpalaSDKTest.kt` using `MockBIBO`.
5. Add a row to this document and bump the `claim-count` marker —
   `ApduDocDriftTest` (`sdk/src/jvmTest`) fails until this table,
   `Constants.java`, `Constants.kt` and the dispatch switch agree.
6. Add the SW to `ImpalaException.fromStatusWord` and `ExceptionMappingTest`.
7. If it changes signed bytes: add a golden test in `TransferProtocolGoldenTest`
   and `impala-bridge/src/handlers/card_auth.rs`.
8. `ApduDocTest` parses this file — keep the table shapes.

Keep INS numbers dense. Never reuse an INS even after removing a command —
historical cards in the field may still expect the old semantics.
