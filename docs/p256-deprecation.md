# Deprecating EC P-256 for authentication

Why Impala is moving its authentication keys off ECDSA P-256, what the
current guidance says, where P-256 remains and why, and what an operator does
about it. The byte-level design is [`pqc-p384.md`](pqc-p384.md); this document
is the reasoning and the plan.

> Guidance below was read from the primary documents on 2026-12-10 unless a
> line says otherwise. Standards move: check the sources in §7 before quoting
> a date from here in a compliance document.

## 1. In one page

- **P-256 is not broken, and nothing here is an emergency.** No classical
  attack threatens a 256-bit curve. The reason to move is that every
  elliptic-curve signature, at every size, falls to a large quantum computer,
  and standards bodies have now put dates on that.
- **NIST deprecates all quantum-vulnerable signatures after 2030 and
  disallows them after 2035** (NIST IR 8547, final, October 2026). That covers
  ECDSA on P-256 *and* P-384, EdDSA and RSA alike.
- **So P-384 is not the destination.** It is the stronger classical half of
  the answer. The destination is a post-quantum signature, and on the way
  there a **hybrid**: ECDSA P-384 *and* ML-DSA (FIPS 204), both required.
- **Impala today:** host-held device keys can be hybrid now. Cards cannot run
  ML-DSA, so a card gets a P-384 authentication key and becomes post-quantum
  only in combination with a hybrid device key. Stellar's own keys stay
  Ed25519 until the network changes them.
- **What stays on P-256, deliberately:** the card's transfer key and its
  certificate subject (the Payala contract and a short-APDU size limit), and
  every key already enrolled, until its owner re-enrolls.

## 2. What "deprecated" means here

Two different things get called deprecation, and they should not be confused.

| | Meaning |
|---|---|
| **Impala's deprecation of P-256** | New authentication keys default to something stronger; P-256 keys keep working; operators get switches to stop enrolling and then stop accepting them (§5). Nothing is removed from the code. |
| **NIST "deprecated"** | "the algorithm and key length/strength may be used, but there is some security risk. The data owner must examine this risk potential and decide whether to continue to use a deprecated algorithm or key length." (IR 8547 §4) |
| **NIST "disallowed"** | "the algorithm, key length/strength, parameter set, or scheme is no longer allowed for the stated purpose." |

## 3. Why move at all

### 3.1 The quantum threat to signatures is different from the one to encryption

A recorded TLS session can be decrypted years later ("harvest now, decrypt
later"), so encryption has to move first. A signature cannot be forged
retroactively: a sign-in that verified in 2026 stays a sign-in that happened.
What a quantum computer buys an attacker is **forging new signatures under
old public keys**, from the day it exists.

That makes the exposure of a signing key its **lifetime**, not its age:

- A device key enrolled today is still trusted for as long as nobody
  re-enrolls it. Phones are replaced every few years; an operator's key file
  can sit for longer.
- A card is in a wallet for years, and its keys never change.
- An issuer key certifies every card of a program for the program's life.

Public keys are not secret. Card keys are readable over NFC, and device and
issuer public keys sit in a database and in API responses. An attacker does
not need to steal anything in advance; the forgery can start from public data
on the first day a capable machine runs.

### 3.2 Migrations take longer than the threat gives notice

Replacing a fleet's keys means new applets, new card stock, app releases,
re-enrollment and a period of running both. This repository's own change took
a database migration, an applet version, two issuance tools and four clients.
Doing that calmly now costs less than doing it under a deadline, and a system
that can already carry two algorithms can carry a third.

### 3.3 Classical margin

P-256 gives about 128 bits of classical security; P-384 about 192. Nobody
expects 128 bits to fall to classical computing. P-384 is chosen here for
two narrower reasons: it is the curve the pre-quantum high-assurance suites
settled on, and it matches the strength of the post-quantum half it is paired
with (ML-DSA-65 is security category 3, 192 bits classical). A hybrid is only
as strong against a classical attacker as its classical half, so there is no
sense pairing ML-DSA-65 with a 128-bit curve.

## 4. Current guidance

### 4.1 NIST (United States)

**IR 8547, *Transition to Post-Quantum Cryptography Standards*** — final,
October 2026 (the draft was November 2024). Table 2:

| Signature family | Parameters | Transition |
|---|---|---|
| ECDSA (FIPS 186) | ≥ 112 bits of classical security strength | Deprecated after 2030; disallowed after 2035 |
| EdDSA (FIPS 186) | ≥ 128 bits of classical security strength | Deprecated after 2030; disallowed after 2035 |
| RSA (FIPS 186) | ≥ 112 bits of classical security strength | Deprecated after 2030; disallowed after 2035 |

In NIST's words: it "will instead deprecate all quantum-vulnerable digital
signature algorithms after 2030 and disallow their use under NIST standards
and guidelines after 2035. Organizations may continue using these algorithms
and parameter sets as they migrate to the post-quantum signatures". Two
things follow for Impala:

- **Curve size buys no extension.** P-256 and P-384 are in the same row.
  Moving a key from P-256 to P-384 does not move it out of the 2030 / 2035
  schedule; only a post-quantum signature does.
- **Ed25519 is in the table too.** Stellar's network keys are on the same
  clock, which is what Stellar's own plan (§4.4) is about.

The report names the replacements (Table 3): ML-DSA-44 / 65 / 87 (FIPS 204,
categories 2 / 3 / 5), SLH-DSA (FIPS 205) and the stateful hash-based LMS and
XMSS. It adds that "NIST does not anticipate standardizing any further digital
signature algorithms which are not quantum-resistant."

For US federal systems the report notes that high-value and high-impact
systems are bound by earlier deadlines under Executive Order 14412 and OMB
Memorandum M-26-15. Impala is not a federal system; a customer that is one
should read those directly.

**On hybrids** (§3.2), NIST is permissive, not prescriptive:

- hybrid solutions "are typically designed to remain secure if at least one
  of the component algorithms is secure" and are "often utilized as a hedge
  against a cryptographic or implementation flaw in one of the underlying
  component algorithms";
- they "add complexity to implementations and architectures, which can
  increase security risks and costs" and "are typically expected to be
  temporary measures that lead to a second transition to cryptographic tools
  that use only PQC algorithms";
- a dual signature is "two or more signatures on a common message" whose
  verification "requires all of the component signatures to be successfully
  verified" — exactly Impala's composite (`pqc-p384.md` §2);
- NIST "will accommodate the use of a hybrid key-establishment mode and dual
  signatures in FIPS 140 validation when suitably combined with a
  NIST-approved scheme."

**FIPS 204 (ML-DSA)**, August 2024:

| Parameter set | Category | Public key | Signature |
|---|---|---|---|
| ML-DSA-44 | 2 | 1312 bytes | 2420 bytes |
| ML-DSA-65 | 3 | 1952 bytes | 3309 bytes |
| ML-DSA-87 | 5 | 2592 bytes | 4627 bytes |

A P-256 signature is at most 72 bytes. The size difference is the practical
cost of the move, and the reason a smartcard cannot simply adopt it (§6).

### 4.2 NSA CNSA 2.0 (US national security systems)

> Not re-verified for this document: NSA's FAQ could not be retrieved on
> 2026-12-10. The summary below is from the published suite as generally
> reported; treat the dates as indicative and read NSA's current FAQ before
> relying on them.

CNSA 1.0 was the pre-quantum suite and specified **P-384** (with SHA-384) for
signatures; P-256 was never in it. CNSA 2.0 replaces it with **ML-DSA-87**
for general signing (and LMS / XMSS for firmware), with new national-security
acquisitions expected to be CNSA 2.0 capable from 2027 and exclusive use
phased in by equipment class through the early 2030s. NSA's stated direction
is PQC-only as the end state; it has not asked for hybrid signatures.

Impala is not a national security system. CNSA matters here as the reference
for two choices: P-384 as the classical curve, and ML-DSA-87 being available
(`p384-mldsa87`) for a deployment that wants the top category.

### 4.3 Europe

- **BSI (Germany)** recommends the opposite emphasis on hybrids:
  "Post-quantum schemes should only be used in combination with classical
  schemes ('hybrid') if possible." On signatures it notes that they "usually
  only need to be secure in the short term. However, with long validity
  periods of signature keys, a timely change is also necessary here" — the
  key-lifetime argument of §3.1. Its technical guideline TR-02102-1 (version
  2026-01) carries the detailed recommendations.
- **ANSSI (France)** has published position papers that likewise call for
  hybridation during the transition. *Not re-verified for this document (the
  page could not be retrieved).*
- The **EU coordinated roadmap** for the transition to post-quantum
  cryptography sets member-state milestones toward 2030 for high-risk uses
  and 2035 more broadly. *Not re-verified for this document.*

The two schools agree on the destination and differ on the route: the US
agencies tolerate hybrids on the way to PQC-only; BSI and ANSSI ask for them
while the new algorithms are young. A hybrid P-384 + ML-DSA signature is
acceptable to both for now, which is why it is Impala's default where the
hardware allows it.

### 4.4 Stellar

- **CAP-0087** (status: implemented; Protocol 30) adds the Soroban host
  functions `verify_sig_ml_dsa_44`, `_65` and `_87`. It is explicit about its
  limits: "It does not change the transaction signature scheme of the Stellar
  network, which remains Ed25519" and "This CAP does not make Stellar
  post-quantum secure."
- **SDF's Quantum Preparedness Plan** has three stages: building blocks and
  contract accounts (2026), protocol-level enshrinement and opt-in migration
  (2027), and deprecation of Ed25519 for new transaction authorization at a
  time "determined by quantum computing progress and ecosystem readiness".

Impala follows the network: it uses ML-DSA, the algorithm Stellar chose, in
the parameter sets Stellar verifies, with the encoding its host functions
accept (pure ML-DSA, empty context). `impala-soroban/pq-verifier` checks an
Impala assertion's ML-DSA half through those functions. When Stellar's signer
type for classic accounts is specified, the keys that today must be Ed25519
(SEP-10, the card's Stellar key, the reserve and custodial accounts) move
with it; nothing here pre-empts that design.

## 5. What changes in Impala, key by key

| Key | Before | Now | P-256 status |
|---|---|---|---|
| **Device key** (phone, `impalactl`) | P-256 | Suite chosen at enrollment. `impalactl` defaults to `p384-mldsa65`; the Android app to `p384` (the Keystore has no ML-DSA). | Enrolled keys keep working. Operators can stop enrolling, then stop accepting, `p256` (below). |
| **Card sign-in key** | The card's one P-256 key | Applet 0.5 cards hold a second, P-384 key. Once registered, the bridge accepts **only** it for that card's sign-ins and PIN proofs. | Still used by cards before 0.5, by hardware without P-384, and by a 0.5 card until its key is registered. |
| **Card transfer key** | P-256 | Unchanged | **Stays.** See §6. |
| **Issuer key and certificates** | P-256 | P-256 (default) or P-384 (certificate version 2) | Default until a program's cards are all 0.5. |
| **SEP-10 keys, card's Stellar key, ledger keys** | Ed25519 | Unchanged | Not P-256; follow Stellar (§4.4). |
| **Session tokens** | HS256 | Unchanged | Symmetric; not affected by Shor's algorithm. |

### Operator steps

1. Run migration 042 and roll the bridge. Nothing changes for existing
   clients.
2. Ship client releases that enroll stronger device keys; ask privileged
   users to re-enroll (`impalactl mfa device enroll` makes a hybrid key).
3. Stop **enrolling** P-256 device keys:
   `MFA_DEVICE_KEY_ALGS=p384,p384-mldsa44,p384-mldsa65,p384-mldsa87`.
   Existing P-256 keys still verify.
4. When the admin device-key lists show no `p256` keys that matter, stop
   **accepting** them: set `MFA_DEVICE_KEY_ACCEPT_ALGS` to the same list. A
   P-256 key then proves nothing (401) without being deleted, so the change
   can be undone.
5. For accounts that must be post-quantum, restrict both lists to the hybrid
   suites and require multi-factor (`MFA_REQUIRED_ROLES` or the per-account
   mandate), so every session carries a hybrid device-key assertion.
6. Issue applet 0.5 cards. Issuance registers each card's P-384 key; from
   that moment the card cannot be signed in with P-256.
7. For a program whose cards are all 0.5, rotate the issuer key to P-384
   (`impalactl card issuer generate --alg p384`). This is an ordinary
   rotation: cards are re-keyed and re-certified
   ([`runbooks/card-issuer.md`](runbooks/card-issuer.md)).

An unknown suite name in either variable stops the bridge at startup; a typo
never widens the policy.

### Suggested timing

These are engineering targets set against §4, not requirements Impala
enforces:

| By | Target |
|---|---|
| Now | Hybrid device keys for operators and privileged roles. New cards are applet 0.5. |
| End of 2027 | No new P-256 device keys (step 3). Reassess against Stellar's stage 2. |
| End of 2030 (NIST deprecation) | No P-256 authentication-only keys accepted (step 4); card programs on P-384 issuers; a decision made on the card's post-quantum path (§6). |
| End of 2035 (NIST disallowance) | No quantum-vulnerable signature is the *sole* basis of an authentication decision anywhere in the system. |

## 6. What remains on classical curves, and why

Stated plainly, because a migration document that lists only what moved is
misleading:

- **The card's transfer key is P-256 and will stay so** until the transfer
  protocol itself is redesigned. Payala's side verifies that key; a transfer's
  receiver must check the sender's signature, key and certificate inside one
  short APDU, and P-384 for all three does not fit (305 bytes against a
  255-byte limit). The issuer's certificate therefore still certifies a P-256
  key, even under a P-384 issuer.
- **Cards are not post-quantum.** JavaCard 3.0.5 to 3.2 platforms have no
  lattice primitives, and ML-DSA's keys and signatures are tens of times
  larger than a card's transient memory and APDU sizes were designed for. A
  card's P-384 key raises its classical margin only. The post-quantum
  property of a card sign-in comes from the hybrid device key presented with
  it, which is why the plan above pairs the two.
- **The chain that vouches for the card's P-384 key has classical links**:
  the issuer certificate (P-256 or P-384) covers the P-256 key, which signs
  the binding for the P-384 key.
- **Stellar signatures are Ed25519**, on the same NIST schedule as P-256.
- **A hybrid key outside hardware is a software key.** No phone keystore or
  smartcard offers ML-DSA yet. `impalactl`'s hybrid key is a `0600` file, as
  its P-256 key was; the Android app does not offer hybrid keys rather than
  keep an ML-DSA half outside the Keystore.
- **ML-DSA is young.** It was standardized in 2024 and its implementations
  have far less field time than ECDSA's. That is the argument *for* the
  hybrid: a flaw in either half alone does not forge a signature.
- **Out of scope here:** TLS key exchange between components (where
  harvest-now-decrypt-later does apply and ML-KEM is the answer), and key
  wrapping in KMS / Vault / OpenBao, which is symmetric.

## 7. Sources

Primary, read for this document on 2026-12-10:

- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*, final,
  October 2026 — <https://csrc.nist.gov/pubs/ir/8547/final>
- NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*, August
  2024 — <https://csrc.nist.gov/pubs/fips/204/final>
- BSI, *Quantum Technologies and Post-Quantum Cryptography* —
  <https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Informationen-und-Empfehlungen/Quantentechnologien-und-Post-Quanten-Kryptografie/quantentechnologien-und-post-quanten-kryptografie_node.html>
- Stellar CAP-0087, *Host functions for ML-DSA signature verification* —
  <https://github.com/stellar/stellar-protocol/blob/master/core/cap-0087.md>
- SDF, *Introducing the Quantum Preparedness Plan* —
  <https://stellar.org/blog/foundation-news/introducing-the-quantum-preparedness-plan>

Referenced but not retrieved on that date (§4.2, §4.3): NSA's CNSA 2.0 FAQ,
ANSSI's position papers on post-quantum cryptography, BSI TR-02102-1 in full,
and the EU coordinated implementation roadmap.
