# Deprecating EC P-256 for authentication

Why Impala is moving its authentication keys off ECDSA P-256, what the
current guidance says, where P-256 remains and why, and what an operator does
about it. The byte-level design is [`pqc-p384.md`](pqc-p384.md); this document
is the reasoning and the plan.

> Guidance below was read from the primary documents on 2026-12-10 unless a
> line says otherwise. Standards move: check the sources in §7 before quoting
> a date from here in a compliance document.

## 1. In one page

- **No attack on P-256 has been published, and nothing here is an
  emergency.** The settled reason to move is that every elliptic-curve
  signature, at every size, falls to a large quantum computer, and standards
  bodies have now put dates on that. Since December 2026 there is a second,
  unsettled one: NSA's guidance of 2026-12-02 keeps P-384 and P-521 and
  leaves out every 256-bit curve, and one reading of it is a classical
  attack that 256-bit curves do not survive comfortably and 384-bit curves
  do (§3.4). That reading is a conjecture. It argues for the same move.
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

Against the best published attack (Pollard's rho, about √n steps for a group
of order n) P-256 gives about 128 bits of classical security and P-384 about
192. No published result brings 128 bits within reach of classical
computing; §3.4 covers the unpublished possibility. P-384 is chosen here for
two narrower reasons: it is the curve the pre-quantum high-assurance suites
settled on, and it matches the strength of the post-quantum half it is paired
with (ML-DSA-65 is security category 3, 192 bits classical). A hybrid is only
as strong against a classical attacker as its classical half, so there is no
sense pairing ML-DSA-65 with a 128-bit curve.

### 3.4 The December 2026 guidance and the n^(1/3) conjecture

> Background, paraphrased from a secondary summary dated 2026-12-04 of Alfred
> Menezes's post of the same day and of the documents it discusses. The
> primary documents were not retrieved for this section. Menezes labels his
> own reading speculation, and nothing published shows the attack described.

**What NSA said (2026-12-02).** Advisory PP-26-4956 calls for an immediate
move to post-quantum cryptography. Its inventory step flags ECDH or ECDSA on
any curve other than **P-384 or P-521**, and lists EdDSA as unapproved.
P-256, X25519 and Curve25519 are excluded by omission, never by name. RSA
stays acceptable from 3072 bits, with 2048 bits only as a possible legacy
exception. The press release cites discoveries that AI companies disclosed
privately about cryptosystems now in use; the joint ONCD / NSA / CISA
statement judges that they "do not present an immediate and widespread
threat". NSA still does not require hybrids in national security systems.
None of this is new policy in form: small curves have been deprecated there
since 2016.

**The conjecture.** Menezes observes that three facts fit one explanation:
256-bit curves out, P-384 in, RSA untouched. The explanation is a practical
classical algorithm that solves the elliptic-curve discrete logarithm on
prime-field curves in about n^(1/3) steps instead of √n:

| Curve | Group order n | Pollard's rho (√n) | Conjectured (n^(1/3)) |
|---|---|---|---|
| P-256, secp256k1 | ≈ 2^256 | 2^128 | ≈ 2^85 |
| Curve25519 (Ed25519, X25519) | ≈ 2^252 | ≈ 2^126 | ≈ 2^84 |
| P-384 | ≈ 2^384 | 2^192 | 2^128 |

At about 2^85 a well-resourced attacker could break individual keys, each at
real cost, which matches "not immediate and widespread". P-384 would keep the
128-bit level that P-256 was chosen for, and RSA would be unaffected because
the attack is specific to elliptic curves. The idea has a history: Koblitz
and Menezes noted in 2015 ("A Riddle Wrapped in an Enigma") that an n^(1/3)
algorithm would make P-384 necessary for the same security, and Bernstein
and Lange showed in 2012–2013 that such algorithms exist once a setup phase
is treated as free, at a setup cost (about 2^170 for P-256) far beyond
anything practical. The conjecture is that the setup became affordable.

**Why it is only a conjecture.**

- The one AI result made public (2026-11-30) is a *quantum* attack on certain
  module-lattice problems, not on elliptic curves, and the independent review
  group assessing it calls its cost against ML-KEM and ML-DSA "galactic".
- There is a simpler explanation: 2026 estimates cut the qubits needed to
  break 256-bit curves sharply, and a 256-bit curve needs fewer than
  RSA-3072. That explains putting curves ahead of RSA. It explains the hard
  line between P-256 and P-384 less well.
- Skeptics point out that P-256 left NSA's approved list a decade ago, so its
  absence from a checklist proves little, and a former head of NSA's
  cybersecurity directorate has said that elliptic-curve cryptography is
  still solid. Others, reading the advisory independently, took it as a
  signal to get off 256-bit curves.

**On the post-quantum side.** The same weeks are a reminder that ML-DSA and
ML-KEM are young: the lattice result does not threaten them at any practical
cost, but it is new analysis of the problems they rest on, and an earlier
2026 result recovered keys of a different lattice signature candidate
(HAWK), which was then withdrawn from NIST's process. A hybrid stays secure
while either component does. That is the argument for pairing a post-quantum
scheme with a classical one, and under this conjecture the classical one
has to be 384 bits or more to be worth pairing.

**What it means here.** Nothing in the plan changes; the reasons for it get
stronger, and two of the items in §6 get more uncomfortable.

- The choice of **P-384 as the classical half** (§3.3) is the one size the
  conjecture leaves at full strength. A hybrid of ML-DSA with a 256-bit curve
  would have a classical half at about 2^85.
- If the conjecture is right, the exposure is **signatures and any
  non-hybrid key agreement** on 256-bit curves. In Impala those are the keys
  §6 lists as staying: the card's P-256 transfer key and the certificate
  that covers it, P-256 device keys not yet re-enrolled, and every Ed25519
  key (SEP-10, the card's Stellar key, and the ledger's own signatures,
  which only Stellar can change).
- The operator steps in §5 are the response available today: enroll hybrid
  device keys, register cards' P-384 authentication keys, generate a P-384
  issuer key, then stop accepting `p256`. An operator who wants to act on
  the conjecture rather than wait for it to be settled should bring the
  "stop accepting" step forward instead of waiting for 2030.
- It does not make anything here an emergency. A 2^85 attack per key is
  beyond all but the best-resourced attackers, no such attack is public, and
  a forged signature needs a live verifier: there is nothing to harvest.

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

On 2026-12-02 NSA followed this with advisory PP-26-4956, which asks for an
immediate move to post-quantum cryptography and, for what remains classical,
accepts ECDH and ECDSA on P-384 or P-521 only and RSA from 3072 bits (§3.4,
from a secondary summary).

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

1. Run migration 043 and roll the bridge. Nothing changes for existing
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
- **Stellar signatures are Ed25519**, on the same NIST schedule as P-256,
  and Curve25519 is a 256-bit-class curve: EdDSA is unapproved in NSA's
  December 2026 advisory, and the conjecture of §3.4 would apply to it as it
  does to P-256.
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

Secondary, for §3.4 (read 2026-12-12; the documents it summarizes were not
retrieved):

- "Menezes on NSA's December 2026 Guidance: The n^(1/3) ECDLP Conjecture", a
  summary dated 2026-12-04 of Alfred Menezes's post of that day, NSA advisory
  PP-26-4956 and press release (2026-12-02), the joint ONCD / NSA / CISA
  statement, the Cryptography Incident Review Group's statement, and the
  commentary around them.
- Background it cites: Koblitz and Menezes, "A Riddle Wrapped in an Enigma"
  (ePrint 2015/1018); Bernstein and Lange, "Non-uniform cracks in the
  concrete" (2012–2013).

Referenced but not retrieved on that date (§4.2, §4.3): NSA's CNSA 2.0 FAQ,
ANSSI's position papers on post-quantum cryptography, BSI TR-02102-1 in full,
and the EU coordinated implementation roadmap.
