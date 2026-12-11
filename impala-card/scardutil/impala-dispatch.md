# Test Sequence: Impala applet 0.5 plaintext dispatch

Compatibility checks that every card OS running the Impala CAP must answer
identically. Plaintext commands only (no PIN, no SCP03, no personalization),
so the same file runs on a physical card, where it installs, checks and
removes the applet, and on the simulator target (`scripts/vpcd-sim.sh`),
where the CAP steps are skipped. A card that answers differently is a
compatibility finding for `docs/physical-evidence/`, not a test bug.

Expected status words were observed on applet 0.5 under jcardsim and agree
with `docs/apdu.md`, with two refinements the table does not spell out:
`SIGN_AUTH` on a blank card answers `6234` (the personalization guard runs
before the key guard), and `8430`/`8434` answer `6985` because a secured CLA
without an open SCP03 session fails the channel check before the per-INS
CLA rule (`6E00`) is reached. `GET_PERSONALIZATION` on a plain install starts
`00 08`: state blank, flags = SCP03 keys default. (Prose lines here must not begin with a
sequence verb such as install, select, send or the one that removes applets:
the Markdown parser would read them as steps.)

The Stellar key (applet 0.3, `docs/sep10-card-keys.md`) is made at INITIALIZE.
Before it, `GET_STELLAR_KEY` (`37`) answers `623C` and `SIGN_SEP10` (`38`)
answers `6234`. After it, `GET_PERSONALIZATION` starts `01 89` (initialized,
SCP03 keys default, flag `80` = Stellar key) and `GET_STELLAR_KEY` answers
`9000`. Those two post-INITIALIZE answers are the fleet's Ed25519 check: the
default CAP derives the public key through the card's own ECDH on a custom
curve, so a card OS whose ECDH refuses custom parameters answers `01 09` and
`623C` instead. That card is not broken: it runs as a legacy card
(`SIGN_AUTH` only), and the finding says which CAP it can take. The same two
answers are by design for `ImpalaApplet-none.cap`, and for
`ImpalaApplet-native.cap` on a JavaCard 3.1 card without pure EdDSA.
`SIGN_SEP10` stays at `6234` here because signing needs a personalized card,
which is the issuance tool's ground; the dispatch checks the key, not a
signature. The same sequence passes on the simulator's two hardware classes
(`impala-sim-jc305.cfg`, the default CAP on a JavaCard 3.0.5 card, and
`impala-sim-jc32.cfg`, the native CAP on a JavaCard 3.2 card); what tells
them apart is the first data byte of step 25, the engine that made the key:
`01` for the software engine, `02` for the platform's EdDSA.

Cardholder verification for sign-in (applet 0.4, `docs/mfa-card-pin-biometrics.md`)
is checked in the clear as well. `GET_USER_VERIFICATION` (`39`) answers in every
state: `01 00 05 00` on a plain install is format 1, no sign-in PIN policy, no
provisioned PIN, five user-PIN tries, no PIN verified in this session, and
INITIALIZE changes one bit of it (the next paragraph). `SET_SIGN_IN_POLICY` (`3A`) and `CHANGE_USER_PIN`
(`3B`) answer `6985` while no user PIN is provisioned; with a PIN they need it
verified first, which, like the PIN proof of `SIGN_AUTH`, is the ground of the
issuance tool and the unit suites, not of a plaintext dispatch.

The P-384 authentication key (applet 0.5, `docs/pqc-p384.md`) is made at
INITIALIZE too, on a card OS that has 384-bit EC keys and ECDSA with SHA-384.
Before it, `GET_AUTH_KEY` (`3C`) answers `623D` and `SIGN_AUTH_384` (`3D`)
answers `6234`. After it, the policy byte of `GET_USER_VERIFICATION` has bit
`08` (`01 08 05 00`), and both parts of `GET_AUTH_KEY` answer `9000`. Those
answers are the fleet's P-384 check: a card OS without P-384 keeps
`01 00 05 00` and `623D`. That card is not broken either: it signs in with
`SIGN_AUTH` as an applet 0.4 card does, and cannot be issued under a P-384
issuer key. `SIGN_AUTH_384` stays at `6234` for the reason `SIGN_SEP10` does.

Target applet `01020304050607080102`

1. Delete `0102030405060708` with deps (if present)
2. Install `ImpalaApplet.cap` as `01020304050607080102`
3. Send APDU `0064000000` expect `9000` data `00000005`
4. Send APDU `0034000000` expect `9000` data `0008`
5. Send APDU `0024000000` expect `6230`
6. Send APDU `00250000080102030405060708` expect `6234`
7. Send APDU `0037000000` expect `623C`
8. Send APDU `0038000000` expect `6234`
9. Send APDU `0039000000` expect `9000` data `01000500`
10. Send APDU `003A010000` expect `6985`
11. Send APDU `003B00000401020304` expect `6985`
12. Send APDU `003C000000` expect `623D`
13. Send APDU `003D0000080102030405060708` expect `6234`
14. Send APDU `0006000000` expect `6D00`
15. Send APDU `0014000000` expect `6D00`
16. Send APDU `8030000000` expect `6D00`
17. Send APDU `8430000000` expect `6985`
18. Send APDU `8434000000` expect `6985`
19. Send APDU `002C00000400112233` expect `9000`
20. Send APDU `002C00000400112233` expect `6686`
21. Send APDU `0024000000` expect `9000`
22. Send APDU `001E000000` expect `9000`
23. Send APDU `00250000080102030405060708` expect `6234`
24. Send APDU `0034000000` expect `9000` data `0189`
25. Send APDU `0037000000` expect `9000`
26. Send APDU `0038000000` expect `6234`
27. Send APDU `0039000000` expect `9000` data `01080500`
28. Send APDU `003C000000` expect `9000`
29. Send APDU `003C010000` expect `9000`
30. Send APDU `003D0000080102030405060708` expect `6234`
31. Send APDU `0035000000` expect `9000`
32. Send APDU `0036000000` expect `6A83`
33. Delete `0102030405060708` with deps
