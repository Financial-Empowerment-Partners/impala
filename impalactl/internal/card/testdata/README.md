# Recorded issuance sessions

`issuance-*.txt` are card sessions recorded off the wire: the reference issuance tool
(`impala-card/tools/issue`, on the Kotlin card SDK) setting up the real `ImpalaApplet` on jcardsim,
captured by a logging proxy on the simulator's TCP framing. Each file's header says what it is.

| File | Card | Session |
|---|---|---|
| `issuance-jc305-soft.txt` | a JavaCard 3.0.5 card, the default CAP (software Ed25519) | the whole ceremony on a blank card, XLM |
| `issuance-jc305-soft-rerun.txt` | the same card | the second run: read-only, `already-issued` |
| `issuance-jc32-native.txt` | a JavaCard 3.2 card, the native CAP (platform EdDSA) | the whole ceremony, USDC, receive-counter floor 7 |
| `issuance-jc32-native-rerun.txt` | the same card | the second run |
| `issuance-jc305-soft-p384.txt` | a JavaCard 3.0.5 card, the default CAP | the whole ceremony under a **P-384 issuer** (`--test-issuer-alg p384`): a 97-byte key in `PERSONALIZE` part B, a version-2 certificate in part C |
| `issuance-jc305-soft-p384-rerun.txt` | the same card | the second run |
| `issuance-jc305-no-p384.txt` | a JavaCard 3.0.5 card **without P-384** (`jc305-no-p384`), the default CAP | the whole ceremony; the card has no authentication key: `GET_AUTH_KEY` answers `623D` and the proof is not asked for |
| `issuance-jc305-no-p384-rerun.txt` | the same card | the second run |

All of them are applet 0.5 sessions (`docs/pqc-p384.md`): `GET_PERSONALIZATION` is asked with P1 `02` and
answers the wide 224-byte layout, and after `GET_STELLAR_KEY` the card's P-384 authentication key is read
(`GET_AUTH_KEY` key, then proof) before the record's `GET_USER_DATA` and `GET_EC_PUB_KEY`.

They are known-answer vectors for `impalactl card setup`, which is a Go port of that tool:

- `internal/card` replays the four full sessions through its own SCP03 channel and card commands
  (`scp03_replay_test.go`): key derivation, cryptograms, C-MAC chaining, the counter ICV, padding and every
  payload must come out as recorded. It also verifies what the real applet signed: the certificate under the
  recorded issuer key over the CERT message of its curve, and the two cross-signatures of the authentication
  key.
- `internal/cli` runs the real command against a replaying card and a stub bridge that serves the recorded
  issuer key, program id and certificate, and that verifies the applet's cross-signatures before it registers
  the card's Stellar key and authentication key. Every command must equal the next recorded one, byte for
  byte and in order, and the record must be the one the reference tool printed.

The reference tool runs with `--test-issuer` and no bridge, so it registers nothing and reads the card's ids
once, for its record. `impalactl card setup` always has a bridge: it sends the card this same sequence and
makes its two registrations (`PUT /card/stellar-key`, then `PUT /card/auth-key`) from those reads. (The
reference tool with a bridge repeats `GET_USER_DATA` and `GET_EC_PUB_KEY` before each registration; the
values are the same.)

So a difference between the two tools in a step, a payload or their order fails here. The randomness of a
session (the `INITIALIZE` seed, the SCP03 host challenges) is read back from the recording.

Everything in these files is test material: a throwaway key master key, PINs, account and issuer
(`--test-issuer`), and a simulated card's public keys. Nothing here is, or was derived from, a secret of
any deployment.

## Recording them again

When the ceremony changes (in both tools), or the applet's version does (every session starts with the
card's `GET_VERSION` answer):

```bash
internal/card/testdata/record.sh        # needs JDK 17 and python3; about a minute
go test ./...
```

`record.sh` starts a simulated card of each class on a scratch port, runs the reference tool twice through
`record_proxy.py`, and rewrites the eight files. Card keys and challenges are random, so every recording is
new bytes; commit them together.
