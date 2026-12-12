package card_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"impalactl/internal/card"
	"impalactl/internal/card/cardtest"
	"impalactl/internal/sigsuite"
)

// The card package's own commands, driven in the reference tool's order,
// reproduce a recorded ceremony with the real applet byte for byte: the
// SCP03 KDF, cryptograms, C-MAC chaining, counter ICV, C-DEC padding, the
// per-card key derivation and every payload layout. (The CLI's `card setup`
// replays the same files end to end in internal/cli.)
func TestSCP03AndPayloadsReplayTheRecordedCeremony(t *testing.T) {
	for _, name := range []string{"issuance-jc305-soft.txt", "issuance-jc32-native.txt",
		"issuance-jc305-soft-p384.txt", "issuance-jc305-no-p384.txt"} {
		t.Run(name, func(t *testing.T) {
			rec, err := cardtest.LoadRecording("testdata/" + name)
			if err != nil {
				t.Fatal(err)
			}
			r := cardtest.NewReplay(rec)
			tr, err := card.DialTCP(r.Start(t), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			cd := card.New(tr)
			defer cd.Close()
			rnd := bytes.NewReader(rec.Randomness())
			h := rec.Header
			kmk, _ := hex.DecodeString(h["kmk"])
			account, _ := hex.DecodeString(strings.ReplaceAll(h["account"], "-", ""))
			tag, _ := card.CurrencyTag(h["currency"])
			counter, _ := strconv.Atoi(h["initial_counter"])
			final, err := card.ParsePersonalization(rec.LastAnswer([]byte{0x00, 0x34}))
			if err != nil || !final.Wide || final.CertificateDER == nil {
				t.Fatalf("the recorded read-back: %+v, %v", final, err)
			}
			programID, issuerPub, cert := final.ProgramID, final.IssuerPubKey, final.CertificateDER
			if want := map[string]int{"p256": 65, "p384": 97}[h["record.issuer_alg"]]; len(issuerPub) != want || final.IssuerAlg != h["record.issuer_alg"] {
				t.Fatalf("issuer %s with a %d-byte key, recorded %s", final.IssuerAlg, len(issuerPub), h["record.issuer_alg"])
			}

			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("%v\n%s", err, strings.Join(r.Failures(), "\n"))
				}
			}
			_, err = cd.GetVersion()
			must(err)
			_, err = cd.GetPersonalization()
			must(err)
			must(cd.Initialize(rnd))
			_, cardID, err := cd.GetUserData()
			must(err)
			_, err = cd.GetECPubKey()
			must(err)
			perCard, err := card.CardKeys(kmk, cardID)
			must(err)
			_, err = cd.OpenSecureChannel(&perCard, rnd)
			var ce *card.CryptogramError
			if !errors.As(err, &ce) {
				t.Fatalf("per-card keys on a stock card: %v", err)
			}
			transport := card.DefaultSCP03Keys()
			sc, err := cd.OpenSecureChannel(&transport, rnd)
			must(err)
			must(sc.RotateKeys(&perCard))
			sc.Close()
			sc, err = cd.OpenSecureChannel(&perCard, rnd)
			must(err)
			identity, err := card.IdentityPart(account, tag, programID, uint32(counter))
			must(err)
			must(sc.Personalize(identity, issuerPub, cert))
			must(sc.ProvisionPINs(h["master_pin"], h["user_pin"]))
			sc.Close()
			p, err := cd.GetPersonalization()
			must(err)
			if !p.Personalized() || !p.PinProvisioned() || p.Flags&card.FlagSCP03KeysDefault != 0 {
				t.Errorf("read-back flags %02x", p.Flags)
			}
			if r.Consumed() != 17 || len(r.Failures()) != 0 {
				t.Errorf("consumed %d of %d: %v", r.Consumed(), len(rec.Exchanges), r.Failures())
			}
			// The rest of the session: the Stellar key, then the P-384
			// authentication key (its proof only when the card has one), then
			// the record's reads. The recorded cross-signatures verify here.
			sk, err := cd.GetStellarKey()
			must(err)
			ak, err := cd.GetAuthKey()
			must(err)
			account2, cardID2, err := cd.GetUserData()
			must(err)
			pub, err := cd.GetECPubKey()
			must(err)
			if sk == nil || !bytes.Equal(account2, account) || !bytes.Equal(cardID2, cardID) {
				t.Errorf("the record's reads: stellar %v, account %x, card %x", sk, account2, cardID2)
			}
			if want := h["record.auth_pubkey"]; (ak == nil) != (want == "") {
				t.Errorf("authentication key %v, recorded %q", ak, want)
			} else if ak != nil {
				binding, _ := card.AuthBindingMessage(account, cardID, ak.PublicKey)
				proof, _ := card.AuthProofMessage(account, cardID, pub)
				if hex.EncodeToString(ak.PublicKey) != want || !ak.Bound() ||
					!sigsuite.P256.Verify(pub, binding, ak.BindingSig) || !sigsuite.P384.Verify(ak.PublicKey, proof, ak.ProofSig) {
					t.Errorf("the applet's AKEY cross-signatures do not verify: %+v", ak)
				}
			}
			// The applet's certificate verifies under the recorded issuer key
			// over the CERT message of its curve, and its id is the record's.
			msg, err := card.CertMessage(final.CertVersion(), programID, account, tag, pub)
			must(err)
			suite := sigsuite.P256
			if final.IssuerAlg == card.IssuerAlgP384 {
				suite = sigsuite.P384
			}
			id, _ := card.CertID(final.CertVersion(), programID, account, tag, pub)
			if !suite.Verify(issuerPub, msg, cert) || hex.EncodeToString(id) != h["record.cert_id"] {
				t.Errorf("the recorded certificate (%s): verifies=%v, cert id %x, recorded %s",
					final.IssuerAlg, suite.Verify(issuerPub, msg, cert), id, h["record.cert_id"])
			}
			if r.Consumed() != len(rec.Exchanges) || len(r.Failures()) != 0 {
				t.Errorf("consumed %d of %d: %v", r.Consumed(), len(rec.Exchanges), r.Failures())
			}
		})
	}
}
