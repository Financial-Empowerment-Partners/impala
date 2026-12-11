package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"impalactl/internal/card"
	"impalactl/internal/card/cardtest"
	"impalactl/internal/config"
)

// Known-answer replays: `card setup` against eight sessions recorded between
// the reference issuance tool (Kotlin SDK) and the real applet 0.5 on
// jcardsim: a JavaCard 3.0.5 and a JavaCard 3.2 card under a P-256 issuer, a
// card under a P-384 issuer (a 97-byte key in PERSONALIZE part B, a version-2
// certificate in part C), and a card without P-384 (no authentication key:
// GET_AUTH_KEY answers 623D and the proof is not asked for), each with its
// re-run. The replay card requires every command to equal the next
// recorded one byte for byte, so these pin the SCP03 channel, the per-card
// key derivation, every payload layout and the command order against an
// implementation that shares no code with this one.
func TestCardSetupReplaysTheRecordedSessions(t *testing.T) {
	for _, name := range []string{
		"issuance-jc305-soft.txt", "issuance-jc305-soft-rerun.txt",
		"issuance-jc32-native.txt", "issuance-jc32-native-rerun.txt",
		"issuance-jc305-soft-p384.txt", "issuance-jc305-soft-p384-rerun.txt",
		"issuance-jc305-no-p384.txt", "issuance-jc305-no-p384-rerun.txt",
	} {
		t.Run(name, func(t *testing.T) {
			rec, err := cardtest.LoadRecording("../card/testdata/" + name)
			if err != nil {
				t.Fatal(err)
			}
			h := rec.Header
			rerun := strings.HasSuffix(name, "-rerun.txt")
			// The issuer's key, the program id and the certificate are the
			// ones the card reports at the end (the wide layout).
			final, err := card.ParsePersonalization(rec.LastAnswer([]byte{0x00, 0x34}))
			if err != nil || !final.Wide || final.IssuerPubKey == nil || final.CertificateDER == nil {
				t.Fatalf("the recorded read-back: %+v, %v", final, err)
			}
			cert := final.CertificateDER

			b := newIssueBridge(t)
			b.alg = final.IssuerAlg
			b.issuer, b.issuerHex = nil, hex.EncodeToString(final.IssuerPubKey)
			b.programID, b.fixedCert = final.ProgramID, cert
			if rerun {
				// The holder registered the card when it was issued.
				userData := rec.LastAnswer([]byte{0x00, 0x1E})
				b.cards[hex.EncodeToString(userData[16:32])] = &issuedCard{
					account: h["account"], ecPub: hex.EncodeToString(rec.LastAnswer([]byte{0x00, 0x24})),
					cert: hex.EncodeToString(cert),
				}
			}
			r := cardtest.NewReplay(rec)
			spec := r.Start(t)
			hs := newHarness(t, "", b.handler())
			rnd := bytes.NewReader(rec.Randomness())
			hs.app.rand = rnd
			hs.env[config.EnvIssueKMK] = h["kmk"]
			hs.env[config.EnvCardPIN] = h["user_pin"]
			hs.env[config.EnvCardMasterPIN] = h["master_pin"]
			hs.env[config.EnvToken] = b.operator
			hs.env[config.EnvHolderToken] = b.holder

			code := hs.run("card", "setup", "--card", spec, "--account", h["account"], "--currency", h["currency"],
				"--initial-counter", h["initial_counter"], "--json")
			if fails := r.Failures(); len(fails) > 0 {
				t.Fatalf("the card saw a different command sequence:\n%s\nstderr:\n%s", strings.Join(fails, "\n"), hs.stderr())
			}
			if code != 0 {
				t.Fatalf("exit = %d:\n%s", code, hs.stderr())
			}
			if r.Consumed() != len(rec.Exchanges) {
				t.Errorf("consumed %d of %d recorded exchanges", r.Consumed(), len(rec.Exchanges))
			}
			if rnd.Len() != 0 {
				t.Errorf("%d bytes of the recorded randomness were not drawn", rnd.Len())
			}
			var got map[string]any
			if err := json.Unmarshal(hs.out.Bytes(), &got); err != nil {
				t.Fatalf("json: %v\n%s", err, hs.stdout())
			}
			for field, key := range map[string]string{
				"card_id": "record.card_id", "account_id": "record.account_uuid", "program_id": "record.program_id",
				"currency": "record.currency", "cert_id": "record.cert_id", "status": "record.status",
			} {
				if got[field] != h[key] {
					t.Errorf("%s = %v, recorded %s", field, got[field], h[key])
				}
			}
			if applet := got["applet"].(string) + "+" + got["applet_hash"].(string); applet != h["record.applet_version"] {
				t.Errorf("applet %s, recorded %s", applet, h["record.applet_version"])
			}
			sk, _ := got["stellar_key"].(map[string]any)
			if sk == nil || sk["address"] != h["record.stellar_address"] || sk["registered"] != true {
				t.Errorf("stellar_key = %v, recorded %s", got["stellar_key"], h["record.stellar_address"])
			}
			// The fields appended with applet 0.5: the issuer's curve and the
			// card's P-384 authentication key, registered with the bridge.
			if got["issuer_alg"] != h["record.issuer_alg"] || len(final.IssuerPubKey) != map[string]int{"p256": 65, "p384": 97}[h["record.issuer_alg"]] {
				t.Errorf("issuer_alg = %v, recorded %s (a %d-byte key)", got["issuer_alg"], h["record.issuer_alg"], len(final.IssuerPubKey))
			}
			if want := h["record.auth_pubkey"]; want == "" {
				if v, ok := got["auth_key"]; !ok || v != nil || b.called("PUT /card/auth-key") != 0 {
					t.Errorf("auth_key = %v for a card without one", v)
				}
			} else {
				ak, _ := got["auth_key"].(map[string]any)
				if ak == nil || ak["public_key"] != want || ak["alg"] != "p384" || ak["registered"] != true {
					t.Errorf("auth_key = %v, recorded %s", got["auth_key"], want)
				}
				if b.card(h["record.card_id"]).auth != want {
					t.Error("the bridge did not register the authentication key")
				}
			}
			if _, ok := got["issuer_version"]; ok == rerun {
				t.Errorf("issuer_version present=%v on rerun=%v", ok, rerun)
			}
			if b.card(h["record.card_id"]).stellar != h["record.stellar_address"] {
				t.Error("the bridge did not register the Stellar key")
			}
			if n := b.called("POST /admin/cards/"); (n == 0) != rerun {
				t.Errorf("certifications: %d on rerun=%v", n, rerun)
			}
			noSecretsIn(t, hs, h["kmk"], h["user_pin"], h["master_pin"], b.operator, b.holder)
		})
	}
}

// noSecretsIn fails when a secret reaches stdout or stderr. PINs are matched
// as whole numbers (a PIN's digits may well occur inside a hex identifier).
func noSecretsIn(t *testing.T, h *harness, secrets ...string) {
	t.Helper()
	all := h.stdout() + "\n" + h.stderr()
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if len(s) <= 8 && isDigits(s) {
			for i := strings.Index(all, s); i >= 0; {
				before, after := byte(' '), byte(' ')
				if i > 0 {
					before = all[i-1]
				}
				if i+len(s) < len(all) {
					after = all[i+len(s)]
				}
				if !isHexByte(before) && !isHexByte(after) {
					t.Errorf("the secret %q appears in the output:\n%s", s, all)
					break
				}
				next := strings.Index(all[i+1:], s)
				if next < 0 {
					break
				}
				i += 1 + next
			}
			continue
		}
		if strings.Contains(strings.ToLower(all), strings.ToLower(s)) {
			t.Errorf("a secret appears in the output:\n%s", all)
		}
	}
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
