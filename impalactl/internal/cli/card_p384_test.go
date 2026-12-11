package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"impalactl/internal/card"
	"impalactl/internal/card/cardtest"
	"impalactl/internal/config"
)

// Applet 0.5 and P-384 (docs/pqc-p384.md §4 and §5): the card's P-384
// authentication key at issuance and at sign-in, and P-384 issuer keys.

// ── card setup: the authentication key ─────────────────────────────────

func httpCalls(b *issueBridge) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, c := range b.calls {
		if !strings.HasPrefix(c, "GET ") {
			out = append(out, c)
		}
	}
	return out
}

func bodyOf(b *issueBridge, call string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	// calls also holds the GETs, which record no body: walk both in step.
	i := 0
	for _, c := range b.calls {
		if strings.HasPrefix(c, "GET ") {
			continue
		}
		if strings.HasPrefix(c, call) {
			return b.bodies[i]
		}
		i++
	}
	return ""
}

func TestCardSetupRegistersTheAuthKey(t *testing.T) {
	c := cardtest.NewBlank(t)
	e := newSetupEnv(t, c, nil)
	if code := e.run("--json"); code != 0 {
		t.Fatalf("exit = %d:\n%s", code, e.h.stderr())
	}
	rec := e.record(t)
	var authPub, ecPub []byte
	var bsig, psig []byte
	c.With(func(c *cardtest.Card) {
		authPub, ecPub, bsig, psig = c.AuthPub(), c.ECPub(), c.AuthBindingSig, c.AuthProofSig
	})
	if rec.AuthKey == nil || !rec.AuthKey.Registered || rec.AuthKey.Note != "" || rec.AuthKey.Alg != "p384" ||
		rec.AuthKey.PublicKey != hex.EncodeToString(authPub) || len(rec.AuthKey.PublicKey) != 194 {
		t.Errorf("auth_key %+v", rec.AuthKey)
	}
	if rec.IssuerAlg != "p256" {
		t.Errorf("issuer_alg %q", rec.IssuerAlg)
	}
	if bc := e.b.card(rec.CardID); bc == nil || bc.auth != rec.AuthKey.PublicKey || bc.ecPub != hex.EncodeToString(ecPub) {
		t.Errorf("bridge row %+v", bc)
	}
	// The reference tool's order of requests.
	want := []string{"POST /card", "POST /admin/cards/" + rec.CardID + "/certificate", "PUT /card/stellar-key", "PUT /card/auth-key"}
	if got := httpCalls(e.b); strings.Join(got, ", ") != strings.Join(want, ", ") {
		t.Errorf("requests:\n got %v\nwant %v", got, want)
	}
	// The body: exactly the four fields, lowercase hex, the signatures as the
	// card made them (trimmed DER).
	var body map[string]string
	if err := json.Unmarshal([]byte(bodyOf(e.b, "PUT /card/auth-key")), &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 4 || body["card_id"] != rec.CardID || body["auth_pubkey"] != hex.EncodeToString(authPub) ||
		body["auth_binding_sig"] != hex.EncodeToString(bsig) || body["auth_proof_sig"] != hex.EncodeToString(psig) {
		t.Errorf("PUT /card/auth-key body %v", body)
	}
	for _, n := range []string{"authentication key p384 " + rec.AuthKey.PublicKey,
		"authentication key registered with the bridge (PUT /card/auth-key)"} {
		if !strings.Contains(e.h.stderr(), n) {
			t.Errorf("stderr lacks %q:\n%s", n, e.h.stderr())
		}
	}
	// The Stellar key is registered before the authentication key.
	if i, j := strings.Index(e.h.stderr(), "Stellar key registered"), strings.Index(e.h.stderr(), "authentication key registered"); i < 0 || j < i {
		t.Errorf("order of the registrations:\n%s", e.h.stderr())
	}
	e.noSecrets(t)

	// A re-run repeats both registrations, which the bridge answers with success.
	e.again(t)
	if code := e.run("--json"); code != 0 {
		t.Fatalf("re-run exit = %d:\n%s", code, e.h.stderr())
	}
	again := e.record(t)
	if again.Status != setupAlreadyIssued || again.AuthKey == nil || !again.AuthKey.Registered ||
		again.AuthKey.PublicKey != rec.AuthKey.PublicKey || again.IssuerAlg != "p256" || e.b.called("PUT /card/auth-key") != 2 {
		t.Errorf("re-run record %+v (auth %+v)", again, again.AuthKey)
	}

	// The human record names the key in full.
	e.again(t)
	if code := e.run(); code != 0 {
		t.Fatalf("text exit = %d:\n%s", code, e.h.stderr())
	}
	for _, want := range []string{"Issuer curve:    p256", "P-384 key:       " + rec.AuthKey.PublicKey + " (registered"} {
		if !strings.Contains(e.h.stdout(), want) {
			t.Errorf("stdout lacks %q:\n%s", want, e.h.stdout())
		}
	}
}

// The authentication key step is never fatal: the card is issued, signs in
// with both keys, and the bridge goes by the P-256 one until the key is
// registered. A re-run repeats the step.
func TestCardSetupAuthKeyStepIsNotFatal(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(*issueBridge)
		want  string
	}{
		"409 auth_key_in_use":          {func(b *issueBridge) { b.authPutStatus, b.authPutCode = 409, "auth_key_in_use" }, "auth_key_in_use"},
		"409 auth_key_already_set":     {func(b *issueBridge) { b.authPutStatus, b.authPutCode = 409, "auth_key_already_set" }, "auth_key_already_set"},
		"400 invalid_auth_key_binding": {func(b *issueBridge) { b.authPutStatus, b.authPutCode = 400, "invalid_auth_key_binding" }, "invalid_auth_key_binding"},
		"429":                          {func(b *issueBridge) { b.authPutStatus, b.authPutCode = 429, "rate_limited" }, "429"},
		"a bridge older than the key":  {func(b *issueBridge) { b.oldBridge = true }, "404"},
	} {
		t.Run(name, func(t *testing.T) {
			c := cardtest.NewBlank(t)
			e := newSetupEnv(t, c, tc.setup)
			if code := e.run("--json"); code != 0 {
				t.Fatalf("exit = %d:\n%s", code, e.h.stderr())
			}
			rec := e.record(t)
			if rec.Status != setupIssued || rec.AuthKey == nil || rec.AuthKey.Registered || rec.AuthKey.PublicKey == "" ||
				!strings.Contains(rec.AuthKey.Note, "PUT /card/auth-key failed") || !strings.Contains(rec.AuthKey.Note, tc.want) ||
				!strings.Contains(rec.AuthKey.Note, "signs in with its P-256 key until its authentication key is registered") {
				t.Errorf("record %+v, auth %+v", rec, rec.AuthKey)
			}
			if !strings.Contains(e.h.stderr(), "PUT /card/auth-key failed") {
				t.Errorf("stderr:\n%s", e.h.stderr())
			}
			// The Stellar key is not affected.
			if rec.StellarKey == nil || !rec.StellarKey.Registered {
				t.Errorf("stellar %+v", rec.StellarKey)
			}
			if bc := e.b.card(rec.CardID); bc.auth != "" {
				t.Errorf("the bridge registered %s", bc.auth)
			}
			e.noSecrets(t)
		})
	}

	// The step is repeated by a re-run, which then registers the key.
	c := cardtest.NewBlank(t)
	e := newSetupEnv(t, c, func(b *issueBridge) { b.authPutStatus = 503 })
	if code := e.run("--json"); code != 0 || e.record(t).AuthKey.Registered {
		t.Fatalf("exit = %d:\n%s", code, e.h.stderr())
	}
	e.b.mu.Lock()
	e.b.authPutStatus = 0
	e.b.mu.Unlock()
	e.again(t)
	if code := e.run("--json"); code != 0 {
		t.Fatalf("re-run exit = %d:\n%s", code, e.h.stderr())
	}
	if rec := e.record(t); rec.Status != setupAlreadyIssued || !rec.AuthKey.Registered || e.b.card(rec.CardID).auth != rec.AuthKey.PublicKey {
		t.Errorf("re-run record %+v, auth %+v", rec, rec.AuthKey)
	}
}

// Both cross-signatures are verified here before anything is sent: a card
// whose signatures do not verify is not registered, and the bridge is not
// asked.
func TestCardSetupVerifiesTheAuthKeySignaturesBeforeSending(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, corrupt := range map[string]func(c *cardtest.Card){
		// A proof made by another P-384 key over the right message.
		"the proof": func(c *cardtest.Card) {
			msg := append(append(append([]byte("IMPALA-AKEY:\x02"), c.Account[:]...), c.CardID[:]...), c.ECPub()...)
			h := sha512.Sum384(msg)
			c.AuthProofSig, _ = ecdsa.SignASN1(rand.Reader, other, h[:])
		},
		// A binding made by another P-256 key over the right message.
		"the binding": func(c *cardtest.Card) {
			msg := append(append(append([]byte("IMPALA-AKEY:\x01"), c.Account[:]...), c.CardID[:]...), c.AuthPub()...)
			h := sha256.Sum256(msg)
			c.AuthBindingSig, _ = ecdsa.SignASN1(rand.Reader, other256, h[:])
		},
		// The right keys over another account's messages.
		"another account": func(c *cardtest.Card) {
			acct := make([]byte, 16)
			acct[0] = 0x99
			proof := append(append(append([]byte("IMPALA-AKEY:\x02"), acct...), c.CardID[:]...), c.ECPub()...)
			ph := sha512.Sum384(proof)
			c.AuthProofSig, _ = ecdsa.SignASN1(rand.Reader, c.Auth, ph[:])
			binding := append(append(append([]byte("IMPALA-AKEY:\x01"), acct...), c.CardID[:]...), c.AuthPub()...)
			bh := sha256.Sum256(binding)
			c.AuthBindingSig, _ = ecdsa.SignASN1(rand.Reader, c.EC, bh[:])
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := cardtest.NewBlank(t)
			e := newSetupEnv(t, c, nil)
			if code := e.run("--json"); code != 0 {
				t.Fatalf("exit = %d:\n%s", code, e.h.stderr())
			}
			first := e.record(t)
			// The bridge forgets the key; the card now reports bad signatures.
			e.b.mu.Lock()
			e.b.cards[first.CardID].auth = ""
			e.b.mu.Unlock()
			c.With(corrupt)
			before := e.b.called("PUT /card/auth-key")
			e.again(t)
			if code := e.run("--json"); code != 0 {
				t.Fatalf("re-run exit = %d:\n%s", code, e.h.stderr())
			}
			rec := e.record(t)
			if rec.AuthKey == nil || rec.AuthKey.Registered ||
				!strings.Contains(rec.AuthKey.Note, "authentication key signatures do not verify; NOT registered") {
				t.Errorf("auth %+v", rec.AuthKey)
			}
			if e.b.called("PUT /card/auth-key") != before || e.b.card(first.CardID).auth != "" {
				t.Error("a key whose signatures do not verify was sent to the bridge")
			}
		})
	}
}

func TestCardSetupOnCardsWithoutAnAuthKey(t *testing.T) {
	t.Run("applet 0.5 on a platform without P-384", func(t *testing.T) {
		c := cardtest.NewBlank(t).WithoutP384()
		e := newSetupEnv(t, c, nil)
		if code := e.run("--json"); code != 0 {
			t.Fatalf("exit = %d:\n%s", code, e.h.stderr())
		}
		var got map[string]any
		_ = json.Unmarshal(e.h.out.Bytes(), &got)
		// 0x623D to the key: the proof is not asked for, nothing is registered.
		if v, ok := got["auth_key"]; !ok || v != nil || c.Count("GET_AUTH_KEY") != 1 || c.Received("GET_AUTH_KEY P1=01") ||
			e.b.called("PUT /card/auth-key") != 0 || got["issuer_alg"] != "p256" || got["status"] != setupIssued {
			t.Errorf("record %s\ncommands %s", e.h.stdout(), commands(c))
		}
		if strings.Contains(e.h.stderr(), "authentication key") {
			t.Errorf("stderr talks about a key the card does not have:\n%s", e.h.stderr())
		}
		e.again(t)
		if code := e.run(); code != 0 || !strings.Contains(e.h.stdout(), "P-384 key:       none (the card signs in with its P-256 key)") {
			t.Errorf("text exit = %d:\n%s", code, e.h.stdout())
		}
	})
	t.Run("applet 0.4", func(t *testing.T) {
		c := cardtest.NewBlank(t)
		c.Minor = 4
		e := newSetupEnv(t, c, nil)
		if code := e.run("--json"); code != 0 {
			t.Fatalf("exit = %d:\n%s", code, e.h.stderr())
		}
		// The card answers 159 bytes to P1 02 and is never asked for a key.
		want := "SELECT GET_VERSION GET_PERSONALIZATION P1=02 INITIALIZE GET_USER_DATA GET_EC_PUB_KEY " +
			"INITIALIZE_UPDATE INITIALIZE_UPDATE EXTERNAL_AUTHENTICATE P1=33 APPLET_UPDATE INITIALIZE_UPDATE EXTERNAL_AUTHENTICATE P1=33 " +
			"PERSONALIZE P1=01 PERSONALIZE P1=02 PERSONALIZE P1=03 PROVISION_PIN PROVISION_PIN " +
			"GET_PERSONALIZATION P1=02 GET_STELLAR_KEY GET_USER_DATA GET_EC_PUB_KEY"
		if got := commands(c); got != want {
			t.Errorf("commands:\n got %s\nwant %s", got, want)
		}
		rec := e.record(t)
		if rec.Applet != "0.4" || rec.AuthKey != nil || rec.IssuerAlg != "p256" || rec.Status != setupIssued ||
			rec.StellarKey == nil || !rec.StellarKey.Registered || e.b.called("PUT /card/auth-key") != 0 {
			t.Errorf("record %+v", rec)
		}
	})
}

// A torn issuance finished from the PINs registers the authentication key too.
func TestCardSetupFinishingThePINsRegistersTheAuthKey(t *testing.T) {
	c := cardtest.NewBlank(t)
	c.Force[0x7000] = 0x6F00
	e := newSetupEnv(t, c, nil)
	if code := e.run(); code != 1 {
		t.Fatalf("torn run exit = %d:\n%s", code, e.h.stderr())
	}
	if e.b.called("PUT ") != 0 {
		t.Fatal("a key was registered by the torn run")
	}
	c.With(func(c *cardtest.Card) { delete(c.Force, 0x7000) })
	e.again(t)
	if code := e.run("--json"); code != 0 {
		t.Fatalf("resume exit = %d:\n%s", code, e.h.stderr())
	}
	rec := e.record(t)
	if rec.Status != setupIssued || rec.AuthKey == nil || !rec.AuthKey.Registered || e.b.card(rec.CardID).auth != rec.AuthKey.PublicKey {
		t.Errorf("record %+v, auth %+v", rec, rec.AuthKey)
	}
}

// ── card setup: a P-384 issuer ─────────────────────────────────────────

func TestCardSetupUnderAP384Issuer(t *testing.T) {
	c := cardtest.NewBlank(t)
	e := newSetupEnv(t, c, p384Issuer)
	if code := e.run("--json", "--currency", "USDC"); code != 0 {
		t.Fatalf("exit = %d:\n%s", code, e.h.stderr())
	}
	rec := e.record(t)
	var issuerPub, cert, ecPub []byte
	var account, program [16]byte
	c.With(func(c *cardtest.Card) {
		issuerPub, cert, ecPub, account, program = c.IssuerPub, c.Cert, c.ECPub(), c.Account, c.ProgramID
	})
	if len(issuerPub) != 97 || hex.EncodeToString(issuerPub) != e.b.issuerHex {
		t.Fatalf("the card's issuer key: %x", issuerPub)
	}
	// The card holds a version-2 certificate that verifies under the P-384 key
	// with SHA-384, checked here independently of the host.
	msg := certMessage(0x02, program[:], account[:], "USDC", ecPub)
	h := sha512.Sum384(msg)
	if !ecdsa.VerifyASN1(&e.b.issuer.PublicKey, h[:], cert) {
		t.Error("the card's certificate does not verify under the P-384 issuer key over the version-2 message")
	}
	id := sha256.Sum256(msg)
	if rec.IssuerAlg != "p384" || rec.CertID != hex.EncodeToString(id[:]) || rec.Status != setupIssued ||
		rec.IssuerVersion == nil || rec.AuthKey == nil || !rec.AuthKey.Registered || rec.StellarKey == nil || !rec.StellarKey.Registered {
		t.Errorf("record %+v", rec)
	}
	if !c.Received("PERSONALIZE P1=02") || !c.Received("PERSONALIZE P1=03") {
		t.Errorf("commands: %s", commands(c))
	}
	e.noSecrets(t)

	// The re-run reads the wide layout: the same certificate id and curve.
	e.again(t)
	if code := e.run(); code != 0 {
		t.Fatalf("re-run exit = %d:\n%s", code, e.h.stderr())
	}
	for _, want := range []string{"Certificate id:  " + rec.CertID, "Issuer curve:    p384", "Status:          already-issued"} {
		if !strings.Contains(e.h.stdout(), want) {
			t.Errorf("stdout lacks %q:\n%s", want, e.h.stdout())
		}
	}
}

func TestCardSetupProgramBoundToAP384IssuerSkipsPartB(t *testing.T) {
	c := cardtest.NewBlank(t)
	var keys [48]byte
	_, _ = rand.Read(keys[:])
	c.InstallKeys(keys)
	e := newSetupEnv(t, c, p384Issuer)
	pub, _ := hex.DecodeString(e.b.issuerHex)
	var program [16]byte
	copy(program[:], e.b.programID)
	c.With(func(c *cardtest.Card) { c.BindProgram(program, pub) })
	e.h.env[config.EnvSCP03TransportKeys] = hex.EncodeToString(keys[:])
	if code := e.run("--json"); code != 0 {
		t.Fatalf("exit = %d:\n%s", code, e.h.stderr())
	}
	if c.Received("PERSONALIZE P1=02") || !c.Received("PERSONALIZE P1=03") || e.record(t).IssuerAlg != "p384" {
		t.Errorf("commands: %s\n%s", commands(c), e.h.stdout())
	}
	// A card bound at install to another key of the same program is refused
	// before the card sees a certificate.
	c2 := cardtest.NewBlank(t)
	c2.InstallKeys(keys)
	e2 := newSetupEnv(t, c2, p384Issuer)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	otherPub, _ := otherKey.PublicKey.ECDH()
	copy(program[:], e2.b.programID)
	c2.With(func(c *cardtest.Card) { c.BindProgram(program, otherPub.Bytes()) })
	e2.h.env[config.EnvSCP03TransportKeys] = hex.EncodeToString(keys[:])
	if code := e2.run(); code != 1 || !strings.Contains(e2.h.stderr(), "installed program key is not the bridge's issuer key") ||
		c2.Received("PERSONALIZE") {
		t.Errorf("exit = %d:\n%s", code, e2.h.stderr())
	}
}

func TestCardSetupP384IssuerRefusals(t *testing.T) {
	t.Run("alg and key length disagree", func(t *testing.T) {
		for name, setup := range map[string]func(*issueBridge){
			"a 97-byte key called p256": func(b *issueBridge) { p384Issuer(b); b.algOverride = "p256" },
			"a 65-byte key called p384": func(b *issueBridge) { b.algOverride = "p384" },
			"an unknown alg":            func(b *issueBridge) { b.algOverride = "p521" },
			"a key of another length":   func(b *issueBridge) { b.issuerHex = b.issuerHex[:128] },
		} {
			c := cardtest.NewBlank(t)
			e := newSetupEnv(t, c, setup)
			if code := e.run(); code != 1 {
				t.Fatalf("%s: exit = %d:\n%s", name, code, e.h.stderr())
			}
			if len(c.Log()) != 0 || len(httpCalls(e.b)) != 0 || !strings.Contains(e.h.stderr(), "GET /card-issuer:") ||
				!strings.Contains(e.h.stderr(), "nothing was sent to the card") {
				t.Errorf("%s: card %v, bridge %v\n%s", name, c.Log(), httpCalls(e.b), e.h.stderr())
			}
		}
	})
	t.Run("an older bridge reports no alg: its key is P-256", func(t *testing.T) {
		c := cardtest.NewBlank(t)
		e := newSetupEnv(t, c, func(b *issueBridge) { b.oldBridge = true })
		if code := e.run("--json"); code != 0 {
			t.Fatalf("exit = %d:\n%s", code, e.h.stderr())
		}
		if rec := e.record(t); rec.Status != setupIssued || rec.IssuerAlg != "p256" {
			t.Errorf("record %+v", rec)
		}
	})
	t.Run("an applet 0.4 card", func(t *testing.T) {
		c := cardtest.NewBlank(t)
		c.Minor = 4
		e := newSetupEnv(t, c, p384Issuer)
		if code := e.run(); code != 1 {
			t.Fatalf("exit = %d:\n%s", code, e.h.stderr())
		}
		if got := commands(c); got != "SELECT GET_VERSION GET_PERSONALIZATION P1=02" {
			t.Errorf("commands: %s", got)
		}
		if len(httpCalls(e.b)) != 0 || !strings.Contains(e.h.stderr(), "the issuer key is P-384 and applet 0.4 predates P-384 issuers (needs 0.5+)") {
			t.Errorf("bridge %v\n%s", httpCalls(e.b), e.h.stderr())
		}
	})
	t.Run("a card without P-384", func(t *testing.T) {
		c := cardtest.NewBlank(t).WithoutP384()
		e := newSetupEnv(t, c, p384Issuer)
		if code := e.run(); code != 1 {
			t.Fatalf("exit = %d:\n%s", code, e.h.stderr())
		}
		var flags byte
		c.With(func(c *cardtest.Card) { flags = c.Flags })
		if flags&cardtest.FlagPersonalized != 0 || c.Received("PERSONALIZE P1=03") || c.Received("PROVISION_PIN") ||
			!strings.Contains(e.h.stderr(), "this card has no P-384 and cannot be issued under a P-384 issuer key (SW 623D)") {
			t.Errorf("flags %02x, commands %s\n%s", flags, commands(c), e.h.stderr())
		}
	})
	t.Run("the certificate is checked under the P-384 key before the card sees it", func(t *testing.T) {
		for name, tc := range map[string]struct {
			setup func(*issueBridge)
			want  string
		}{
			"a certificate that does not verify": {func(b *issueBridge) { p384Issuer(b); b.corruptCert = true },
				"does not verify under the issuer key over the CERT message"},
			"cert_version 1 under a P-384 key": {func(b *issueBridge) { p384Issuer(b); b.certVersion = 1 },
				"cert_version 1 is not the 2 of a p384 issuer key"},
			"cert_version 2 under a P-256 key": {func(b *issueBridge) { b.certVersion = 2 },
				"cert_version 2 is not the 1 of a p256 issuer key"},
		} {
			c := cardtest.NewBlank(t)
			e := newSetupEnv(t, c, tc.setup)
			if code := e.run(); code != 1 {
				t.Fatalf("%s: exit = %d:\n%s", name, code, e.h.stderr())
			}
			if c.Received("PERSONALIZE") || !strings.Contains(e.h.stderr(), tc.want) || !strings.Contains(e.h.stderr(), "nothing was sent to the card") {
				t.Errorf("%s: commands %s\n%s", name, commands(c), e.h.stderr())
			}
		}
	})
	t.Run("a version-1 certificate signed by the P-384 key", func(t *testing.T) {
		// The bridge signs the version-1 message with its P-384 key: the host
		// rebuilds version 2 and refuses.
		c := cardtest.NewBlank(t)
		initialize(t, c)
		e := newSetupEnv(t, c, p384Issuer)
		account, _ := hex.DecodeString(strings.ReplaceAll(setupAccount, "-", ""))
		h := sha512.Sum384(certMessage(0x01, e.b.programID, account, "XLM", c.ECPub()))
		wrong, _ := ecdsa.SignASN1(rand.Reader, e.b.issuer, h[:])
		e.b.issuer, e.b.fixedCert = nil, wrong
		if code := e.run(); code != 1 || c.Received("PERSONALIZE") ||
			!strings.Contains(e.h.stderr(), "does not verify under the issuer key over the CERT message") {
			t.Errorf("exit = %d, commands %s\n%s", code, commands(c), e.h.stderr())
		}
	})
}

// ── card login: both signatures, one counts ────────────────────────────

func keysOf(m map[string]string) string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return strings.Join(ks, ",")
}

func signCommands(c *cardtest.Card) string {
	var out []string
	for _, l := range c.Log() {
		if strings.HasPrefix(l, "SIGN_AUTH") {
			out = append(out, l)
		}
	}
	return strings.Join(out, " ")
}

func TestCardLoginSendsBothSignatures(t *testing.T) {
	for name, registered := range map[string]bool{
		"the bridge has the authentication key": true,
		"the bridge does not have it yet":       false,
	} {
		t.Run(name, func(t *testing.T) {
			h, c, b, spec := cardHarness(t, func(_ *cardtest.Card, b *cardBridge) { b.authRegistered = registered })
			if code := h.run("login", "--card", spec, "--no-sep10"); code != 0 {
				t.Fatalf("exit = %d: %s", code, h.stderr())
			}
			// The P-256 signature in the field it always had, the P-384 one beside it.
			if got := keysOf(b.lastExtras); got != "card_id,signature,signature_p384" {
				t.Errorf("POST /auth/card fields: %s", got)
			}
			if got := signCommands(c); got != "SIGN_AUTH P1=00 SIGN_AUTH_384 P1=00" {
				t.Errorf("card commands: %s", got)
			}
			// Each verifies under its own key, whichever the bridge went by.
			ch, _ := hex.DecodeString(b.legacyCh[len(b.legacyCh)-1])
			msg := append(append([]byte("IMPALA-AUTH:"), c.Account[:]...), ch...)
			sig256, _ := hex.DecodeString(b.lastExtras["signature"])
			sig384, _ := hex.DecodeString(b.lastExtras["signature_p384"])
			h256 := sha256.Sum256(msg)
			h384 := sha512.Sum384(msg)
			if !ecdsa.VerifyASN1(&c.EC.PublicKey, h256[:], sig256) || !ecdsa.VerifyASN1(&c.Auth.PublicKey, h384[:], sig384) {
				t.Error("a signature does not verify under its key")
			}
			if b.lastExtras["signature"] != strings.ToLower(b.lastExtras["signature"]) || b.lastExtras["signature_p384"] != strings.ToLower(b.lastExtras["signature_p384"]) {
				t.Error("hex is not lowercase")
			}
			if !strings.Contains(h.stderr(), "Card keys: signed with both (P-256 and P-384)") || !strings.Contains(h.stderr(), "Factors:   sc") {
				t.Errorf("stderr = %s", h.stderr())
			}
			noTokensIn(t, h)
		})
	}
}

func TestCardLoginPinProofUnderBothKeys(t *testing.T) {
	for name, registered := range map[string]bool{"registered": true, "not registered": false} {
		t.Run("legacy, "+name, func(t *testing.T) {
			h, c, b, spec := cardHarness(t, func(_ *cardtest.Card, b *cardBridge) { b.authRegistered = registered })
			h.env[config.EnvCardPIN] = "1234"
			if code := h.run("login", "--card", spec, "--no-sep10", "--pin"); code != 0 {
				t.Fatalf("exit = %d: %s", code, h.stderr())
			}
			if got := keysOf(b.lastExtras); got != "card_id,pin_proof,pin_proof_p384,signature,signature_p384" {
				t.Errorf("POST /auth/card fields: %s", got)
			}
			if got := signCommands(c); got != "SIGN_AUTH P1=00 SIGN_AUTH_384 P1=00 SIGN_AUTH P1=01 SIGN_AUTH_384 P1=01" {
				t.Errorf("card commands: %s", got)
			}
			if !strings.Contains(h.stderr(), "sc pin mfa") {
				t.Errorf("stderr = %s", h.stderr())
			}
		})
		t.Run("SEP-10, "+name, func(t *testing.T) {
			h, c, b, spec := cardHarness(t, func(_ *cardtest.Card, b *cardBridge) { b.authRegistered = registered })
			h.env[config.EnvCardPIN] = "1234"
			if code := h.run("login", "--card", spec, "--pin"); code != 0 {
				t.Fatalf("exit = %d: %s", code, h.stderr())
			}
			if b.sep10Posts != 1 || b.legacyPosts != 0 {
				t.Fatalf("sep10 posts %d, legacy posts %d", b.sep10Posts, b.legacyPosts)
			}
			// pin_proof_p384 beside pin_proof among the SEP-10 extras; the
			// sign-in itself is the Stellar key's.
			if got := keysOf(b.lastExtras); got != "pin_proof,pin_proof_p384,transaction" {
				t.Errorf("POST /auth/sep10 fields: %s", got)
			}
			if got := signCommands(c); got != "SIGN_AUTH P1=01 SIGN_AUTH_384 P1=01" {
				t.Errorf("card commands: %s", got)
			}
			if !strings.Contains(h.stderr(), "sc pin mfa") || !strings.Contains(h.stderr(), "Mechanism: SEP-10") {
				t.Errorf("stderr = %s", h.stderr())
			}
		})
	}
	// A SEP-10 sign-in without a PIN asks neither key for anything.
	h, c, b, spec := cardHarness(t, func(_ *cardtest.Card, b *cardBridge) { b.authRegistered = true })
	if code := h.run("login", "--card", spec); code != 0 {
		t.Fatalf("exit = %d: %s", code, h.stderr())
	}
	if got := keysOf(b.lastExtras); got != "transaction" || signCommands(c) != "" || strings.Contains(h.stderr(), "Card keys:") {
		t.Errorf("fields %s, card commands %q\n%s", got, signCommands(c), h.stderr())
	}
}

// A card without the key signs once and sends exactly the body it always
// sent: an older bridge sees no new field.
func TestCardLoginWithoutAnAuthKeyIsUnchanged(t *testing.T) {
	for name, setup := range map[string]func(c *cardtest.Card, b *cardBridge){
		"applet 0.4":                func(c *cardtest.Card, _ *cardBridge) { c.Minor = 4 },
		"applet 0.5 without P-384":  func(c *cardtest.Card, _ *cardBridge) { c.WithoutP384() },
		"the key vanished (0x623D)": func(c *cardtest.Card, _ *cardBridge) { c.Force[0x3D00], c.Force[0x3D01] = 0x623D, 0x623D },
	} {
		t.Run(name, func(t *testing.T) {
			h, c, b, spec := cardHarness(t, setup)
			h.env[config.EnvCardPIN] = "1234"
			if code := h.run("login", "--card", spec, "--no-sep10", "--pin"); code != 0 {
				t.Fatalf("exit = %d: %s", code, h.stderr())
			}
			if got := keysOf(b.lastExtras); got != "card_id,pin_proof,signature" {
				t.Errorf("POST /auth/card fields: %s", got)
			}
			if name != "the key vanished (0x623D)" && (c.Received("SIGN_AUTH_384") || c.Received("GET_AUTH_KEY P1=01")) {
				t.Errorf("the card was asked for a P-384 signature: %v", c.Log())
			}
			if name == "applet 0.4" && c.Received("GET_AUTH_KEY") {
				t.Errorf("an applet 0.4 card was asked for a key: %v", c.Log())
			}
			if strings.Contains(h.stderr(), "Card keys:") || !strings.Contains(h.stderr(), "sc pin mfa") {
				t.Errorf("stderr = %s", h.stderr())
			}
			// And the SEP-10 extras the same.
			h.err.Reset()
			if code := h.run("login", "--card", spec, "--pin"); code != 0 {
				t.Fatalf("SEP-10 exit = %d: %s", code, h.stderr())
			}
			if got := keysOf(b.lastExtras); got != "pin_proof,transaction" {
				t.Errorf("POST /auth/sep10 fields: %s", got)
			}
		})
	}
}

// A refusal of SIGN_AUTH_384 other than 0x623D is the outcome of the sign-in:
// the P-384 signature is never silently dropped.
func TestCardLoginNeverDropsARefusedP384Signature(t *testing.T) {
	for _, sw := range []uint16{0x6985, 0x6F00, 0x6A86} {
		h, _, b, spec := cardHarness(t, func(c *cardtest.Card, _ *cardBridge) { c.Force[0x3D00] = sw })
		if code := h.run("login", "--card", spec, "--no-sep10"); code != 1 {
			t.Fatalf("SW %04X: exit = %d: %s", sw, code, h.stderr())
		}
		if b.legacyPosts != 0 || !strings.Contains(h.stderr(), "SIGN_AUTH_384 P1=00") || !strings.Contains(h.stderr(), strings.ToUpper(hex.EncodeToString([]byte{byte(sw >> 8), byte(sw)}))) {
			t.Errorf("SW %04X: posts %d\n%s", sw, b.legacyPosts, h.stderr())
		}
		if creds, _ := h.store(t).Load(); creds != nil {
			t.Errorf("SW %04X: credentials stored", sw)
		}
	}
	// The PIN proof's twin, on both mechanisms.
	for _, args := range [][]string{{"--no-sep10", "--pin"}, {"--pin"}} {
		h, _, b, spec := cardHarness(t, func(c *cardtest.Card, _ *cardBridge) { c.Force[0x3D01] = 0x6985 })
		h.env[config.EnvCardPIN] = "1234"
		if code := h.run(append([]string{"login", "--card", spec}, args...)...); code != 1 {
			t.Fatalf("%v: exit = %d: %s", args, code, h.stderr())
		}
		if b.legacyPosts != 0 || b.sep10Posts != 0 || !strings.Contains(h.stderr(), "SIGN_AUTH_384 P1=01") {
			t.Errorf("%v: legacy posts %d, sep10 posts %d\n%s", args, b.legacyPosts, b.sep10Posts, h.stderr())
		}
	}
}

// The stub bridge's rule is the bridge's (cardkey.rs CardSigningKey::presented):
// a card row with an authentication key is verified under the P-384 fields
// only. A client that sends only the P-256 signature for such a card is
// refused: there is no downgrade.
func TestARegisteredCardIsVerifiedUnderItsP384KeyOnly(t *testing.T) {
	// The card answers 0x623D to SIGN_AUTH_384, so only the P-256 signature
	// is sent; the bridge has the key registered and refuses.
	h, _, b, spec := cardHarness(t, func(c *cardtest.Card, b *cardBridge) {
		c.Force[0x3D00] = 0x623D
		b.authRegistered = true
	})
	if code := h.run("login", "--card", spec, "--no-sep10"); code != 1 {
		t.Fatalf("exit = %d: %s", code, h.stderr())
	}
	if b.legacyPosts != 1 || keysOf(b.lastExtras) != "card_id,signature" || !strings.Contains(h.stderr(), "401") {
		t.Errorf("posts %d, fields %s\n%s", b.legacyPosts, keysOf(b.lastExtras), h.stderr())
	}
	// A PIN proof offered only under the P-256 key refuses the sign-in
	// rather than being dropped: SEP-10 with the proof's twin missing.
	h, _, b, spec = cardHarness(t, func(c *cardtest.Card, b *cardBridge) {
		c.Force[0x3D01] = 0x623D
		b.authRegistered = true
	})
	h.env[config.EnvCardPIN] = "1234"
	if code := h.run("login", "--card", spec, "--pin"); code != 0 {
		// 401 at the web-auth endpoint is one of the three fallback cases:
		// the legacy challenge is tried, and refused the same way.
		if b.sep10Posts != 1 || b.legacyPosts != 1 {
			t.Errorf("sep10 posts %d, legacy posts %d\n%s", b.sep10Posts, b.legacyPosts, h.stderr())
		}
	} else {
		t.Errorf("a PIN proof under the P-256 key alone signed in a card with a registered key:\n%s", h.stderr())
	}
	// And the other way round: a bridge without the key does not look at the
	// P-384 fields, so a card with the key still signs in (covered by
	// TestCardLoginSendsBothSignatures) and a wrong P-384 signature changes
	// nothing there.
	ok, offered := (&cardBridge{card: cardtest.New(t)}).verifyECDSA("IMPALA-AUTH:", make([]byte, 32), "", "3006020101020101")
	if ok || !offered {
		t.Errorf("a P-384 signature alone for a card without a registered key: ok=%v offered=%v", ok, offered)
	}
}

// ── card info ──────────────────────────────────────────────────────────

func TestCardInfoShowsTheAuthKey(t *testing.T) {
	c := cardtest.New(t)
	h := newHarness(t, "", nil)
	if code := h.run("card", "info", "--card", c.Start(t), "--json"); code != 0 {
		t.Fatalf("exit = %d: %s", code, h.stderr())
	}
	var got struct {
		AuthKey *cardInfoAuth `json:"auth_key"`
	}
	if err := json.Unmarshal([]byte(h.stdout()), &got); err != nil {
		t.Fatal(err)
	}
	if got.AuthKey == nil || got.AuthKey.Alg != "p384" || got.AuthKey.PublicKey != hex.EncodeToString(c.AuthPub()) || !got.AuthKey.Bound {
		t.Errorf("auth_key %+v\n%s", got.AuthKey, h.stdout())
	}
	h = newHarness(t, "", nil)
	if code := h.run("card", "info", "--card", c.Start(t)); code != 0 ||
		!strings.Contains(h.stdout(), "P-384 key:           "+hex.EncodeToString(c.AuthPub())+" (bound to the card key") {
		t.Errorf("exit = %d:\n%s", code, h.stdout())
	}
	for _, l := range c.Log() {
		if strings.HasPrefix(l, "SIGN_") {
			t.Errorf("card info sent %s", l)
		}
	}
	// No key: null, and an applet 0.4 card is not asked.
	for name, c := range map[string]*cardtest.Card{
		"without P-384": cardtest.New(t).WithoutP384(),
		"applet 0.4":    func() *cardtest.Card { c := cardtest.New(t); c.Minor = 4; return c }(),
	} {
		h := newHarness(t, "", nil)
		if code := h.run("card", "info", "--card", c.Start(t), "--json"); code != 0 {
			t.Fatalf("%s: exit = %d: %s", name, code, h.stderr())
		}
		var raw map[string]any
		_ = json.Unmarshal([]byte(h.stdout()), &raw)
		if v, ok := raw["auth_key"]; !ok || v != nil {
			t.Errorf("%s: auth_key = %v", name, v)
		}
		if name == "applet 0.4" && c.Received("GET_AUTH_KEY") {
			t.Errorf("%s: asked for a key", name)
		}
	}
	// A card under a P-384 issuer names the curve.
	p := cardtest.New(t)
	p.IssuerPub = append([]byte{0x04}, make([]byte, 96)...)
	h = newHarness(t, "", nil)
	if code := h.run("card", "info", "--card", p.Start(t)); code != 0 || !strings.Contains(h.stdout(), "Issuer curve:        p384") {
		t.Errorf("exit = %d:\n%s", code, h.stdout())
	}
}

// ── card issuer ────────────────────────────────────────────────────────

func TestCardIssuerShowsTheCurve(t *testing.T) {
	for want, setup := range map[string]func(*issueBridge){
		"Curve:               p256 (ECDSA P-256":  nil,
		"Curve:               p384 (ECDSA P-384":  p384Issuer,
		"Curve:               p256 (not reported": func(b *issueBridge) { b.oldBridge = true },
	} {
		h, b := issuerHarness(t, setup)
		delete(h.env, config.EnvToken)
		if code := h.run("card", "issuer", "show"); code != 0 || !strings.Contains(h.stdout(), want) || !strings.Contains(h.stdout(), b.issuerHex) {
			t.Errorf("exit = %d, want %q:\n%s", code, want, h.stdout())
		}
	}
	h, _ := issuerHarness(t, p384Issuer)
	if code := h.run("card", "issuer", "show", "--json"); code != 0 || !strings.Contains(h.stdout(), `"alg": "p384"`) {
		t.Errorf("json exit = %d:\n%s", code, h.stdout())
	}
}

func TestCardIssuerGenerateAlg(t *testing.T) {
	t.Run("--alg p384", func(t *testing.T) {
		h, b := issuerHarness(t, func(b *issueBridge) { b.configured = false })
		if code := h.run("card", "issuer", "generate", "--alg", "p384"); code != 0 {
			t.Fatalf("exit = %d:\n%s", code, h.stderr())
		}
		if len(b.generate) != 1 || b.generate[0] != `{"alg":"p384"}` || len(b.issuerHex) != 194 ||
			!strings.Contains(h.stdout(), "p384 (ECDSA P-384") || !strings.Contains(h.stdout(), b.issuerHex) ||
			!strings.Contains(h.stderr(), "certifies only applet 0.5 cards with P-384") {
			t.Errorf("bodies %v:\n%s\n%s", b.generate, h.stdout(), h.stderr())
		}
	})
	t.Run("--alg p256 names the curve; no flag leaves it to the bridge", func(t *testing.T) {
		h, b := issuerHarness(t, func(b *issueBridge) { b.configured = false })
		if code := h.run("card", "issuer", "generate", "--alg", "p256"); code != 0 {
			t.Fatalf("exit = %d:\n%s", code, h.stderr())
		}
		if len(b.generate) != 1 || b.generate[0] != `{"alg":"p256"}` || len(b.issuerHex) != 130 || !strings.Contains(h.stdout(), "p256 (ECDSA P-256") {
			t.Errorf("bodies %v:\n%s", b.generate, h.stdout())
		}
		h, b = issuerHarness(t, func(b *issueBridge) { b.configured = false })
		if code := h.run("card", "issuer", "generate"); code != 0 || len(b.generate) != 1 || b.generate[0] != "{}" || len(b.issuerHex) != 130 {
			t.Errorf("exit = %d, bodies %v", code, b.generate)
		}
	})
	t.Run("a rotation to P-384", func(t *testing.T) {
		h, b := issuerHarness(t, nil)
		old := b.fingerprint
		if code := h.run("card", "issuer", "generate", "--rotate", "--alg", "p384", "--confirm-phrase", "replace card-issuer testnet", "--json"); code != 0 {
			t.Fatalf("exit = %d:\n%s", code, h.stderr())
		}
		want := `{"alg":"p384","confirm_phrase":"replace card-issuer testnet","confirm_supersede":"` + old + `"}`
		if len(b.generate) != 1 || b.generate[0] != want || !strings.Contains(h.stdout(), `"alg": "p384"`) || len(b.issuerHex) != 194 {
			t.Errorf("bodies %v:\n%s", b.generate, h.stdout())
		}
	})
	t.Run("an unknown curve", func(t *testing.T) {
		h, b := issuerHarness(t, func(b *issueBridge) { b.configured = false })
		if code := h.run("card", "issuer", "generate", "--alg", "p521"); code != 2 || len(b.generate) != 0 ||
			!strings.Contains(h.stderr(), "--alg must be p256 or p384") {
			t.Errorf("exit = %d, bodies %v:\n%s", code, b.generate, h.stderr())
		}
	})
	t.Run("a bridge that ignores alg generated a P-256 key", func(t *testing.T) {
		h, b := issuerHarness(t, func(b *issueBridge) { b.configured = false; b.oldBridge = true })
		code := h.run("card", "issuer", "generate", "--alg", "p384")
		if code != 1 || len(b.generate) != 1 || !strings.Contains(h.stderr(), "generated a p256 issuer key") ||
			!strings.Contains(h.stderr(), "not the p384 key asked for") || !strings.Contains(h.stdout(), b.fingerprint) {
			t.Errorf("exit = %d:\n%s\n%s", code, h.stdout(), h.stderr())
		}
	})
}

// card.IssuerAlgP384 is the name the bridge uses.
func TestIssuerAlgNamesAreTheBridges(t *testing.T) {
	if card.IssuerAlgP256 != "p256" || card.IssuerAlgP384 != "p384" {
		t.Error("issuer alg names")
	}
}
