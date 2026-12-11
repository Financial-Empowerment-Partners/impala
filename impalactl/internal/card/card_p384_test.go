package card_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"strings"
	"testing"

	"impalactl/internal/card"
	"impalactl/internal/card/cardtest"
)

// Applet 0.5 / P-384 (docs/pqc-p384.md §4 and §5): the host's commands and
// parsers against the fake card. Signatures are verified here with
// crypto/ecdsa directly, not with the host's own verifier.

func verify256(t *testing.T, pub, msg, sig []byte) bool {
	t.Helper()
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(k, h[:], sig)
}

func verify384(t *testing.T, pub, msg, sig []byte) bool {
	t.Helper()
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), pub)
	if err != nil {
		t.Fatal(err)
	}
	h := sha512.Sum384(msg)
	return ecdsa.VerifyASN1(k, h[:], sig)
}

func TestParsePersonalizationTellsTheLayoutByLength(t *testing.T) {
	key65 := append([]byte{0x04}, bytes.Repeat([]byte{0x11}, 64)...)
	key97 := append([]byte{0x04}, bytes.Repeat([]byte{0x22}, 96)...)
	der := func(n int) []byte { // a DER-shaped slot content of n bytes
		out := bytes.Repeat([]byte{0x33}, n)
		out[0], out[1] = 0x30, byte(n-2)
		return out
	}
	head := func(n int) []byte {
		d := make([]byte, n)
		d[0], d[1] = card.StatePersonalized, card.FlagInitialized|card.FlagProgramBound|card.FlagPersonalized
		copy(d[2:18], bytes.Repeat([]byte{0xA0}, 16))
		copy(d[18:22], "USDC")
		return d
	}

	legacy := head(159)
	copy(legacy[22:87], key65)
	copy(legacy[87:159], der(71))
	p, err := card.ParsePersonalization(legacy)
	if err != nil || p.Wide || p.IssuerAlg != card.IssuerAlgP256 || !bytes.Equal(p.IssuerPubKey, key65) ||
		!bytes.Equal(p.CertificateDER, der(71)) || p.CertVersion() != 0x01 || !p.Certificate {
		t.Errorf("legacy layout: %+v, %v", p, err)
	}

	wide256 := head(224)
	wide256[22] = 0x01
	copy(wide256[23:120], key65)
	copy(wide256[120:224], der(72))
	p, err = card.ParsePersonalization(wide256)
	if err != nil || !p.Wide || p.IssuerAlg != card.IssuerAlgP256 || !bytes.Equal(p.IssuerPubKey, key65) ||
		!bytes.Equal(p.CertificateDER, der(72)) || p.CertVersion() != 0x01 {
		t.Errorf("wide layout, P-256 issuer: %+v, %v", p, err)
	}

	wide384 := head(224)
	wide384[22] = 0x02
	copy(wide384[23:120], key97)
	copy(wide384[120:224], der(104))
	p, err = card.ParsePersonalization(wide384)
	if err != nil || !p.Wide || p.IssuerAlg != card.IssuerAlgP384 || !bytes.Equal(p.IssuerPubKey, key97) ||
		!bytes.Equal(p.CertificateDER, der(104)) || p.CertVersion() != 0x02 {
		t.Errorf("wide layout, P-384 issuer: %+v, %v", p, err)
	}

	unbound := head(224)
	p, err = card.ParsePersonalization(unbound)
	if err != nil || !p.Wide || p.IssuerAlg != "" || p.IssuerPubKey != nil || p.Certificate || p.CertVersion() != 0x01 {
		t.Errorf("wide layout, no issuer: %+v, %v", p, err)
	}

	unknown := head(224)
	unknown[22] = 0x03
	if _, err := card.ParsePersonalization(unknown); err == nil || !strings.Contains(err.Error(), "unknown issuer algorithm 0x03") {
		t.Errorf("an unknown issuer algorithm: %v", err)
	}
	for _, n := range []int{0, 158, 160, 223, 225} {
		if _, err := card.ParsePersonalization(make([]byte, n)); err == nil {
			t.Errorf("%d bytes parsed", n)
		}
	}
}

func TestTrimDERTakesBothSlotSizes(t *testing.T) {
	sig := bytes.Repeat([]byte{0x01}, 104)
	sig[0], sig[1] = 0x30, 102
	slot := make([]byte, 104)
	copy(slot, sig[:70])
	slot[1] = 68
	if got, err := card.TrimDER(slot); err != nil || len(got) != 70 {
		t.Errorf("a 70-byte signature in a 104-byte slot: %d bytes, %v", len(got), err)
	}
	if got, err := card.TrimDER(sig); err != nil || len(got) != 104 {
		t.Errorf("a full 104-byte slot: %d bytes, %v", len(got), err)
	}
	if _, err := card.TrimDER(append(sig, 0)); err == nil {
		t.Error("a 105-byte slot was trimmed")
	}
	long := make([]byte, 104)
	long[0], long[1] = 0x30, 103
	if _, err := card.TrimDER(long); err == nil {
		t.Error("a DER length past the slot was trimmed")
	}
}

func TestGetPersonalizationAsksForTheWideLayout(t *testing.T) {
	c := cardtest.New(t)
	cd := open(t, c)
	p, err := cd.GetPersonalization()
	if err != nil || !p.Wide || !p.Personalized() {
		t.Fatalf("applet 0.5: %+v, %v", p, err)
	}
	// An applet 0.4 card ignores P1 and answers the legacy 159 bytes.
	old := cardtest.New(t)
	old.Minor = 4
	cd = open(t, old)
	p, err = cd.GetPersonalization()
	if err != nil || p.Wide || !p.Personalized() {
		t.Fatalf("applet 0.4: %+v, %v", p, err)
	}
	for _, c := range []*cardtest.Card{c, old} {
		if log := c.Log(); log[len(log)-1] != "GET_PERSONALIZATION P1=02" {
			t.Errorf("sent %s", log[len(log)-1])
		}
	}
}

func TestGetAuthKeyAndItsCrossSignatures(t *testing.T) {
	c := cardtest.New(t)
	cd := open(t, c)
	k, err := cd.GetAuthKey()
	if err != nil || k == nil {
		t.Fatalf("GET_AUTH_KEY: %v, %v", k, err)
	}
	if !bytes.Equal(k.PublicKey, c.AuthPub()) || len(k.PublicKey) != 97 || !k.Bound() {
		t.Fatalf("key %x bound %v", k.PublicKey, k.Bound())
	}
	if len(k.BindingSig) > 72 || len(k.ProofSig) > 104 || int(k.BindingSig[1])+2 != len(k.BindingSig) || int(k.ProofSig[1])+2 != len(k.ProofSig) {
		t.Errorf("the signatures are not trimmed DER: %d and %d bytes", len(k.BindingSig), len(k.ProofSig))
	}
	binding, err := card.AuthBindingMessage(c.Account[:], c.CardID[:], k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := card.AuthProofMessage(c.Account[:], c.CardID[:], c.ECPub())
	if err != nil {
		t.Fatal(err)
	}
	if !verify256(t, c.ECPub(), binding, k.BindingSig) {
		t.Error("the binding signature does not verify under the card's P-256 key over AKEY_A")
	}
	if !verify384(t, k.PublicKey, proof, k.ProofSig) {
		t.Error("the proof signature does not verify under the authentication key over AKEY_B")
	}
	// Each signature is over its own message and under its own key.
	if verify256(t, c.ECPub(), proof, k.BindingSig) || verify384(t, k.PublicKey, binding, k.ProofSig) {
		t.Error("a cross-signature verifies over the other message")
	}
	if got := c.Count("GET_AUTH_KEY"); got != 2 {
		t.Errorf("%d GET_AUTH_KEY commands, want key then proof", got)
	}

	// A card on a platform without P-384 answers 0x623D: no key, and the
	// proof is not asked for.
	none := cardtest.New(t).WithoutP384()
	cd = open(t, none)
	if k, err := cd.GetAuthKey(); k != nil || err != nil {
		t.Errorf("a card without P-384: %v, %v", k, err)
	}
	if log := none.Log(); none.Count("GET_AUTH_KEY") != 1 || log[len(log)-1] != "GET_AUTH_KEY P1=00" {
		t.Errorf("commands: %v", log)
	}

	// An applet 0.4 card answers 0x6D00 to the command; ReadIdentity does not
	// send it at all.
	old := cardtest.New(t)
	old.Minor = 4
	cd = open(t, old)
	if k, err := cd.GetAuthKey(); k != nil || err != nil || old.Count("GET_AUTH_KEY") != 1 {
		t.Errorf("applet 0.4: %v, %v", k, err)
	}
	id, err := card.ReadIdentity(cd)
	if err != nil || id.AuthKey != nil || old.Count("GET_AUTH_KEY") != 1 {
		t.Errorf("ReadIdentity on applet 0.4: %+v, %v, log %v", id, err, old.Log())
	}

	// A refusal that is not "no key" is an error.
	broken := cardtest.New(t)
	broken.Force[0x3C01] = 0x6F00
	cd = open(t, broken)
	if _, err := cd.GetAuthKey(); card.SWOf(err) != 0x6F00 {
		t.Errorf("a refused proof read: %v", err)
	}
}

func TestReadIdentityCarriesTheAuthKey(t *testing.T) {
	c := cardtest.New(t)
	cd := open(t, c)
	id, err := card.ReadIdentity(cd)
	if err != nil {
		t.Fatal(err)
	}
	if id.AuthKey == nil || !bytes.Equal(id.AuthKey.PublicKey, c.AuthPub()) || !id.Personalization.Wide {
		t.Errorf("identity %+v", id)
	}
	// The SDK's order (CardIdentity.read): the authentication key last.
	want := "SELECT P1=04 GET_VERSION P1=00 GET_PERSONALIZATION P1=02 GET_USER_DATA P1=00 GET_EC_PUB_KEY P1=00 GET_AUTH_KEY P1=00 GET_AUTH_KEY P1=01"
	if got := strings.Join(c.Log(), " "); got != want {
		t.Errorf("commands:\n got %s\nwant %s", got, want)
	}
	none := cardtest.New(t).WithoutP384()
	id, err = card.ReadIdentity(open(t, none))
	if err != nil || id.AuthKey != nil {
		t.Errorf("a card without P-384: %+v, %v", id, err)
	}
}

func TestAnInitializedCardHasAKeyAndNoCrossSignaturesYet(t *testing.T) {
	c := cardtest.NewBlank(t)
	c.Flags &^= cardtest.FlagEnforce
	cd := open(t, c)
	if k, err := cd.GetAuthKey(); k != nil || err != nil {
		t.Fatalf("before INITIALIZE: %v, %v (the card answers 0x623D)", k, err)
	}
	if err := cd.Initialize(rand.Reader); err != nil {
		t.Fatal(err)
	}
	k, err := cd.GetAuthKey()
	if err != nil || k == nil || k.Bound() || k.BindingSig != nil || k.ProofSig != nil {
		t.Fatalf("after INITIALIZE: %+v, %v", k, err)
	}
	uv, err := cd.GetUserVerification()
	if err != nil || uv == nil || !uv.AuthKey {
		t.Errorf("the policy byte reports the key from INITIALIZE on: %+v, %v", uv, err)
	}
	// Not personalized: neither key signs a challenge.
	if _, err := cd.SignAuth384(make([]byte, 32), false); card.SWOf(err) != 0x6234 {
		t.Errorf("SIGN_AUTH_384 before PERSONALIZE: %v", err)
	}
}

func TestSignAuthBothIsTheWholeRule(t *testing.T) {
	challenge := make([]byte, 32)
	_, _ = rand.Read(challenge)
	msg := func(c *cardtest.Card, tag string) []byte {
		return append(append([]byte(tag), c.Account[:]...), challenge...)
	}

	t.Run("a card with the key signs twice, P-256 first", func(t *testing.T) {
		c := cardtest.New(t)
		cd := open(t, c)
		uv, err := cd.GetUserVerification()
		if err != nil || !uv.AuthKey {
			t.Fatalf("policy: %+v, %v", uv, err)
		}
		p256, p384, err := cd.SignAuthBoth(challenge, false, uv.AuthKey)
		if err != nil {
			t.Fatal(err)
		}
		if !verify256(t, c.ECPub(), msg(c, "IMPALA-AUTH:"), p256) || !verify384(t, c.AuthPub(), msg(c, "IMPALA-AUTH:"), p384) {
			t.Error("a sign-in signature does not verify over IMPALA-AUTH: ‖ account ‖ challenge")
		}
		if len(p384) > 104 {
			t.Errorf("the P-384 signature is %d bytes", len(p384))
		}
		log := c.Log()
		if got := strings.Join(log[len(log)-2:], " "); got != "SIGN_AUTH P1=00 SIGN_AUTH_384 P1=00" {
			t.Errorf("commands: %s", got)
		}
		// The PIN proof the same way, only while the PIN is verified.
		if _, _, err := cd.SignAuthBoth(challenge, true, true); card.SWOf(err) != 0x6690 {
			t.Errorf("a PIN proof without VERIFY_PIN: %v", err)
		}
		if err := cd.VerifyUserPIN("1234"); err != nil {
			t.Fatal(err)
		}
		p256, p384, err = cd.SignAuthBoth(challenge, true, true)
		if err != nil {
			t.Fatal(err)
		}
		if !verify256(t, c.ECPub(), msg(c, "IMPALA-APIN:"), p256) || !verify384(t, c.AuthPub(), msg(c, "IMPALA-APIN:"), p384) {
			t.Error("a PIN proof does not verify over IMPALA-APIN: ‖ account ‖ challenge")
		}
		if verify384(t, c.AuthPub(), msg(c, "IMPALA-AUTH:"), p384) {
			t.Error("the PIN proof stands in for the sign-in signature")
		}
		log = c.Log()
		if got := strings.Join(log[len(log)-2:], " "); got != "SIGN_AUTH P1=01 SIGN_AUTH_384 P1=01" {
			t.Errorf("commands: %s", got)
		}
	})

	t.Run("a card without the key signs once", func(t *testing.T) {
		for name, c := range map[string]*cardtest.Card{
			"no P-384":   cardtest.New(t).WithoutP384(),
			"applet 0.4": func() *cardtest.Card { c := cardtest.New(t); c.Minor = 4; return c }(),
		} {
			cd := open(t, c)
			uv, err := cd.GetUserVerification()
			if err != nil || uv.AuthKey {
				t.Fatalf("%s: policy %+v, %v", name, uv, err)
			}
			p256, p384, err := cd.SignAuthBoth(challenge, false, uv.AuthKey)
			if err != nil || p384 != nil || !verify256(t, c.ECPub(), msg(c, "IMPALA-AUTH:"), p256) {
				t.Errorf("%s: %x, %x, %v", name, p256, p384, err)
			}
			if c.Received("SIGN_AUTH_384") {
				t.Errorf("%s: the card was asked for a P-384 signature", name)
			}
		}
	})

	t.Run("0x623D means no P-384 signature", func(t *testing.T) {
		c := cardtest.New(t).WithoutP384()
		cd := open(t, c)
		p256, p384, err := cd.SignAuthBoth(challenge, false, true)
		if err != nil || p384 != nil || p256 == nil || !c.Received("SIGN_AUTH_384") {
			t.Errorf("%x, %x, %v", p256, p384, err)
		}
	})

	t.Run("any other refusal is an error, never a dropped signature", func(t *testing.T) {
		for _, sw := range []uint16{0x6985, 0x6690, 0x6A86, 0x6D00, 0x6F00, 0x6687} {
			c := cardtest.New(t)
			c.Force[0x3D00] = sw
			cd := open(t, c)
			p256, p384, err := cd.SignAuthBoth(challenge, false, true)
			if card.SWOf(err) != sw || p256 != nil || p384 != nil {
				t.Errorf("SW %04X: %x, %x, %v", sw, p256, p384, err)
			}
		}
		// A refusal of the P-256 signature is the error, and the P-384 one is
		// not asked for.
		c := cardtest.New(t)
		c.Force[0x2500] = 0x6985
		cd := open(t, c)
		if _, _, err := cd.SignAuthBoth(challenge, false, true); card.SWOf(err) != 0x6985 || c.Received("SIGN_AUTH_384") {
			t.Errorf("a refused SIGN_AUTH: %v, log %v", err, c.Log())
		}
	})

	t.Run("challenge bounds", func(t *testing.T) {
		cd := open(t, cardtest.New(t))
		for _, n := range []int{7, 65} {
			if _, err := cd.SignAuth384(make([]byte, n), false); err == nil {
				t.Errorf("a %d-byte challenge was sent", n)
			}
		}
	})
}

// personalizable is a blank card on custom SCP03 keys, initialized through
// the host, with an open channel: ready for PERSONALIZE.
func personalizable(t *testing.T, c *cardtest.Card) (*card.Card, *card.SecureChannel) {
	t.Helper()
	var raw [48]byte
	_, _ = rand.Read(raw[:])
	c.InstallKeys(raw)
	cd := open(t, c)
	if err := cd.Initialize(rand.Reader); err != nil {
		t.Fatal(err)
	}
	keys, err := card.ParseSCP03Keys(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	sc, err := cd.OpenSecureChannel(&keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sc.Close)
	return cd, sc
}

type testIssuer struct {
	key *ecdsa.PrivateKey
	pub []byte
}

func newIssuer(t *testing.T, curve elliptic.Curve) testIssuer {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := k.PublicKey.ECDH()
	return testIssuer{k, pub.Bytes()}
}

// certify signs the CERT message of the given version with the hash of the
// issuer's curve.
func (i testIssuer) certify(t *testing.T, version byte, program, account, tag, cardPub []byte) []byte {
	t.Helper()
	msg, err := card.CertMessage(version, program, account, tag, cardPub)
	if err != nil {
		t.Fatal(err)
	}
	var digest []byte
	if i.key.Curve == elliptic.P384() {
		h := sha512.Sum384(msg)
		digest = h[:]
	} else {
		h := sha256.Sum256(msg)
		digest = h[:]
	}
	sig, err := ecdsa.SignASN1(rand.Reader, i.key, digest)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestPersonalizeUnderAP384Issuer(t *testing.T) {
	account := bytes.Repeat([]byte{0x6F}, 16)
	program := bytes.Repeat([]byte{0xA7}, 16)
	tag, _ := card.CurrencyTag("USDC")
	identity, err := card.IdentityPart(account, tag, program, 3)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a version-2 certificate under the P-384 key", func(t *testing.T) {
		c := cardtest.NewBlank(t)
		cd, sc := personalizable(t, c)
		issuer := newIssuer(t, elliptic.P384())
		cert := issuer.certify(t, card.CertVersionP384, program, account, tag, c.ECPub())
		if err := sc.Personalize(identity, issuer.pub, cert); err != nil {
			t.Fatal(err)
		}
		p, err := cd.GetPersonalization()
		if err != nil {
			t.Fatal(err)
		}
		if !p.Wide || p.IssuerAlg != card.IssuerAlgP384 || !bytes.Equal(p.IssuerPubKey, issuer.pub) ||
			!bytes.Equal(p.CertificateDER, cert) || p.CertVersion() != card.CertVersionP384 || !p.Personalized() {
			t.Errorf("read-back %+v", p)
		}
		// The cross-signatures are over the account just personalized.
		k, err := cd.GetAuthKey()
		if err != nil || k == nil || !k.Bound() {
			t.Fatalf("GET_AUTH_KEY: %+v, %v", k, err)
		}
		var cardID [16]byte
		c.With(func(c *cardtest.Card) { cardID = c.CardID })
		binding, _ := card.AuthBindingMessage(account, cardID[:], k.PublicKey)
		proof, _ := card.AuthProofMessage(account, cardID[:], c.ECPub())
		if !verify256(t, c.ECPub(), binding, k.BindingSig) || !verify384(t, k.PublicKey, proof, k.ProofSig) {
			t.Error("the cross-signatures do not verify over the personalized account")
		}
	})

	t.Run("a certificate of the other kind does not verify", func(t *testing.T) {
		// Version 0x01 signed with the P-384 key, and a P-256 certificate
		// offered under a P-384 key.
		c := cardtest.NewBlank(t)
		_, sc := personalizable(t, c)
		issuer := newIssuer(t, elliptic.P384())
		v1 := issuer.certify(t, card.CertVersionP256, program, account, tag, c.ECPub())
		if err := sc.Personalize(identity, issuer.pub, v1); card.SWOf(err) != 0x6677 {
			t.Errorf("a version-1 message under a P-384 issuer: %v", err)
		}
		other := newIssuer(t, elliptic.P256())
		p256cert := other.certify(t, card.CertVersionP256, program, account, tag, c.ECPub())
		if err := sc.Personalize(identity, issuer.pub, p256cert); card.SWOf(err) != 0x6677 {
			t.Errorf("a P-256 certificate under a P-384 issuer: %v", err)
		}
		// And a 104-byte certificate does not fit a P-256 issuer's part C.
		v2 := issuer.certify(t, card.CertVersionP384, program, account, tag, c.ECPub())
		if len(v2) > 72 {
			if err := sc.Personalize(identity, other.pub, v2); card.SWOf(err) != 0x6700 {
				t.Errorf("a %d-byte certificate under a P-256 issuer: %v", len(v2), err)
			}
		}
		c.With(func(c *cardtest.Card) {
			if c.Flags&cardtest.FlagPersonalized != 0 {
				t.Error("the card was personalized")
			}
		})
	})

	t.Run("a card without P-384 refuses the key with 0x623D", func(t *testing.T) {
		c := cardtest.NewBlank(t).WithoutP384()
		_, sc := personalizable(t, c)
		issuer := newIssuer(t, elliptic.P384())
		cert := issuer.certify(t, card.CertVersionP384, program, account, tag, c.ECPub())
		err := sc.Personalize(identity, issuer.pub, cert)
		if card.SWOf(err) != card.SWAuthKeyMissing || !strings.Contains(err.Error(), "PERSONALIZE P1=02") {
			t.Errorf("part B on a card without P-384: %v", err)
		}
		if c.Received("PERSONALIZE P1=03") {
			t.Error("part C was sent after part B was refused")
		}
		// Under a P-256 issuer the same card personalizes, and has no key.
		p256 := newIssuer(t, elliptic.P256())
		if err := sc.Personalize(identity, p256.pub, p256.certify(t, card.CertVersionP256, program, account, tag, c.ECPub())); err != nil {
			t.Fatalf("under a P-256 issuer: %v", err)
		}
	})

	t.Run("an applet 0.4 card takes only a 65-byte key", func(t *testing.T) {
		c := cardtest.NewBlank(t)
		c.Minor = 4
		_, sc := personalizable(t, c)
		issuer := newIssuer(t, elliptic.P384())
		cert := issuer.certify(t, card.CertVersionP384, program, account, tag, c.ECPub())
		if err := sc.Personalize(identity, issuer.pub, cert); card.SWOf(err) != 0x6700 {
			t.Errorf("a 97-byte key on applet 0.4: %v", err)
		}
	})
}
