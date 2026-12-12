package devicekey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"impalactl/internal/sigsuite"
)

// The domain tag is a cross-stream contract (scripts/check-shared-vectors.sh
// pins the same hex on the bridge and impala-lib side).
func TestTagBytesArePinned(t *testing.T) {
	if got := hex.EncodeToString([]byte(Tag)); got != "494d50414c412d444b45593a" {
		t.Fatalf("tag hex = %s", got)
	}
	if len(Tag) != 12 {
		t.Fatalf("tag length = %d, want 12", len(Tag))
	}
	if Version != 0x01 || VersionSuited != 0x02 {
		t.Fatalf("versions = %#x, %#x", Version, VersionSuited)
	}
}

func TestPurposeBytesArePinned(t *testing.T) {
	for name, got := range map[string]byte{
		"enroll": PurposeEnroll, "step-up": PurposeStepUp,
		"card": PurposeCardSignIn, "sep10": PurposeSep10SignIn,
	} {
		want := map[string]byte{"enroll": 1, "step-up": 2, "card": 3, "sep10": 4}[name]
		if got != want {
			t.Errorf("purpose %s = %#x, want %#x", name, got, want)
		}
	}
}

const vectorAccount = "00112233-4455-6677-8899-aabbccddeeff"

// The full p256 (version 1) message for a fixed account, purpose and
// challenge, as built by the demo's independent stdlib reference
// (demo/scripts/mfa-factor.py device-message
// 00112233-4455-6677-8899-aabbccddeeff 2 07×32).
func TestMessageMatchesTheReferenceVector(t *testing.T) {
	const want = "494d50414c412d444b45593a" + "01" + "02" +
		"e34f7b59834d35a6dcb646f99b7d856df3ffbc955cece7c90714d13705703680" +
		"0707070707070707070707070707070707070707070707070707070707070707"
	msg, err := Message(sigsuite.P256, PurposeStepUp, vectorAccount, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(msg); got != want {
		t.Fatalf("message =\n%s\nwant\n%s", got, want)
	}
	if len(msg) != 12+1+1+32+32 {
		t.Fatalf("length = %d", len(msg))
	}
}

// The version 2 message (docs/pqc-p384.md §3.2) for the same account,
// purpose and challenge under p384-mldsa65; the same literal is pinned in
// the bridge, and demo/scripts/mfa-factor.py device-message … p384-mldsa65
// builds it independently.
func TestSuitedMessageMatchesTheReferenceVector(t *testing.T) {
	// One literal, on one line: scripts/check-shared-vectors.sh greps for it.
	// tag ‖ 02 ‖ 65 ‖ 02 ‖ SHA-384(account) ‖ 07 x 32.
	const want = "494d50414c412d444b45593a026502e742fbe6763496369feafa795060347c187ce29819f57635765d812546e13dfc8215f2fccc2c2b55b155fdffeef73a8a0707070707070707070707070707070707070707070707070707070707070707"
	msg, err := Message(sigsuite.P384MLDSA65, PurposeStepUp, vectorAccount, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(msg); got != want {
		t.Fatalf("message =\n%s\nwant\n%s", got, want)
	}
	if len(msg) != 12+1+1+1+48+32 {
		t.Fatalf("length = %d", len(msg))
	}
}

// Every suite but p256 uses the version 2 layout and differs from the
// others in exactly the suite id byte.
func TestSuitedMessagesDifferOnlyInTheSuiteID(t *testing.T) {
	ch := bytes.Repeat([]byte{7}, 32)
	sum := sha512.Sum384([]byte(vectorAccount))
	for _, suite := range sigsuite.All() {
		msg, err := Message(suite, PurposeStepUp, vectorAccount, ch)
		if err != nil {
			t.Fatal(err)
		}
		if suite == sigsuite.P256 {
			if len(msg) != 78 || msg[12] != 0x01 || msg[13] != PurposeStepUp {
				t.Errorf("p256 message is not the version 1 layout")
			}
			continue
		}
		want := append([]byte(Tag), 0x02, suite.ID(), PurposeStepUp)
		want = append(append(want, sum[:]...), ch...)
		if !bytes.Equal(msg, want) || len(msg) != 95 {
			t.Errorf("%s message =\n%x\nwant\n%x", suite, msg, want)
		}
	}
	if _, err := Message(sigsuite.Suite(0x03), PurposeStepUp, vectorAccount, ch); err == nil {
		t.Error("a message was built for a value that is not a suite")
	}
}

func TestMessageBindsThePurposeAndTheAccount(t *testing.T) {
	ch := bytes.Repeat([]byte{9}, 32)
	a, _ := Message(sigsuite.P256, PurposeStepUp, "acct-1", ch)
	b, _ := Message(sigsuite.P256, PurposeEnroll, "acct-1", ch)
	c, _ := Message(sigsuite.P256, PurposeStepUp, "acct-2", ch)
	if bytes.Equal(a, b) || bytes.Equal(a, c) {
		t.Fatal("purpose or account not bound into the message")
	}
	sum := sha256.Sum256([]byte("acct-1"))
	if !bytes.Equal(a[14:46], sum[:]) {
		t.Fatal("account hash is not sha256(account id utf-8)")
	}

	a2, _ := Message(sigsuite.P384, PurposeStepUp, "acct-1", ch)
	b2, _ := Message(sigsuite.P384, PurposeEnroll, "acct-1", ch)
	c2, _ := Message(sigsuite.P384, PurposeStepUp, "acct-2", ch)
	if bytes.Equal(a2, b2) || bytes.Equal(a2, c2) {
		t.Fatal("purpose or account not bound into the version 2 message")
	}
	sum2 := sha512.Sum384([]byte("acct-1"))
	if !bytes.Equal(a2[15:63], sum2[:]) || a2[14] != PurposeStepUp || a2[13] != 0x02 {
		t.Fatal("version 2 layout: account hash is not sha384(account id utf-8) at 15")
	}
}

func TestMessageRefusesAWrongChallengeLength(t *testing.T) {
	for _, suite := range sigsuite.All() {
		for _, n := range []int{0, 31, 33, 64} {
			if _, err := Message(suite, PurposeStepUp, "a", make([]byte, n)); err == nil {
				t.Errorf("%s: challenge of %d bytes accepted", suite, n)
			}
		}
		if _, err := Message(suite, PurposeStepUp, "", make([]byte, 32)); err == nil {
			t.Errorf("%s: empty account accepted", suite)
		}
	}
}

// What the bridge does for a p256 key, with the standard library alone:
// verify the hex DER signature over the rebuilt message under the 130-hex
// uncompressed public key.
func TestAssertionVerifiesLikeTheBridgeChecksIt(t *testing.T) {
	key, err := Generate(sigsuite.P256)
	if err != nil {
		t.Fatal(err)
	}
	pubHex, err := key.PublicKeyHex()
	if err != nil {
		t.Fatal(err)
	}
	if len(pubHex) != 130 || !strings.HasPrefix(pubHex, "04") {
		t.Fatalf("public key = %s", pubHex)
	}
	ch := bytes.Repeat([]byte{0xab}, 32)
	sigHex, err := key.Assert(PurposeEnroll, "acct-1", ch)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes, _ := hex.DecodeString(pubHex)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pubBytes)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := hex.DecodeString(sigHex)
	msg, _ := Message(sigsuite.P256, PurposeEnroll, "acct-1", ch)
	digest := sha256.Sum256(msg)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatal("assertion does not verify")
	}
	other, _ := Message(sigsuite.P256, PurposeStepUp, "acct-1", ch)
	d2 := sha256.Sum256(other)
	if ecdsa.VerifyASN1(pub, d2[:], sig) {
		t.Fatal("an enroll assertion verified as a step-up one")
	}
}

// Every suite's assertion verifies under internal/sigsuite, under its own
// suite and purpose only.
func TestEverySuiteAssertsAndVerifies(t *testing.T) {
	ch := bytes.Repeat([]byte{0xab}, 32)
	for _, suite := range sigsuite.All() {
		key, err := Generate(suite)
		if err != nil {
			t.Fatal(err)
		}
		if key.Suite() != suite {
			t.Fatalf("suite = %s, want %s", key.Suite(), suite)
		}
		pub, err := key.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		pubHex, _ := key.PublicKeyHex()
		if len(pub) != suite.PublicKeyLen() || pubHex != hex.EncodeToString(pub) || pubHex != strings.ToLower(pubHex) {
			t.Fatalf("%s: public key is %d bytes", suite, len(pub))
		}
		sigHex, err := key.Assert(PurposeEnroll, "acct-1", ch)
		if err != nil {
			t.Fatal(err)
		}
		if sigHex != strings.ToLower(sigHex) {
			t.Errorf("%s: signature hex is not lowercase", suite)
		}
		sig, _ := hex.DecodeString(sigHex)
		if len(sig) > suite.SignatureMaxLen() {
			t.Errorf("%s: signature is %d bytes, more than %d", suite, len(sig), suite.SignatureMaxLen())
		}
		msg, _ := Message(suite, PurposeEnroll, "acct-1", ch)
		if !suite.Verify(pub, msg, sig) {
			t.Fatalf("%s: assertion does not verify", suite)
		}
		for name, other := range map[string][]byte{
			"another purpose":   mustMessage(t, suite, PurposeStepUp, "acct-1", ch),
			"another account":   mustMessage(t, suite, PurposeEnroll, "acct-2", ch),
			"another challenge": mustMessage(t, suite, PurposeEnroll, "acct-1", bytes.Repeat([]byte{0xac}, 32)),
		} {
			if suite.Verify(pub, other, sig) {
				t.Errorf("%s: assertion verified for %s", suite, name)
			}
		}
	}
}

func mustMessage(t *testing.T, suite sigsuite.Suite, purpose byte, account string, ch []byte) []byte {
	t.Helper()
	msg, err := Message(suite, purpose, account, ch)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// Interoperability, checked without internal/sigsuite's Verify: a hybrid
// assertion is taken apart by the framing of docs/pqc-p384.md §2 and each
// half is verified on its own with the standard library, over the exact
// message bytes, with FIPS 204's lengths.
func TestAHybridAssertionVerifiesHalfByHalfWithTheStandardLibrary(t *testing.T) {
	ch := bytes.Repeat([]byte{0x5a}, 32)
	for _, c := range []struct {
		suite    sigsuite.Suite
		id       byte
		params   mldsa.Parameters
		pkLen    int
		pqSigLen int
	}{
		{sigsuite.P384MLDSA44, 0x44, mldsa.MLDSA44(), 1312, 2420},
		{sigsuite.P384MLDSA65, 0x65, mldsa.MLDSA65(), 1952, 3309},
		{sigsuite.P384MLDSA87, 0x87, mldsa.MLDSA87(), 2592, 4627},
	} {
		key, err := Generate(c.suite)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := key.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		if len(pub) != 97+c.pkLen || pub[0] != 0x04 {
			t.Fatalf("%s: public key is %d bytes", c.suite, len(pub))
		}
		sigHex, err := key.Assert(PurposeSep10SignIn, vectorAccount, ch)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := hex.DecodeString(sigHex)
		if err != nil {
			t.Fatal(err)
		}

		// The message, rebuilt here from the document.
		sum := sha512.Sum384([]byte(vectorAccount))
		msg := append([]byte("IMPALA-DKEY:"), 0x02, c.id, 0x04)
		msg = append(append(msg, sum[:]...), ch...)
		if len(msg) != 95 {
			t.Fatalf("message is %d bytes", len(msg))
		}

		// len (2, big-endian) ‖ DER ‖ ML-DSA signature.
		derLen := int(binary.BigEndian.Uint16(sig[:2]))
		if derLen < 8 || derLen > 104 || len(sig) != 2+derLen+c.pqSigLen {
			t.Fatalf("%s: DER %d bytes, signature %d bytes", c.suite, derLen, len(sig))
		}
		der, pqSig := sig[2:2+derLen], sig[2+derLen:]

		ecPub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), pub[:97])
		if err != nil {
			t.Fatal(err)
		}
		digest := sha512.Sum384(msg)
		if !ecdsa.VerifyASN1(ecPub, digest[:], der) {
			t.Errorf("%s: the ECDSA P-384/SHA-384 half does not verify", c.suite)
		}
		pqPub, err := mldsa.NewPublicKey(c.params, pub[97:])
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(pqPub, msg, pqSig, nil); err != nil {
			t.Errorf("%s: the ML-DSA half does not verify: %v", c.suite, err)
		}
		// Empty context exactly: any context fails.
		if mldsa.Verify(pqPub, msg, pqSig, &mldsa.Options{Context: "IMPALA-DKEY:"}) == nil {
			t.Errorf("%s: the ML-DSA half verified under a context", c.suite)
		}

		// Neither half is an assertion of the p384 suite: the ECDSA half
		// signs a message that carries this suite's id, not 0x02.
		p384Msg := mustMessage(t, sigsuite.P384, PurposeSep10SignIn, vectorAccount, ch)
		d384 := sha512.Sum384(p384Msg)
		if ecdsa.VerifyASN1(ecPub, d384[:], der) || sigsuite.P384.Verify(pub[:97], p384Msg, der) {
			t.Errorf("%s: the ECDSA half is a valid p384 assertion", c.suite)
		}
	}
}

func TestPrivateKeyRoundTripAndMismatch(t *testing.T) {
	for _, suite := range sigsuite.All() {
		key, _ := Generate(suite)
		pubHex, _ := key.PublicKeyHex()
		enc, seed, err := key.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if suite.IsPostQuantum() != (seed != "") || (seed != "" && len(seed) != 64) {
			t.Fatalf("%s: ML-DSA seed = %d hex characters", suite, len(seed))
		}
		back, err := Parse(suite, enc, seed, pubHex)
		if err != nil {
			t.Fatalf("%s: %v", suite, err)
		}
		if !back.Equal(key) || back.Suite() != suite {
			t.Fatalf("%s: round trip changed the key", suite)
		}
		// The parsed key signs for the same public key.
		msg := []byte("round trip")
		sigHex, _ := back.Sign(msg)
		sig, _ := hex.DecodeString(sigHex)
		pub, _ := key.PublicKey()
		if !suite.Verify(pub, msg, sig) {
			t.Fatalf("%s: the parsed key's signature does not verify", suite)
		}

		other, _ := Generate(suite)
		otherHex, _ := other.PublicKeyHex()
		if _, err := Parse(suite, enc, seed, otherHex); err == nil {
			t.Fatalf("%s: a private key was accepted under another public key", suite)
		}
		if other.Equal(key) {
			t.Fatalf("%s: two generated keys are equal", suite)
		}
		if _, err := Parse(suite, "zz", seed, pubHex); err == nil {
			t.Errorf("%s: a non-hex private key parsed", suite)
		}
	}
}

// A stored key is only ever opened under its own suite's shape.
func TestParseRefusesAKeyOfAnotherShape(t *testing.T) {
	p256, _ := Generate(sigsuite.P256)
	p256Enc, _, _ := p256.Marshal()
	p256Pub, _ := p256.PublicKeyHex()
	p384, _ := Generate(sigsuite.P384)
	p384Enc, _, _ := p384.Marshal()
	p384Pub, _ := p384.PublicKeyHex()
	h65, _ := Generate(sigsuite.P384MLDSA65)
	h65Enc, h65Seed, _ := h65.Marshal()
	h65Pub, _ := h65.PublicKeyHex()

	for name, c := range map[string]struct {
		suite          sigsuite.Suite
		enc, seed, pub string
	}{
		"a P-384 key as p256":                   {sigsuite.P256, p384Enc, "", p384Pub},
		"a P-256 key as p384":                   {sigsuite.P384, p256Enc, "", p256Pub},
		"a P-256 key as hybrid":                 {sigsuite.P384MLDSA65, p256Enc, h65Seed, h65Pub},
		"a hybrid key without its seed":         {sigsuite.P384MLDSA65, h65Enc, "", h65Pub},
		"a hybrid key with a short seed":        {sigsuite.P384MLDSA65, h65Enc, h65Seed[:62], h65Pub},
		"a hybrid key with a long seed":         {sigsuite.P384MLDSA65, h65Enc, h65Seed + "00", h65Pub},
		"a hybrid key with a non-hex seed":      {sigsuite.P384MLDSA65, h65Enc, strings.Repeat("zz", 32), h65Pub},
		"a hybrid key with another seed":        {sigsuite.P384MLDSA65, h65Enc, strings.Repeat("11", 32), h65Pub},
		"a hybrid key as another parameter set": {sigsuite.P384MLDSA44, h65Enc, h65Seed, h65Pub},
		"a hybrid key's EC half as p384":        {sigsuite.P384, h65Enc, "", h65Pub},
		"a p384 key with a stray seed":          {sigsuite.P384, p384Enc, h65Seed, p384Pub},
		"a p256 key with a stray seed":          {sigsuite.P256, p256Enc, h65Seed, p256Pub},
		"a value that is not a suite":           {sigsuite.Suite(0), p256Enc, "", p256Pub},
	} {
		if _, err := Parse(c.suite, c.enc, c.seed, c.pub); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := Generate(sigsuite.Suite(0x03)); err == nil {
		t.Error("generated a key of a value that is not a suite")
	}
}

func TestTheDefaultSuiteIsHybrid(t *testing.T) {
	if DefaultSuite != sigsuite.P384MLDSA65 || !DefaultSuite.IsPostQuantum() {
		t.Fatalf("default suite = %s", DefaultSuite)
	}
}

func TestDeclaredPlatformIsHonest(t *testing.T) {
	if UserVerification != "none" {
		t.Fatal("a file-held key must never be declared biometric")
	}
	if Platform != "impalactl" {
		t.Fatalf("platform = %q", Platform)
	}
}
