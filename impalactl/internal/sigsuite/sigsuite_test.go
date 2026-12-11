package sigsuite

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"testing"
)

// signer is a software key of a suite, written here from the suite table
// alone (internal/devicekey holds the real one).
type signer struct {
	suite Suite
	ec    *ecdsa.PrivateKey
	pq    *mldsa.PrivateKey
}

func newSigner(t *testing.T, suite Suite) *signer {
	t.Helper()
	ec, err := ecdsa.GenerateKey(suite.Curve(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &signer{suite: suite, ec: ec}
	if params, ok := suite.MLDSA(); ok {
		if s.pq, err = mldsa.GenerateKey(params); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func (s *signer) publicKey(t *testing.T) []byte {
	t.Helper()
	out, err := s.ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if s.pq != nil {
		out = append(out, s.pq.PublicKey().Bytes()...)
	}
	return out
}

func (s *signer) der(t *testing.T, msg []byte) []byte {
	t.Helper()
	der, err := ecdsa.SignASN1(rand.Reader, s.ec, s.suite.Digest(msg))
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (s *signer) sign(t *testing.T, msg []byte) []byte {
	t.Helper()
	der := s.der(t, msg)
	if s.pq == nil {
		return der
	}
	pq, err := s.pq.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return mustJoin(t, s.suite, der, pq)
}

func mustJoin(t *testing.T, suite Suite, der, pq []byte) []byte {
	t.Helper()
	sig, err := suite.JoinComposite(der, pq)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func mustSplit(t *testing.T, suite Suite, sig []byte) (der, pq []byte) {
	t.Helper()
	der, pq, err := suite.SplitComposite(sig)
	if err != nil {
		t.Fatal(err)
	}
	return der, pq
}

var hybrids = []Suite{P384MLDSA44, P384MLDSA65, P384MLDSA87}

// The table of docs/pqc-p384.md §2, literally.
func TestTheSuiteTableIsPinned(t *testing.T) {
	want := []struct {
		suite  Suite
		id     byte
		name   string
		keyLen int
		sigMax int
		pq     bool
	}{
		{P256, 0x01, "p256", 65, 72, false},
		{P384, 0x02, "p384", 97, 104, false},
		{P384MLDSA44, 0x44, "p384-mldsa44", 97 + 1312, 2 + 104 + 2420, true},
		{P384MLDSA65, 0x65, "p384-mldsa65", 97 + 1952, 2 + 104 + 3309, true},
		{P384MLDSA87, 0x87, "p384-mldsa87", 97 + 2592, 2 + 104 + 4627, true},
	}
	all := All()
	if len(all) != len(want) {
		t.Fatalf("%d suites, want %d", len(all), len(want))
	}
	for i, w := range want {
		s := all[i]
		if s != w.suite || s.ID() != w.id || s.Name() != w.name || s.String() != w.name {
			t.Errorf("suite %d = %#02x %q, want %#02x %q", i, s.ID(), s.Name(), w.id, w.name)
		}
		if s.PublicKeyLen() != w.keyLen || s.SignatureMaxLen() != w.sigMax || s.IsPostQuantum() != w.pq {
			t.Errorf("%s: key %d, signature max %d, pq %v; want %d, %d, %v",
				s, s.PublicKeyLen(), s.SignatureMaxLen(), s.IsPostQuantum(), w.keyLen, w.sigMax, w.pq)
		}
		if !s.Valid() {
			t.Errorf("%s is not valid", s)
		}
		got, err := FromName(w.name)
		if err != nil || got != s {
			t.Errorf("FromName(%q) = %v, %v", w.name, got, err)
		}
	}
	if got := Names(); len(got) != 5 || got[0] != "p256" || got[4] != "p384-mldsa87" {
		t.Errorf("names = %v", got)
	}
	if P256.PointLen() != 65 || P384.PointLen() != 97 || P384MLDSA65.PointLen() != 97 {
		t.Error("point lengths")
	}
}

func TestOnlyExactNamesAreSuites(t *testing.T) {
	for _, name := range []string{"", "P384", "p384 ", " p256", "mldsa65", "p384-mldsa", "p256-mldsa65", "ed25519"} {
		if s, err := FromName(name); err == nil {
			t.Errorf("FromName(%q) = %s", name, s)
		}
	}
	for _, s := range []Suite{0, 0x03, 0x43, 0xff} {
		if s.Valid() || s.Name() != "" || s.PublicKeyLen() != 0 || s.SignatureMaxLen() != 0 || s.Curve() != nil {
			t.Errorf("%#02x passes for a suite", byte(s))
		}
		if s.Verify([]byte{4}, []byte("m"), []byte("s")) || s.PublicKeyIsWellFormed(nil) {
			t.Errorf("%#02x verifies", byte(s))
		}
	}
}

// FIPS 204 sizes, against the standard library's own constants.
func TestMLDSAShapesMatchFIPS204(t *testing.T) {
	for _, c := range []struct {
		suite    Suite
		pk, sig  int
		wantName string
	}{
		{P384MLDSA44, 1312, 2420, "ML-DSA-44"},
		{P384MLDSA65, 1952, 3309, "ML-DSA-65"},
		{P384MLDSA87, 2592, 4627, "ML-DSA-87"},
	} {
		params, ok := c.suite.MLDSA()
		if !ok || params.PublicKeySize() != c.pk || params.SignatureSize() != c.sig || params.String() != c.wantName {
			t.Errorf("%s: %v %v", c.suite, params, ok)
		}
	}
	if mldsa.MLDSA44PublicKeySize != 1312 || mldsa.MLDSA65PublicKeySize != 1952 || mldsa.MLDSA87PublicKeySize != 2592 ||
		mldsa.MLDSA44SignatureSize != 2420 || mldsa.MLDSA65SignatureSize != 3309 || mldsa.MLDSA87SignatureSize != 4627 {
		t.Error("the standard library's ML-DSA sizes are not FIPS 204's")
	}
	for _, s := range []Suite{P256, P384} {
		if _, ok := s.MLDSA(); ok {
			t.Errorf("%s has an ML-DSA component", s)
		}
	}
}

func TestEverySuiteVerifiesItsOwnSignatureAndNothingElse(t *testing.T) {
	msg := []byte("IMPALA-TEST: a message")
	for _, suite := range All() {
		s := newSigner(t, suite)
		key, sig := s.publicKey(t), s.sign(t, msg)
		if len(key) != suite.PublicKeyLen() {
			t.Fatalf("%s: key is %d bytes", suite, len(key))
		}
		if len(sig) > suite.SignatureMaxLen() {
			t.Fatalf("%s: signature is %d bytes", suite, len(sig))
		}
		if !suite.Verify(key, msg, sig) {
			t.Fatalf("%s: its own signature does not verify", suite)
		}
		if suite.Verify(key, []byte("another message"), sig) {
			t.Errorf("%s: verified another message", suite)
		}
		if suite.Verify(newSigner(t, suite).publicKey(t), msg, sig) {
			t.Errorf("%s: verified under a stranger's key", suite)
		}
		flipped := bytes.Clone(sig)
		flipped[len(flipped)-1] ^= 1
		if suite.Verify(key, msg, flipped) {
			t.Errorf("%s: verified a damaged signature", suite)
		}
		for _, other := range All() {
			if other != suite && other.Verify(key, msg, sig) {
				t.Errorf("%s accepted a %s signature", other, suite)
			}
		}
	}
}

// The hybrid rule: either component alone is worth nothing.
func TestAHybridSignatureNeedsBothComponents(t *testing.T) {
	msg := []byte("IMPALA-TEST: hybrid")
	for _, suite := range hybrids {
		mine, theirs := newSigner(t, suite), newSigner(t, suite)
		key := mine.publicKey(t)
		der, pq := mustSplit(t, suite, mine.sign(t, msg))
		foreignDER, foreignPQ := mustSplit(t, suite, theirs.sign(t, msg))

		if !suite.Verify(key, msg, mustJoin(t, suite, der, pq)) {
			t.Fatalf("%s: rejoined signature does not verify", suite)
		}
		// A valid ECDSA half with someone else's ML-DSA half, and the reverse.
		if suite.Verify(key, msg, mustJoin(t, suite, der, foreignPQ)) {
			t.Errorf("%s: accepted with a foreign ML-DSA half", suite)
		}
		if suite.Verify(key, msg, mustJoin(t, suite, foreignDER, pq)) {
			t.Errorf("%s: accepted with a foreign ECDSA half", suite)
		}
		// A stripped signature is not a signature under the hybrid suite, and
		// the ECDSA half is not accepted for the hybrid KEY as p384.
		if suite.Verify(key, msg, der) || suite.Verify(key, msg, pq) || P384.Verify(key, msg, der) {
			t.Errorf("%s: accepted one half", suite)
		}
		// It is, as it must be, a valid P-384 signature for the point alone:
		// what keeps that from mattering is the suite id inside every signed
		// message (internal/devicekey Message).
		if !P384.Verify(key[:P384PointLen], msg, der) {
			t.Errorf("%s: the ECDSA half is not a P-384 signature", suite)
		}
	}
}

func TestCompositeFramingIsExact(t *testing.T) {
	suite := P384MLDSA44
	s := newSigner(t, suite)
	key := s.publicKey(t)
	msg := []byte("IMPALA-TEST: framing")
	good := s.sign(t, msg)
	der, pq := mustSplit(t, suite, good)

	// len (2, big-endian) ‖ DER ‖ ML-DSA signature, and nothing else.
	if int(good[0])<<8|int(good[1]) != len(der) || len(good) != 2+len(der)+2420 {
		t.Fatalf("prefix %02x%02x, DER %d bytes, total %d", good[0], good[1], len(der), len(good))
	}
	if !bytes.Equal(good[2:2+len(der)], der) || !bytes.Equal(good[2+len(der):], pq) {
		t.Fatal("components are not where the framing says")
	}
	if der[0] != 0x30 || len(der) < DERMin || len(der) > P384DERMax {
		t.Fatalf("ECDSA component is not a DER signature: % x", der[:4])
	}

	bad := map[string][]byte{
		"trailing byte":        append(bytes.Clone(good), 0),
		"one byte short":       good[:len(good)-1],
		"empty":                {},
		"one byte":             {0x00},
		"prefix only":          {0x00, 0x46},
		"prefix claims more":   append([]byte{0xff}, good[1:]...),
		"little-endian prefix": append([]byte{good[1], good[0]}, good[2:]...),
		"zero-length ECDSA":    append([]byte{0, 0}, pq...),
	}
	for name, sig := range bad {
		if suite.Verify(key, msg, sig) {
			t.Errorf("%s: verified", name)
		}
	}
	for name, sig := range map[string][]byte{
		"trailing byte": bad["trailing byte"], "one byte short": bad["one byte short"],
		"empty": bad["empty"], "one byte": bad["one byte"], "prefix claims more": bad["prefix claims more"],
	} {
		if _, _, err := suite.SplitComposite(sig); err == nil {
			t.Errorf("%s: split", name)
		}
	}
	// Join refuses components of the wrong shape, and suites with no composite.
	if _, err := suite.JoinComposite(nil, pq); err == nil {
		t.Error("joined an empty ECDSA component")
	}
	if _, err := suite.JoinComposite(make([]byte, P384DERMax+1), pq); err == nil {
		t.Error("joined an oversized ECDSA component")
	}
	if _, err := suite.JoinComposite(der, pq[:len(pq)-1]); err == nil {
		t.Error("joined a short ML-DSA component")
	}
	// An ML-DSA signature of another parameter set does not fit the frame.
	if _, err := P384MLDSA65.JoinComposite(der, pq); err == nil {
		t.Error("joined an ML-DSA-44 signature into a p384-mldsa65 composite")
	}
	if _, _, err := P384MLDSA65.SplitComposite(good); err == nil {
		t.Error("split a p384-mldsa44 composite as p384-mldsa65")
	}
	for _, plain := range []Suite{P256, P384} {
		if _, err := plain.JoinComposite(der, pq); err == nil {
			t.Errorf("%s joined a composite", plain)
		}
		if _, _, err := plain.SplitComposite(good); err == nil {
			t.Errorf("%s split a composite", plain)
		}
	}
}

func TestMalformedKeysAreRefusedBeforeTheCryptoLibrary(t *testing.T) {
	msg := []byte("m")
	for _, suite := range All() {
		s := newSigner(t, suite)
		key, sig := s.publicKey(t), s.sign(t, msg)
		compressed := bytes.Clone(key)
		compressed[0] = 0x02
		long := append(bytes.Clone(key), 0)
		for name, k := range map[string][]byte{
			"compressed tag": compressed, "short": key[:len(key)-1], "long": long, "empty": nil,
		} {
			if suite.Verify(k, msg, sig) || suite.PublicKeyIsWellFormed(k) {
				t.Errorf("%s: %s key accepted", suite, name)
			}
		}
		if !suite.PublicKeyIsWellFormed(key) {
			t.Errorf("%s: its own key is not well formed", suite)
		}
	}
	// An all-zero "point" has the right shape and is not on the curve.
	offCurve := make([]byte, P384PointLen)
	offCurve[0] = PointTag
	if !P384.PublicKeyIsWellFormed(offCurve) || P384.Verify(offCurve, msg, bytes.Repeat([]byte{0x30}, 70)) {
		t.Error("an off-curve point verified")
	}
}

// One key, one encoding: an X.509 SubjectPublicKeyInfo is not a raw key.
func TestAnX509WrappedKeyIsNotAccepted(t *testing.T) {
	msg := []byte("m")
	s := newSigner(t, P384)
	spki, err := x509.MarshalPKIXPublicKey(&s.ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if P384.Verify(spki, msg, s.sign(t, msg)) {
		t.Error("a SubjectPublicKeyInfo verified as a p384 key")
	}
}

// A parameter set is not interchangeable with another, and the ECDSA hash
// follows the suite.
func TestComponentsDoNotCrossVerify(t *testing.T) {
	msg := []byte("m")
	s := newSigner(t, P384MLDSA65)
	key := s.publicKey(t)
	_, pq := mustSplit(t, P384MLDSA65, s.sign(t, msg))
	pqKey := key[P384PointLen:]
	p65, _ := P384MLDSA65.MLDSA()
	p44, _ := P384MLDSA44.MLDSA()
	p87, _ := P384MLDSA87.MLDSA()
	if !verifyMLDSA(p65, pqKey, msg, pq) {
		t.Fatal("ML-DSA-65 half does not verify")
	}
	if verifyMLDSA(p44, pqKey, msg, pq) || verifyMLDSA(p87, pqKey, msg, pq) {
		t.Error("ML-DSA parameter sets cross-verify")
	}
	if hex.EncodeToString(P256.Digest(msg)) != "62c66a7a5dd70c3146618063c344e531e6d4b59e379808443ce962b3abd63c5a" {
		t.Error("p256 does not hash with SHA-256")
	}
	if len(P384.Digest(msg)) != 48 || len(P384MLDSA87.Digest(msg)) != 48 {
		t.Error("P-384 suites do not hash with SHA-384")
	}
}

// ML-DSA here is pure ML-DSA with an EMPTY context: a signature made with a
// context, or over a pre-hashed message, is not the suite's signature.
func TestMLDSAIsPureWithAnEmptyContext(t *testing.T) {
	msg := []byte("IMPALA-TEST: context")
	suite := P384MLDSA44
	s := newSigner(t, suite)
	key, der := s.publicKey(t), s.der(t, msg)
	withContext, err := s.pq.Sign(nil, msg, &mldsa.Options{Context: "impala"})
	if err != nil {
		t.Fatal(err)
	}
	if suite.Verify(key, msg, mustJoin(t, suite, der, withContext)) {
		t.Error("an ML-DSA signature made with a context verified")
	}
	deterministic, err := s.pq.SignDeterministic(msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !suite.Verify(key, msg, mustJoin(t, suite, der, deterministic)) {
		t.Error("a deterministic pure ML-DSA signature did not verify")
	}
}
