// Package sigsuite is impalactl's copy of the signature suite table
// (docs/pqc-p384.md §2; the reference is impala-bridge/src/sigsuite.rs).
//
//	id    name          public key                          signature
//	0x01  p256          SEC1 uncompressed, 65               DER ECDSA / SHA-256, 8..72
//	0x02  p384          SEC1 uncompressed, 97               DER ECDSA / SHA-384, 8..104
//	0x44  p384-mldsa44  P-384 point ‖ ML-DSA-44 key (1312)  composite
//	0x65  p384-mldsa65  P-384 point ‖ ML-DSA-65 key (1952)  composite
//	0x87  p384-mldsa87  P-384 point ‖ ML-DSA-87 key (2592)  composite
//
// A composite signature is
//
//	len (2, big-endian) ‖ DER ECDSA P-384/SHA-384 (len bytes) ‖ ML-DSA signature (2420 / 3309 / 4627)
//
// Both components sign the same message and both must verify. ML-DSA is
// FIPS 204 pure ML-DSA with an empty context string. Public keys are raw
// encodings with exact lengths, checked before a key reaches a crypto
// library.
//
// This package holds shapes and verification only; signing keys live in
// internal/devicekey. Bytes and names here are a cross-component contract:
// change them on every side or not at all.
package sigsuite

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Suite is a signature suite. Its value is the one-byte id that goes into
// signed messages; the zero value is not a suite.
type Suite byte

// The suites, by id.
const (
	P256        Suite = 0x01 // ECDSA P-256 / SHA-256 (every key enrolled before suites existed)
	P384        Suite = 0x02 // ECDSA P-384 / SHA-384
	P384MLDSA44 Suite = 0x44 // ECDSA P-384 / SHA-384 and ML-DSA-44, both required
	P384MLDSA65 Suite = 0x65 // ECDSA P-384 / SHA-384 and ML-DSA-65, both required
	P384MLDSA87 Suite = 0x87 // ECDSA P-384 / SHA-384 and ML-DSA-87, both required
)

// Shapes.
const (
	// PointTag is the SEC1 uncompressed point tag.
	PointTag byte = 0x04
	// P256PointLen is an uncompressed P-256 point: 04 ‖ X(32) ‖ Y(32).
	P256PointLen = 65
	// P384PointLen is an uncompressed P-384 point: 04 ‖ X(48) ‖ Y(48).
	P384PointLen = 97
	// P256DERMax is the longest DER ECDSA signature on P-256.
	P256DERMax = 72
	// P384DERMax is the longest DER ECDSA signature on P-384.
	P384DERMax = 104
	// DERMin is the shortest DER ECDSA signature accepted.
	DERMin = 8
	// CompositeLenPrefix is the length prefix of the ECDSA component in a
	// composite signature.
	CompositeLenPrefix = 2
)

// All returns every suite, in id order.
func All() []Suite {
	return []Suite{P256, P384, P384MLDSA44, P384MLDSA65, P384MLDSA87}
}

// Names returns every suite name, in id order.
func Names() []string {
	all := All()
	out := make([]string, len(all))
	for i, s := range all {
		out[i] = s.Name()
	}
	return out
}

// ID is the one-byte id that goes into signed messages.
func (s Suite) ID() byte { return byte(s) }

// Valid reports whether s is one of the suites.
func (s Suite) Valid() bool { return s.Name() != "" }

// Name is the suite's name on the wire and on disk, "" for a value that is
// not a suite.
func (s Suite) Name() string {
	switch s {
	case P256:
		return "p256"
	case P384:
		return "p384"
	case P384MLDSA44:
		return "p384-mldsa44"
	case P384MLDSA65:
		return "p384-mldsa65"
	case P384MLDSA87:
		return "p384-mldsa87"
	}
	return ""
}

// String is the name, or a description of a value that is not a suite.
func (s Suite) String() string {
	if n := s.Name(); n != "" {
		return n
	}
	return fmt.Sprintf("unknown suite %#02x", byte(s))
}

// FromName finds a suite by its exact wire name. Anything else (another
// case, surrounding space, the empty string) is not a suite.
func FromName(name string) (Suite, error) {
	for _, s := range All() {
		if s.Name() == name {
			return s, nil
		}
	}
	return 0, fmt.Errorf("%q is not a signature suite (one of: %s)", name, strings.Join(Names(), ", "))
}

// MLDSA is the suite's ML-DSA parameter set; ok is false for a suite with no
// ML-DSA component.
func (s Suite) MLDSA() (params mldsa.Parameters, ok bool) {
	switch s {
	case P384MLDSA44:
		return mldsa.MLDSA44(), true
	case P384MLDSA65:
		return mldsa.MLDSA65(), true
	case P384MLDSA87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// IsPostQuantum reports whether a signature under the suite holds against an
// adversary with a cryptographically relevant quantum computer.
func (s Suite) IsPostQuantum() bool {
	_, ok := s.MLDSA()
	return ok
}

// Curve is the curve of the suite's ECDSA component, nil for a value that
// is not a suite.
func (s Suite) Curve() elliptic.Curve {
	switch {
	case s == P256:
		return elliptic.P256()
	case s.Valid():
		return elliptic.P384()
	}
	return nil
}

// PointLen is the length of the SEC1 point at the head of the public key.
func (s Suite) PointLen() int {
	switch {
	case s == P256:
		return P256PointLen
	case s.Valid():
		return P384PointLen
	}
	return 0
}

func (s Suite) derMax() int {
	if s == P256 {
		return P256DERMax
	}
	return P384DERMax
}

// PublicKeyLen is the exact public key length in bytes.
func (s Suite) PublicKeyLen() int {
	if params, ok := s.MLDSA(); ok {
		return s.PointLen() + params.PublicKeySize()
	}
	return s.PointLen()
}

// SignatureMaxLen is the longest signature in bytes.
func (s Suite) SignatureMaxLen() int {
	if !s.Valid() {
		return 0
	}
	if params, ok := s.MLDSA(); ok {
		return CompositeLenPrefix + s.derMax() + params.SignatureSize()
	}
	return s.derMax()
}

// PublicKeyIsWellFormed reports whether publicKey has the suite's exact
// shape. It does not check that the point is on the curve; Verify does, by
// failing.
func (s Suite) PublicKeyIsWellFormed(publicKey []byte) bool {
	return s.Valid() && len(publicKey) == s.PublicKeyLen() && publicKey[0] == PointTag
}

// Digest hashes msg with the hash of the suite's ECDSA component (SHA-256
// for p256, SHA-384 for every other suite).
func (s Suite) Digest(msg []byte) []byte {
	if s == P256 {
		d := sha256.Sum256(msg)
		return d[:]
	}
	d := sha512.Sum384(msg)
	return d[:]
}

func (s Suite) verifyECDSA(point, msg, der []byte) bool {
	if len(point) != s.PointLen() || point[0] != PointTag {
		return false
	}
	if len(der) < DERMin || len(der) > s.derMax() {
		return false
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(s.Curve(), point)
	if err != nil {
		return false
	}
	return ecdsa.VerifyASN1(pub, s.Digest(msg), der)
}

func verifyMLDSA(params mldsa.Parameters, publicKey, msg, signature []byte) bool {
	if len(publicKey) != params.PublicKeySize() || len(signature) != params.SignatureSize() {
		return false
	}
	pub, err := mldsa.NewPublicKey(params, publicKey)
	if err != nil {
		return false
	}
	// nil options: pure ML-DSA, empty context.
	return mldsa.Verify(pub, msg, signature, nil) == nil
}

// Verify reports whether signature is the suite's signature of msg under
// publicKey. It is false on any malformed input and, for a hybrid suite,
// false unless both components verify (each is evaluated).
func (s Suite) Verify(publicKey, msg, signature []byte) bool {
	if !s.PublicKeyIsWellFormed(publicKey) {
		return false
	}
	params, hybrid := s.MLDSA()
	if !hybrid {
		return s.verifyECDSA(publicKey, msg, signature)
	}
	der, pqSig, err := s.SplitComposite(signature)
	if err != nil {
		return false
	}
	point, pqKey := publicKey[:s.PointLen()], publicKey[s.PointLen():]
	classical := s.verifyECDSA(point, msg, der)
	postQuantum := verifyMLDSA(params, pqKey, msg, pqSig)
	return classical && postQuantum
}

// SplitComposite splits a hybrid suite's signature,
// len(2) ‖ DER ‖ ML-DSA signature, into its components. It fails unless the
// lengths add up exactly: no trailing bytes, no slack.
func (s Suite) SplitComposite(signature []byte) (der, pqSig []byte, err error) {
	params, ok := s.MLDSA()
	if !ok {
		return nil, nil, fmt.Errorf("%s has no composite signature", s)
	}
	if len(signature) < CompositeLenPrefix {
		return nil, nil, errors.New("composite signature is shorter than its length prefix")
	}
	derLen := int(binary.BigEndian.Uint16(signature))
	rest := signature[CompositeLenPrefix:]
	if len(rest) != derLen+params.SignatureSize() {
		return nil, nil, fmt.Errorf("composite signature is %d bytes, its prefix and %s say %d",
			len(signature), params, CompositeLenPrefix+derLen+params.SignatureSize())
	}
	return rest[:derLen], rest[derLen:], nil
}

// JoinComposite assembles a hybrid suite's signature from its components,
// refusing components that are not of the suite's shapes.
func (s Suite) JoinComposite(der, pqSig []byte) ([]byte, error) {
	params, ok := s.MLDSA()
	if !ok {
		return nil, fmt.Errorf("%s has no composite signature", s)
	}
	if len(der) < DERMin || len(der) > s.derMax() {
		return nil, fmt.Errorf("ECDSA component is %d bytes, want %d..%d", len(der), DERMin, s.derMax())
	}
	if len(pqSig) != params.SignatureSize() {
		return nil, fmt.Errorf("%s component is %d bytes, want %d", params, len(pqSig), params.SignatureSize())
	}
	out := make([]byte, 0, CompositeLenPrefix+len(der)+len(pqSig))
	out = binary.BigEndian.AppendUint16(out, uint16(len(der)))
	out = append(out, der...)
	out = append(out, pqSig...)
	return out, nil
}
