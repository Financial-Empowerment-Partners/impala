// Package devicekey implements the client end of the device-key MFA factor
// (docs/mfa-card-pin-biometrics.md §4, docs/pqc-p384.md §3): a key held by
// this machine that signs a bridge challenge so the bridge can credit `dev`.
//
// A key has one signature suite (internal/sigsuite), chosen at enrollment:
// ECDSA P-256 (the suite of every key made before suites existed), ECDSA
// P-384, or hybrid ECDSA P-384 and ML-DSA, where both sign the same message
// and the bridge requires both.
//
// The signed message is pinned byte for byte against the bridge
// (impala-bridge/src/mfa/mod.rs build_device_assertion_message) and the
// Android library (impala-lib DeviceKeyProtocol.kt). For p256 (version 1, 78
// bytes):
//
//	"IMPALA-DKEY:" (12) ‖ 0x01 ‖ purpose (1) ‖ SHA-256(account id, UTF-8) (32) ‖ challenge (32)
//
// and for every other suite (version 2, 95 bytes):
//
//	"IMPALA-DKEY:" (12) ‖ 0x02 ‖ suite id (1) ‖ purpose (1) ‖ SHA-384(account id, UTF-8) (48) ‖ challenge (32)
//
// The suite id inside the signed bytes is what makes the halves of a hybrid
// signature worthless alone. Signatures and public keys are lowercase hex on
// the wire, in the suite's shapes.
package devicekey

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"

	"impalactl/internal/sigsuite"
)

// Tag is the domain tag every device-key message starts with.
const Tag = "IMPALA-DKEY:"

// Message layout versions.
const (
	// Version is the layout of a p256 assertion.
	Version byte = 0x01
	// VersionSuited is the layout of every other suite's assertion: it
	// carries the suite id.
	VersionSuited byte = 0x02
)

// Purposes: the byte bound into the signed message, so an assertion made for
// one use can never pass for another.
const (
	PurposeEnroll      byte = 0x01 // POST /mfa/device-keys, over a /mfa/challenge value
	PurposeStepUp      byte = 0x02 // POST /mfa/step-up, over a /mfa/challenge value
	PurposeCardSignIn  byte = 0x03 // POST /auth/card, over the card challenge the card signed
	PurposeSep10SignIn byte = 0x04 // POST /auth/sep10, over the challenge transaction hash
)

// ChallengeLength is the length of every challenge an assertion covers.
const ChallengeLength = 32

// DefaultSuite is the suite a new key gets unless the operator chooses.
const DefaultSuite = sigsuite.P384MLDSA65

// Platform is what this client reports at enrollment. Honest: a key in a
// file on an operator's machine.
const Platform = "impalactl"

// UserVerification is what this client declares at enrollment. A file-held
// key verifies nobody: it is possession only, never biometric.
const UserVerification = "none"

// Message builds the device-key assertion message for a key of suite.
func Message(suite sigsuite.Suite, purpose byte, accountID string, challenge []byte) ([]byte, error) {
	if !suite.Valid() {
		return nil, fmt.Errorf("device-key message: %s", suite)
	}
	if len(challenge) != ChallengeLength {
		return nil, fmt.Errorf("device-key challenge must be %d bytes, got %d", ChallengeLength, len(challenge))
	}
	if accountID == "" {
		return nil, errors.New("device-key message needs an account id")
	}
	msg := make([]byte, 0, len(Tag)+3+sha512.Size384+len(challenge))
	msg = append(msg, Tag...)
	if suite == sigsuite.P256 {
		accountHash := sha256.Sum256([]byte(accountID))
		msg = append(msg, Version, purpose)
		msg = append(msg, accountHash[:]...)
	} else {
		accountHash := sha512.Sum384([]byte(accountID))
		msg = append(msg, VersionSuited, suite.ID(), purpose)
		msg = append(msg, accountHash[:]...)
	}
	msg = append(msg, challenge...)
	return msg, nil
}

// Key is a device key: an EC private key on the suite's curve and, for a
// hybrid suite, an ML-DSA private key.
type Key struct {
	suite sigsuite.Suite
	ec    *ecdsa.PrivateKey
	pq    *mldsa.PrivateKey // nil unless the suite is hybrid
}

// Generate creates a new device key of suite.
func Generate(suite sigsuite.Suite) (*Key, error) {
	if !suite.Valid() {
		return nil, fmt.Errorf("generate device key: %s", suite)
	}
	ec, err := ecdsa.GenerateKey(suite.Curve(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate device key: %w", err)
	}
	key := &Key{suite: suite, ec: ec}
	if params, ok := suite.MLDSA(); ok {
		if key.pq, err = mldsa.GenerateKey(params); err != nil {
			return nil, fmt.Errorf("generate device key (%s): %w", params, err)
		}
	}
	return key, nil
}

// Suite is the key's signature suite.
func (k *Key) Suite() sigsuite.Suite { return k.suite }

// Equal reports whether two keys are the same key of the same suite.
func (k *Key) Equal(other *Key) bool {
	if k == nil || other == nil || k.suite != other.suite || !k.ec.Equal(other.ec) {
		return false
	}
	if (k.pq == nil) != (other.pq == nil) {
		return false
	}
	return k.pq == nil || k.pq.Equal(other.pq)
}

// PublicKey returns the public key in the suite's shape: the uncompressed
// SEC1 point, followed for a hybrid suite by the raw FIPS 204 ML-DSA key.
func (k *Key) PublicKey() ([]byte, error) {
	ecdhPub, err := k.ec.PublicKey.ECDH()
	if err != nil {
		return nil, fmt.Errorf("encode device public key: %w", err)
	}
	out := ecdhPub.Bytes()
	if k.pq != nil {
		out = append(out, k.pq.PublicKey().Bytes()...)
	}
	if !k.suite.PublicKeyIsWellFormed(out) {
		return nil, fmt.Errorf("device public key is not a %d-byte %s key", k.suite.PublicKeyLen(), k.suite)
	}
	return out, nil
}

// PublicKeyHex returns PublicKey as lowercase hex: what the bridge stores.
func (k *Key) PublicKeyHex() (string, error) {
	b, err := k.PublicKey()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Marshal encodes the private key for storage: the EC key as hex PKCS#8 DER
// and, for a hybrid suite, the 32-byte ML-DSA seed as hex ("" otherwise).
func (k *Key) Marshal() (pkcs8Hex, mldsaSeedHex string, err error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.ec)
	if err != nil {
		return "", "", fmt.Errorf("encode device private key: %w", err)
	}
	if k.pq != nil {
		mldsaSeedHex = hex.EncodeToString(k.pq.Bytes())
	}
	return hex.EncodeToString(der), mldsaSeedHex, nil
}

// Parse decodes a stored private key of suite and checks that it has the
// suite's shape (the curve; an ML-DSA seed exactly when the suite is hybrid)
// and that it matches the stored public key.
func Parse(suite sigsuite.Suite, pkcs8Hex, mldsaSeedHex, publicHex string) (*Key, error) {
	if !suite.Valid() {
		return nil, fmt.Errorf("device private key: %s", suite)
	}
	der, err := hex.DecodeString(pkcs8Hex)
	if err != nil {
		return nil, fmt.Errorf("device private key is not hex: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse device private key: %w", err)
	}
	ec, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != suite.Curve() {
		return nil, fmt.Errorf("device private key is not a %s key, as a %s device key needs",
			suite.Curve().Params().Name, suite)
	}
	key := &Key{suite: suite, ec: ec}
	params, hybrid := suite.MLDSA()
	switch {
	case hybrid:
		seed, err := hex.DecodeString(mldsaSeedHex)
		if err != nil {
			return nil, errors.New("device key ML-DSA seed is not hex")
		}
		if len(seed) != mldsa.PrivateKeySize {
			return nil, fmt.Errorf("device key ML-DSA seed is %d bytes, a %s key needs %d",
				len(seed), suite, mldsa.PrivateKeySize)
		}
		if key.pq, err = mldsa.NewPrivateKey(params, seed); err != nil {
			return nil, fmt.Errorf("parse device key ML-DSA seed: %w", err)
		}
	case mldsaSeedHex != "":
		return nil, fmt.Errorf("a %s device key has no ML-DSA seed, but one is stored with it", suite)
	}
	pub, err := key.PublicKeyHex()
	if err != nil {
		return nil, err
	}
	if pub != publicHex {
		return nil, errors.New("device private key does not match its stored public key")
	}
	return key, nil
}

// Sign returns the hex signature of msg under the key's suite: DER ECDSA
// for p256 and p384, the composite of both signatures for a hybrid suite.
func (k *Key) Sign(msg []byte) (string, error) {
	der, err := ecdsa.SignASN1(rand.Reader, k.ec, k.suite.Digest(msg))
	if err != nil {
		return "", fmt.Errorf("sign with the device key: %w", err)
	}
	if k.pq == nil {
		return hex.EncodeToString(der), nil
	}
	// nil options: pure ML-DSA over the message itself, empty context.
	pqSig, err := k.pq.Sign(nil, msg, nil)
	if err != nil {
		return "", fmt.Errorf("sign with the device key (ML-DSA): %w", err)
	}
	sig, err := k.suite.JoinComposite(der, pqSig)
	if err != nil {
		return "", fmt.Errorf("sign with the device key: %w", err)
	}
	return hex.EncodeToString(sig), nil
}

// Assert builds and signs the message for (purpose, account, challenge)
// under the key's suite.
func (k *Key) Assert(purpose byte, accountID string, challenge []byte) (string, error) {
	msg, err := Message(k.suite, purpose, accountID, challenge)
	if err != nil {
		return "", err
	}
	return k.Sign(msg)
}
