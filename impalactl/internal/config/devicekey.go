package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"impalactl/internal/sigsuite"
)

// Device keys: a key held by THIS machine as a possession factor
// (docs/mfa-card-pin-biometrics.md §4, docs/pqc-p384.md §3). The key has one
// signature suite: ECDSA P-256, ECDSA P-384, or hybrid ECDSA P-384 and
// ML-DSA. The private key lives in a 0600 file
// inside a 0700 directory under the same config directory as the
// credentials, and like them it is scoped: one file per (endpoint, account),
// and a file is only ever used for the pair recorded inside it.
//
// A key in a file is a possession factor and nothing more: whoever can read
// the file holds the factor. It is never declared biometric.

const deviceKeyDir = "device-keys"

// DeviceKey is a stored device key.
type DeviceKey struct {
	// Endpoint and AccountID scope the key: it signs only for this account,
	// and only toward this bridge.
	Endpoint  string `json:"endpoint"`
	AccountID string `json:"account_id"`
	// KeyID is the bridge's handle, empty while an enrollment is in flight
	// (the private key is written before the bridge is asked, so a key the
	// bridge accepted is never one this machine has lost).
	KeyID string `json:"key_id,omitempty"`
	Label string `json:"label,omitempty"`
	// Alg is the key's signature suite name (internal/sigsuite). A file
	// written before suites existed has none and holds a p256 key; any other
	// name that is not a suite makes the file unusable, never a p256 key.
	Alg string `json:"alg,omitempty"`
	// PrivateKey is the PKCS#8 DER EC private key, hex-encoded: P-256 for
	// p256, P-384 for every other suite.
	PrivateKey string `json:"private_key_pkcs8"`
	// MLDSASeed is the 32-byte ML-DSA private seed, hex-encoded: present for
	// a hybrid suite and only for one.
	MLDSASeed string `json:"mldsa_seed,omitempty"`
	// PublicKey is the public key in the suite's shape, hex-encoded: what
	// the bridge stores.
	PublicKey string `json:"public_key"`
	CreatedAt int64  `json:"created_at"`
}

// Suite is the key's signature suite: p256 when the file names none, an
// error when it names one this impalactl does not know.
func (k *DeviceKey) Suite() (sigsuite.Suite, error) {
	if k.Alg == "" {
		return sigsuite.P256, nil
	}
	return sigsuite.FromName(k.Alg)
}

// checkShape refuses a key whose stored parts do not fit its suite. It does
// not parse the key material (internal/devicekey does, before any use).
func (k *DeviceKey) checkShape() error {
	suite, err := k.Suite()
	if err != nil {
		return fmt.Errorf("alg: %w", err)
	}
	if strings.TrimSpace(k.PrivateKey) == "" || strings.TrimSpace(k.PublicKey) == "" {
		return errors.New("holds no key")
	}
	seed := strings.TrimSpace(k.MLDSASeed)
	if suite.IsPostQuantum() && seed == "" {
		return fmt.Errorf("is a %s key without its ML-DSA seed", suite)
	}
	if !suite.IsPostQuantum() && seed != "" {
		return fmt.Errorf("is a %s key with an ML-DSA seed, which that suite does not have", suite)
	}
	return nil
}

// DeviceKeyPath returns the file a device key for (endpoint, account) lives in.
func (s *Store) DeviceKeyPath(endpoint, accountID string) string {
	sum := sha256.Sum256([]byte(endpoint + "\x00" + accountID))
	return filepath.Join(s.dir, deviceKeyDir, hex.EncodeToString(sum[:16])+".json")
}

// LoadDeviceKey reads the device key for (endpoint, account). A missing file
// is (nil, nil). A file whose recorded scope differs from the one asked for is
// an error: it is never used for another pair.
func (s *Store) LoadDeviceKey(endpoint, accountID string) (*DeviceKey, error) {
	path := s.DeviceKeyPath(endpoint, accountID)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read device key: %w", err)
	}
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by other users (mode %v): chmod 600 it, "+
			"or revoke the key (`impalactl mfa device revoke`) if it may have been copied", path, info.Mode().Perm())
	}
	var key DeviceKey
	if err := json.Unmarshal(data, &key); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if key.Endpoint != endpoint || key.AccountID != accountID {
		return nil, fmt.Errorf("%s is scoped to %s at %s, not %s at %s: refusing to use it",
			path, key.AccountID, key.Endpoint, accountID, endpoint)
	}
	if err := key.checkShape(); err != nil {
		if _, serr := key.Suite(); serr != nil {
			return nil, fmt.Errorf("%s: %w: it was written by another impalactl version, "+
				"and is never used as a key of another suite", path, err)
		}
		return nil, fmt.Errorf("%s %w", path, err)
	}
	return &key, nil
}

// SaveDeviceKey writes a device key atomically with 0600 permissions.
func (s *Store) SaveDeviceKey(key *DeviceKey) error {
	if key.Endpoint == "" || key.AccountID == "" {
		return errors.New("device key has no endpoint or account")
	}
	if err := key.checkShape(); err != nil {
		return fmt.Errorf("device key %w", err)
	}
	if key.CreatedAt == 0 {
		key.CreatedAt = time.Now().Unix()
	}
	data, err := json.MarshalIndent(key, "", "  ")
	if err != nil {
		return fmt.Errorf("encode device key: %w", err)
	}
	data = append(data, '\n')
	path := s.DeviceKeyPath(key.Endpoint, key.AccountID)
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", s.dir, err)
	}
	if err := writeAtomic(filepath.Dir(path), filepath.Base(path), data); err != nil {
		return fmt.Errorf("device key: %w", err)
	}
	return nil
}

// DeleteDeviceKey removes the device key for (endpoint, account). Removing
// an absent file succeeds.
func (s *Store) DeleteDeviceKey(endpoint, accountID string) error {
	if err := os.Remove(s.DeviceKeyPath(endpoint, accountID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove device key: %w", err)
	}
	return nil
}
