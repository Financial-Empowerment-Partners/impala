package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"impalactl/internal/devicekey"
	"impalactl/internal/sigsuite"
)

const (
	dkEndpoint = "https://bridge.example"
	dkAccount  = "00112233-4455-6677-8899-aabbccddeeff"
)

// storedKey generates a key of suite and returns it as it is stored.
func storedKey(t *testing.T, suite sigsuite.Suite) (*DeviceKey, *devicekey.Key) {
	t.Helper()
	key, err := devicekey.Generate(suite)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKeyHex()
	if err != nil {
		t.Fatal(err)
	}
	enc, seed, err := key.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return &DeviceKey{Endpoint: dkEndpoint, AccountID: dkAccount, KeyID: "k-1", Label: "laptop",
		Alg: suite.Name(), PrivateKey: enc, MLDSASeed: seed, PublicKey: pub}, key
}

// writeKeyFile puts raw JSON where the store looks for the pair's key.
func writeKeyFile(t *testing.T, store *Store, raw string, mode os.FileMode) string {
	t.Helper()
	path := store.DeviceKeyPath(dkEndpoint, dkAccount)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(raw), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// Every suite's key survives the disk: same suite, same key, 0600 in a 0700
// directory, the ML-DSA seed present exactly for a hybrid key.
func TestDeviceKeyRoundTripForEverySuite(t *testing.T) {
	for _, suite := range sigsuite.All() {
		t.Run(suite.Name(), func(t *testing.T) {
			store := newTempStore(t)
			stored, key := storedKey(t, suite)
			if err := store.SaveDeviceKey(stored); err != nil {
				t.Fatal(err)
			}
			path := store.DeviceKeyPath(dkEndpoint, dkAccount)
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("key file mode = %o, want 600", info.Mode().Perm())
			}
			if dir, err := os.Stat(filepath.Dir(path)); err != nil || dir.Mode().Perm() != 0o700 {
				t.Errorf("key directory: %v, %v", dir, err)
			}

			// The file's members, by name: this is the on-disk format.
			var raw map[string]any
			data, _ := os.ReadFile(path)
			if err := json.Unmarshal(data, &raw); err != nil {
				t.Fatal(err)
			}
			if raw["alg"] != suite.Name() || raw["private_key_pkcs8"] != stored.PrivateKey ||
				raw["public_key"] != stored.PublicKey || raw["endpoint"] != dkEndpoint || raw["account_id"] != dkAccount {
				t.Errorf("file members = %v", raw)
			}
			seed, hasSeed := raw["mldsa_seed"].(string)
			if hasSeed != suite.IsPostQuantum() || (hasSeed && len(seed) != 64) {
				t.Errorf("mldsa_seed present %v (%d hex), suite %s", hasSeed, len(seed), suite)
			}

			back, err := store.LoadDeviceKey(dkEndpoint, dkAccount)
			if err != nil || back == nil {
				t.Fatalf("load: %+v, %v", back, err)
			}
			got, err := back.Suite()
			if err != nil || got != suite {
				t.Fatalf("suite = %v, %v", got, err)
			}
			parsed, err := devicekey.Parse(got, back.PrivateKey, back.MLDSASeed, back.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			if !parsed.Equal(key) {
				t.Error("the key read back is not the key written")
			}
			if back.KeyID != "k-1" || back.Label != "laptop" || back.CreatedAt == 0 {
				t.Errorf("loaded = %+v", back)
			}
		})
	}
}

// A file written before suites existed has no `alg`: it is a p256 key, and
// it loads and signs exactly as before.
func TestADeviceKeyFileWithoutAlgIsP256(t *testing.T) {
	store := newTempStore(t)
	stored, key := storedKey(t, sigsuite.P256)
	old, err := json.Marshal(map[string]any{
		"endpoint": dkEndpoint, "account_id": dkAccount, "key_id": "k-old", "label": "impalactl",
		"private_key_pkcs8": stored.PrivateKey, "public_key": stored.PublicKey, "created_at": 1790000000,
	})
	if err != nil {
		t.Fatal(err)
	}
	writeKeyFile(t, store, string(old), 0o600)

	back, err := store.LoadDeviceKey(dkEndpoint, dkAccount)
	if err != nil || back == nil {
		t.Fatalf("load: %+v, %v", back, err)
	}
	suite, err := back.Suite()
	if err != nil || suite != sigsuite.P256 || back.Alg != "" || back.MLDSASeed != "" {
		t.Fatalf("suite = %v, %v; alg %q", suite, err, back.Alg)
	}
	parsed, err := devicekey.Parse(suite, back.PrivateKey, back.MLDSASeed, back.PublicKey)
	if err != nil || !parsed.Equal(key) {
		t.Fatalf("parse: %v", err)
	}
	// Saving it again (an enrollment that completes) invents no suite name.
	back.KeyID = "k-new"
	if err := store.SaveDeviceKey(back); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(store.DeviceKeyPath(dkEndpoint, dkAccount))
	if strings.Contains(string(data), `"alg"`) || strings.Contains(string(data), "mldsa_seed") {
		t.Errorf("rewritten file gained members: %s", data)
	}
}

// A file naming a suite this version does not know is refused with an error
// that says so; it is never a p256 key.
func TestADeviceKeyFileWithAnUnknownAlgIsRefused(t *testing.T) {
	stored, _ := storedKey(t, sigsuite.P256)
	for _, alg := range []string{"p521", "P256", "p384-mldsa", "mldsa65", " p256", "none"} {
		store := newTempStore(t)
		stored.Alg = alg
		raw, _ := json.Marshal(stored)
		path := writeKeyFile(t, store, string(raw), 0o600)
		key, err := store.LoadDeviceKey(dkEndpoint, dkAccount)
		if err == nil || key != nil {
			t.Fatalf("alg %q loaded: %+v", alg, key)
		}
		for _, want := range []string{path, "alg", "not a signature suite", "never used as a key of another suite"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("alg %q: error lacks %q: %v", alg, want, err)
			}
		}
		if strings.Contains(err.Error(), stored.PrivateKey) {
			t.Error("the error carries the private key")
		}
		if _, err := stored.Suite(); err == nil {
			t.Errorf("alg %q is a suite", alg)
		}
		if err := store.SaveDeviceKey(stored); err == nil {
			t.Errorf("alg %q saved", alg)
		}
	}
}

// The stored parts must fit the suite: a hybrid key without its seed, or a
// seed next to a key that has none, is refused on load and on save.
func TestADeviceKeyFileWhosePartsDoNotFitItsSuiteIsRefused(t *testing.T) {
	hybrid, _ := storedKey(t, sigsuite.P384MLDSA65)
	plain, _ := storedKey(t, sigsuite.P384)
	legacy, _ := storedKey(t, sigsuite.P256)

	noSeed := *hybrid
	noSeed.MLDSASeed = ""
	straySeed := *plain
	straySeed.MLDSASeed = hybrid.MLDSASeed
	legacySeed := *legacy
	legacySeed.Alg, legacySeed.MLDSASeed = "", hybrid.MLDSASeed
	noPrivate := *hybrid
	noPrivate.PrivateKey = ""
	noPublic := *plain
	noPublic.PublicKey = " "

	for name, c := range map[string]struct {
		key  DeviceKey
		want string
	}{
		"hybrid without seed": {noSeed, "without its ML-DSA seed"},
		"p384 with a seed":    {straySeed, "with an ML-DSA seed"},
		"no alg with a seed":  {legacySeed, "with an ML-DSA seed"},
		"no private key":      {noPrivate, "holds no key"},
		"blank public key":    {noPublic, "holds no key"},
	} {
		store := newTempStore(t)
		raw, _ := json.Marshal(c.key)
		writeKeyFile(t, store, string(raw), 0o600)
		if key, err := store.LoadDeviceKey(dkEndpoint, dkAccount); err == nil || key != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: load = %+v, %v", name, key, err)
		}
		k := c.key
		if err := store.SaveDeviceKey(&k); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: save = %v", name, err)
		}
	}
}

// The permission and scope checks hold for every suite.
func TestDeviceKeyPermissionAndScopeChecks(t *testing.T) {
	for _, suite := range []sigsuite.Suite{sigsuite.P256, sigsuite.P384MLDSA65} {
		store := newTempStore(t)
		stored, _ := storedKey(t, suite)
		if err := store.SaveDeviceKey(stored); err != nil {
			t.Fatal(err)
		}
		path := store.DeviceKeyPath(dkEndpoint, dkAccount)

		for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660} {
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			key, err := store.LoadDeviceKey(dkEndpoint, dkAccount)
			if err == nil || key != nil || !strings.Contains(err.Error(), "readable by other users") {
				t.Errorf("%s at mode %o: load = %+v, %v", suite, mode, key, err)
			}
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.LoadDeviceKey(dkEndpoint, dkAccount); err != nil {
			t.Fatalf("%s at 0600: %v", suite, err)
		}

		// The same bytes in another pair's slot are refused, not used.
		data, _ := os.ReadFile(path)
		for _, other := range [][2]string{{dkEndpoint, "another-account"}, {"https://other.example", dkAccount}} {
			otherPath := store.DeviceKeyPath(other[0], other[1])
			if otherPath == path {
				t.Fatal("two pairs share a key file")
			}
			if err := os.WriteFile(otherPath, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if key, err := store.LoadDeviceKey(other[0], other[1]); err == nil || key != nil || !strings.Contains(err.Error(), "refusing to use it") {
				t.Errorf("%s: transplanted key: %+v, %v", suite, key, err)
			}
		}
	}

	store := newTempStore(t)
	if key, err := store.LoadDeviceKey(dkEndpoint, dkAccount); key != nil || err != nil {
		t.Errorf("a missing file = %+v, %v", key, err)
	}
	if err := store.SaveDeviceKey(&DeviceKey{PrivateKey: "aa", PublicKey: "bb"}); err == nil {
		t.Error("saved a key with no scope")
	}
	stored, _ := storedKey(t, sigsuite.P384)
	if err := store.SaveDeviceKey(stored); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteDeviceKey(dkEndpoint, dkAccount); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteDeviceKey(dkEndpoint, dkAccount); err != nil {
		t.Errorf("deleting an absent key: %v", err)
	}
}
