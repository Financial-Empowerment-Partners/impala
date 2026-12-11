package bridge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// The card sign-in bodies (docs/pqc-p384.md §4.4): the P-384 twins are left
// out for a card without the key, so a bridge older than them receives
// exactly the body it always did.
func TestCardTokenRequestBodies(t *testing.T) {
	for want, req := range map[string]CardTokenRequest{
		`{"card_id":"c","signature":"30"}`:                                                              {CardID: "c", Signature: "30"},
		`{"card_id":"c","signature":"30","pin_proof":"31"}`:                                             {CardID: "c", Signature: "30", PinProof: "31"},
		`{"card_id":"c","signature":"30","signature_p384":"32"}`:                                        {CardID: "c", Signature: "30", SignatureP384: "32"},
		`{"card_id":"c","signature":"30","signature_p384":"32","pin_proof":"31","pin_proof_p384":"33"}`: {CardID: "c", Signature: "30", SignatureP384: "32", PinProof: "31", PinProofP384: "33"},
		`{"card_id":"c","signature":"30","device_key_id":"k","device_signature":"34"}`:                  {CardID: "c", Signature: "30", DeviceKeyID: "k", DeviceSignature: "34"},
	} {
		got, err := json.Marshal(req)
		if err != nil || string(got) != want {
			t.Errorf("body\n got %s\nwant %s (%v)", got, want, err)
		}
	}
}

func TestSetCardAuthKeyRequest(t *testing.T) {
	var method, path, auth, body string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		method, path, auth = r.Method, r.URL.Path, r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		io.WriteString(w, `{"success":true,"message":"Authentication key registered"}`)
	})
	c.SetToken("holder")
	_, err := c.SetCardAuthKey(context.Background(), SetCardAuthKeyRequest{
		CardID: "c0", AuthPubKey: "04aa", AuthBindingSig: "3006", AuthProofSig: "3007",
	})
	if err != nil {
		t.Fatal(err)
	}
	if method != "PUT" || path != "/card/auth-key" || auth != "Bearer holder" ||
		body != `{"card_id":"c0","auth_pubkey":"04aa","auth_binding_sig":"3006","auth_proof_sig":"3007"}` {
		t.Errorf("%s %s (%s): %s", method, path, auth, body)
	}

	// The bridge's refusals keep their code.
	for code, status := range map[string]int{"invalid_auth_key_binding": 400, "auth_key_already_set": 409, "auth_key_in_use": 409} {
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			io.WriteString(w, `{"error":{"code":"`+code+`","message":"refused"}}`)
		})
		_, err := c.SetCardAuthKey(context.Background(), SetCardAuthKeyRequest{CardID: "c0"})
		if StatusCode(err) != status || !strings.Contains(err.Error(), code) {
			t.Errorf("%s: %v", code, err)
		}
	}
}

func TestIssuerAlgOf(t *testing.T) {
	p256, p384 := strings.Repeat("a", 130), strings.Repeat("b", 194)
	for _, tc := range []struct {
		key, alg, want string
		ok             bool
	}{
		{p256, "p256", "p256", true},
		{p384, "p384", "p384", true},
		{p256, "", "p256", true}, // a bridge older than the field: its keys are P-256
		{p384, "", "p384", true},
		{p256, "p384", "", false},
		{p384, "p256", "", false},
		{p256, "p521", "", false},
		{p256, "P256", "", false},
		{p256[:128], "p256", "", false},
		{"", "", "", false},
	} {
		got, err := IssuerAlgOf(tc.key, tc.alg)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("IssuerAlgOf(%d hex, %q) = %q, %v", len(tc.key), tc.alg, got, err)
		}
	}
}

func TestCardIssuerAndCertifyDecodeTheAppendedFields(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/card-issuer":
			io.WriteString(w, `{"configured":true,"version":2,"alg":"p384","public_key_hex":"04","fingerprint":"f","redemption_uuid":"u","program_id_hex":"p"}`)
		default:
			io.WriteString(w, `{"card_id":"c","issuer_version":2,"issuer_cert_hex":"30","cert_version":2,"issuer_alg":"p384","cert_message_hex":"00","cert_id":"i","issuer_public_key_hex":"04","program_id_hex":"p","currency":"XLM","card_minor_scale":7,"replaced":false}`)
		}
	})
	info, _, err := c.CardIssuer(context.Background())
	if err != nil || info.Alg != "p384" || info.Version != 2 {
		t.Errorf("GET /card-issuer: %+v, %v", info, err)
	}
	cert, _, err := c.CertifyCard(context.Background(), "c", CertifyCardRequest{Currency: "XLM", CardMinorScale: 7})
	if err != nil || cert.CertVersion != 2 || cert.IssuerAlg != "p384" || cert.IssuerCertHex != "30" {
		t.Errorf("certify: %+v, %v", cert, err)
	}
	// The generate body names the curve only when asked to.
	for want, req := range map[string]GenerateCardIssuerRequest{
		`{}`:             {},
		`{"alg":"p384"}`: {Alg: "p384"},
	} {
		if got, _ := json.Marshal(req); string(got) != want {
			t.Errorf("generate body %s, want %s", got, want)
		}
	}
}
