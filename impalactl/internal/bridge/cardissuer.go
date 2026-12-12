package bridge

import (
	"context"
	"fmt"
	"net/url"
)

// The card program and card issuance (shapes from impala-bridge
// src/handlers/card_issuer.rs, admin_card_issuer.rs, card.rs and models.rs;
// docs/runbooks/card-issuer.md). The issuer key is generate-only: no request
// or response here carries key material, only public keys and fingerprints.

// CardIssuer reads the public GET /card-issuer (unauthenticated).
func (c *Client) CardIssuer(ctx context.Context) (*CardIssuerInfo, []byte, error) {
	var out CardIssuerInfo
	raw, err := c.get(ctx, "/card-issuer", nil, &out)
	if err != nil {
		return nil, raw, err
	}
	return &out, raw, nil
}

// GenerateCardIssuer creates (or, with the compare-and-set and the typed
// phrase, rotates) the program issuer key (POST /admin/card-issuer/generate,
// ManageKeys). It is a custody write: one of the operator's 5 per 60 s.
func (c *Client) GenerateCardIssuer(ctx context.Context, req GenerateCardIssuerRequest) (*GenerateCardIssuerResponse, []byte, error) {
	var out GenerateCardIssuerResponse
	raw, err := c.post(ctx, "/admin/card-issuer/generate", req, &out)
	if err != nil {
		return nil, raw, err
	}
	return &out, raw, nil
}

// RegisterCard is POST /card under the holder's token (the bridge allows
// only the account's owner). A success=false envelope is an error.
func (c *Client) RegisterCard(ctx context.Context, req RegisterCardRequest) ([]byte, error) {
	var out Result
	raw, err := c.post(ctx, "/card", req, &out)
	if err != nil {
		return raw, err
	}
	return raw, out.Err()
}

// CertifyCard is POST /admin/cards/{card_id}/certificate (ManageKeys): the
// bridge signs the card's CERT message with the active issuer key. A card
// already certified answers 409 unless Recertify is set. It is a custody
// write: one of the operator's 5 per 60 s.
func (c *Client) CertifyCard(ctx context.Context, cardID string, req CertifyCardRequest) (*CertifyCardResponse, []byte, error) {
	var out CertifyCardResponse
	raw, err := c.post(ctx, "/admin/cards/"+url.PathEscape(cardID)+"/certificate", req, &out)
	if err != nil {
		return nil, raw, err
	}
	return &out, raw, nil
}

// SetCardStellarKey is PUT /card/stellar-key under the holder's token: the
// card's Stellar key with its two cross-signatures. A repeat of the same key
// succeeds.
func (c *Client) SetCardStellarKey(ctx context.Context, req SetCardStellarKeyRequest) ([]byte, error) {
	var out Result
	raw, err := c.put(ctx, "/card/stellar-key", req, &out)
	if err != nil {
		return raw, err
	}
	return raw, out.Err()
}

// SetCardAuthKey is PUT /card/auth-key under the holder's token: the card's
// P-384 authentication key with its two cross-signatures (docs/pqc-p384.md
// §4.4). A repeat of the same key succeeds; 400 invalid_auth_key_binding,
// 409 auth_key_already_set / auth_key_in_use.
func (c *Client) SetCardAuthKey(ctx context.Context, req SetCardAuthKeyRequest) ([]byte, error) {
	var out Result
	raw, err := c.put(ctx, "/card/auth-key", req, &out)
	if err != nil {
		return raw, err
	}
	return raw, out.Err()
}

// ── Wire types ─────────────────────────────────────────────────────────

// CardIssuerInfo is GET /card-issuer: {configured:false}, or the active key.
// Alg is the key's curve, "p256" or "p384" (docs/pqc-p384.md §5.1); a bridge
// older than P-384 issuers leaves it out, and its key is P-256. PublicKeyHex
// is 130 hex characters for a P-256 key and 194 for a P-384 one.
type CardIssuerInfo struct {
	Configured     bool   `json:"configured"`
	Version        int    `json:"version"`
	PublicKeyHex   string `json:"public_key_hex"`
	Fingerprint    string `json:"fingerprint"`
	RedemptionUUID string `json:"redemption_uuid"`
	ProgramIDHex   string `json:"program_id_hex"`
	Alg            string `json:"alg"`
}

// IssuerAlgOf resolves an issuer key's curve from its hex length and the
// `alg` the bridge reported: the key's length is what the card and the
// certificate follow, and a reported alg must agree with it (an absent one
// is an older bridge, whose keys are P-256).
func IssuerAlgOf(publicKeyHex, alg string) (string, error) {
	var byLength string
	switch len(publicKeyHex) {
	case 130:
		byLength = "p256"
	case 194:
		byLength = "p384"
	default:
		return "", fmt.Errorf("the issuer key is %d hex characters, expected 130 (p256) or 194 (p384)", len(publicKeyHex))
	}
	if alg != "" && alg != byLength {
		return "", fmt.Errorf("alg %q does not match a %d-byte issuer key (%s)", alg, len(publicKeyHex)/2, byLength)
	}
	return byLength, nil
}

// GenerateCardIssuerRequest is the generate body: empty for the first key;
// a rotation names the active fingerprint and the phrase
// "replace card-issuer <network>". Alg is the new key's curve ("p256" or
// "p384"); left out, the bridge generates a P-256 key.
type GenerateCardIssuerRequest struct {
	ConfirmSupersede string `json:"confirm_supersede,omitempty"`
	ConfirmPhrase    string `json:"confirm_phrase,omitempty"`
	Alg              string `json:"alg,omitempty"`
}

// GenerateCardIssuerResponse is the generate reply.
type GenerateCardIssuerResponse struct {
	Version        int    `json:"version"`
	PublicKeyHex   string `json:"public_key_hex"`
	Fingerprint    string `json:"fingerprint"`
	RedemptionUUID string `json:"redemption_uuid"`
	ProgramIDHex   string `json:"program_id_hex"`
	Replaced       bool   `json:"replaced"`
	Note           string `json:"note"`
	Alg            string `json:"alg"`
}

// RegisterCardRequest is POST /card: lowercase hex ids and key.
type RegisterCardRequest struct {
	AccountID string `json:"account_id"`
	CardID    string `json:"card_id"`
	ECPubKey  string `json:"ec_pubkey"`
}

// CertifyCardRequest is the certificate body.
type CertifyCardRequest struct {
	Currency       string `json:"currency"`
	CardMinorScale int    `json:"card_minor_scale"`
	Recertify      bool   `json:"recertify,omitempty"`
}

// CertifyCardResponse is the certificate reply.
type CertifyCardResponse struct {
	CardID             string `json:"card_id"`
	IssuerVersion      int    `json:"issuer_version"`
	IssuerCertHex      string `json:"issuer_cert_hex"`
	CertMessageHex     string `json:"cert_message_hex"`
	CertID             string `json:"cert_id"`
	IssuerPublicKeyHex string `json:"issuer_public_key_hex"`
	ProgramIDHex       string `json:"program_id_hex"`
	Currency           string `json:"currency"`
	CardMinorScale     int    `json:"card_minor_scale"`
	Replaced           bool   `json:"replaced"`
	// CertVersion is the CERT message's version byte (1 under a P-256 issuer,
	// 2 under a P-384 one) and IssuerAlg the issuer key's curve; both are 0 /
	// "" from a bridge older than P-384 issuers.
	CertVersion int    `json:"cert_version"`
	IssuerAlg   string `json:"issuer_alg"`
}

// SetCardStellarKeyRequest is PUT /card/stellar-key: the binding signature
// as lowercase hex of the trimmed DER, the proof as 128 lowercase hex.
type SetCardStellarKeyRequest struct {
	CardID            string `json:"card_id"`
	StellarAddress    string `json:"stellar_address"`
	StellarBindingSig string `json:"stellar_binding_sig"`
	StellarProofSig   string `json:"stellar_proof_sig"`
}

// SetCardAuthKeyRequest is PUT /card/auth-key: the 97-byte P-384 point as 194
// lowercase hex, and both signatures as lowercase hex of the trimmed DER.
type SetCardAuthKeyRequest struct {
	CardID         string `json:"card_id"`
	AuthPubKey     string `json:"auth_pubkey"`
	AuthBindingSig string `json:"auth_binding_sig"`
	AuthProofSig   string `json:"auth_proof_sig"`
}
