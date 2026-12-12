package bridge

import "context"

// Legacy card sign-in (POST /auth/card/challenge + POST /auth/card; shapes
// from impala-bridge/src/handlers/card_auth.rs and models.rs). The card
// signs "IMPALA-AUTH:" ‖ accountId(16) ‖ challenge with its P-256 key
// (SIGN_AUTH). Both routes are unauthenticated.

// CardChallenge asks for a single-use 32-byte challenge for a card. It is
// issued whether or not the card is registered.
func (c *Client) CardChallenge(ctx context.Context, cardID string) (*CardChallengeResponse, []byte, error) {
	var out CardChallengeResponse
	raw, err := c.post(ctx, "/auth/card/challenge", CardChallengeRequest{CardID: cardID}, &out)
	if err != nil {
		return nil, raw, err
	}
	return &out, raw, nil
}

// CardToken exchanges the card's signature (and the optional MFA extras over
// the same challenge) for a token pair.
func (c *Client) CardToken(ctx context.Context, req CardTokenRequest) (*TokenResponse, []byte, error) {
	var out TokenResponse
	raw, err := c.post(ctx, "/auth/card", req, &out)
	if err != nil {
		return nil, raw, err
	}
	return &out, raw, out.Err()
}

// CardChallengeRequest is POST /auth/card/challenge.
type CardChallengeRequest struct {
	CardID string `json:"card_id"`
}

// CardChallengeResponse carries 32 random bytes as 64 hex characters.
type CardChallengeResponse struct {
	Success   bool   `json:"success"`
	Challenge string `json:"challenge"`
	ExpiresIn int64  `json:"expires_in"`
}

// CardTokenRequest is POST /auth/card: hex DER signatures. Signature and
// PinProof are the card's P-256 ones, in the fields they always had;
// SignatureP384 and PinProofP384 are the same statements signed with the
// card's P-384 authentication key (SIGN_AUTH_384), sent beside them by a
// card that has one (docs/pqc-p384.md §4.4). The bridge decides which
// counts. Left out for every other card, whose body is what it always was.
type CardTokenRequest struct {
	CardID          string `json:"card_id"`
	Signature       string `json:"signature"`
	SignatureP384   string `json:"signature_p384,omitempty"`
	PinProof        string `json:"pin_proof,omitempty"`
	PinProofP384    string `json:"pin_proof_p384,omitempty"`
	DeviceKeyID     string `json:"device_key_id,omitempty"`
	DeviceSignature string `json:"device_signature,omitempty"`
}
