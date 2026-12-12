package stellar

import (
	"fmt"

	"github.com/stellar/go-stellar-sdk/clients/horizonclient"
	"github.com/stellar/go-stellar-sdk/keypair"
	hProtocol "github.com/stellar/go-stellar-sdk/protocols/horizon"
	"github.com/stellar/go-stellar-sdk/txnbuild"

	"lumencli/internal/wallet"
)

// Asset names what a payment moves or a trustline holds: the native lumen
// (the zero value) or an issued asset. An issued asset is always the pair
// (Code, Issuer) — never a code alone, since codes are not unique on Stellar
// and anyone can issue an asset named USDC.
type Asset struct {
	Code   string
	Issuer string
}

// IsNative reports whether a is the native lumen.
func (a Asset) IsNative() bool { return a.Code == "" && a.Issuer == "" }

// String renders the asset unambiguously: "native" or CODE:ISSUER.
func (a Asset) String() string {
	if a.IsNative() {
		return "native"
	}
	return a.Code + ":" + a.Issuer
}

// txAsset converts to the SDK's operation asset. The SDK picks the wire form
// from the code's length (alphanum4 up to 4 characters, alphanum12 beyond —
// USDT0 is the latter) and validates code and issuer when the transaction is
// built.
func (a Asset) txAsset() txnbuild.Asset {
	if a.IsNative() {
		return txnbuild.NativeAsset{}
	}
	return txnbuild.CreditAsset{Code: a.Code, Issuer: a.Issuer}
}

// Trustline returns accountID's trustline for an issued asset, or nil when
// the account holds none. The match is on code AND issuer: a trustline to a
// same-named asset from another issuer is not this asset's trustline.
//
// An account that does not exist is an error, as for AccountInfo.
func (c *Client) Trustline(accountID string, asset Asset) (*hProtocol.Balance, error) {
	if asset.IsNative() {
		return nil, fmt.Errorf("the native lumen needs no trustline")
	}
	acct, err := c.AccountInfo(accountID)
	if err != nil {
		return nil, err
	}
	for i := range acct.Balances {
		b := &acct.Balances[i]
		if b.Type != "native" && b.Code == asset.Code && b.Issuer == asset.Issuer {
			return b, nil
		}
	}
	return nil, nil
}

// AccountExists reports whether accountID exists on this network. Unlike
// AccountInfo, "not found" is an answer here rather than an error.
func (c *Client) AccountExists(accountID string) (bool, error) {
	if err := wallet.ValidateAddress(accountID); err != nil {
		return false, err
	}
	if _, err := c.horizon.AccountDetail(horizonclient.AccountRequest{AccountID: accountID}); err != nil {
		if horizonclient.IsNotFoundError(err) {
			return false, nil
		}
		return false, wrapHorizonError("fetch account", err)
	}
	return true, nil
}

// ChangeTrust sets source's trustline for an issued asset and returns the
// transaction hash. An empty limit means the maximum, which is what a wallet
// holding the asset normally wants; "0" removes the trustline, which the
// network allows only once the balance is zero. A trustline is a ledger
// subentry: while it exists it raises the account's minimum XLM balance by
// one base reserve.
func (c *Client) ChangeTrust(source *keypair.Full, asset Asset, limit string) (string, error) {
	if asset.IsNative() {
		return "", fmt.Errorf("the native lumen needs no trustline")
	}
	line, err := txnbuild.CreditAsset{Code: asset.Code, Issuer: asset.Issuer}.ToChangeTrustAsset()
	if err != nil {
		return "", fmt.Errorf("build trustline asset: %w", err)
	}
	if limit == "" {
		limit = txnbuild.MaxTrustlineLimit
	}
	return c.buildSignSubmit(source, &txnbuild.ChangeTrust{Line: line, Limit: limit}, nil)
}
