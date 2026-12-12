package stellar

import (
	"fmt"

	"github.com/stellar/go-stellar-sdk/clients/horizonclient"
)

// wrapHorizonError turns an opaque Horizon error into a readable message.
//
// Horizon reports failures as RFC 7807 "problem" documents; for rejected
// transactions the useful detail lives in the result codes (e.g.
// "tx_insufficient_balance", "op_no_destination"). This surfaces those so the
// user learns *why* a transfer failed rather than just "horizon error".
func wrapHorizonError(context string, err error) error {
	herr := horizonclient.GetError(err)
	if herr == nil {
		return fmt.Errorf("%s: %w", context, err)
	}

	title := herr.Problem.Title
	if title == "" {
		title = "horizon error"
	}

	if codes, e := herr.ResultCodes(); e == nil && codes != nil {
		if len(codes.OperationCodes) > 0 {
			return fmt.Errorf("%s: %s (tx=%s, ops=%v)%s",
				context, title, codes.TransactionCode, codes.OperationCodes, explainOperationCodes(codes.OperationCodes))
		}
		if codes.TransactionCode != "" {
			return fmt.Errorf("%s: %s (tx=%s)", context, title, codes.TransactionCode)
		}
	}
	if detail := herr.Problem.Detail; detail != "" {
		return fmt.Errorf("%s: %s — %s", context, title, detail)
	}
	return fmt.Errorf("%s: %s", context, title)
}

// operationCodeHints says in plain words what the issued-asset result codes
// mean. The codes are the network's own verdict and stay in the message; the
// hint only saves a trip to the documentation. Codes whose meaning differs
// between operations (op_malformed, op_low_reserve) are left to speak for
// themselves.
var operationCodeHints = map[string]string{
	"op_src_no_trust":       "the sending account has no trustline for this asset",
	"op_no_trust":           "the destination has no trustline for this asset",
	"op_underfunded":        "the sending account does not hold enough of this asset",
	"op_line_full":          "the payment would take the destination over its trustline limit",
	"op_not_authorized":     "the asset's issuer has not authorized the destination to hold it",
	"op_src_not_authorized": "the asset's issuer has not authorized the sending account to hold it",
	"op_no_issuer":          "the asset's issuer does not exist on this network",
	"op_invalid_limit":      "the limit is below what the trustline holds; a trustline can be removed only at a zero balance",
}

// explainOperationCodes renders the hint for the first operation code that
// has one, as a clause to append, or "".
func explainOperationCodes(codes []string) string {
	for _, code := range codes {
		if hint, ok := operationCodeHints[code]; ok {
			return " — " + hint
		}
	}
	return ""
}
