package cli

import (
	"errors"
	"fmt"
	"strings"

	"lumencli/internal/netcfg"
	"lumencli/internal/stellar"
	"lumencli/internal/wallet"
)

func (a *App) runTrustline(opts netcfg.Options, args []string) int {
	if len(args) == 0 {
		return a.fail("trustline requires a subcommand: add | remove")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "add":
		return a.trustlineChange(opts, rest, true)
	case "remove":
		return a.trustlineChange(opts, rest, false)
	default:
		return a.fail("unknown trustline subcommand %q (want: add | remove)", sub)
	}
}

// trustlineChange opens (add) or closes (remove) the signer's trustline for
// an issued asset. An account can hold or receive USDC, USDT0 or any other
// issued asset only after it has opened a trustline for exactly that code and
// issuer.
//
// It signs and submits a transaction, so it is gated and reported like the
// other submitting commands: a confirmation off testnet, and exit 3 when the
// outcome is unknown. A trustline costs the fee and, while it exists, raises
// the account's minimum XLM balance by one base reserve.
func (a *App) trustlineChange(opts netcfg.Options, args []string, add bool) int {
	name := "trustline remove"
	if add {
		name = "trustline add"
	}
	fs := a.newFlagSet(name)
	bindNetworkFlags(fs, &opts)
	assetFlag := fs.String("asset", "", "the asset: USDC | USDT0 | CODE:ISSUER")
	limit := new(string)
	if add {
		limit = fs.String("limit", "", "the most of the asset this account will hold (default: no limit)")
	}
	assumeYes := fs.Bool("yes", false, "skip the mainnet confirmation prompt (for non-interactive use)")
	if _, err := parseArgs(fs, args); err != nil {
		return parseCode(err)
	}

	if strings.TrimSpace(*assetFlag) == "" {
		return a.fail("%s requires --asset", name)
	}
	asset, err := parseAssetSpec(*assetFlag, a.getenv)
	if err != nil {
		return a.fail("%v", err)
	}
	if asset.native {
		return a.fail("XLM needs no trustline: every account holds the native lumen")
	}
	lim := strings.TrimSpace(*limit)
	if lim != "" {
		if err := stellar.ValidateAmount(lim); err != nil {
			return a.fail("invalid --limit: %v", err)
		}
	}

	net, err := a.resolveNetwork(opts)
	if err != nil {
		return a.fail("%v", err)
	}
	a.announce(net)
	a.announceAsset(asset)

	var summary string
	if add {
		// An issuer address is valid on every network but exists on one. The
		// common mistake is a mainnet issuer on testnet (or the reverse);
		// catch it here, where the message can say so.
		exists, err := a.horizon(net).AccountExists(asset.issuer)
		if err != nil {
			return a.fail("check the issuer of %s: %v", asset.code, err)
		}
		if !exists {
			return a.fail("the issuer %s does not exist on %s — is it %s's issuer on another network?",
				asset.issuer, net.Name, asset.code)
		}
		summary = "add a trustline for " + asset.describe()
		if lim != "" {
			summary += " with limit " + lim
		}
	} else {
		summary = "remove the trustline for " + asset.describe()
		lim = "0"
	}
	if err := a.confirmSpend(net, summary, *assumeYes); err != nil {
		return a.fail("%v", err)
	}

	secret, err := a.readSecret("Enter account secret seed (S...): ")
	if err != nil {
		return a.fail("%v", err)
	}
	source, err := wallet.ParseSecret(secret)
	if err != nil {
		return a.fail("%v", err)
	}
	fmt.Fprintf(a.err, "Signing from: %s\n", source.Address())
	if source.Address() == asset.issuer {
		return a.fail("%s is the issuer of %s: an issuer holds no trustline for its own asset", source.Address(), asset.code)
	}

	hash, err := a.horizon(net).ChangeTrust(source, asset.asset(), lim)
	if err != nil {
		var ambiguous *stellar.AmbiguousSubmitError
		if errors.As(err, &ambiguous) {
			return a.failAmbiguous(net, "trustline change", ambiguous)
		}
		return a.fail("%v", err)
	}
	if add {
		fmt.Fprintf(a.out, "Trustline added for %s\nTransaction: %s\n", asset.describe(), hash)
	} else {
		fmt.Fprintf(a.out, "Trustline removed for %s\nTransaction: %s\n", asset.describe(), hash)
	}
	return 0
}
