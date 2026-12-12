package cli

import (
	"fmt"
	"strings"

	"lumencli/internal/netcfg"
	"lumencli/internal/stellar"
	"lumencli/internal/wallet"
)

// Environment variables naming the issuer behind each stablecoin alias, so
// `--asset USDC` and `--asset USDT0` can be written without the 56-character
// issuer every time.
const (
	EnvUSDCIssuer  = "LUMEN_USDC_ISSUER"
	EnvUSDT0Issuer = "LUMEN_USDT0_ISSUER"
)

// stablecoinAliases are the bare codes --asset accepts, each with the
// variable that supplies its issuer.
//
// There is deliberately no built-in issuer. The issuer IS the asset: anyone
// can issue something named USDC or USDT0, and a constant baked in here would
// be trusted on every network it does not belong to (issuers differ between
// mainnet and testnet) and for as long as the binary lives. The same rule
// holds on the bridge, where the reserve's issuers are operator configuration.
// Take the issuer from the issuer's own documentation, never from a search
// result.
var stablecoinAliases = []struct{ code, env string }{
	{"USDC", EnvUSDCIssuer},
	{"USDT0", EnvUSDT0Issuer},
}

// aliasEnv returns the issuer variable for a bare stablecoin code, matched
// without regard to case.
func aliasEnv(code string) (canonical, env string, ok bool) {
	for _, a := range stablecoinAliases {
		if strings.EqualFold(code, a.code) {
			return a.code, a.env, true
		}
	}
	return "", "", false
}

// parseAssetSpec parses --asset. "native" and "XLM" mean the native lumen;
// USDC and USDT0 are aliases whose issuer comes from the environment (see
// stablecoinAliases); anything else must be CODE:ISSUER. A bare code with no
// issuer to go with it is rejected rather than matched loosely: asset codes
// are not unique on Stellar, and an issuer-less match could present a
// counterfeit asset as the real one.
//
// CODE:ISSUER never consults the environment, so an explicit issuer always
// wins over a configured one.
func parseAssetSpec(s string, getenv func(string) string) (*assetSpec, error) {
	v := strings.TrimSpace(s)
	switch strings.ToUpper(v) {
	case "":
		return nil, fmt.Errorf("--asset requires a value: native, XLM, USDC, USDT0, or CODE:ISSUER")
	case "NATIVE", "XLM":
		return &assetSpec{native: true}, nil
	}
	code, issuer, explicit := strings.Cut(v, ":")
	if !explicit {
		canonical, env, ok := aliasEnv(code)
		if !ok {
			return nil, fmt.Errorf(
				"invalid asset %q: want native, XLM, USDC, USDT0, or CODE:ISSUER (asset codes are not unique, so the issuer is required)", s)
		}
		if getenv != nil {
			issuer = strings.TrimSpace(getenv(env))
		}
		if issuer == "" {
			return nil, fmt.Errorf(
				"asset %s: the issuer is required — set $%s to the issuer's G... address on this network, or write %s:ISSUER "+
					"(asset codes are not unique, so lumencli never assumes an issuer)", canonical, env, canonical)
		}
		if err := wallet.ValidateAddress(issuer); err != nil {
			return nil, fmt.Errorf("invalid %s issuer in $%s: %v", canonical, env, err)
		}
		return &assetSpec{code: canonical, issuer: issuer, fromEnv: env}, nil
	}
	if code == "" {
		return nil, fmt.Errorf(
			"invalid asset %q: want native, XLM, USDC, USDT0, or CODE:ISSUER (asset codes are not unique, so the issuer is required)", s)
	}
	if len(code) > 12 {
		return nil, fmt.Errorf("invalid asset code %q: at most 12 characters", code)
	}
	if !isAlphanumeric(code) {
		return nil, fmt.Errorf("invalid asset code %q: letters and digits only", code)
	}
	if err := wallet.ValidateAddress(issuer); err != nil {
		return nil, fmt.Errorf("invalid asset issuer in %q: %v", s, err)
	}
	return &assetSpec{code: code, issuer: issuer}, nil
}

func isAlphanumeric(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}

// asset converts the spec to the form the Horizon client acts on.
func (s *assetSpec) asset() stellar.Asset {
	if s.native {
		return stellar.Asset{}
	}
	return stellar.Asset{Code: s.code, Issuer: s.issuer}
}

// describe names the asset for a confirmation prompt or a receipt: "XLM", or
// the code with its full issuer. The issuer is never abbreviated — it is the
// only thing telling the real asset from a namesake.
func (s *assetSpec) describe() string {
	if s.native {
		return "XLM"
	}
	return fmt.Sprintf("%s (issuer %s)", s.code, s.issuer)
}

// announceAsset tells the user, on stderr, which issuer an alias resolved to
// and where it came from. A value read from the environment is otherwise
// invisible, and it decides which asset moves.
func (a *App) announceAsset(s *assetSpec) {
	if s.fromEnv != "" {
		fmt.Fprintf(a.err, "Asset: %s issued by %s (from $%s)\n", s.code, s.issuer, s.fromEnv)
	}
}

// checkCanReceive refuses a payment of an issued asset that the destination
// cannot take, before the secret is read: an account receives an issued asset
// only through a trustline it opened for exactly that code and issuer. The
// network would reject the payment anyway; this says why, and what the
// recipient has to do. A check that cannot be made stops the send — nothing
// has been submitted, so trying again is safe.
//
// The issuer needs no trustline for its own asset: paying it redeems.
func (a *App) checkCanReceive(net netcfg.Network, dest string, s *assetSpec) error {
	if s.native || dest == s.issuer {
		return nil
	}
	line, err := a.horizon(net).Trustline(dest, s.asset())
	if err != nil {
		return fmt.Errorf("check that the destination can receive %s: %w", s.code, err)
	}
	if line == nil {
		return fmt.Errorf(
			"destination %s has no trustline for %s on %s, so it cannot receive it; "+
				"its owner must first run: lumencli trustline add --asset %s",
			dest, s.describe(), net.Name, s)
	}
	if line.IsAuthorized != nil && !*line.IsAuthorized {
		return fmt.Errorf("destination %s is not authorized by the issuer to hold %s", dest, s.describe())
	}
	return nil
}
