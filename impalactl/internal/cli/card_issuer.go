package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"

	"impalactl/internal/bridge"
)

// `card issuer show|generate`: the card program's issuer key
// (docs/runbooks/card-issuer.md). The key is generate-only: it is created
// inside the bridge and sealed there, and nothing here or in any response is
// secret. A rotation invalidates the program key installed on every card, so
// it takes --rotate, the active fingerprint as a compare-and-set and the typed
// phrase "replace card-issuer <network>" (network as the bridge reports it);
// --yes never stands in for the phrase.
//
// The key's curve is P-256 or P-384 (docs/pqc-p384.md §5): `generate --alg`
// chooses it. A P-384 key signs version-2 certificates, which only applet
// 0.5 cards with P-384 verify.

const cardIssuerUsage = "usage: impalactl card issuer show | generate [--alg p256|p384] [--rotate] [--confirm-phrase PHRASE]"

// issuerAlgText names an issuer key's curve for display. A bridge older than
// P-384 issuers reports none: its keys are P-256.
func issuerAlgText(alg string) string {
	switch alg {
	case "":
		return "p256 (not reported: a bridge older than P-384 issuer keys)"
	case "p256":
		return "p256 (ECDSA P-256 / SHA-256, version-1 certificates)"
	case "p384":
		return "p384 (ECDSA P-384 / SHA-384, version-2 certificates: applet 0.5 cards only)"
	}
	return alg
}

func (a *App) runCardIssuer(opts options, args []string) int {
	if len(args) == 0 {
		return a.usageErr("%s", cardIssuerUsage)
	}
	switch args[0] {
	case "show":
		return a.runCardIssuerShow(opts, args[1:])
	case "generate":
		return a.runCardIssuerGenerate(opts, args[1:])
	}
	return a.usageErr("unknown subcommand %q (expected show or generate)\n%s", args[0], cardIssuerUsage)
}

func (a *App) runCardIssuerShow(opts options, args []string) int {
	fs := a.newFlagSet("card issuer show")
	bindGlobalFlags(fs, &opts)
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseCode(err)
	}
	if len(rest) > 0 {
		return a.usageErr("card issuer show takes no positional arguments")
	}
	c, err := a.newClient(opts)
	if err != nil {
		return a.fail("%v", err)
	}
	info, raw, err := c.CardIssuer(context.Background())
	if err != nil {
		return a.fail("%v", err)
	}
	return a.render(opts, raw, func(w io.Writer) {
		if !info.Configured {
			fmt.Fprintf(w, "The card program is not configured on %s: no issuer key is active.\n"+
				"Create it with `impalactl card issuer generate` (admin or key-custodian).\n", c.Endpoint())
			return
		}
		kv(w, [][2]string{
			{"Configured:", "yes"},
			{"Version:", strconv.Itoa(info.Version)},
			{"Curve:", issuerAlgText(info.Alg)},
			{"Fingerprint:", dash(info.Fingerprint)},
			{"Program id:", dash(info.ProgramIDHex)},
			{"Redemption account:", dash(info.RedemptionUUID)},
			{"Public key:", dash(info.PublicKeyHex)},
		})
	})
}

func (a *App) runCardIssuerGenerate(opts options, args []string) int {
	fs := a.newFlagSet("card issuer generate")
	bindGlobalFlags(fs, &opts)
	rotate := fs.Bool("rotate", false, "replace the active issuer key (re-personalize and re-certify every card afterwards)")
	confirm := fs.String("confirm-phrase", "", "the phrase a rotation requires (replace card-issuer <network>)")
	alg := fs.String("alg", "p256", "the key's curve: p256, or p384 (version-2 certificates; only applet 0.5 cards with P-384 verify them)")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseCode(err)
	}
	if len(rest) > 0 {
		return a.usageErr("card issuer generate takes no positional arguments")
	}
	if *alg != "p256" && *alg != "p384" {
		return a.usageErr("--alg must be p256 or p384, got %q", *alg)
	}
	algGiven := false
	fs.Visit(func(f *flag.Flag) { algGiven = algGiven || f.Name == "alg" })
	ctx := context.Background()
	c, err := a.authClient(opts)
	if err != nil {
		return a.fail("%v", err)
	}
	info, _, err := c.CardIssuer(ctx)
	if err != nil {
		return a.fail("read the card program (GET /card-issuer): %v", err)
	}
	var req bridge.GenerateCardIssuerRequest
	curveNotice := func() {
		if *alg == "p384" {
			fmt.Fprintln(a.err, "Curve:   p384. A P-384 issuer certifies only applet 0.5 cards with P-384; an older "+
				"card, or one on a platform without the curve, cannot be issued under it.")
		}
	}
	if info.Configured {
		if !*rotate {
			return a.fail("a card issuer key is active (v%d, fingerprint %s). Rotating it invalidates the program "+
				"key installed on every card until they are re-personalized and re-certified; pass --rotate (and "+
				"the confirmation phrase) only if that is the intent", info.Version, dash(info.Fingerprint))
		}
		net, _, err := c.Network(ctx)
		if err != nil {
			return a.fail("read the bridge's network (GET /network): %v; the confirmation phrase names it, so no "+
				"rotation is offered", err)
		}
		if !networkWord.MatchString(net.StellarNetwork) {
			return a.fail("the bridge did not report a usable network name (%q): the confirmation phrase cannot "+
				"be built, so no rotation is offered", net.StellarNetwork)
		}
		phrase := "replace card-issuer " + net.StellarNetwork
		fmt.Fprintf(a.err, "Bridge:  %s\nNetwork: %s\n", c.Endpoint(), net.StellarNetwork)
		fmt.Fprintf(a.err, "Rotating the card issuer key supersedes v%d (fingerprint %s). Every card holds the "+
			"current program key: none of them verifies a transfer certified under the new key until it is "+
			"re-personalized and re-certified. Certificates the old key signed keep verifying.\n",
			info.Version, dash(info.Fingerprint))
		curveNotice()
		typed, err := a.confirmPhrase(phrase, *confirm, opts.yes)
		if err != nil {
			return a.fail("%v", err)
		}
		req = bridge.GenerateCardIssuerRequest{ConfirmSupersede: info.Fingerprint, ConfirmPhrase: typed}
	} else {
		curveNotice()
		network := a.bridgeNetwork(c)
		fmt.Fprintf(a.err, "Bridge:  %s\nNetwork: %s\n", c.Endpoint(), network)
		fmt.Fprintln(a.err, "Generating the card program issuer key: it is created and sealed inside the bridge, "+
			"never exported, and it certifies every card of the program.")
		if err := a.confirmStake(network, "generate the card program issuer key",
			"it creates the card program's issuer key, which certifies every card", opts.yes); err != nil {
			return a.fail("%v", err)
		}
	}
	// The curve is named in the request when it was asked for (and always
	// for p384); left out, the body is the one every bridge has taken, and
	// the bridge's default (p256) applies.
	if algGiven || *alg != "p256" {
		req.Alg = *alg
	}
	res, raw, err := c.GenerateCardIssuer(ctx, req)
	if err != nil {
		code := a.fail("%v", err)
		if hint := custodyHint(err); hint != "" {
			fmt.Fprintln(a.err, hint)
		}
		return code
	}
	code := a.render(opts, raw, func(w io.Writer) {
		kv(w, [][2]string{
			{"Version:", strconv.Itoa(res.Version)},
			{"Curve:", issuerAlgText(res.Alg)},
			{"Fingerprint:", dash(res.Fingerprint)},
			{"Program id:", dash(res.ProgramIDHex)},
			{"Redemption account:", dash(res.RedemptionUUID)},
			{"Public key:", dash(res.PublicKeyHex)},
			{"Replaced:", yesNo(res.Replaced)},
		})
		if res.Note != "" {
			fmt.Fprintf(w, "\nNote: %s\n", res.Note)
		}
	})
	if code != 0 {
		return code
	}
	// The key exists now, whatever its curve. One of another curve than the
	// one asked for is reported as a failure: by the key itself when it says
	// so, and for a bridge that names no curve (older than P-384 issuer
	// keys, which ignores the request's alg) a key that is not P-384.
	got, lerr := bridge.IssuerAlgOf(res.PublicKeyHex, res.Alg)
	if lerr != nil {
		return a.fail("the bridge generated issuer key v%d, but its answer is inconsistent (%v): check it with "+
			"`impalactl card issuer show` before issuing any card", res.Version, lerr)
	}
	if got != *alg {
		return a.fail("the bridge generated a %s issuer key (v%d, fingerprint %s), not the %s key asked for: it is "+
			"the active key now. A bridge older than P-384 issuer keys ignores --alg; rotate once it is upgraded",
			got, res.Version, dash(res.Fingerprint), *alg)
	}
	return 0
}
