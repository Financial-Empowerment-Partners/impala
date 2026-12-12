package cli

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/support/render/problem"
	"github.com/stellar/go-stellar-sdk/txnbuild"
	"github.com/stellar/go-stellar-sdk/xdr"

	"lumencli/internal/wallet"
)

// trustlineJSON is one issued-asset entry of an account's balances, with the
// fields Horizon sends for a trustline. The asset type follows the code's
// length, as on the wire: USDC is credit_alphanum4, USDT0 credit_alphanum12.
func trustlineJSON(code, issuer, balance string, authorized bool) map[string]any {
	typ := "credit_alphanum4"
	if len(code) > 4 {
		typ = "credit_alphanum12"
	}
	return map[string]any{
		"balance": balance, "limit": "922337203685.4775807",
		"buying_liabilities": "0.0000000", "selling_liabilities": "0.0000000",
		"last_modified_ledger": 100, "is_authorized": authorized,
		"is_authorized_to_maintain_liabilities": authorized,
		"asset_type":                            typ, "asset_code": code, "asset_issuer": issuer,
	}
}

func newAddress(t *testing.T) string {
	t.Helper()
	kp, err := wallet.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	return kp.Address()
}

// submittedOperation decodes the one operation of the one posted envelope.
func submittedOperation(t *testing.T, h *submitHarness) txnbuild.Operation {
	t.Helper()
	generic, err := txnbuild.TransactionFromXDR(h.submitted(t))
	if err != nil {
		t.Fatalf("submitted envelope does not decode: %v", err)
	}
	tx, ok := generic.Transaction()
	if !ok || len(tx.Operations()) != 1 {
		t.Fatalf("submitted envelope is not a single-operation transaction")
	}
	return tx.Operations()[0]
}

// TestSendIssuedAsset is the headline: `send --asset USDC` and `--asset USDT0`
// post a payment of exactly the configured (code, issuer), in the wire form
// the code's length dictates, and the receipt names the full issuer.
func TestSendIssuedAsset(t *testing.T) {
	for _, tc := range []struct {
		code, env string
		wire      xdr.AssetType
	}{
		{"USDC", EnvUSDCIssuer, xdr.AssetTypeAssetTypeCreditAlphanum4},
		{"USDT0", EnvUSDT0Issuer, xdr.AssetTypeAssetTypeCreditAlphanum12},
	} {
		t.Run(tc.code, func(t *testing.T) {
			issuer := newAddress(t)
			h := newSubmitHarnessWith(t, nil, []map[string]any{trustlineJSON(tc.code, issuer, "0.0000000", true)}, respondSuccess)
			env := h.env()
			env[tc.env] = issuer
			app, out, errb := newTestApp("", env)
			if code := app.run(h.args("send", "--asset", tc.code)); code != 0 {
				t.Fatalf("exit code = %d, want 0\nstderr:\n%s", code, errb.String())
			}

			pay, ok := submittedOperation(t, h).(*txnbuild.Payment)
			if !ok {
				t.Fatalf("submitted operation is not a payment")
			}
			if pay.Destination != h.dest || pay.Amount != "10.0000000" {
				t.Errorf("payment = %s to %s, want 10.0000000 to %s", pay.Amount, pay.Destination, h.dest)
			}
			if pay.Asset.GetCode() != tc.code || pay.Asset.GetIssuer() != issuer {
				t.Errorf("payment asset = %s:%s, want %s:%s", pay.Asset.GetCode(), pay.Asset.GetIssuer(), tc.code, issuer)
			}
			xa, err := pay.Asset.ToXDR()
			if err != nil || xa.Type != tc.wire {
				t.Errorf("wire asset type = %v (%v), want %v", xa.Type, err, tc.wire)
			}

			hash, _ := submittedEnvelope(t, h.submitted(t))
			want := fmt.Sprintf("Sent 10 %s (issuer %s) to %s\nTransaction: %s\n", tc.code, issuer, h.dest, hash)
			if out.String() != want {
				t.Errorf("stdout = %q, want %q", out.String(), want)
			}
			// The issuer came from the environment: say so, in full.
			if !strings.Contains(errb.String(), fmt.Sprintf("Asset: %s issued by %s (from $%s)", tc.code, issuer, tc.env)) {
				t.Errorf("stderr does not announce the resolved issuer:\n%s", errb.String())
			}
		})
	}
}

// TestSendDefaultIsStillNative: without --asset nothing changed — a native
// payment, and no trustline question asked of anyone.
func TestSendDefaultIsStillNative(t *testing.T) {
	h := newSubmitHarness(t, nil, respondSuccess)
	app, out, errb := newTestApp("", h.env())
	if code := app.run(h.args("send")); code != 0 {
		t.Fatalf("exit code = %d, want 0\nstderr:\n%s", code, errb.String())
	}
	pay, ok := submittedOperation(t, h).(*txnbuild.Payment)
	if !ok || !pay.Asset.IsNative() {
		t.Fatalf("default send is not a native payment: %+v", pay)
	}
	if !strings.HasPrefix(out.String(), "Sent 10 XLM to "+h.dest+"\n") {
		t.Errorf("stdout = %q", out.String())
	}
}

// TestSendIssuedAssetRefusedBeforeSecret: a destination that cannot take the
// asset stops the send before the secret is read and before anything is
// posted. A trustline for the same code from ANOTHER issuer is not a
// trustline for this asset.
func TestSendIssuedAssetRefusedBeforeSecret(t *testing.T) {
	issuer, other := newAddress(t), newAddress(t)
	for _, tc := range []struct {
		name       string
		trustlines []map[string]any
		want       string
	}{
		{"no trustline", nil, "has no trustline for USDC (issuer " + issuer + ")"},
		{"same code, another issuer", []map[string]any{trustlineJSON("USDC", other, "5.0000000", true)}, "has no trustline for USDC"},
		{"not authorized", []map[string]any{trustlineJSON("USDC", issuer, "0.0000000", false)}, "is not authorized by the issuer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSubmitHarnessWith(t, nil, tc.trustlines, respondSuccess)
			app, out, errb := newTestApp("", h.env())
			if code := app.run(h.args("send", "--asset", "USDC:"+issuer)); code != 1 {
				t.Fatalf("exit code = %d, want 1\nstderr:\n%s", code, errb.String())
			}
			es := errb.String()
			if !strings.Contains(es, tc.want) {
				t.Errorf("stderr missing %q:\n%s", tc.want, es)
			}
			if strings.Contains(es, "Signing from") {
				t.Errorf("read the secret for a payment that cannot arrive:\n%s", es)
			}
			if got := len(h.f.requests("/transactions")); got != 0 {
				t.Errorf("POST /transactions was hit %d times", got)
			}
			if out.Len() != 0 {
				t.Errorf("stdout %q not empty on failure", out.String())
			}
		})
	}
}

// TestSendIssuedAssetNamesTheFix: the refusal carries the exact command the
// recipient has to run, with the full issuer.
func TestSendIssuedAssetNamesTheFix(t *testing.T) {
	issuer := newAddress(t)
	h := newSubmitHarness(t, nil, respondSuccess)
	app, _, errb := newTestApp("", h.env())
	app.run(h.args("send", "--asset", "USDT0:"+issuer))
	if want := "lumencli trustline add --asset USDT0:" + issuer; !strings.Contains(errb.String(), want) {
		t.Errorf("stderr missing %q:\n%s", want, errb.String())
	}
}

// TestSendIssuedAssetToItsIssuer: the issuer holds no trustline for its own
// asset, and a payment to it (a redemption) must not be refused for that.
func TestSendIssuedAssetToItsIssuer(t *testing.T) {
	h := newSubmitHarness(t, nil, respondSuccess)
	app, _, errb := newTestApp("", h.env())
	if code := app.run(h.args("send", "--asset", "USDC:"+h.dest)); code != 0 {
		t.Fatalf("exit code = %d, want 0\nstderr:\n%s", code, errb.String())
	}
	h.submitted(t)
}

// TestSendIssuedAssetConfirmationNamesIssuer: off testnet, the prompt (here
// its non-interactive refusal) names the asset with its full issuer — the
// only thing telling the real asset from a namesake.
func TestSendIssuedAssetConfirmationNamesIssuer(t *testing.T) {
	issuer := newAddress(t)
	h := newSubmitHarnessWith(t, nil, []map[string]any{trustlineJSON("USDC", issuer, "0.0000000", true)}, respondSuccess)
	app, _, errb := newTestApp("", h.env())
	code := app.run([]string{"send", "--to", h.dest, "--amount", "10", "--asset", "USDC:" + issuer,
		"--network", "custom", "--horizon-url", h.f.URL(), "--network-passphrase", "a private network"})
	if code != 1 {
		t.Fatalf("exit code = %d, want 1\nstderr:\n%s", code, errb.String())
	}
	want := fmt.Sprintf("refusing to send 10 USDC (issuer %s) to %s on CUSTOM", issuer, h.dest)
	if !strings.Contains(errb.String(), want) {
		t.Errorf("stderr missing %q:\n%s", want, errb.String())
	}
}

// TestSendAliasWithoutIssuerIsRefusedOffline: a bare USDC with no configured
// issuer is refused before any network call — lumencli never assumes one.
func TestSendAliasWithoutIssuerIsRefusedOffline(t *testing.T) {
	h := newSubmitHarness(t, nil, respondSuccess)
	app, _, errb := newTestApp("", h.env())
	if code := app.run(h.args("send", "--asset", "USDC")); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(errb.String(), "$"+EnvUSDCIssuer) {
		t.Errorf("stderr does not name the variable:\n%s", errb.String())
	}
	if got := len(h.f.requests("/accounts/" + h.dest)); got != 0 {
		t.Errorf("contacted Horizon %d times before refusing", got)
	}
}

// respondNoSourceTrust is Horizon's definitive 400 for a sender that holds no
// trustline for the asset it tried to pay with.
func respondNoSourceTrust(t *testing.T, w http.ResponseWriter, r *http.Request, source, xdr string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusBadRequest)
	fmt.Fprint(w, submitProblemJSON(t, problem.P{
		Type: "https://stellar.org/horizon-errors/transaction_failed", Title: "Transaction Failed", Status: 400,
		Detail: "The transaction failed when submitted to the stellar network.",
		Extras: map[string]any{
			"result_codes": map[string]any{"transaction": "tx_failed", "operations": []string{"op_src_no_trust"}},
			"envelope_xdr": xdr,
		},
	}))
}

// TestSendIssuedAssetRejectionIsExplained: the sender's side is not checked
// up front (its address is unknown until the secret is read), so Horizon's
// verdict is the message — a plain exit 1 naming the code, plus what it means.
func TestSendIssuedAssetRejectionIsExplained(t *testing.T) {
	issuer := newAddress(t)
	h := newSubmitHarnessWith(t, nil, []map[string]any{trustlineJSON("USDC", issuer, "0.0000000", true)}, respondNoSourceTrust)
	app, _, errb := newTestApp("", h.env())
	if code := app.run(h.args("send", "--asset", "USDC:"+issuer)); code != 1 {
		t.Fatalf("exit code = %d, want 1\nstderr:\n%s", code, errb.String())
	}
	for _, want := range []string{"op_src_no_trust", "the sending account has no trustline for this asset"} {
		if !strings.Contains(errb.String(), want) {
			t.Errorf("stderr missing %q:\n%s", want, errb.String())
		}
	}
}

// ---- trustline ---------------------------------------------------------------

// trustlineHarness is the submit harness plus an issuer account, which
// `trustline add` looks up before it asks for anything.
func trustlineHarness(t *testing.T, issuerExists bool, respond submitResponder) (*submitHarness, string) {
	t.Helper()
	h := newSubmitHarness(t, nil, respond)
	issuer := newAddress(t)
	if issuerExists {
		body := submitAccountJSON(t, issuer, 3, nil)
		h.f.handle("GET /accounts/"+issuer, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/hal+json")
			fmt.Fprint(w, body)
		})
	} else {
		h.f.serveError("GET /accounts/"+issuer, http.StatusNotFound)
	}
	return h, issuer
}

func trustlineArgs(h *submitHarness, sub string, extra ...string) []string {
	return append([]string{"trustline", sub, "--network", "testnet", "--horizon-url", h.f.URL()}, extra...)
}

// TestTrustlineAddAndRemove pins the operation each form submits: add is a
// ChangeTrust at the maximum limit (or --limit), remove a ChangeTrust at 0.
func TestTrustlineAddAndRemove(t *testing.T) {
	for _, tc := range []struct {
		name      string
		sub       string
		extra     []string
		wantLimit string
		wantOut   string
	}{
		{"add", "add", nil, txnbuild.MaxTrustlineLimit, "Trustline added for USDT0 (issuer "},
		{"add with a limit", "add", []string{"--limit", "500"}, "500.0000000", "Trustline added for USDT0 (issuer "},
		{"remove", "remove", nil, "0.0000000", "Trustline removed for USDT0 (issuer "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, issuer := trustlineHarness(t, true, respondSuccess)
			env := h.env()
			env[EnvUSDT0Issuer] = issuer
			app, out, errb := newTestApp("", env)
			args := trustlineArgs(h, tc.sub, append([]string{"--asset", "USDT0"}, tc.extra...)...)
			if code := app.run(args); code != 0 {
				t.Fatalf("exit code = %d, want 0\nstderr:\n%s", code, errb.String())
			}
			ct, ok := submittedOperation(t, h).(*txnbuild.ChangeTrust)
			if !ok {
				t.Fatalf("submitted operation is not a change-trust")
			}
			if ct.Line.GetCode() != "USDT0" || ct.Line.GetIssuer() != issuer {
				t.Errorf("trustline asset = %s:%s, want USDT0:%s", ct.Line.GetCode(), ct.Line.GetIssuer(), issuer)
			}
			if ct.Limit != tc.wantLimit {
				t.Errorf("limit = %q, want %q", ct.Limit, tc.wantLimit)
			}
			hash, _ := submittedEnvelope(t, h.submitted(t))
			if want := tc.wantOut + issuer + ")\nTransaction: " + hash + "\n"; out.String() != want {
				t.Errorf("stdout = %q, want %q", out.String(), want)
			}
		})
	}
}

// TestTrustlineAddRefusesUnknownIssuer: an issuer that does not exist on the
// selected network (a mainnet issuer on testnet, typically) is refused before
// the secret is read.
func TestTrustlineAddRefusesUnknownIssuer(t *testing.T) {
	h, issuer := trustlineHarness(t, false, respondSuccess)
	app, _, errb := newTestApp("", h.env())
	if code := app.run(trustlineArgs(h, "add", "--asset", "USDC:"+issuer)); code != 1 {
		t.Fatalf("exit code = %d, want 1\nstderr:\n%s", code, errb.String())
	}
	es := errb.String()
	if !strings.Contains(es, "the issuer "+issuer+" does not exist on testnet") {
		t.Errorf("stderr missing the issuer refusal:\n%s", es)
	}
	if strings.Contains(es, "Signing from") {
		t.Errorf("read the secret despite the missing issuer:\n%s", es)
	}
	if got := len(h.f.requests("/transactions")); got != 0 {
		t.Errorf("POST /transactions was hit %d times", got)
	}
}

// TestTrustlineUsageErrors: the refusals that need no network.
func TestTrustlineUsageErrors(t *testing.T) {
	issuer := newAddress(t)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no subcommand", []string{"trustline"}, "add | remove"},
		{"unknown subcommand", []string{"trustline", "list"}, "unknown trustline subcommand"},
		{"no asset", []string{"trustline", "add"}, "requires --asset"},
		{"native", []string{"trustline", "add", "--asset", "XLM"}, "needs no trustline"},
		{"bare code", []string{"trustline", "add", "--asset", "EURC"}, "issuer is required"},
		{"alias without an issuer", []string{"trustline", "remove", "--asset", "USDT0"}, "$" + EnvUSDT0Issuer},
		{"bad limit", []string{"trustline", "add", "--asset", "USDC:" + issuer, "--limit", "-1"}, "invalid --limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, out, errb := newTestApp("", nil)
			if code := app.run(tc.args); code != 1 {
				t.Fatalf("exit code = %d, want 1\nstderr:\n%s", code, errb.String())
			}
			if !strings.Contains(errb.String(), tc.want) {
				t.Errorf("stderr missing %q:\n%s", tc.want, errb.String())
			}
			if out.Len() != 0 {
				t.Errorf("stdout %q not empty on failure", out.String())
			}
		})
	}
}

// TestTrustlineRefusesMainnetWithoutConfirmation: a trustline change is a
// signed transaction that locks reserve, so off testnet it needs the same
// explicit confirmation as a send, naming the full issuer.
func TestTrustlineRefusesMainnetWithoutConfirmation(t *testing.T) {
	h, issuer := trustlineHarness(t, true, respondSuccess)
	app, _, errb := newTestApp("", h.env())
	code := app.run([]string{"trustline", "add", "--asset", "USDC:" + issuer,
		"--network", "custom", "--horizon-url", h.f.URL(), "--network-passphrase", "a private network"})
	if code != 1 {
		t.Fatalf("exit code = %d, want 1\nstderr:\n%s", code, errb.String())
	}
	if want := "refusing to add a trustline for USDC (issuer " + issuer + ") on CUSTOM"; !strings.Contains(errb.String(), want) {
		t.Errorf("stderr missing %q:\n%s", want, errb.String())
	}
	if got := len(h.f.requests("/transactions")); got != 0 {
		t.Errorf("POST /transactions was hit %d times", got)
	}
}

// TestTrustlineAmbiguousSubmitIsExit3: a trustline change whose fate is
// unknown is reported like any other ambiguous submit, never as a failure.
func TestTrustlineAmbiguousSubmitIsExit3(t *testing.T) {
	h, issuer := trustlineHarness(t, true, respondHorizonTimeout)
	app, out, errb := newTestApp("", h.env())
	if code := app.run(trustlineArgs(h, "add", "--asset", "USDC:"+issuer)); code != exitAmbiguous {
		t.Fatalf("exit code = %d, want %d\nstderr:\n%s", code, exitAmbiguous, errb.String())
	}
	if out.Len() != 0 {
		t.Errorf("stdout %q not empty on an ambiguous outcome", out.String())
	}
	requireAmbiguousNotice(t, h, "trustline change", errb.String())
}

// TestTrustlineRefusesTheIssuerItself: an issuer cannot trust its own asset;
// say so instead of submitting a transaction the network will reject.
func TestTrustlineRefusesTheIssuerItself(t *testing.T) {
	h := newSubmitHarness(t, nil, respondSuccess)
	app, _, errb := newTestApp("", h.env())
	if code := app.run(trustlineArgs(h, "add", "--asset", "USDC:"+h.source)); code != 1 {
		t.Fatalf("exit code = %d, want 1\nstderr:\n%s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "an issuer holds no trustline for its own asset") {
		t.Errorf("stderr missing the refusal:\n%s", errb.String())
	}
	if got := len(h.f.requests("/transactions")); got != 0 {
		t.Errorf("POST /transactions was hit %d times", got)
	}
}

// ---- balance / history -------------------------------------------------------

// TestBalanceListsIssuers: two trustlines sharing a code are told apart by
// the full issuer; the native line is unchanged.
func TestBalanceListsIssuers(t *testing.T) {
	real, fake := newAddress(t), newAddress(t)
	h := newSubmitHarnessWith(t, nil, []map[string]any{
		trustlineJSON("USDC", real, "12.5000000", true),
		trustlineJSON("USDC", fake, "999.0000000", true),
		trustlineJSON("USDT0", real, "3.0000000", true),
	}, respondSuccess)
	app, out, errb := newTestApp("", nil)
	if code := app.run([]string{"balance", h.dest, "--network", "testnet", "--horizon-url", h.f.URL()}); code != 0 {
		t.Fatalf("exit code = %d, want 0\nstderr:\n%s", code, errb.String())
	}
	for _, want := range []string{
		"  USDC         12.5000000  (issuer " + real + ")\n",
		"  USDC         999.0000000  (issuer " + fake + ")\n",
		"  USDT0        3.0000000  (issuer " + real + ")\n",
		"  XLM          100.0000000\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout missing %q:\n%s", want, out.String())
		}
	}
}

// TestHistoryAssetAlias: history's --asset takes the same aliases, and an
// unconfigured one is refused before Horizon is contacted.
func TestHistoryAssetAlias(t *testing.T) {
	app, _, errb := newTestApp("", nil)
	if code := app.run([]string{"history", newAddress(t), "--asset", "USDT0", "--network", "testnet"}); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(errb.String(), "$"+EnvUSDT0Issuer) {
		t.Errorf("stderr does not name the variable:\n%s", errb.String())
	}
}
