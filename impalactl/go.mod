module impalactl

// This patch version is the module's Go standard-library vulnerability
// pin: CI's setup-go installs exactly what this line names (go-version-file
// in .github/workflows/impalactl.yml), so a directive that lags the current
// patch release makes govulncheck report every stdlib advisory fixed since.
// Keep it in step with lumencli/go.mod.
//
// 1.27 is also a floor, not only a pin: internal/sigsuite and
// internal/devicekey use crypto/mldsa (hybrid device keys, docs/pqc-p384.md
// §3.5), which the standard library has from Go 1.27.
go 1.27.5

require golang.org/x/term v0.44.0

require golang.org/x/sys v0.46.0 // indirect
