# Payala-Impala

**A secure bridge between offline Payala payments and the Stellar network, using Soroban smart contracts, hardware-protected cryptographic primitives (JavaCard smartcard), and Android bindings.**

This project made possible through a generous grant from the <a href="https://communityfund.stellar.org/"><b>Stellar Community Fund</b></a>.

> ### Post-quantum readiness
>
> Impala's authentication keys are moving off ECDSA P-256, ahead of NIST's schedule for all elliptic-curve signatures (deprecated after 2030, disallowed after 2035; IR 8547, October 2026).
>
> - **Hybrid post-quantum device keys.** A phone or operator key can be ECDSA P-384 **and** ML-DSA (FIPS 204), both required: safe while either scheme holds. ML-DSA is the algorithm Stellar chose for its own post-quantum path (CAP-0087, Protocol 30). `impalactl` enrolls a hybrid key by default.
> - **P-384 on the card and for the card issuer.** Applet 0.5 cards carry a second, P-384 key for sign-in, and once it is registered the bridge accepts nothing weaker for that card. Card programs can be issued under a P-384 key.
> - **An on-chain verifier.** `impala-soroban/pq-verifier` checks Impala's ML-DSA signatures through Stellar's Protocol 30 host functions.
> - **What has not moved, and why:** cards cannot run ML-DSA, the card's transfer key stays P-256 for the Payala contract, and Stellar's own keys stay Ed25519 until the network changes them. No physical card has run applet 0.5 yet.
>
> Read **[why P-256 is being deprecated](docs/p256-deprecation.md)** for the reasoning, the current guidance and the operator plan, and **[docs/pqc-p384.md](docs/pqc-p384.md)** for the design.

## What It Does

Impala connects the Payala offline payment system to Stellar's on-chain infrastructure. Transactions happen offline through Payala's existing network, but those funds need to move on-chain when users want to interact with the broader Stellar ecosystem. Impala makes that crossing seamless — whether a user is wrapping tokens into a Soroban smart contract, transferring value between accounts, or checking their balance from a phone.

### How People Use It

**A cardholder paying at a kiosk** taps their Impala smartcard against an NFC-enabled phone. The card signs the transaction with an ECDSA private key that never leaves the secure element, the phone relays the signed payload to the bridge server, and the bridge records a dual-chain transaction linking the Payala payment to its Stellar counterpart.

**An administrator monitoring the network** opens the web dashboard, reviews recent transactions across both ledgers, checks account health, and configures notification rules so the operations team gets a Slack webhook whenever a high-value transfer clears.

**A mobile app developer integrating Impala** adds the Android library to their project, initializes the NFC adapter, and calls typed SDK methods to read card data, verify PINs, and sign transfers — without touching raw APDU bytes.

**A compliance team auditing token custody** reviews the Soroban smart contract's multisig and timelock requirements: no tokens leave the wrapper without multiple authorized signers and a mandatory time delay, giving the team a window to cancel suspicious operations.

## Architecture at a Glance

```mermaid
graph LR
    Phone["Mobile App"] -->|NFC| Card["Smartcard"]
    Phone -->|REST/JWT| Bridge["Bridge API"]
    Admin["Web Dashboard"] -->|REST/JWT| Bridge
    Bridge -->|SQL| DB[("PostgreSQL")]
    Bridge -->|Cache/Locks| Redis[("Redis")]
    Bridge -->|SSE/RPC| Stellar["Stellar Network"]
    Bridge -->|TCP| Payala["Payala Network"]
    Bridge -->|SNS/SQS| Workers["Background Jobs"]
    Workers -->|SMS/Email/Push| Notify["Notifications"]
    Stellar --- Soroban["Smart Contract"]
```

Six components span from on-chain smart contracts through a REST API server down to the NFC interface on a mobile device:

| Component | Stack | Role |
|---|---|---|
| **impala-bridge** | Rust / Axum | REST API server — authentication, transactions, notifications, Stellar event streaming, background job processing |
| **impala-card** | Java (JavaCard) + Kotlin Multiplatform | Smartcard applet (23 APDU commands) and cross-platform SDK for NFC card communication |
| **impala-soroban** | Rust / Soroban SDK | `MultisigUsdcWrapper` smart contract — USDC-specific wrapper with time-locked operations and multisig verification; `PqVerifier`, a stateless ML-DSA signature verifier (Protocol 30) |
| **impala-lib** | Kotlin / Android | Android library for NFC (IsoDep + NDEF) and geolocation integration |
| **impala-android-demo** | Kotlin / Android | Demo app with 5 auth methods, card management, transfers, and push notifications |
| **impala-ui** | JavaScript / HTML / CSS | Admin dashboard with server-driven RBAC (7 roles, capability matrix shared with the bridge), served via Nginx |

## Key Capabilities

- **Hardware root of trust** — every smartcard carries its own EC key pair (secp256r1), from applet 0.5 a second, P-384 key for sign-in, PIN management, and on-card balance ledger. Authentication doesn't rely solely on passwords or software tokens.
- **Dual-chain transaction records** — each transaction links its Stellar and Payala identifiers, enabling cross-ledger reconciliation and audit.
- **Time-locked multisig custody** — the Soroban smart contract requires multiple authorized signers and a configurable time delay before tokens can be withdrawn or transferred. Operations can be cancelled during the delay window.
- **Algorithm-agile authentication keys** — every device and card key has a signature suite (`p256`, `p384`, or a hybrid of P-384 and ML-DSA-44/65/87), fixed at enrollment and enforced by the bridge; operators choose which suites may be enrolled and accepted, and a card with a P-384 key can no longer be signed in with its P-256 one. See [docs/pqc-p384.md](docs/pqc-p384.md).
- **Five authentication methods** — username/password (Argon2), Okta SSO (OIDC), NFC smartcard (ECDSA), Google Sign-In, GitHub OAuth.
- **Event-driven notifications** — users subscribe to events (login, transfer, profile changes) and receive alerts via SMS (Twilio), email (SES), push (FCM), or webhook.
- **Fail-closed security** — Redis-backed rate limiting, account lockout, token revocation, and MFA brute-force protection all reject requests when Redis is unavailable, rather than silently bypassing.
- **Issuer-pinned stablecoins in the conversion reserve** — USDC and, since its native Stellar launch, Tether's USDT0 are recognized by `(asset code, issuer)` only, through one shared list in the reserve engine; the reserve can add its own trustlines and every asset decision fails closed on anything it does not recognize.
- **Reserve dust threshold and lumen gas reserve** — a lumen payment below a configured threshold is credited as dust and otherwise ignored (no queue row, no refund, no order match), and the reserve keeps lumens for fees behind its stablecoins: the larger of a fixed minimum and a fixed ratio of what it holds. While they are short it takes no new orders. See [docs/runbooks/conversion-reserve.md](docs/runbooks/conversion-reserve.md).
- **A stablecoin-capable wallet CLI** — `lumencli` sends XLM, USDC, USDT0 or any `CODE:ISSUER` asset and manages trustlines, with no built-in issuer: an asset is always its code and its issuer. See [lumencli/README.md](lumencli/README.md).
- **Production-ready infrastructure** — Terraform provisions ECS Fargate, RDS PostgreSQL, ElastiCache Redis with TLS, ALB with WAF, VPC endpoints, auto-scaling, and optional cross-region disaster recovery.

## Quick Start

```bash
# Start the bridge with PostgreSQL and Redis
cd impala-bridge
docker compose up

# Run bridge tests (~700 tests covering handlers, validation, jobs, models)
cargo test

# Run JavaCard SDK tests (JVM, no hardware needed)
cd impala-card
./gradlew :sdk:jvmTest

# Run Soroban contract tests
cd impala-soroban/integration-test
cargo test
```

## Documentation

- **[ARCHITECTURE.md](ARCHITECTURE.md)** — System design, data flows, API reference, APDU command reference, smart contract interface, deployment topology, narrative use cases, and mermaid diagrams
- **[CLAUDE.md](CLAUDE.md)** — Build commands, environment variables, conventions, and gotchas for all sub-projects
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Local bootstrap, per-sub-project workflows, testing expectations, commit style
- **[CHANGELOG.md](CHANGELOG.md)** — Notable changes (Keep-a-Changelog format)
- **[impala-bridge/openapi.yaml](impala-bridge/openapi.yaml)** — OpenAPI 3.1 spec for all bridge REST endpoints
- **[impala-bridge/SECURITY.md](impala-bridge/SECURITY.md)** — Security architecture: token strategy, brute-force protection, input validation, HTTP headers, infrastructure hardening, disaster recovery
- **[terraform/README.md](terraform/README.md)** — Infrastructure: variables, deploy workflow, migrations, rollback
- **[docs/runbooks/README.md](docs/runbooks/README.md)** — Operational runbooks, indexed by task: [local stack](docs/runbooks/deploy-local-stack.md), [deploy](docs/runbooks/deploy.md), [admin UI](docs/runbooks/deploy-admin-ui.md), [impalactl](docs/runbooks/impalactl-operations.md), [accounts & roles](docs/runbooks/accounts-and-roles.md), [triage](docs/runbooks/triage.md), [incident response](docs/runbooks/incident-response.md), [rotate secrets](docs/runbooks/rotate-secrets.md)
- **[impala-card/docs/apdu.md](impala-card/docs/apdu.md)** — Smartcard APDU command reference (INS codes, response formats, auth requirements)
- **[docs/p256-deprecation.md](docs/p256-deprecation.md)** — Why authentication is moving off EC P-256: the quantum threat to signatures, current guidance (NIST IR 8547 and FIPS 204, CNSA 2.0, BSI, Stellar's plan), what changes key by key, the operator steps and timing, and what deliberately stays on classical curves
- **[docs/pqc-p384.md](docs/pqc-p384.md)** — 384-bit EC and hybrid post-quantum signatures for authentication: the byte-level contract across the bridge, applet 0.5, the SDK, impala-lib, the Android demo, impalactl and the Soroban verifier (signature suites, device keys, the card's P-384 key, P-384 issuer keys), with what is and is not verified
- **[docs/sep10-card-keys.md](docs/sep10-card-keys.md)** — SEP-10 (Stellar Web Authentication) with the Ed25519 key an Impala card holds: the byte-level contract across the applet, the card SDK, impala-lib, the bridge and the Android demo, with what is and is not verified
- **[docs/sep10-api-and-admin-ui.md](docs/sep10-api-and-admin-ui.md)** — The same feature for the people who call it and run it: the public SEP-10 API (discovery, challenge, token, who gets one, errors, limits), card key registration, the admin API of the signing key, and a walkthrough of the dashboard's SEP-10 screens. Operations: [docs/runbooks/sep10.md](docs/runbooks/sep10.md)
- **[impala-card/README.md](impala-card/README.md)** — The card: build, CAP variants, and the platform dependencies of each (JavaCard 3.0.5, 3.1 and 3.2: API levels, optional algorithms, memory, what a missing piece costs)
- **[docs/sep10-authentication.md](docs/sep10-authentication.md)** — Design (not yet implemented) for SEP-10 web authentication with Android Keystore device keys, plus the worked pilot scenario: scardutil fleet compatibility → card issuance → card login → card-authorized transfer → SEP-10 sign-in with step-up to the card
- **[demo/README.md](demo/README.md)** — The full-suite demo on Stellar testnet: the bridge stack in Docker or Podman, the JavaCard applet on jcardsim (issuance + card login), the Android emulator driving the real login screen, SEP-10 sign-in with the card's Stellar key at the bridge and at a third-party SEP-10 server, custodial and self-custody testnet payments through impalactl and lumencli, the Payala ↔ Impala relays against an in-repo Payala stub (the proprietary Payala API is not needed), all verified by scripts with every testnet transaction id logged (`demo/scripts/run-all.sh`)

## Typical End-to-End Flows

### Card-Based Payment

1. Cardholder taps phone → NFC discovers Impala applet via AID `0102030405060708`
2. App reads the account id (`GET_ACCOUNT_ID`, INS 0x16) and, if needed, the card id
3. App requests a fresh single-use server challenge (`POST /auth/card/challenge`)
4. App sends `SIGN_AUTH` (INS 0x25) → card ECDSA-signs `"IMPALA-AUTH:" || accountId || challenge`
5. App exchanges the signature for a JWT session (`POST /auth/card`); the bridge verifies the signature against the account's registered card key
6. App records the transaction via `POST /transaction` with dual-chain identifiers
7. Bridge records transaction, fires `transfer_outgoing` notification to subscriber channels

See `impala-card/docs/apdu.md` for the full APDU interface and login flow.

### Token Wrapping via Smart Contract

1. Authorized signers call `wrap(signers, amount)` → tokens transfer from signer to contract
2. Later, signers call `schedule_unwrap(signers, recipient, amount, delay)` → creates timelock with `unlock_time = now + delay`
3. After the delay expires, anyone calls `execute_unwrap(timelock_id)` → tokens transfer to recipient
4. If suspicious, signers call `cancel_timelock(signers, timelock_id)` during the delay window → operation cancelled, tokens stay wrapped

### Notification Subscription

1. User calls `POST /notification/subscriptions` with `{event_type: "transfer_incoming", medium: "sms"}`
2. User configures SMS destination via `POST /notify` with phone number
3. When an incoming transfer arrives, bridge publishes `send_notification` job to SNS
4. Worker picks up the SQS message and delivers SMS via Twilio API
5. Delivery result logged to `notify_log` table for audit

## License

Apache License 2.0 — see [LICENSE-2.0.txt](LICENSE-2.0.txt).
