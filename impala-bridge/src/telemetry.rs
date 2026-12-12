use log::info;
use opentelemetry::metrics::{Counter, Gauge, Histogram, Meter, UpDownCounter};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::KeyValue;
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::Resource;
use std::sync::Arc;
use tracing_opentelemetry::OpenTelemetryLayer;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::Config;
use crate::error::AppError;

/// Application-level metrics covering all interaction points.
pub struct AppMetrics {
    // HTTP server
    pub http_request_duration: Histogram<f64>,
    pub http_active_requests: UpDownCounter<i64>,

    // Authentication
    pub auth_attempts: Counter<u64>,
    pub token_exchanges: Counter<u64>,
    pub token_reuse_detected: Counter<u64>,

    // Browser sessions
    pub sessions_created: Counter<u64>,
    pub csrf_rejections: Counter<u64>,

    // Transactions
    pub transactions_created: Counter<u64>,
    /// Payments that settled on-chain but whose ledger row failed to insert.
    /// Any non-zero value needs manual reconciliation — alert on it.
    pub unrecorded_settled_payments: Counter<u64>,

    // MFA
    pub mfa_enrollments: Counter<u64>,
    pub mfa_verifications: Counter<u64>,

    // Notifications
    pub notifications_dispatched: Counter<u64>,
    pub notifications_delivered: Counter<u64>,
    pub notification_delivery_duration: Histogram<f64>,
    /// SMS enrollment codes issued, labelled by whether an SMS actually went out.
    pub notification_verifications_sent: Counter<u64>,
    /// Enrollment code submissions, labelled by outcome.
    pub notification_verification_results: Counter<u64>,

    // Worker / Jobs
    pub jobs_processed: Counter<u64>,
    pub job_duration: Histogram<f64>,
    pub jobs_active: UpDownCounter<i64>,

    // Stellar reconciliation
    pub stellar_reconcile_txns: Counter<u64>,

    // Batch sync
    pub batch_sync_accounts: Counter<u64>,

    // Payala sync (reserve/mirror)
    pub payala_sync_batches: Counter<u64>,
    pub payala_sync_items: Counter<u64>,

    // Exchange orders (OwlPay / Changelly)
    pub exchange_orders: Counter<u64>,
    pub exchange_order_updates: Counter<u64>,

    // Conversion reserve (bridge service reserve for small orders)
    pub reserve_orders_diverted: Counter<u64>,
    pub reserve_fallbacks: Counter<u64>,
    pub reserve_deposits_matched: Counter<u64>,
    pub reserve_fulfillments: Counter<u64>,
    /// Payout submissions that failed or froze for admin resolution. Any
    /// sustained non-zero rate means user funds are waiting on ops — alert.
    pub reserve_payout_failures: Counter<u64>,
    pub reserve_expiries: Counter<u64>,
    pub reserve_unmatched_deposits: Counter<u64>,
    /// Native inflows below the deposit threshold: credited, otherwise
    /// ignored. A sustained rate is a dust flood, not money.
    pub reserve_dust_deposits: Counter<u64>,
    pub reserve_manual_entries: Counter<u64>,
    pub reserve_refunds_queued: Counter<u64>,
    pub reserve_refunds_sent: Counter<u64>,
    /// Refunds that failed or froze. Sustained non-zero means customer money
    /// is waiting on ops — alert on it.
    pub reserve_refund_failures: Counter<u64>,
    pub reserve_quotes_issued: Counter<u64>,
    pub reserve_quotes_consumed: Counter<u64>,
    pub reserve_quote_expiries: Counter<u64>,
    pub reserve_replenish_cycles: Counter<u64>,
    pub reserve_replenish_skips: Counter<u64>,

    // Custodial payment intents (037)
    /// Custodial sign outcomes by `outcome` (settled|settled_unrecorded|
    /// ambiguous|rejected|refused|replayed).
    pub custodial_payments: Counter<u64>,
    /// Intents the sweep moved, by `outcome` (abandoned|settled|failed|
    /// expired|left). A sustained `left` count means an admin is needed.
    pub custodial_intents_swept: Counter<u64>,
    /// Open intents by `status` (prepared|submitted|ambiguous). Alert on
    /// any sustained `ambiguous` — that is money with an unknown fate.
    pub custodial_intents_open: Gauge<u64>,

    // Reconciliation (037 part C)
    /// Latest per-bucket drift (`onchain - ledger`) by `currency`.
    pub reconciliation_drift_minor: Gauge<i64>,
    /// Snapshots recorded, by `kind`, `complete` and `invariants_ok`.
    pub reconciliation_snapshots: Counter<u64>,

    // SEP-10 (040). Never an address label.
    /// Challenges issued, by `purpose` (login).
    pub sep10_challenges: Counter<u64>,
    /// Refused POSTs by `reason` (malformed, not_issued, expired, mac,
    /// server_signature, bad_master_signature, unknown_signer, ineligible,
    /// replay).
    pub sep10_rejections: Counter<u64>,
}

impl AppMetrics {
    pub fn new(meter: Meter) -> Self {
        Self {
            http_request_duration: meter
                .f64_histogram("http.server.request.duration")
                .with_description("HTTP request duration in seconds")
                .build(),
            http_active_requests: meter
                .i64_up_down_counter("http.server.active_requests")
                .with_description("Number of in-flight HTTP requests")
                .build(),

            auth_attempts: meter
                .u64_counter("auth.attempts")
                .with_description("Authentication attempts by outcome")
                .build(),
            token_exchanges: meter
                .u64_counter("auth.token_exchange")
                .with_description("Token exchange attempts by provider and outcome")
                .build(),
            token_reuse_detected: meter
                .u64_counter("auth.token_reuse_detected")
                .with_description("Rotated refresh tokens presented again (theft indicator)")
                .build(),

            sessions_created: meter
                .u64_counter("session.created")
                .with_description("Browser cookie sessions established")
                .build(),
            csrf_rejections: meter
                .u64_counter("session.csrf_rejected")
                .with_description("Cookie-authenticated requests rejected by the CSRF check")
                .build(),

            transactions_created: meter
                .u64_counter("transaction.created")
                .with_description("Transactions created")
                .build(),

            unrecorded_settled_payments: meter
                .u64_counter("payment.settled_unrecorded")
                .with_description(
                    "Custodial payments that settled on-chain but were not recorded in the ledger",
                )
                .build(),

            mfa_enrollments: meter
                .u64_counter("mfa.enrollment")
                .with_description("MFA enrollment attempts by type and outcome")
                .build(),
            mfa_verifications: meter
                .u64_counter("mfa.verification")
                .with_description("MFA verification attempts by type and outcome")
                .build(),

            notifications_dispatched: meter
                .u64_counter("notification.dispatched")
                .with_description("Notification events dispatched by event type and medium")
                .build(),
            notifications_delivered: meter
                .u64_counter("notification.delivered")
                .with_description("Notifications delivered by medium and outcome")
                .build(),
            notification_delivery_duration: meter
                .f64_histogram("notification.delivery.duration")
                .with_description("Notification delivery duration in seconds")
                .build(),
            notification_verifications_sent: meter
                .u64_counter("notification.verification_sent")
                .with_description("SMS enrollment verification codes issued, by send outcome")
                .build(),
            notification_verification_results: meter
                .u64_counter("notification.verification_result")
                .with_description("SMS enrollment verification submissions, by outcome")
                .build(),

            jobs_processed: meter
                .u64_counter("worker.job.processed")
                .with_description("Background jobs processed by type and outcome")
                .build(),
            job_duration: meter
                .f64_histogram("worker.job.duration")
                .with_description("Background job processing duration in seconds")
                .build(),
            jobs_active: meter
                .i64_up_down_counter("worker.job.active")
                .with_description("Currently in-flight background jobs")
                .build(),

            stellar_reconcile_txns: meter
                .u64_counter("stellar.reconcile.transactions")
                .with_description("Stellar reconciliation transaction match outcomes")
                .build(),

            batch_sync_accounts: meter
                .u64_counter("batch_sync.accounts")
                .with_description("Batch sync account outcomes")
                .build(),

            payala_sync_batches: meter
                .u64_counter("payala_sync.batches")
                .with_description("Payala sync batches successfully applied, by mode")
                .build(),
            payala_sync_items: meter
                .u64_counter("payala_sync.items")
                .with_description("Payala sync items by result (applied/duplicate/conflicting)")
                .build(),

            exchange_orders: meter
                .u64_counter("exchange.orders_created")
                .with_description("Exchange orders created by provider and outcome")
                .build(),
            exchange_order_updates: meter
                .u64_counter("exchange.order_updates")
                .with_description("Exchange order status updates by provider, status and source")
                .build(),

            reserve_orders_diverted: meter
                .u64_counter("reserve.orders_diverted")
                .with_description(
                    "Orders fulfilled from the conversion reserve, by diverted provider",
                )
                .build(),
            reserve_fallbacks: meter
                .u64_counter("reserve.fallbacks")
                .with_description(
                    "Reserve-eligible checks that passed through to the provider, by reason",
                )
                .build(),
            reserve_deposits_matched: meter
                .u64_counter("reserve.deposits_matched")
                .with_description("Reserve pay-ins matched to orders")
                .build(),
            reserve_fulfillments: meter
                .u64_counter("reserve.fulfillments")
                .with_description("Reserve orders completed (payout recorded)")
                .build(),
            reserve_payout_failures: meter
                .u64_counter("reserve.payout_failures")
                .with_description(
                    "Reserve payout submissions failed or frozen for admin, by reason",
                )
                .build(),
            reserve_expiries: meter
                .u64_counter("reserve.expiries")
                .with_description("Reserve orders expired without a matching deposit")
                .build(),
            reserve_unmatched_deposits: meter
                .u64_counter("reserve.unmatched_deposits")
                .with_description("Stray inflows to the reserve account recorded for admin review")
                .build(),
            reserve_dust_deposits: meter
                .u64_counter("reserve.dust_deposits")
                .with_description(
                    "Native inflows below the reserve deposit threshold (credited, not queued)",
                )
                .build(),
            reserve_manual_entries: meter
                .u64_counter("reserve.manual_entries")
                .with_description("Admin-recorded reserve ledger entries, by kind")
                .build(),
            reserve_refunds_queued: meter
                .u64_counter("reserve.refunds_queued")
                .with_description("Stranded deposits queued for return, by reason")
                .build(),
            reserve_refunds_sent: meter
                .u64_counter("reserve.refunds_sent")
                .with_description("Refunds settled on-chain")
                .build(),
            reserve_refund_failures: meter
                .u64_counter("reserve.refund_failures")
                .with_description("Refunds failed or frozen for admin, by reason")
                .build(),
            reserve_quotes_issued: meter
                .u64_counter("reserve.quotes_issued")
                .with_description("Price locks issued against the pool")
                .build(),
            reserve_quotes_consumed: meter
                .u64_counter("reserve.quotes_consumed")
                .with_description("Price locks turned into orders")
                .build(),
            reserve_quote_expiries: meter
                .u64_counter("reserve.quote_expiries")
                .with_description("Price locks that expired unused")
                .build(),
            reserve_replenish_cycles: meter
                .u64_counter("reserve.replenish_cycles")
                .with_description("Replenishment cycles by outcome")
                .build(),
            reserve_replenish_skips: meter
                .u64_counter("reserve.replenish_skips")
                .with_description("Replenishment cycles not started, by reason")
                .build(),

            custodial_payments: meter
                .u64_counter("custodial.payments")
                .with_description("Custodial sign requests by outcome")
                .build(),
            custodial_intents_swept: meter
                .u64_counter("custodial.intents_swept")
                .with_description("Custodial intents resolved by the sweep, by outcome")
                .build(),
            custodial_intents_open: meter
                .u64_gauge("custodial.intents_open")
                .with_description("Open custodial intents by status")
                .build(),

            reconciliation_drift_minor: meter
                .i64_gauge("reconciliation.drift_minor")
                .with_description("Latest reserve drift (onchain - ledger) per bucket, minor units")
                .build(),
            reconciliation_snapshots: meter
                .u64_counter("reconciliation.snapshots")
                .with_description(
                    "Reconciliation snapshots recorded, by kind/complete/invariants_ok",
                )
                .build(),

            sep10_challenges: meter
                .u64_counter("sep10.challenges")
                .with_description("SEP-10 challenges issued, by purpose")
                .build(),
            sep10_rejections: meter
                .u64_counter("sep10.rejections")
                .with_description("SEP-10 token requests refused, by reason")
                .build(),
        }
    }
}

impl AppMetrics {
    /// A SEP-10 challenge was issued (`purpose` = login).
    pub fn record_sep10_challenge(&self, purpose: &'static str) {
        self.sep10_challenges
            .add(1, &[KeyValue::new("purpose", purpose)]);
    }

    /// A SEP-10 token request was refused for `reason` (a fixed label).
    pub fn record_sep10_rejection(&self, reason: &'static str) {
        self.sep10_rejections
            .add(1, &[KeyValue::new("reason", reason)]);
    }

    /// Record a token-exchange attempt on the `auth.token_exchange` counter
    /// (`provider` = okta|google|github|card|sep10, `outcome` from
    /// [`token_exchange_outcome`]).
    pub fn record_token_exchange(&self, provider: &'static str, outcome: &'static str) {
        self.token_exchanges.add(
            1,
            &[
                KeyValue::new("provider", provider),
                KeyValue::new("outcome", outcome),
            ],
        );
    }

    /// Record an exchange-order creation on the `exchange.orders_created`
    /// counter (`provider` = owlpay|changelly_crypto|changelly_fiat|reserve,
    /// `outcome` = success|provider_error|db_error). Reserve-diverted orders
    /// count here with provider="reserve" so order dashboards stay complete;
    /// `reserve.orders_diverted` additionally attributes them to the provider
    /// they were diverted from.
    pub fn record_exchange_order(&self, provider: &str, outcome: &'static str) {
        self.exchange_orders.add(
            1,
            &[
                KeyValue::new("provider", provider.to_string()),
                KeyValue::new("outcome", outcome),
            ],
        );
    }

    /// Record an exchange-order state change on the `exchange.order_updates`
    /// counter (`status` from `VALID_EXCHANGE_STATUSES`, `source` =
    /// webhook|poll|refresh|reserve_watch|admin).
    pub fn record_exchange_order_update(&self, provider: &str, status: &str, source: &'static str) {
        self.exchange_order_updates.add(
            1,
            &[
                KeyValue::new("provider", provider.to_string()),
                KeyValue::new("status", status.to_string()),
                KeyValue::new("source", source),
            ],
        );
    }

    /// Record a reserve diversion on `reserve.orders_diverted` (`provider` =
    /// the external provider the order was diverted FROM).
    pub fn record_reserve_diverted(&self, diverted_provider: &str) {
        self.reserve_orders_diverted.add(
            1,
            &[KeyValue::new("provider", diverted_provider.to_string())],
        );
    }

    /// Record a reserve pass-through on `reserve.fallbacks` (`reason` is a
    /// low-cardinality static label, e.g. "insufficient"|"quote_failed"|
    /// "payout_untrusted"|"open_order_cap").
    pub fn record_reserve_fallback(&self, reason: &'static str) {
        self.reserve_fallbacks
            .add(1, &[KeyValue::new("reason", reason)]);
    }

    /// Record a frozen/failed reserve payout on `reserve.payout_failures`.
    pub fn record_reserve_payout_failure(&self, reason: &'static str) {
        self.reserve_payout_failures
            .add(1, &[KeyValue::new("reason", reason)]);
    }

    /// Record a replenishment cycle outcome on `reserve.replenish_cycles`
    /// (`outcome` = started|settled|refunded|frozen|failed).
    pub fn record_replenish_outcome(&self, outcome: &'static str) {
        self.reserve_replenish_cycles
            .add(1, &[KeyValue::new("outcome", outcome)]);
    }

    /// Record a cycle that did not start on `reserve.replenish_skips`.
    pub fn record_replenish_skip(&self, reason: &'static str) {
        self.reserve_replenish_skips
            .add(1, &[KeyValue::new("reason", reason)]);
    }

    /// Record a queued refund on `reserve.refunds_queued`.
    pub fn record_reserve_refund_queued(&self, reason: &str) {
        self.reserve_refunds_queued
            .add(1, &[KeyValue::new("reason", reason.to_string())]);
    }

    /// Record a failed/frozen refund on `reserve.refund_failures` (`reason` =
    /// rejected|submit_unknown|stale_claim|cap_daily|insufficient|
    /// unsupported_asset|unrecordable).
    pub fn record_reserve_refund_failure(&self, reason: &'static str) {
        self.reserve_refund_failures
            .add(1, &[KeyValue::new("reason", reason)]);
    }

    /// Record an admin ledger entry on `reserve.manual_entries` (`kind` from
    /// `RESERVE_ADMIN_ENTRY_KINDS`).
    pub fn record_reserve_manual_entry(&self, kind: &str) {
        self.reserve_manual_entries
            .add(1, &[KeyValue::new("kind", kind.to_string())]);
    }

    /// Record a custodial sign outcome on `custodial.payments`.
    pub fn record_custodial_payment(&self, outcome: &'static str) {
        self.custodial_payments
            .add(1, &[KeyValue::new("outcome", outcome)]);
    }

    /// Record a reconciliation snapshot on `reconciliation.snapshots`.
    pub fn record_reconciliation_snapshot(&self, kind: &str, complete: bool, invariants_ok: bool) {
        self.reconciliation_snapshots.add(
            1,
            &[
                KeyValue::new("kind", kind.to_string()),
                KeyValue::new("complete", complete),
                KeyValue::new("invariants_ok", invariants_ok),
            ],
        );
    }

    /// Record the latest drift for one bucket on `reconciliation.drift_minor`.
    pub fn record_reconciliation_drift(&self, currency: &str, drift_minor: i64) {
        self.reconciliation_drift_minor.record(
            drift_minor,
            &[KeyValue::new("currency", currency.to_string())],
        );
    }
}

/// Map a token-exchange handler result onto a low-cardinality outcome label.
pub fn token_exchange_outcome<T>(result: &Result<T, AppError>) -> &'static str {
    match result {
        Ok(_) => "success",
        Err(AppError::Unauthorized) => "unauthorized",
        Err(AppError::RateLimited { .. }) => "rate_limited",
        Err(AppError::BadRequest(_)) => "bad_request",
        // The provider is still PENDING (IdP discovery/JWKS not loaded):
        // distinct from a bridge-side error so dashboards can tell them apart.
        Err(AppError::Retryable(_)) => "unavailable",
        Err(_) => "error",
    }
}

/// Initialize OpenTelemetry with OTLP exporter for traces and metrics.
///
/// When `OTEL_EXPORTER_OTLP_ENDPOINT` is configured, replaces the syslog logger
/// with a `tracing-subscriber` that captures both `tracing` spans and `log` macros,
/// forwarding them to SigNoz via the OTLP protocol.
///
/// Returns `true` if OTEL was initialized (caller should skip syslog setup).
pub fn init_otel(config: &Config) -> bool {
    let endpoint = match config.otel_exporter_endpoint.as_ref() {
        Some(ep) if !ep.is_empty() => ep.clone(),
        _ => return false,
    };

    let service_name = config
        .otel_service_name
        .as_deref()
        .unwrap_or("impala-bridge")
        .to_string();

    let run_mode = std::env::var("RUN_MODE").unwrap_or_else(|_| "server".to_string());

    let resource = Resource::builder()
        .with_attributes(vec![
            KeyValue::new("service.name", service_name),
            KeyValue::new("service.version", env!("CARGO_PKG_VERSION").to_string()),
            KeyValue::new(
                "deployment.environment",
                config
                    .otel_environment
                    .as_deref()
                    .unwrap_or("staging")
                    .to_string(),
            ),
            KeyValue::new(
                "service.instance.id",
                format!("{}-{}", run_mode, uuid::Uuid::new_v4()),
            ),
        ])
        .build();

    // OTLP trace exporter + provider
    let span_exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(&endpoint)
        .build()
        .expect("Failed to build OTLP span exporter");

    let tracer_provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_batch_exporter(span_exporter)
        .with_resource(resource.clone())
        .build();

    let tracer = tracer_provider.tracer("impala-bridge");
    opentelemetry::global::set_tracer_provider(tracer_provider);

    // OTLP metrics exporter + provider
    let metric_exporter = opentelemetry_otlp::MetricExporter::builder()
        .with_tonic()
        .with_endpoint(&endpoint)
        .build()
        .expect("Failed to build OTLP metric exporter");

    let meter_provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
        .with_periodic_exporter(metric_exporter)
        .with_resource(resource)
        .build();

    opentelemetry::global::set_meter_provider(meter_provider);

    // Replace syslog with tracing-subscriber that captures log macros + exports to OTLP
    let otel_layer = OpenTelemetryLayer::new(tracer);
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_target(true)
        .with_level(true);

    let filter = if config.debug_mode {
        tracing_subscriber::EnvFilter::new("debug")
    } else {
        tracing_subscriber::EnvFilter::new("info")
    };

    tracing_subscriber::registry()
        .with(filter)
        .with(fmt_layer)
        .with(otel_layer)
        .init();

    info!("OpenTelemetry initialized: endpoint={}", endpoint);
    true
}

/// Create application metrics from the global meter provider.
/// Returns no-op metrics when OTEL is not configured (by design in the OTel API).
pub fn create_metrics() -> Arc<AppMetrics> {
    let meter = opentelemetry::global::meter("impala-bridge");
    Arc::new(AppMetrics::new(meter))
}

/// Flush and shut down OpenTelemetry providers.
///
/// In OpenTelemetry 0.31+ (current: 0.32) the global `shutdown_tracer_provider`
/// helper no longer exists; shutdown is performed on the provider directly. The bridge does
/// not currently retain a handle to the provider it installs, so the global
/// shutdown is a no-op (the providers will be dropped on process exit).
pub fn shutdown_otel() {
    // Intentionally empty — see doc comment above.
}
