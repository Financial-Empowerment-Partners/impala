-- 042: sub-threshold lumen inflows ("dust") and the lumen gas reserve.
--
-- Two additions to the conversion reserve, both inert until the binary that
-- uses them ships, and both required BEFORE it does (run this migration
-- first; see the deploy note at the end).
--
-- 1. Journal kind `dust_deposit`.
--
--    A native (XLM) payment to the reserve below `RESERVE_MIN_XLM_DEPOSIT`
--    is credited to the XLM bucket and otherwise ignored: no row in
--    conversion_reserve_unmatched, no feed event, no refund obligation, and
--    it never matches an order or a replenishment cycle, whatever memo it
--    carries. The credit keeps ledger == chain (the lumens did arrive); the
--    rest is what a dust flood, or an address-poisoning payment from a
--    lookalike sender, must not be able to write.
--
--      dust_deposit      sub-threshold native inflow: available +x
--
--    held_delta is always 0. `paging_token` is set, so
--    uq_conversion_reserve_entry_paging_token is its idempotency anchor,
--    exactly as for `deposit` and `unmatched_deposit`. It is customer-side
--    flow (not in RESERVE_INTERNAL_ENTRY_KINDS) and not admin-writable.
--
-- 2. conversion_reserve_state.gas_short_since.
--
--    The reserve keeps lumens behind its stablecoins for fees: the larger of
--    a fixed minimum and a fixed number of lumens per stablecoin unit held
--    (RESERVE_GAS_MIN_XLM, RESERVE_GAS_XLM_PER_STABLECOIN; both are operator
--    configuration, like the issuers, and are not stored here). While the
--    XLM bucket's `available` is below that requirement the reserve takes no
--    new orders. This column is only the alert latch: NULL = whole, a
--    timestamp = short since then. The watcher flips it with a guarded
--    UPDATE and emits `reserve.gas_short` / `reserve.gas_restored` in the
--    same transaction, so each crossing produces exactly one event however
--    many workers tick. The order gate itself reads the buckets, never this
--    column.

-- `kind` is VARCHAR(24); 'dust_deposit' is 12 characters.
ALTER TABLE conversion_reserve_entry DROP CONSTRAINT chk_conversion_reserve_entry_kind;
ALTER TABLE conversion_reserve_entry ADD CONSTRAINT chk_conversion_reserve_entry_kind
    CHECK (kind IN ('hold', 'hold_release', 'deposit', 'unmatched_deposit',
                    'payout_attempt', 'fulfillment', 'disbursement',
                    'topup', 'withdrawal', 'adjustment', 'held_adjustment',
                    'quote_hold', 'quote_release', 'quote_consume',
                    'replenish_hold', 'replenish_attempt', 'replenish_sent',
                    'replenish_credit', 'replenish_refund', 'replenish_release',
                    'offramp_hold', 'offramp_attempt', 'offramp_sent',
                    'offramp_refund',
                    'fiat_in_transit', 'fiat_confirmed', 'fiat_written_off',
                    'refund_intent', 'refund_sent', 'refund_reversal',
                    'dust_deposit'))
    NOT VALID;
ALTER TABLE conversion_reserve_entry VALIDATE CONSTRAINT chk_conversion_reserve_entry_kind;

ALTER TABLE conversion_reserve_state
    ADD COLUMN IF NOT EXISTS gas_short_since TIMESTAMP WITH TIME ZONE;

-- Deploy order: apply this migration (RUN_MODE=migrate) BEFORE rolling the
-- binary. An older binary is unaffected by either change. A newer binary on
-- the old schema would fail to book the first dust payment (23514) and stall
-- the deposit scan on that page until this migration is applied.
