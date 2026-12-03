-- The Fault reports tab is a paged ledger (`GET /api/admin/incidents`),
-- ordered newest first with `id` as the tie-break. That pair is what
-- OFFSET paging needs to be stable — without a total order a row shows
-- on two pages and another is skipped — so the index matches it column
-- for column, exactly as `reservations_ledger_idx` (0014) does for the
-- reservation ledger.
CREATE INDEX IF NOT EXISTS reservation_incidents_ledger_idx
    ON reservation_incidents (created_at DESC, id DESC);
