-- The open block at the top of the fault report ledger runs the other
-- way from everything under it, and the index follows. The same change
-- 0025 made to the reservation ledger, for the same reason.
--
-- 0024 put open reports first and ordered the whole table newest first
-- under that. Both blocks reading the same direction was wrong for the
-- top one: open reports are a **work queue**, and a queue answered from
-- the newest end starves the report that has been waiting longest —
-- every fault filed today lands above it, so the machine that has been
-- broken longest is the one hardest to find. Open is now oldest-reported
-- first; closed ones stay newest first, because that half is a history
-- and an operator reading it starts from the recent end.
--
-- One ORDER BY cannot say "ascending here, descending there" with a
-- plain column, hence the CASE (see REPORT_ORDER in routes/incidents.rs).
-- It is NULL for every closed row, so it cannot order them;
-- `resolved_at DESC` under it does.
--
-- The index lists the same five expressions in the same order and the
-- same directions — that is the whole requirement for this to stay an
-- index scan rather than a sort of everything the filters let through,
-- and `id` last is what makes the order total, without which
-- LIMIT/OFFSET shows one row on two pages and skips another.
--
-- 0024's index is dropped: its second column is `resolved_at DESC`,
-- which is no longer the second thing this query orders by, so it can no
-- longer serve the scan. 0024 is left as it was written.

CREATE INDEX IF NOT EXISTS reservation_incidents_ledger_queue_idx
    ON reservation_incidents ((resolved_at IS NULL) DESC,
                              (CASE WHEN resolved_at IS NULL
                                    THEN created_at END) ASC,
                              resolved_at DESC,
                              created_at DESC,
                              id DESC);

DROP INDEX IF EXISTS reservation_incidents_ledger_open_idx;
