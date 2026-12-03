-- An index for reading the ledger backwards, a page at a time.
--
-- `GET /api/admin/reservations` — the administrator's Reservations tab —
-- orders by `start_time DESC, id DESC` and takes a LIMIT/OFFSET slice of
-- the result. The two indexes this table already had are no help to
-- that: `reservations_printer_time_idx` leads with `printer_id`, so it
-- is only usable when one machine is being filtered for, and
-- `reservations_status_idx` says nothing about order. Without this one
-- PostgreSQL reads every row and sorts the lot to hand back twenty-five,
-- on every page turn — the cost this endpoint exists to remove, moved
-- from the browser to the database rather than removed.
--
-- The column order matches the ORDER BY exactly, `id` included: the
-- tie-break is not decoration. Two bookings can start in the same
-- minute, and an ordering that does not fully determine the sequence
-- lets OFFSET show one row on two pages and skip another entirely.
--
-- DESC on both columns is written out rather than left to the planner.
-- PostgreSQL can walk a b-tree backwards, so an ASC index would serve
-- this query too; stating the direction is what keeps the plan an index
-- scan when a later query pairs this with another ordered column.

CREATE INDEX IF NOT EXISTS reservations_ledger_idx
    ON reservations (start_time DESC, id DESC);
