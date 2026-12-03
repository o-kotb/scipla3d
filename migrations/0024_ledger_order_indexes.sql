-- Both ledgers now lead with the rows somebody still has to answer, and
-- the indexes behind their OFFSET paging move with them.
--
-- The Reservations tab and the Fault reports tab each used to have a
-- twin on the admin home page — an approval queue and a card of open
-- reports — so each tab could be a plain history, newest first, with the
-- outstanding work drawn separately beside the week strip. Those cards
-- are gone: a queue read and answered in two places is two places to
-- keep in step, and the decision belongs next to everything recorded
-- about what is being decided. Each tab is now the queue *and* the
-- history, which it can only be if the queue is the part it opens on.
--
-- So:
--
--   reservations          pending first, then by when the booking was
--                         asked for (`created_at`, not `start_time` —
--                         the ledger is a record of requests arriving),
--                         `id` last.
--   reservation_incidents open first (`resolved_at IS NULL`) and newest
--                         first among themselves, then closed ones by
--                         when they were closed, `created_at` and `id`
--                         under that.
--
-- The column order matches each ORDER BY exactly, `id` included: the
-- tie-break is not decoration. Without a total order, LIMIT/OFFSET shows
-- one row on two pages and skips another entirely. Leading with a
-- boolean expression is what keeps the whole thing one index scan rather
-- than a sort over every row the filters let through — the cost these
-- endpoints exist to remove.
--
-- DESC is written out on every column rather than left to the planner,
-- for the reason 0014 gives: PostgreSQL can walk a b-tree backwards, but
-- stating the direction is what keeps the plan an index scan when the
-- ordering pairs columns going the same way.

CREATE INDEX IF NOT EXISTS reservations_ledger_pending_idx
    ON reservations ((status = 'pending') DESC, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS reservation_incidents_ledger_open_idx
    ON reservation_incidents ((resolved_at IS NULL) DESC,
                              resolved_at DESC,
                              created_at DESC,
                              id DESC);

-- The two they replace. Nothing orders by `start_time DESC` any more
-- (the live schedule reads ASC and is bounded by a window, not paged),
-- and the incidents ledger no longer leads with `created_at` — so both
-- are now write cost with no reader. 0014 and 0022 are left as they were
-- written: a migration that has run is never edited, and this is the
-- numbered file that undoes them.
DROP INDEX IF EXISTS reservations_ledger_idx;
DROP INDEX IF EXISTS reservation_incidents_ledger_idx;
