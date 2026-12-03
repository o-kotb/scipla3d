-- The pending block at the top of the reservation ledger runs the other
-- way from everything under it, and the index follows.
--
-- 0024 put undecided bookings first and ordered the whole table newest
-- first under that. Both blocks reading the same direction was wrong for
-- the top one: pending is a **work queue**, and a queue answered from
-- the newest end starves the request that has been waiting longest —
-- every booking made today lands above it. So pending is now oldest
-- first, and everything settled stays newest first, because that half is
-- a history and an operator reading it starts from the recent end.
--
-- One ORDER BY cannot say "ascending here, descending there" with a
-- plain column, hence the CASE (see LEDGER_ORDER in
-- routes/reservations.rs). It is NULL for every settled row, so it
-- cannot order them; `created_at DESC` under it does.
--
-- The index lists the same four expressions in the same order and the
-- same directions — that is the whole requirement for this to stay an
-- index scan rather than a sort of everything the filters let through,
-- and `id` last is what makes the order total, without which LIMIT/OFFSET
-- shows one row on two pages and skips another.
--
-- 0024's index is dropped: its second column is `created_at DESC`, which
-- is no longer the second thing this query orders by, so it can no
-- longer serve the scan. 0024 is left as it was written — a migration
-- that has run is never edited, and this is the numbered file that
-- supersedes it.

CREATE INDEX IF NOT EXISTS reservations_ledger_queue_idx
    ON reservations ((status = 'pending') DESC,
                     (CASE WHEN status = 'pending' THEN created_at END) ASC,
                     created_at DESC,
                     id DESC);

DROP INDEX IF EXISTS reservations_ledger_pending_idx;
