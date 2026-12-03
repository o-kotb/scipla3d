-- Two things, both about the end of a booking's life.
--
-- ## `idle_clock_at` — the idle release's third instant, per booking
--
-- `auto_cancel_idle_minutes` releases an approved slot whose machine has
-- not printed for that long. The clock started at the later of the
-- slot's start, the machine's last print, and this process's own start
-- — none of which move when somebody touches the *booking*. So
-- re-approving a released slot released it again within a minute, every
-- time: nothing an administrator did reset anything, and the sweep found
-- the same idle machine it found a minute ago.
--
-- This column is "the idle clock was last reset at", written whenever
-- the booking is modified — approved, extended, shared, checked in to —
-- and by the Reset button on its card. Null on every row written before
-- this, which reads exactly as it did: the other three instants still
-- decide.
--
-- It is deliberately not `updated_at`. A general modification stamp
-- would be moved by things that say nothing about whether anybody is at
-- the machine, and the whole question here is whether the slot is being
-- used.
ALTER TABLE reservations
    ADD COLUMN IF NOT EXISTS idle_clock_at TIMESTAMPTZ;

-- ## `completed` — a sixth status
--
-- Registering a completion (§1.3) used to leave the row `approved`, so a
-- finished booking was indistinguishable from one still running: it kept
-- the printer's controls, it kept holding the machine against other
-- bookings, and the idle sweep kept counting down on it. Since
-- completion now also switches the machine off, "approved" was saying
-- the opposite of what had happened.
--
--   cancelled  the booker handed the machine back.
--   voided     an administrator took it away.
--   released   nobody did anything, and the machine sat idle.
--   completed  the booker said how it went, and is finished with it.
--
-- Closed like the four above — `CLOSED_STATUSES` in
-- routes/reservations.rs — with one deliberate exception: `complete`
-- itself still accepts it, because a weight somebody guessed at should
-- be correctable for the day the card stays on screen.
ALTER TABLE reservations
    DROP CONSTRAINT IF EXISTS reservations_status_check;

ALTER TABLE reservations
    ADD CONSTRAINT reservations_status_check
        CHECK (status IN ('pending', 'approved', 'denied', 'voided',
                          'cancelled', 'released', 'completed'));
