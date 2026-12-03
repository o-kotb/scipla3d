-- `out_of_time` — an eighth status, and the first one a clock writes
-- about a machine somebody was standing at.
--
-- A booking that was checked into holds a printer that is switched on,
-- and until now nothing closed it when its slot ran out. The row stayed
-- `approved` with its end in the past, `may_control` kept the controls
-- with it for `control_grace_minutes`, and a print begun at the end of a
-- slot simply ran on into whoever had the machine next — which is the
-- one thing the schedule is supposed to prevent. So the idle sweep now
-- closes it: status `out_of_time`, the print stopped, and the mains
-- queued to go off as soon as the hotend is cool.
--
--   cancelled    the booker handed the machine back, before using it.
--   voided       an administrator took it away.
--   released     nobody turned up, and the slot ran out unused.
--   out_of_time  somebody did turn up, and the slot ran out anyway.
--   completed    the booker said how it went, and is finished with it.
--
-- The pair below it is deliberate: which of `released` and
-- `out_of_time` a slot ends in is exactly whether `started_at` is
-- stamped, because that is the moment the machine was switched on. A
-- booking nobody checked into left a dark printer and needs nothing done
-- to it; one somebody checked into does.
--
-- Closed like the rest — `CLOSED_STATUSES` in routes/reservations.rs —
-- with the same exception `completed` has: `complete` still accepts it,
-- because §1.3 wants the record of a slot that was used, and the system
-- ending the slot is not a reason to lose it. Filing that report is what
-- moves the row on to `completed`.
ALTER TABLE reservations
    DROP CONSTRAINT IF EXISTS reservations_status_check;

ALTER TABLE reservations
    ADD CONSTRAINT reservations_status_check
        CHECK (status IN ('pending', 'approved', 'denied', 'voided',
                          'cancelled', 'released', 'completed', 'out_of_time'));

-- ## The backlog, closed quietly
--
-- Every booking whose slot has already run out is sitting here
-- `approved`, because until now nothing closed one. The sweep would find
-- them all on the first tick after this ships and send a term's worth of
-- "your booking ran out of time" mail in one burst — the same mistake
-- `notify.enabled` defaulting off was written to avoid.
--
-- So the backlog is closed here, in SQL, with no notification and
-- **without touching `status_changed_at`**: the home page keeps a closed
-- booking for a day counted from that column (migration 0023), and
-- bumping it would put every finished booking of the term back on
-- everybody's dashboard at once. `ended_at` is stamped where it is null,
-- clamped into the slot like every other closing path stamps it.
UPDATE reservations
   SET status = CASE WHEN started_at IS NULL THEN 'released' ELSE 'out_of_time' END,
       requested_end_time = NULL,
       ended_at = COALESCE(ended_at, LEAST(end_time, GREATEST(start_time, NOW())))
 WHERE status = 'approved'
   AND end_time <= NOW();
