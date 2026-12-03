-- A booking the system took back because nobody used it.
--
-- `reservations.auto_cancel_idle_minutes` releases an approved slot
-- whose machine has not printed for that long — a booking made and not
-- turned up for, most often, or one whose print finished early. It is a
-- fifth status rather than a reuse of an existing one, and the
-- distinction is the same one migration 0009 drew between `cancelled`
-- and `voided`: the log should be able to say *who* ended a slot.
--
--   cancelled  the booker handed the machine back.
--   voided     an administrator took it away.
--   released   nobody did anything, and the machine sat idle.
--
-- Collapsing this into `cancelled` would put words in a student's
-- mouth; collapsing it into `voided` would blame an administrator who
-- was not there. It is closed either way — `CLOSED_STATUSES` in
-- routes/reservations.rs — so nothing can be cancelled, extended or
-- shared once it is in this state, and `may_control` stops granting the
-- machine the moment the status leaves `approved`.

ALTER TABLE reservations
    DROP CONSTRAINT IF EXISTS reservations_status_check;

ALTER TABLE reservations
    ADD CONSTRAINT reservations_status_check
        CHECK (status IN ('pending', 'approved', 'denied', 'voided',
                          'cancelled', 'released'));
