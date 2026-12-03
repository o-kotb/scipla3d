-- The two ends of a booking: starting it at the machine, and closing it
-- out afterwards.
--
-- KUAS_3D_Printer_Requirements §1.2 and §1.3. Until now a reservation
-- was a window and nothing else — the system could say who was *meant*
-- to have a machine at 14:00 and never learned whether they turned up,
-- whether the print worked, or how much filament it took.
--
--   started_at        set when the student scans the QR code on the
--                     printer (§1.2). The check is that the caller is on
--                     the booking; the value is the usage-start log the
--                     requirement asks for, and it is also in audit_log.
--   completed_at      set when they register completion (§1.3).
--   outcome           success / failed / partial. Constrained, because
--                     unlike `material` this is a fixed vocabulary the
--                     reporting reads, not a store-room inventory.
--   material_grams    what it actually used. REAL: a spool is weighed to
--                     a gram at best and this is a student's estimate.
--   completion_notes  free text, and where "the first layer lifted" ends
--                     up.
--   photo_*           optional picture of the finished object (§1.3).
--                     The bytes live beside the spool in
--                     `<files.dir>/photos/<reservation id>`; only the
--                     original name and content type are stored here, so
--                     nothing in the database is a path this server would
--                     later open by name.
--
-- All nullable: a booking that was made and never used is a normal
-- thing, and it is exactly the thing an operator wants to be able to see.

ALTER TABLE reservations
    ADD COLUMN IF NOT EXISTS started_at       TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS completed_at     TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS outcome          VARCHAR(20),
    ADD COLUMN IF NOT EXISTS material_grams   REAL,
    ADD COLUMN IF NOT EXISTS completion_notes TEXT,
    ADD COLUMN IF NOT EXISTS photo_name       TEXT,
    ADD COLUMN IF NOT EXISTS photo_type       VARCHAR(80);

ALTER TABLE reservations
    ADD CONSTRAINT reservations_outcome_check
        CHECK (outcome IS NULL OR outcome IN ('success', 'failed', 'partial'));
