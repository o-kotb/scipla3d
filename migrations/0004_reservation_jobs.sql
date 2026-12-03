-- A reservation now names the job it was booked for.
--
-- Booking used to be "this printer, this hour", with no notion of what
-- would be printed; the slot length was one number in config.toml for
-- everybody. A sliced 3MF already carries the slicer's own prediction
-- (`Metadata/slice_info.config`, read by threemf.rs at upload), so a
-- booking can be sized to the job instead. These three columns are what
-- the reservation remembers about it.
--
-- Nullable throughout: reservations made before this migration have no
-- job, and neither does one made while `files.enabled` is off.
--
-- ON DELETE SET NULL, not CASCADE: deleting an uploaded file — by hand
-- or by the retention sweeper — must not delete the booking that used
-- it, because the booking is the record of who had the machine.

ALTER TABLE reservations
    ADD COLUMN IF NOT EXISTS file_id UUID REFERENCES files(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS plate INTEGER,
    ADD COLUMN IF NOT EXISTS estimate_seconds BIGINT;

-- Used when a file is deleted and when showing what a booking is for.
CREATE INDEX IF NOT EXISTS reservations_file_idx
    ON reservations (file_id);
