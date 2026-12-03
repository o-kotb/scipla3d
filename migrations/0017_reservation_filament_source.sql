-- Whose filament goes on the machine: the booker's own spool, or the
-- workshop's.
--
-- The store-room question that `material` does not answer. A booking
-- already records *what* it will be printed in, and the two are asked
-- together because knowing that bay 3 is running ABS says nothing about
-- whether somebody has to hand out a spool for it, or whether the
-- kilogram that came off the shelf should be accounted for.
--
-- A fixed vocabulary rather than an operator list, unlike `material`:
-- there are two answers and there is no third one the store-room can
-- invent, so a CHECK is the right place for it and adding a value would
-- rightly be a migration.
--
-- Nullable, because every booking made before this has no answer and a
-- booking is the record of who had the machine — those rows are not
-- going to be back-filled with a guess.

ALTER TABLE reservations
    ADD COLUMN IF NOT EXISTS filament_source VARCHAR(16);

ALTER TABLE reservations
    ADD CONSTRAINT reservations_filament_source_check
        CHECK (filament_source IS NULL
               OR filament_source IN ('own', 'university'));
