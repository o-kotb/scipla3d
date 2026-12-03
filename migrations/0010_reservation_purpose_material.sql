-- What a booking is *for*, in the booker's own words, and what it will
-- be printed in.
--
-- KUAS_3D_Printer_Requirements §1.1 has the student choose "printer,
-- date/time, material, and purpose" — the first two were the whole of a
-- booking until now. Both are asked for on every new booking; both are
-- nullable here because every row written before this migration has
-- neither, and a booking is the record of who had the machine, so those
-- rows are not going to be back-filled with a guess.
--
-- `purpose` is free text on purpose. The workshop's real answers are
-- "Keystone 26KXX" and "personal project", and a dropdown of course
-- codes would be wrong within a term.
--
-- `material` is one of `reservations.materials` from config.toml,
-- validated at write time rather than by a CHECK: the list is an
-- operator setting that changes when the store-room does, and a
-- constraint would turn adding PPA-CF into a migration.

ALTER TABLE reservations
    ADD COLUMN IF NOT EXISTS purpose  TEXT,
    ADD COLUMN IF NOT EXISTS material VARCHAR(40);
