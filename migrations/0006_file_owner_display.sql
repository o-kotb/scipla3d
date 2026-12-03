-- Denormalise the uploader's display name and e-mail onto the file, for
-- the same reason as reservations (migration 0005): `owner` is the Entra
-- `oid` now — right for keying, wrong for showing to a person. The admin
-- file listing names other people's uploads, and it should name them,
-- not print a GUID.
--
-- Null on rows uploaded before the token switch (whose `owner` was a
-- readable e-mail or student id) and in `none` mode; the frontend falls
-- back to `owner` then.
ALTER TABLE files
    ADD COLUMN IF NOT EXISTS owner_display VARCHAR(256),
    ADD COLUMN IF NOT EXISTS owner_email   VARCHAR(254);
