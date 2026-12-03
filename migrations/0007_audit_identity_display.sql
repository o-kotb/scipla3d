-- Denormalise the actor's display name and e-mail onto the operation
-- log, same as reservations (0005) and files (0006): `identity` is the
-- Entra `oid` under token validation, and the operator reviewing this
-- log (導入方針 5.1) should read a name, not a GUID.
--
-- Null on rows written before the token switch (whose `identity` was a
-- readable e-mail or student id) and in `none` mode; audit-report.sh
-- falls back to `identity` then.
ALTER TABLE audit_log
    ADD COLUMN IF NOT EXISTS identity_display VARCHAR(256),
    ADD COLUMN IF NOT EXISTS identity_email   VARCHAR(254);
