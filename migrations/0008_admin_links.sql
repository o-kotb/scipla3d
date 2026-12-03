-- What an administrator's e-mail address turned out to be, internally.
--
-- `auth.admins` in config.toml is a list of e-mail addresses, because
-- that is what a person can read, type and recognise. Everything this
-- system stores about a user is an Entra `oid` — reservations, files and
-- the audit log all key off it (see 0005/0006/0007) — and the two are
-- connected only when that person actually signs in and the token
-- carries both.
--
-- So this table is the record of that meeting: the first time an address
-- on the admin list arrives with a signed token, the `oid` behind it is
-- written here and the entry becomes *confirmed*. Before that it is
-- pending — a name on a list that nobody has answered to yet, which is
-- exactly what the settings page shows.
--
-- Two things it buys, beyond being able to say "confirmed":
--
--   * an operator can connect a GUID in the ledger to an address on the
--     admin list without a lookup in Entra;
--   * an administrator whose e-mail address is changed in Entra keeps
--     their rights, because the `oid` on this row still matches. The
--     config list stays the authority on *who* is an admin — remove the
--     address and the rights go with it, this row included.
--
-- One row per address. `oid` is not unique: nothing stops the same
-- person being listed twice under two addresses, and refusing the second
-- write would leave a confusing "pending" entry for somebody who is
-- plainly signed in.

CREATE TABLE IF NOT EXISTS admin_links (
    -- Lower-cased, so a lookup never depends on how it was typed. The
    -- address as the operator wrote it lives in config.toml.
    email        VARCHAR(254) PRIMARY KEY,
    -- The Entra object id seen for that address. Null is impossible
    -- here: a row is only written once a token has supplied one.
    oid          VARCHAR(128) NOT NULL,
    -- The display name from the same token, so the settings page can
    -- show a person rather than an address.
    display_name VARCHAR(256),
    -- When the address and the oid were first seen together.
    confirmed_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    -- Bumped on every sign-in, so an operator can tell a live
    -- administrator from one who has not been near the system in a year.
    last_seen_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS admin_links_oid_idx ON admin_links (oid);
