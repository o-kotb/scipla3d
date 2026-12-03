-- The people this system has seen.
--
-- Every list of humans here is written as **e-mail addresses**, because
-- that is what a person can read, type and be asked for: the
-- administrator list, the people a booking is shared with, and now the
-- person an administrator books a machine for. Everything *stored* is an
-- Entra `oid`, because an address can change and an object id cannot
-- (0005-0007). Until now the two only met per-list, one table at a time:
-- `admin_links` (0008) recorded the meeting for the admin list and
-- `reservation_members` (0009) recorded it again, separately, for each
-- shared booking. So the same fact — "someone@kuas.ac.jp is this object
-- id, and their name is this" — was learned over and over, and an
-- address typed into a box the system had never learned it in showed as
-- a bare address with a "pending" badge next to it.
--
-- This is that fact, once, for everybody. It is written on **every**
-- sign-in (`AppState::note_person`), not on the first use of a
-- particular feature, so an address typed anywhere resolves to a name
-- the moment its owner has ever been on the site.
--
-- Two consequences worth stating, because they are the point:
--
--   * **A name showing is the confirmation.** There is no longer a
--     pending/confirmed state to display anywhere — a name means we have
--     seen them, no name means we have not. `admin_links` survives for
--     the one thing this cannot do (below), but it is no longer what the
--     settings page reads.
--   * **A booking can be made for somebody who has never signed in.**
--     It is keyed by their address until they do, and stamped with their
--     `oid` on their first sign-in — exactly as a shared booking is.
--     The permission checks match on either, so nothing waits for it.
--
-- What this does **not** replace: `admin_links` remembers which `oid`
-- answered to a *particular listed address*, which is what keeps an
-- administrator working after Entra changes their address — at which
-- point the row below carries the **new** address and no longer matches
-- the old one in `config.toml`. That is a record of a past pairing;
-- this is a record of the current one.

CREATE TABLE IF NOT EXISTS people (
    -- The Entra object id. The durable identity, and the primary key for
    -- the same reason it is the key everywhere else here.
    oid           VARCHAR(128) PRIMARY KEY,
    -- Their address as of the last sign-in, lower-cased so a lookup
    -- never depends on how it was typed. Nullable because a token is not
    -- obliged to carry one, and *not* unique: an address released by one
    -- person and issued to another would otherwise refuse the second
    -- person's sign-in, which is a worse failure than an ambiguous
    -- lookup. Lookups take the most recently seen holder.
    email         VARCHAR(254),
    -- What to call them. The whole reason this table exists.
    display_name  VARCHAR(256),
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Every lookup here is "who is this address?".
CREATE INDEX IF NOT EXISTS people_email_idx ON people (email, last_seen_at DESC);

-- A booking made for somebody who has not signed in yet is keyed by
-- their address (`user_name` holds it) and matched by address in
-- `may_control`, `holds_now` and the "is this mine" clause of the
-- reservation list. All three compare `lower(user_email)`, so the index
-- has to be on the same expression to be used at all.
CREATE INDEX IF NOT EXISTS reservations_user_email_idx
    ON reservations (lower(user_email));

-- Seed it from everything already known.
--
-- Without this the directory would start empty and the workshop would
-- spend a term re-learning people it has records of — a name would
-- appear only after its owner next signed in, which is exactly the
-- "typed an address, got an address back" behaviour this replaces. Every
-- table that denormalised an identity (0005-0009) is a sighting: an
-- `oid`, the address it came with, and when.
--
-- Rows whose stored id *is* the address are skipped. Those are from
-- before the token cutover, when the identity was the e-mail itself;
-- they name a person but they do not name an object id, and recording an
-- address as one would put a fake key in the primary column.
WITH sightings AS (
        SELECT oid, lower(email) AS email, display_name, confirmed_at AS at
          FROM admin_links
    UNION ALL
        SELECT oid, lower(email), display_name, COALESCE(linked_at, added_at)
          FROM reservation_members
         WHERE oid IS NOT NULL
    UNION ALL
        SELECT user_name, lower(user_email), user_display, start_time
          FROM reservations
         WHERE user_email IS NOT NULL AND lower(user_name) <> lower(user_email)
    UNION ALL
        SELECT owner, lower(owner_email), owner_display, uploaded_at
          FROM files
         WHERE owner_email IS NOT NULL AND lower(owner) <> lower(owner_email)
    UNION ALL
        SELECT identity, lower(identity_email), identity_display, at
          FROM audit_log
         WHERE identity_email IS NOT NULL AND lower(identity) <> lower(identity_email)
),
known AS (
    SELECT * FROM sightings WHERE oid IS NOT NULL AND email IS NOT NULL
),
latest AS (
    -- The address they were last seen under.
    SELECT DISTINCT ON (oid) oid, email, at
      FROM known
     ORDER BY oid, at DESC
)
INSERT INTO people (oid, email, display_name, first_seen_at, last_seen_at)
SELECT l.oid,
       l.email,
       -- The newest name we have, which is not necessarily attached to
       -- the newest sighting: an audit row carries one and an old
       -- reservation may not.
       (SELECT k.display_name FROM known k
         WHERE k.oid = l.oid AND k.display_name IS NOT NULL
         ORDER BY k.at DESC LIMIT 1),
       (SELECT MIN(k.at) FROM known k WHERE k.oid = l.oid),
       l.at
  FROM latest l
ON CONFLICT (oid) DO NOTHING;
