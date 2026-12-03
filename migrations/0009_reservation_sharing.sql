-- Reservations people can manage themselves, and share.
--
-- Three things, and they belong in one migration because the frontend
-- shows them on one card:
--
--   1. a booking can be **cancelled** by the person who made it;
--   2. it can be **extended**, which may need an administrator's word;
--   3. other people can be **added to it**, and they get the printer
--      controls for the duration — not the owner's files.
--
-- ## Members are addresses until their owner signs in
--
-- Exactly the arrangement `admin_links` (0008) uses, and for the same
-- reason: a person can be *named* by an e-mail address, which is what
-- somebody knows about a labmate, but everything this system stores
-- about them is an Entra `oid` (0005-0007). The two only meet when that
-- person actually signs in with a token carrying both.
--
-- So a member row starts with an address and a null `oid`, and is
-- "pending" — it grants control the moment its owner signs in, and
-- nobody has yet. The `oid` is stamped on the first sign-in after that
-- (`link_members` in routes/reservations.rs) and the row becomes
-- confirmed.
--
-- Access does **not** wait for that stamp. The permission check matches
-- on `oid` OR address, so a member can drive the machine the first time
-- they load the page. The `oid` is what keeps them working if their
-- address is later changed in Entra — the same property the admin list
-- has — and it is what lets the ledger connect a GUID to a name.

CREATE TABLE IF NOT EXISTS reservation_members (
    reservation_id UUID         NOT NULL REFERENCES reservations(id) ON DELETE CASCADE,
    -- Lower-cased, so a lookup never depends on how it was typed. This
    -- is the primary key half, not `oid`: the address is what was
    -- entered and what would be removed again.
    email          VARCHAR(254) NOT NULL,
    -- The Entra object id, once seen. Null while the entry is pending.
    oid            VARCHAR(128),
    -- The display name from the same token, so the card shows a person.
    display_name   VARCHAR(256),
    -- The `user_name` (oid) of whoever added them. The owner, or an
    -- admin acting for them.
    added_by       VARCHAR(254) NOT NULL,
    added_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    -- When the address and the oid were first seen together.
    linked_at      TIMESTAMPTZ,

    PRIMARY KEY (reservation_id, email)
);

-- The permission check reads by oid on every control command, and the
-- sign-in stamp reads by address.
CREATE INDEX IF NOT EXISTS reservation_members_oid_idx   ON reservation_members (oid);
CREATE INDEX IF NOT EXISTS reservation_members_email_idx ON reservation_members (email);

-- A pending extension: the end time its owner has asked for, which an
-- administrator has not yet granted.
--
-- One column rather than a table of requests, because there is only
-- ever one outstanding extension per booking — asking again supersedes
-- the last ask, which is what a person means when they ask again. With
-- `reservations.auto_approve` on nothing lands here at all: the end
-- time moves directly, exactly as a new booking is approved directly.
--
-- Null is the normal state. It is cleared on approval (having been
-- copied into `end_time`), on refusal, and on cancellation.
ALTER TABLE reservations
    ADD COLUMN IF NOT EXISTS requested_end_time TIMESTAMPTZ;

-- 'cancelled' joins the statuses: the booking the owner called off.
--
-- Deliberately not a DELETE. 導入方針 5.1 wants the operation log to
-- answer "who had this machine and what happened to it", and a row that
-- is gone answers nothing — a cancelled slot is a fact about the day,
-- not an absence. It is also distinct from 'voided', which is an
-- administrator taking a booking away from somebody; who ended it is
-- the whole difference.
ALTER TABLE reservations DROP CONSTRAINT IF EXISTS reservations_status_check;
ALTER TABLE reservations ADD CONSTRAINT reservations_status_check
    CHECK (status IN ('pending', 'approved', 'denied', 'voided', 'cancelled'));
