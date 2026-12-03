-- The outbox every notification is written to before it is sent.
--
-- Nothing here talks to Amazon SES on the request path, and that is the
-- whole reason this table exists rather than a `send()` call inside the
-- booking handler. Two things make the direct call wrong:
--
--   * **The Pi's uplink is not reliable and is not ours.** It is a
--     campus DHCP lease behind a firewall that has changed under this
--     project twice. A notification that is only attempted once, at the
--     moment somebody presses Book, is a notification lost every time
--     the network is having a bad minute.
--   * **A booking must never fail because Amazon did.** `POST
--     /api/reservations` writing a row here and returning is the
--     difference between "the mail is late" and "the machine could not
--     be booked", and only one of those is acceptable in a workshop.
--
-- So the handler writes a row and returns; `notify.rs`'s drain task
-- picks it up, sends it, and stamps `sent_at`. A failure sets
-- `next_attempt_at` into the future and leaves the row to be retried,
-- which is also what makes a deploy safe mid-queue: the process can die
-- between the send and the stamp and the worst case is one duplicate
-- e-mail, never a silent loss. Deliberately at-least-once rather than
-- exactly-once — a student receiving "your booking was approved" twice
-- costs nothing, and not receiving it costs them a machine.
--
-- `to_email` is denormalised onto the row for the same reason
-- `user_display`/`user_email` are denormalised onto a reservation
-- (0005/0006): the address is resolved once, at the moment the thing
-- happened, and the record of what was sent should not change under us
-- when Entra later renames somebody. It is the address, not the `oid`,
-- because an `oid` is not something an SMTP transaction can deliver to;
-- `to_oid` rides along only so the log can say which person a row was
-- for after an address change.
--
-- `reservation_id` is `ON DELETE SET NULL`, like an incident's
-- (0012): the record that a person was told their booking was approved
-- outlives the booking, and "we notified nobody all term" is exactly
-- the kind of thing this table should still be able to answer after a
-- retention sweep.

CREATE TABLE IF NOT EXISTS notifications (
    id               UUID         PRIMARY KEY,

    -- Which event this is, e.g. `reservation.approved`. The same
    -- vocabulary the audit log uses, so the two can be read together.
    kind             VARCHAR(64)  NOT NULL,

    -- Who it goes to. The address is what is delivered to; the oid is
    -- who they were when it was queued.
    to_email         VARCHAR(254) NOT NULL,
    to_oid           VARCHAR(254),

    -- The rendered message. Held rather than re-rendered at send time
    -- so that what was queued is what goes out, even if the booking it
    -- describes has changed by the time the network comes back.
    subject          TEXT         NOT NULL,
    body_text        TEXT         NOT NULL,

    -- What it is about, for the operator reading this table rather than
    -- for the sending.
    reservation_id   UUID         REFERENCES reservations(id) ON DELETE SET NULL,
    printer_id       VARCHAR(50),

    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    -- Not before this instant. Set ahead on each failure, which is the
    -- whole of the backoff.
    next_attempt_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    attempts         INTEGER      NOT NULL DEFAULT 0,
    -- Set exactly once, by the drain task, when SES has accepted it.
    -- NULL is "still owed to somebody", and is what the sweep selects on.
    sent_at          TIMESTAMPTZ,
    -- Abandoned after `max_attempts`; kept, not deleted, because a
    -- notification nobody received is the thing an operator most needs
    -- to be able to find.
    failed_at        TIMESTAMPTZ,
    last_error       TEXT,
    -- SES's own id for the accepted message, which is what a bounce
    -- notification on the SNS topic is keyed by. Without it, an
    -- operator holding a bounce cannot tell which of our rows it is.
    provider_id      TEXT
);

-- The drain task's only query: the oldest unsent row that is due.
-- Partial, because the sent rows are the overwhelming majority within a
-- week of go-live and none of them is ever selected again.
CREATE INDEX IF NOT EXISTS notifications_due_idx
    ON notifications (next_attempt_at)
    WHERE sent_at IS NULL AND failed_at IS NULL;

-- "What did we send this person / about this booking", which is the
-- question asked when somebody says they were not told.
CREATE INDEX IF NOT EXISTS notifications_reservation_idx
    ON notifications (reservation_id);
