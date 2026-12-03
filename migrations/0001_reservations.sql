-- Reservation ledger.
--
-- `user_name` holds whatever the auth layer resolved as the caller's
-- identity: a student ID in "basic"/"none" mode, an e-mail address in
-- "header" (Entra ID) mode. 254 chars is the maximum length of an
-- e-mail address, so the column fits both without a later migration.

CREATE TABLE IF NOT EXISTS reservations (
    id          UUID         PRIMARY KEY,
    printer_id  VARCHAR(50)  NOT NULL,
    user_name   VARCHAR(254) NOT NULL,
    start_time  TIMESTAMPTZ  NOT NULL,
    end_time    TIMESTAMPTZ  NOT NULL,
    status      VARCHAR(20)  NOT NULL DEFAULT 'pending',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT reservations_status_check
        CHECK (status IN ('pending', 'approved', 'denied', 'voided')),
    CONSTRAINT reservations_time_order
        CHECK (end_time > start_time)
);

-- The overlap check on approval filters by printer + status + time range.
CREATE INDEX IF NOT EXISTS reservations_printer_time_idx
    ON reservations (printer_id, start_time, end_time);

CREATE INDEX IF NOT EXISTS reservations_status_idx
    ON reservations (status);
