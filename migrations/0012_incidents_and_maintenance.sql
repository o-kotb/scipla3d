-- Things that went wrong, and machines that are out of service.
--
-- KUAS_3D_Printer_Requirements §1.4: a print failure, a filament runout
-- or a printer error is recorded, the student notifies the
-- administrator, and the administrator may extend the reservation, stop
-- the job, mark the printer as under maintenance, or approve an
-- exception. Two of those four already existed (extend, stop); these two
-- tables are the other two.
--
-- ## Incidents
--
-- One row per report. `reservation_id` is nullable and ON DELETE SET
-- NULL for the same reason `reservations.file_id` is: the retention
-- sweeper takes bookings away at `reservations.retention_days`, and a
-- fault report must outlive the slot it was noticed in — "this machine
-- has jammed four times this term" is precisely the thing an operator
-- reads this table for.
--
-- The reporter is denormalised exactly as reservations and audit_log
-- are (migrations 0005-0007): the stored id is an Entra `oid`, and the
-- name and address beside it are what an operator actually reads.
--
-- An incident is *notification*, not a second audit log. It is a message
-- with a state — open until an administrator says what happened to it —
-- and every transition is also written to audit_log, which stays the
-- record of who did what.

CREATE TABLE IF NOT EXISTS reservation_incidents (
    id               UUID         PRIMARY KEY,
    reservation_id   UUID         REFERENCES reservations(id) ON DELETE SET NULL,
    printer_id       VARCHAR(50)  NOT NULL,
    kind             VARCHAR(32)  NOT NULL,
    note             TEXT,
    reported_by      VARCHAR(254) NOT NULL,
    reporter_display TEXT,
    reporter_email   TEXT,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    resolved_at      TIMESTAMPTZ,
    resolved_by      VARCHAR(254),
    resolution       TEXT,

    CONSTRAINT reservation_incidents_kind_check
        CHECK (kind IN ('print_failure', 'filament_runout', 'printer_error', 'other'))
);

-- The admin queue reads "everything still open, newest first"; the
-- printer panel reads "anything open on this machine".
CREATE INDEX IF NOT EXISTS reservation_incidents_open_idx
    ON reservation_incidents (printer_id, created_at DESC)
    WHERE resolved_at IS NULL;

-- ## Maintenance
--
-- A row here means "this machine is out of service": it cannot be
-- booked, and its controls are refused to everyone but an
-- administrator, who still needs them to clear the fault. Absence of a
-- row is the normal state, so the table is empty on a healthy fleet and
-- a stray row cannot quietly restrict a machine nobody is looking at.
--
-- Keyed by printer id rather than by a foreign key to anything: the
-- fleet lives in config.toml, not in the database. A printer taken out
-- of the config leaves its row behind harmlessly, and a printer put
-- back finds it again — which is the right way round for a machine that
-- was removed *because* it was broken.

CREATE TABLE IF NOT EXISTS printer_maintenance (
    printer_id     VARCHAR(50)  PRIMARY KEY,
    note           TEXT,
    set_by         VARCHAR(254) NOT NULL,
    set_by_display TEXT,
    set_by_email   TEXT,
    set_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
