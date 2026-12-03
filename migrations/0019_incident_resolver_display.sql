-- Who closed a fault report, as a person.
--
-- `resolved_by` holds an Entra `oid`, like every other stored identity
-- in this schema, and a GUID appears in no operator-facing surface —
-- which until now meant the reporter was told *that* their report was
-- closed and never *by whom*. The administrators' own complaint was the
-- other half of the same gap: they press the button and nothing visible
-- happens to the person who filed the report.
--
-- Denormalised at write time exactly as migrations 0005-0007 did for
-- reservations, files and the audit log, and for the same reason: the
-- name on the row is the name the person had when they closed it, and
-- looking it up later through the directory would answer with whatever
-- Entra says today.
--
-- Nullable, because every report closed before this has no answer and
-- back-filling one would be a guess.

ALTER TABLE reservation_incidents
    ADD COLUMN IF NOT EXISTS resolved_by_display TEXT;

ALTER TABLE reservation_incidents
    ADD COLUMN IF NOT EXISTS resolved_by_email TEXT;

-- "Which of my reports are still open?" is now a question the student
-- page asks on every poll, and it matches on the reporter's address as
-- well as their oid — the same two-sided match reservations have had
-- since 0015, so a report filed before the directory knew somebody is
-- still theirs afterwards.
CREATE INDEX IF NOT EXISTS reservation_incidents_reporter_idx
    ON reservation_incidents (reported_by, created_at DESC);

CREATE INDEX IF NOT EXISTS reservation_incidents_reporter_email_idx
    ON reservation_incidents (lower(reporter_email), created_at DESC);
