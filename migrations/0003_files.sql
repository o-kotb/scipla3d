-- Uploaded sliced files.
--
-- 導入方針 7.1 forbade moving design data through this system; the
-- faculty approved an exception in August 2026 so that a student can
-- start a print without standing at the machine. This table is the
-- ledger for that exception: one row per file kept on the server, with
-- the person it belongs to, so that every stored byte is attributable
-- (7.1) and can be aged out on a schedule (5.1).
--
-- The bytes themselves live in `files.dir` on disk, named by
-- `stored_name`. Keeping them out of the database keeps backups of the
-- ledger small and lets a print stream the file straight to the printer.

CREATE TABLE IF NOT EXISTS files (
    id           UUID         PRIMARY KEY,
    owner        VARCHAR(254) NOT NULL,  -- identity that uploaded it
    filename     VARCHAR(255) NOT NULL,  -- as the browser sent it
    stored_name  VARCHAR(255) NOT NULL,  -- on disk, and on the printer's SD card
    size_bytes   BIGINT       NOT NULL,
    sha256       CHAR(64)     NOT NULL,  -- de-duplicates re-uploads of one file
    plates       JSONB        NOT NULL DEFAULT '[]'::jsonb,
    uploaded_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    -- Retention counts from the last time it was printed, not from the
    -- upload: a file somebody still uses should not vanish mid-term.
    last_used_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT files_stored_name_unique UNIQUE (stored_name)
);

CREATE INDEX IF NOT EXISTS files_owner_idx       ON files (owner);
CREATE INDEX IF NOT EXISTS files_last_used_idx   ON files (last_used_at);
