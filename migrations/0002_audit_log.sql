-- Operation log.
--
-- 導入方針 5.1 requires access and operation logs to be collected and
-- reviewed periodically; 7.1 requires every operation to be attributable
-- to a user. Every state-changing API call writes one row here.
--
-- Read-only requests are NOT recorded here — they go to the request log
-- (journald), which would otherwise swamp this table.

CREATE TABLE IF NOT EXISTS audit_log (
    id         BIGSERIAL    PRIMARY KEY,
    at         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    identity   VARCHAR(254) NOT NULL,  -- who did it
    is_admin   BOOLEAN      NOT NULL,  -- whether they acted as an admin
    action     VARCHAR(64)  NOT NULL,  -- e.g. reservation.approve
    target     VARCHAR(254),           -- reservation id / printer id
    detail     JSONB,                  -- action-specific payload
    remote_ip  VARCHAR(64),
    outcome    VARCHAR(16)  NOT NULL   -- 'ok' | 'denied' | 'error'
);

CREATE INDEX IF NOT EXISTS audit_log_at_idx       ON audit_log (at DESC);
CREATE INDEX IF NOT EXISTS audit_log_identity_idx ON audit_log (identity);
CREATE INDEX IF NOT EXISTS audit_log_action_idx   ON audit_log (action);
