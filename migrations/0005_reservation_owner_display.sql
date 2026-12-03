-- Denormalise the booker's display name and e-mail onto the reservation.
--
-- Since 28 August 2026, with auth.validate_token on, the owner
-- (`user_name`) is the Entra `oid` — a stable GUID, right for keying a
-- row and matching "my bookings", wrong for showing to a person. These
-- two columns carry what the interface shows instead.
--
-- Both are null for rows written before the switch (whose `user_name`
-- was already a readable e-mail or student id) and for bookings made in
-- `none` mode. The frontend falls back to `user_name` when they are, so
-- old rows still read correctly.
ALTER TABLE reservations
    ADD COLUMN IF NOT EXISTS user_email   VARCHAR(254),
    ADD COLUMN IF NOT EXISTS user_display VARCHAR(256);
