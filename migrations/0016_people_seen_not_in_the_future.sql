-- The backfill in 0015 read a reservation's `start_time` as a sighting.
--
-- For every other source that was right — an audit row, an upload, a
-- membership link all happened when they say they did — but a booking is
-- made *before* the slot it names, and the table has no created-at
-- column to use instead. So somebody with a booking next Thursday was
-- seeded with a `last_seen_at` next Thursday, and the settings page said
-- they had last signed in on a date that has not happened.
--
-- It corrects itself on that person's next sign-in, which writes NOW().
-- This is so that the page does not claim a future in the meantime.
--
-- Only the seeded rows can be wrong this way: every write from here on
-- is NOW(), and `LEAST` leaves those alone.
UPDATE people
   SET last_seen_at  = LEAST(last_seen_at,  NOW()),
       first_seen_at = LEAST(first_seen_at, NOW())
 WHERE last_seen_at > NOW() OR first_seen_at > NOW();
