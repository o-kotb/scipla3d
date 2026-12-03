-- `status_changed_at` — when this booking last became what it now is.
--
-- "Your bookings" on the home page used to drop a booking the moment it
-- reached a closed status: denied, cancelled, voided and released
-- vanished on the next thirty-second repaint, and the only place left to
-- read the outcome was the Reservations tab. So the two things a student
-- most needs to be told — *the slot you asked for was refused* and *the
-- machine was taken back off you* — were the two the dashboard said
-- nothing about. A closed booking now stays on the home page for a day,
-- exactly as a finished one does, and this column is what a day is
-- counted from.
--
-- It cannot be derived from the columns already here. `ended_at` is
-- stamped by the four transitions that stop a booking *holding a
-- machine* and is deliberately NULL on `denied`, which never held one;
-- `completed_at` belongs to the completion form; `end_time` is when the
-- slot was booked to finish and says nothing about when anybody decided
-- anything. A booking denied this morning for a slot next month has no
-- other timestamp anywhere near now.
--
-- Every write that moves `status` stamps it, so it is also what
-- `list_window` uses to keep a freshly closed booking in the live list
-- when its slot is long past — an administrator clearing out stale
-- pending rows would otherwise deny them into invisibility.
--
-- NOT NULL with a default so nothing has to think about it: a booking
-- that has never changed status reads as changed when it was made,
-- which is true. The backfill takes the best evidence each old row
-- carries, newest first.
ALTER TABLE reservations
    ADD COLUMN IF NOT EXISTS status_changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

UPDATE reservations
   SET status_changed_at = COALESCE(completed_at, ended_at, created_at, status_changed_at);
