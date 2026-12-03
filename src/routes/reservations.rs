//! Reservation booking and moderation.
//!
//! Authorisation lives here, not in the identity layer (導入方針 4.2):
//!   * anyone authenticated may request a slot;
//!   * only an admin may approve, deny or void one;
//!   * a non-admin sees the approved schedule plus their own requests,
//!     never other people's pending or denied ones.
//!
//! ## A booking is for a job, not for an hour
//!
//! A slot used to be one number from `config.toml` for everybody. It is
//! now sized from the print itself: a sliced 3MF carries the slicer's
//! own prediction, `threemf.rs` reads it at upload time, and
//! [`ReservationConfig::slot_minutes_for`] turns it into a slot with
//! margin on it. So the estimate comes from the *slicer*, on this
//! machine, before the printer is ever involved — nothing is asked of
//! the printer, which only reports a remaining time once a job is
//! already running.
//!
//! The suggestion is not a rule. Whatever `duration_minutes` the client
//! sends is taken, clamped to `min_slot_minutes` and `max_slot_hours`:
//! a student who knows their plate will need the machine longer must
//! not have to argue with the form.
//!
//! ## A booking is the booker's to manage
//!
//! Until now the only person who could change a reservation was an
//! administrator, which made two ordinary things — "I do not need this
//! slot after all" and "my print is going to run over" — into messages
//! to somebody else. Three operations move that back to the person who
//! made the booking:
//!
//!   * **cancel** ([`cancel`]) — theirs alone, and it never needs
//!     approving: giving a machine back is not a request. The row stays,
//!     with status `cancelled`, because 導入方針 5.1's log should be able
//!     to say what happened to a slot. It is distinct from `voided`,
//!     which is an administrator taking a booking away.
//!   * **extend** ([`extend`]) — asking for more time, which *is* a
//!     request, because it takes minutes off whoever is next. It follows
//!     `reservations.auto_approve` exactly as a new booking does: on, the
//!     end time moves at once; off, it is written to
//!     `requested_end_time` and waits for [`decide_extension`]. Either
//!     way it must still clear the overlap check — automatic approval
//!     skips the queue, not the rule.
//!   * **share** ([`add_member`]/[`remove_member`]) — handing the
//!     printer controls to a labmate for the length of the slot.
//!
//! ## Sharing names people by address, and settles on their object id
//!
//! The same arrangement as the administrator list (`admin_links`,
//! migration 0008), and for the same reason: a person knows their
//! labmate's e-mail address, and nobody knows anybody's Entra `oid`. So
//! a member is added by address and the `oid` is stamped on their first
//! sign-in ([`link_by_address`]).
//!
//! Access does not wait for that stamp — the permission check matches on
//! either — so a member has the controls the first time they open the
//! page. What the `oid` buys is the same thing it buys an administrator:
//! they keep working when Entra changes their address, and the ledger
//! can put a name to a GUID.
//!
//! **Sharing is about the machine, not about the files.** A member may
//! drive the printer during the slot; they may not read, print or delete
//! the owner's uploads, which stay in the owner's own file store under
//! the owner's quota (導入方針 7.1 — design data belongs to whoever
//! uploaded it). `may_control` in `routes/printers.rs` is the one gate
//! this widens.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use crate::audit::{self, action, Outcome};
use crate::auth::{AdminIdentity, Identity};
use crate::bambu::{CommandType, PrinterCommand};
use crate::config::AuthMode;
use crate::notify::{self, templates};
use crate::routes::plugs::{power_off_block, PowerBlock};
use crate::threemf::Plate;
use crate::AppState;

/// Statuses an admin may set. `pending` is not here: it is the initial
/// state and moving back to it would silently un-approve a booking.
/// Neither is `cancelled`, which is the booker's own word for what they
/// did to their own slot — an administrator taking a machine back is
/// `voided`, and collapsing the two would lose who ended it.
const SETTABLE_STATUSES: [&str; 3] = ["approved", "denied", "voided"];

/// Statuses that are over and done with. Nothing can be cancelled,
/// extended or shared once a booking is in one of these.
///
/// Three of them are written by a clock rather than a person, and
/// [`closing_status`](crate::closing_status) picks between them:
/// `released` (nobody checked in, so the machine was never switched on),
/// `completed` (somebody did, and the machine was idle when the time ran
/// out — used, ended, report still owed) and `out_of_time` (somebody did
/// and a job was **still running**, so the sweep in `main.rs` stopped it
/// and queued the mains off). All three are closed like the rest: the
/// slot is somebody else's to book now, and re-opening it by extending
/// it would take it from them.
const CLOSED_STATUSES: [&str; 6] = [
    "denied",
    "voided",
    "cancelled",
    "released",
    "completed",
    "out_of_time",
];

/// The closed statuses [`complete`] still accepts.
///
/// Registering a completion closes the booking, but the card stays on
/// screen for a day so that a weight somebody guessed at can be
/// corrected — and correcting it is another `POST` to the same endpoint.
///
/// `out_of_time` is here for a different reason: that slot *was* used —
/// somebody checked in, and the system ended it by stopping a job that
/// was still running. §1.3 wants the record of what came off that plate,
/// and refusing it because a timer closed the row first would lose
/// exactly the reports of the sessions that overran. Filing it moves the
/// booking on to `completed`.
///
/// A swept `completed` is the same case one step further along: the row
/// already says `completed` but carries **no report** (`completed_at` is
/// null), so the endpoint has to accept a first filing on it and not
/// only a correction. That is what the `completed` entry is really for
/// now; the correction it was added for is the other half.
///
/// Every other operation refuses both like any other closed booking:
/// there is nothing to cancel, extend or share about a slot whose
/// machine has been taken back and switched off.
const REPORTABLE_CLOSED: [&str; 2] = ["completed", "out_of_time"];

/// How long a completion report can still be **corrected** once it has
/// been filed.
///
/// A day, counted from the moment it was filed (`completed_at`) — the
/// same day the card stays on the home page for
/// (`RECENTLY_FINISHED_MS` in `reserve.js`, which takes `completed_at`
/// into its `lastActivity`), and deliberately the same number so that
/// "it is still on my home page" and "I can still edit it" are one fact
/// rather than two.
///
/// **It does not start until a report exists.** A booking closed by a
/// sweep — the slot ran out, or the machine sat idle — is `completed`
/// with `completed_at` null and no report on it at all, and a window
/// that expired on a report nobody had been asked for yet would close
/// §1.3's record before anybody could write it. So a booking with no
/// report is always reportable, for as long as the row survives
/// `retention_days`; the clock starts on the first filing and gives a
/// day to correct a weight somebody guessed at, which is the case the
/// window exists for.
///
/// There was no limit at all before: a report could be re-filed for as
/// long as the row survived, which made §1.3's record of what happened
/// at a machine a document to be revised for a month.
///
/// It applies to everybody, administrators included: they can reach this
/// endpoint for anybody's booking (`owns`), but no page offers the form
/// on one that is not theirs, so an exemption would have been a right
/// nothing could exercise.
///
/// Mirrored by `reportWindowOpen()` in `html/js/reserve.js`, which stops
/// drawing the button at the same moment.
const COMPLETION_WINDOW: chrono::Duration = chrono::Duration::hours(24);

/// The `SET` fragment that stamps [`Reservation::ended_at`] — when a
/// booking stops holding the machine before its scheduled end.
///
/// Clamped into the slot on both sides, which is what makes it safe to
/// apply from every closing path without each one having to think about
/// the clock. A booking ended after it was due to finish stamps
/// `end_time` and nothing about it is early; one ended before it began —
/// voided the day before, cancelled in advance — stamps `start_time`,
/// draws as a bar of no width, and reads exactly as it did before this
/// column existed.
const SET_ENDED_AT: &str = "ended_at = LEAST(end_time, GREATEST(start_time, NOW()))";

/// And the fragment every write that moves `status` carries (migration
/// 0023), because the home page keeps a closed booking for a day after
/// it closed and this is the only column that says when that was.
///
/// A separate constant from [`SET_ENDED_AT`] because the two answer
/// different questions and disagree on `denied`: that booking never held
/// a machine, so it has no actual end — but somebody decided it, and the
/// person who asked for the slot is owed a day to see that.
const SET_STATUS_STAMP: &str = "status_changed_at = NOW()";

/// And the fragment that takes it off again, for the two transitions
/// that put a booking back in play. `approved` gives the machine back to
/// its holder for the rest of the slot — which is why that path re-runs
/// the overlap check on the whole window, since the tail may have been
/// booked by somebody else while it was free. `denied` never held the
/// machine at all, so an actual end on it would be a record of something
/// that did not happen.
const CLEAR_ENDED_AT: &str = "ended_at = NULL";

#[derive(Serialize, sqlx::FromRow)]
pub struct Reservation {
    pub id: Uuid,
    pub printer_id: String,
    /// The stored owner — the Entra `oid` when the token was validated,
    /// an e-mail or student id on older rows. Serialised as `user`; the
    /// frontend keys "my bookings" off it but never shows it to a person.
    #[serde(rename = "user")]
    pub user_name: String,
    /// What the interface shows instead of the opaque `user`: the
    /// booker's display name and e-mail, denormalised onto the row at
    /// creation (there is no user table to join). Null on rows from
    /// before the token switch and from `none` mode — the frontend then
    /// falls back to `user`. Both stay visible to everyone on the public
    /// schedule — the file name is the only thing blanked for other
    /// people's bookings — so a booker can be contacted about a machine.
    pub user_display: Option<String>,
    pub user_email: Option<String>,
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub status: String,
    /// The uploaded file this slot was booked for, if any. Null on a
    /// booking made before files existed, on one made while
    /// `files.enabled` was off, and on one whose file has since been
    /// deleted — the booking is the record of who had the machine and
    /// outlives the design data (導入方針 7.1).
    pub file_id: Option<Uuid>,
    /// Which plate of that file, 1-based.
    pub plate: Option<i32>,
    /// The slicer's prediction for that plate, seconds. Kept on the row
    /// rather than looked up, so the schedule still says what the slot
    /// was sized for after the file is gone.
    pub estimate_seconds: Option<i64>,
    /// Joined from `files`, and blanked out for other people's
    /// bookings: the schedule is public, the name of somebody's model
    /// is not. A member of the booking counts as one of its people and
    /// sees it — they are on the same job.
    pub filename: Option<String>,
    /// What the machine is being used for, in the booker's own words —
    /// "Keystone 26KXX", "personal project"
    /// (KUAS_3D_Printer_Requirements §1.1). Asked for on every new
    /// booking; null on every row made before it was.
    ///
    /// Blanked for other people's bookings, exactly like the file name
    /// and for the same reason: it is what somebody is working on, and
    /// the public schedule's job is to say who has which machine.
    pub purpose: Option<String>,
    /// What it will be printed in — one of `reservations.materials`.
    /// **Not** blanked: an operator walking the room wants to know that
    /// the machine on bay 3 has ABS in it, and unlike the purpose it
    /// says nothing about whose work it is.
    pub material: Option<String>,
    /// Whose filament goes on the machine — `own` or `university`.
    /// Null on every booking made before it was asked for.
    ///
    /// **Not** blanked, for the same reason as the material: it is a
    /// fact about the spool on the machine and about the store-room's
    /// stock, not about whose work it is. Somebody walking the room to
    /// hand out filament is the reader it exists for.
    pub filament_source: Option<String>,
    /// When its holder checked in at the machine (§1.2). Null means
    /// nobody has checked in for this slot — which is
    /// itself worth seeing, since it is what "booked and never used"
    /// looks like.
    pub started_at: Option<DateTime<Utc>>,
    /// When they closed it out (§1.3), and what they said about it. The
    /// notes are blanked for other people's bookings; the outcome and
    /// the weight are not, because "this printer failed four prints this
    /// week" is exactly what the fleet's users need to be able to see.
    pub completed_at: Option<DateTime<Utc>>,
    pub outcome: Option<String>,
    pub material_grams: Option<f32>,
    pub completion_notes: Option<String>,
    /// The original name of the photo of the finished object, if one was
    /// attached. The bytes are fetched from
    /// `/api/reservations/{id}/photo`; this is here so the page knows
    /// whether there is one to ask for.
    pub photo_name: Option<String>,
    /// When this booking actually stopped holding the machine, when that
    /// was earlier than [`Self::end_time`] (migration 0021). Cancelling,
    /// voiding, releasing and completing all stamp it; a booking that
    /// simply ran out keeps NULL, because nothing about it ended early.
    ///
    /// Two readers. The week strip draws the bar to this instead of to
    /// `end_time`, so the part of the slot somebody used stays on the
    /// calendar and the part they gave back is free — a closed booking
    /// used not to be drawn at all, which said an afternoon was empty
    /// when a machine had been held for an hour and forty minutes of it.
    /// And it is the lock on an administrator moving the times: a
    /// booking with an actual end has one that new times would
    /// contradict, so the edit is refused until the booking is set back
    /// to `approved` or `denied`, which clears it.
    ///
    /// Never outside the slot: `LEAST(end_time, GREATEST(start_time,
    /// NOW()))`. A booking ended before it began stamps `start_time`,
    /// draws as nothing, and reads as it always did.
    pub ended_at: Option<DateTime<Utc>>,
    /// When the booking was made (0001, and in the answer since the
    /// admin card started saying so). The card's "Requested" line drew
    /// `start_time` before this was sent — the slot's own beginning,
    /// under a label promising the moment somebody asked for it, which
    /// on a booking made three weeks in advance is three weeks wrong.
    pub created_at: DateTime<Utc>,
    /// When this booking last became the status it now has (migration
    /// 0023). Stamped by every write that moves `status`; equal to the
    /// row's creation for a booking nothing has decided yet.
    ///
    /// The home page counts a day from this, so a booking that was
    /// denied, cancelled, voided or released stays in "your bookings"
    /// long enough for its owner to read what happened to it. Which is
    /// why it is not `ended_at`: that one is about a machine being let
    /// go and is deliberately NULL on `denied`, the one outcome nobody
    /// is watching a bar on the calendar for.
    pub status_changed_at: DateTime<Utc>,
    /// An extension the owner has asked for and an administrator has not
    /// yet ruled on. Null in the normal case, and always null while
    /// `reservations.auto_approve` is on, since the end time simply
    /// moves then. `end_time` is still the booking until this is
    /// granted — it is a request, not a longer slot.
    pub requested_end_time: Option<DateTime<Utc>>,

    /// When the idle clock was last reset by somebody touching this
    /// booking (migration 0020). Not shown; it is here because
    /// [`list`] computes `release_at` from it.
    #[serde(skip)]
    pub idle_clock_at: Option<DateTime<Utc>>,

    // The fields below are not columns. They are attached after the
    // query, because membership is a second table and because deciding
    // "is this mine" in one place stops the frontend from having to
    // reimplement an e-mail-or-oid match it would get subtly wrong.
    /// When this booking will be closed for sitting idle, if nothing
    /// happens before then — under `auto_release_unused` before check-in
    /// and `auto_release_idle` after it.
    ///
    /// Computed server-side by [`AppState::idle_release_at`], which is
    /// the same arithmetic the sweep uses — the standing arrangement
    /// `slot_minutes_for`/`suggestedMinutes()` draws, and the reason the
    /// countdown on the card cannot disagree with the timer that
    /// enforces it. Null whenever nothing is counting down: the feature
    /// is off, the booking is not approved and running, or its machine
    /// is printing right now.
    #[sqlx(skip)]
    pub release_at: Option<DateTime<Utc>>,
    /// True while this booking's machine is waiting to be switched off
    /// once it has cooled — queued by cancelling a running slot.
    #[sqlx(skip)]
    pub power_off_pending: bool,
    /// Everyone this slot has been shared with. Visible to all, on the
    /// same reasoning that makes the booker's address visible: the
    /// schedule is about who has which machine, and a member has it too.
    #[sqlx(skip)]
    pub members: Vec<Member>,
    /// The caller made this booking, so it is theirs to cancel, extend
    /// and share.
    #[sqlx(skip)]
    pub is_owner: bool,
    /// The caller was added to it, so they get the printer controls for
    /// its duration and nothing else.
    #[sqlx(skip)]
    pub is_member: bool,
}

/// One person a booking has been shared with.
#[derive(Serialize, sqlx::FromRow, Clone)]
pub struct Member {
    #[serde(skip)]
    pub reservation_id: Uuid,
    /// Lower-cased, as stored. This is the entry: it is what was typed
    /// and what would be removed again.
    pub email: String,
    /// The Entra object id, once this person has signed in. Null while
    /// the entry is pending — which does not stop them controlling the
    /// machine, only naming them properly.
    pub oid: Option<String>,
    pub display_name: Option<String>,
    pub added_at: DateTime<Utc>,
    pub linked_at: Option<DateTime<Utc>>,
}

/// Every column the frontend is given, in one place so the two callers
/// cannot drift.
const SELECT_RESERVATION: &str = "SELECT r.id, r.printer_id, r.user_name,
                r.user_display, r.user_email, r.start_time,
                r.end_time, r.status, r.file_id, r.plate, r.estimate_seconds,
                r.requested_end_time, f.filename,
                r.purpose, r.material, r.filament_source,
                r.started_at, r.completed_at, r.ended_at,
                r.created_at, r.status_changed_at,
                r.outcome, r.material_grams, r.completion_notes, r.photo_name,
                r.idle_clock_at
           FROM reservations r
           LEFT JOIN files f ON f.id = r.file_id";

/// "This caller is on this booking" — as owner or as a member — for use
/// in a `WHERE` alongside [`SELECT_RESERVATION`].
///
/// `oid` names the placeholder holding the caller's stored identity and
/// `email` the one holding their lower-cased address or NULL. Both are
/// needed because a member
/// added five minutes ago has an address and no `oid` yet, and one added
/// last term has an `oid` and possibly a since-changed address. Matching
/// either is what makes the link a record rather than a gate.
///
/// The **owner** half is matched on the address too, and for exactly the
/// same reason: an administrator can book a machine for somebody who has
/// never signed in ([`create`]), and that booking is keyed by their
/// address until they do. Without this clause the person it was made for
/// would not see their own booking until their first sign-in stamped the
/// `oid` on it — which is the moment they would go looking for it.
///
/// A function rather than a constant because the clause is used at two
/// different points in two different bind lists — the live list binds
/// the identity first, the personal ledger binds it after the three
/// filters — and two copies of this SQL would be two copies to keep
/// right. The two arguments are placeholder names this module writes
/// itself (`"$1"`, `"$4"`); nothing a caller sends ever reaches them.
fn is_mine_clause(oid: &str, email: &str) -> String {
    format!(
        "((r.user_name = {oid}
             OR ({email}::text IS NOT NULL AND lower(r.user_email) = {email}))
        OR EXISTS (
            SELECT 1 FROM reservation_members m
             WHERE m.reservation_id = r.id
               AND (m.oid = {oid} OR ({email}::text IS NOT NULL AND m.email = {email}))))"
    )
}

/// How far back the shared list reaches.
///
/// `GET /api/reservations` is the *live* schedule, not the ledger: it
/// feeds the panel under the workshop plan, the approval queue and
/// `may_control`, and every one of those is asking about now. It used
/// to return every row the table held — every booking still inside
/// `reservations.retention_days`, which is 30 by default and `0` for
/// "keep them all" — so opening any page downloaded the ledger, and did
/// it again on every thirty-second poll, to answer a question none of
/// its readers were asking. The whole ledger is
/// `GET /api/admin/reservations`, a page at a time.
///
/// So the window is bounded, and by the three things that actually read
/// it. Forty-eight hours of finished bookings covers the day a
/// completed booking stays in "your bookings" so its owner can correct
/// a weight they guessed at, with a night's headroom. A **pending** row
/// is included however old it is, because it is still waiting for an
/// administrator and the queue must not lose it; so is one carrying an
/// **extension request**, for the same reason.
///
/// And a row **whose status moved inside that window** (migration 0023),
/// whatever its slot: an administrator working through stale pending
/// bookings denies slots that finished weeks ago, and the person who
/// asked for one is owed the same day's notice on the home page as
/// everybody else.
///
/// It used to be a floor rather than the rule, because `may_control`
/// had an overrun grace an administrator could set: the window was
/// `max(48h, control_grace_minutes + 1h)` so that a booking the grace
/// still covered could not drop out of the list under the person whose
/// print was on the plate. The grace is gone — control ends with the
/// slot — so 48 hours is simply the window.
///
/// What this bounds is history. The size of the answer is set by how
/// many bookings are live at once — the fleet times the booking horizon
/// — and not by how long the workshop has been running.
const LIST_WINDOW_MIN_HOURS: i64 = 48;

/// The window clause, with the hours filled in.
///
/// Still a function rather than a `const` string: it was built from the
/// configuration when the grace was a setting, and the shape is kept
/// because the number is written into SQL here and must never come from
/// anything a caller sends.
fn list_window(_cfg: &crate::config::ReservationConfig) -> String {
    let hours = LIST_WINDOW_MIN_HOURS;
    format!(
        "(r.end_time > NOW() - INTERVAL '{hours} hours'
            OR r.status_changed_at > NOW() - INTERVAL '{hours} hours'
            OR r.status = 'pending'
            OR r.requested_end_time IS NOT NULL)"
    )
}

/// The longest window a caller may ask for explicitly.
///
/// The week view asks for seven days; a month view would ask for
/// thirty-one. The ceiling is here so that `?from=1970-01-01` cannot
/// turn the live list back into the whole ledger, which is the thing
/// [`list_window`] exists to prevent. The ledger is
/// `GET /api/admin/reservations`, and it is paged.
const RANGE_MAX_DAYS: i64 = 92;

/// Optional explicit window on the live list.
///
/// Both or neither: a `from` with no `to` is an unbounded request
/// wearing a bounded request's clothes, and answering it would quietly
/// undo the ceiling above.
#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
}

/// Read `from`/`to` as RFC 3339 instants, or refuse with a sentence.
///
/// The browser sends the week it is drawing, in its own zone, as two
/// instants — so a reader in another zone gets their own week and not
/// the server's.
fn parse_range(query: &ListQuery) -> Result<Option<(DateTime<Utc>, DateTime<Utc>)>, Response> {
    let (from, to) = match (query.from.as_deref(), query.to.as_deref()) {
        (None, None) => return Ok(None),
        (Some(from), Some(to)) => (from, to),
        _ => return Err(bad_request("`from` and `to` are given together or not at all.")),
    };

    let parse = |value: &str, name: &str| {
        DateTime::parse_from_rfc3339(value)
            .map(|t| t.with_timezone(&Utc))
            .map_err(|_| bad_request(&format!("`{name}` is not an RFC 3339 timestamp.")))
    };
    let from = parse(from, "from")?;
    let to = parse(to, "to")?;

    if to <= from {
        return Err(bad_request("`to` must be after `from`."));
    }
    if to - from > chrono::Duration::days(RANGE_MAX_DAYS) {
        return Err(bad_request(&format!(
            "A window may cover at most {RANGE_MAX_DAYS} days; \
             the whole ledger is GET /api/admin/reservations."
        )));
    }
    Ok(Some((from, to)))
}

// ---------------------------------------------------------------------
// GET /api/reservations
// ---------------------------------------------------------------------

pub async fn list(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Query(query): Query<ListQuery>,
) -> Result<Json<Vec<Reservation>>, Response> {
    // The page asks for this on load and every thirty seconds after, so
    // it is the natural place to notice that somebody who was named by
    // address — invited to a booking, or had one made for them — has
    // since signed in. See `link_by_address` for why it is not in the
    // auth middleware.
    link_by_address(&state, &identity).await;

    let my_email = lower_email(&identity);

    // Either the bounded default, or the window the caller named — the
    // week the calendar view is drawing. An explicit window replaces the
    // default rather than widening it: a reader looking at next month
    // wants next month, not next month plus every pending row ever
    // filed. The bind numbers differ because the two branches below
    // bind a different number of parameters before this clause.
    let range = parse_range(&query)?;
    let window = match (&range, identity.is_admin) {
        (None, _) => list_window(&state.config.reservations),
        (Some(_), true) => "(r.end_time > $1 AND r.start_time < $2)".to_string(),
        (Some(_), false) => "(r.end_time > $3 AND r.start_time < $4)".to_string(),
    };

    let rows = if identity.is_admin {
        let sql = format!(
            "{SELECT_RESERVATION}
              WHERE {window}
              ORDER BY r.start_time ASC"
        );
        let mut q = sqlx::query_as::<_, Reservation>(&sql);
        if let Some((from, to)) = range {
            q = q.bind(from).bind(to);
        }
        q.fetch_all(&state.db).await
    } else {
        // Approved bookings are public (they are the schedule everyone
        // needs to see); anything else is only visible to its people —
        // the booker, and whoever they shared it with.
        let is_mine = is_mine_clause("$1", "$2");
        let sql = format!(
            "{SELECT_RESERVATION}
              WHERE {window}
                AND (r.status = 'approved' OR {is_mine})
              ORDER BY r.start_time ASC"
        );
        let mut q = sqlx::query_as::<_, Reservation>(&sql)
            .bind(&identity.name)
            .bind(my_email.as_deref());
        if let Some((from, to)) = range {
            q = q.bind(from).bind(to);
        }
        q.fetch_all(&state.db).await
    };

    let mut rows = rows.map_err(|e| {
        tracing::error!(error = %e, "failed to list reservations");
        internal("Could not read the reservation ledger.")
    })?;

    attach_members(&state, &mut rows).await?;

    // The release countdown, computed here rather than in the browser.
    // The browser cannot: two of the three instants it depends on live
    // in this process — when it started, and when each machine last
    // changed state.
    let idle_flags = state.reservation_flags().await;
    let now = Utc::now();

    for row in &mut rows {
        // Only while something is actually counting down. A booking that
        // has not started, one that is closed, and a machine that is
        // printing right now are all cases where there is no timer to
        // show — and a countdown drawn on a machine that is mid-print
        // would be a promise to release a running job.
        // Which of the two rules this booking is under, and whether
        // that one is on. A booking under a rule that is switched off
        // has no countdown at all — drawn, it would be a promise to take
        // a machine back that nothing is going to take back.
        let idle_minutes = idle_release_minutes(&idle_flags, row.started_at.is_some());
        row.release_at = if row.status == "approved"
            && row.start_time <= now
            && row.end_time > now
            && !printer_is_printing(&state, &row.printer_id).await
        {
            state
                .idle_release_at(&row.printer_id, row.start_time, row.idle_clock_at, idle_minutes)
                .await
        } else {
            None
        };
        row.power_off_pending = state.power_off_pending(&row.printer_id).await;

        // By stored id, or by the address the booking was made for —
        // the second is a booking an administrator made for somebody
        // whose `oid` was not known yet. `link_by_address` above will
        // have settled it if this is their sign-in, but a row inserted
        // between two of their page loads has not been through that yet.
        row.is_owner = row.user_name == identity.name
            || (my_email.is_some()
                && row.user_email.as_deref().map(str::to_ascii_lowercase) == my_email);
        row.is_member = row.members.iter().any(|m| is_this_person(m, &identity, &my_email));

        // The schedule is public so that everyone can see when a machine
        // is taken. What is being printed on it is not: 導入方針 7.1
        // treats design data as the uploader's, and a file name is design
        // data. A member is on the same job, so they see it; everybody
        // else sees the slot without the model's name.
        //
        // The booker's name, address and the members stay visible to all:
        // the schedule is about who has which machine, and somebody
        // contactable is wanted when a print goes wrong.
        if !identity.is_admin && !row.is_owner && !row.is_member {
            row.filename = None;
            // The same rule, for the same reason: what somebody is
            // printing and how it went are theirs. The material, the
            // outcome and the check-in time stay — they are facts about
            // the machine, and the fleet is shared.
            row.purpose = None;
            row.completion_notes = None;
            row.photo_name = None;
        }
    }

    Ok(Json(rows))
}

/// Is this machine printing right now?
///
/// Online **and** busy, the same test the idle sweep applies and for the
/// same reason: `busy` latches true on a machine that lost its link
/// mid-print, so a printer somebody switched off would otherwise read as
/// permanently in use.
async fn printer_is_printing(state: &Arc<AppState>, printer_id: &str) -> bool {
    let Some(frame) = state.telemetry_of(printer_id).await else {
        return false;
    };
    frame.get("online").and_then(serde_json::Value::as_bool) == Some(true)
        && frame.get("busy").and_then(serde_json::Value::as_bool) == Some(true)
}

/// Restart this booking's idle clock (migration 0020).
///
/// Called by every write that means somebody is engaged with the slot:
/// approving it, extending it, sharing it, checking in at the machine,
/// and the Reset button on the card. Without it, re-approving a released
/// booking released it again within the minute — nothing an
/// administrator did moved any of the instants the sweep measures from,
/// so the sweep found the same idle machine it had found a minute
/// earlier and drew the same conclusion.
///
/// A failure is logged and swallowed. The clock is a courtesy to the
/// person holding the booking; failing an approval because a timestamp
/// would not write would be the worse trade.
async fn bump_idle_clock(state: &Arc<AppState>, id: Uuid) {
    if let Err(e) = sqlx::query("UPDATE reservations SET idle_clock_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await
    {
        tracing::warn!(error = %e, reservation = %id, "could not reset the idle clock");
    }
}

// ---------------------------------------------------------------------
// POST /api/reservations/:id/idle-reset
// ---------------------------------------------------------------------

/// Put the release countdown back to the top.
///
/// The card shows the countdown while one is running, and this is the
/// button beside it. It exists because the rule is a heuristic and the
/// person holding the booking knows things it does not: a plate being
/// prepared, a model being re-sliced, a filament change halfway through
/// — all of which are somebody using their slot and none of which the
/// machine reports as activity.
///
/// It is the **owner's and a member's**, not an administrator's alone: a
/// member is at the same machine on the same job, and asking them to
/// find the person who shared the booking in order to keep it is exactly
/// the friction that makes people stop using a system. It grants
/// nothing, changes no time and cannot extend a slot past its end — the
/// most it can do is stop a booking being taken back for the length of
/// the window.
pub async fn idle_reset(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<Uuid>,
) -> Response {
    let target = match load_target(&state, id).await {
        Ok(t) => t,
        Err(response) => return response,
    };

    if !owns(&target, &identity) && !is_member_of(&state, id, &identity).await {
        return not_yours();
    }
    if target.status != "approved" {
        return bad_request(&format!(
            "That booking is {}, and only a live booking has a countdown to reset.",
            target.status
        ));
    }
    let now = Utc::now();
    if target.start_time > now || target.end_time <= now {
        return bad_request("That booking is not running, so nothing is counting down.");
    }

    bump_idle_clock(&state, id).await;
    let flags = state.reservation_flags().await;
    // Same rule the list applies: a booking whose half of the release is
    // switched off is counting down to nothing, and the answer says so
    // rather than handing the card an instant nothing will act on.
    let minutes = idle_release_minutes(&flags, target.started_at.is_some());
    let release_at = state
        .idle_release_at(&target.printer_id, target.start_time, Some(now), minutes)
        .await;

    audit::record(
        &state.db,
        &identity,
        action::RESERVATION_IDLE_RESET,
        Some(&id.to_string()),
        Some(serde_json::json!({
            "printer_id": target.printer_id,
            "owner": target.user_name,
            "by": identity.name,
            "release_at": release_at,
        })),
        Outcome::Ok,
    )
    .await;

    (
        StatusCode::OK,
        Json(serde_json::json!({ "release_at": release_at })),
    )
        .into_response()
}

/// How many idle minutes this booking has, under whichever of the two
/// automatic releases applies to it. `0` when that one is switched off.
///
/// One function because the two callers — the countdown on the card and
/// the answer to the Reset button — must agree with each other and with
/// the sweep in `main.rs`, which makes the same choice off the same
/// column. `started_at` is the whole test: check-in is what switches the
/// mains on, so a booking with it is one somebody is at and a booking
/// without it is one nobody came to, and the two have separate rules
/// with separate numbers.
fn idle_release_minutes(flags: &crate::config::ReservationFlags, attended: bool) -> i64 {
    if attended {
        if flags.auto_release_idle {
            flags.auto_release_idle_minutes
        } else {
            0
        }
    } else if flags.auto_release_unused {
        flags.auto_release_unused_minutes
    } else {
        0
    }
}

/// Load every member of the reservations just fetched, in one query.
///
/// One query rather than one per row: a term's schedule is hundreds of
/// bookings and this is on the path the page walks every thirty seconds.
async fn attach_members(
    state: &Arc<AppState>,
    rows: &mut [Reservation],
) -> Result<(), Response> {
    if rows.is_empty() {
        return Ok(());
    }

    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let members = sqlx::query_as::<_, Member>(
        "SELECT reservation_id, email, oid, display_name, added_at, linked_at
           FROM reservation_members
          WHERE reservation_id = ANY($1)
          ORDER BY added_at ASC",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "failed to read reservation members");
        internal("Could not read who the bookings are shared with.")
    })?;

    for member in members {
        if let Some(row) = rows.iter_mut().find(|r| r.id == member.reservation_id) {
            row.members.push(member);
        }
    }
    Ok(())
}

/// Stamp the caller's `oid` onto anything that named them only by
/// address — a booking they were invited to, or one made for them.
///
/// Two places name a person by an address they may never have used here:
/// sharing a booking, and an administrator booking a machine *for*
/// somebody (`on_behalf_of` in [`create`]). Both are deliberate — an
/// address is what one person knows about another — and both leave a row
/// keyed by a string until its owner turns up. This is where they meet.
///
/// The mirror of `AppState::confirm_admin` and of
/// `AppState::note_person`, with the same guard: an identity whose id
/// *is* its own address is from before the token cutover and names no
/// object id, so recording it would claim a pairing nobody has seen.
///
/// It lives here rather than in the auth middleware because it is a
/// write, and the middleware runs on every request including the camera
/// stream and the telemetry socket. The reservations list is asked for
/// on page load and twice a minute after, which is as often as this
/// needs to be right, and both `WHERE`s make it a no-op — zero rows —
/// every time but the first.
///
/// Neither failure is fatal, and that is the design rather than
/// tolerance: the permission checks and the "is this mine" clause all
/// match the address as well, so an unstamped row still belongs to the
/// right person and still hands them the controls. What the stamp buys
/// is what it buys an administrator — they keep it after Entra changes
/// their address, and the ledger can put a name to an id.
async fn link_by_address(state: &Arc<AppState>, identity: &Identity) {
    let Some(email) = lower_email(identity) else { return };
    if identity.name.eq_ignore_ascii_case(&email) {
        return;
    }

    let members = sqlx::query(
        "UPDATE reservation_members
            SET oid          = $1,
                display_name = COALESCE($2, display_name),
                linked_at    = COALESCE(linked_at, NOW())
          WHERE email = $3
            AND (oid IS NULL OR oid <> $1)",
    )
    .bind(&identity.name)
    .bind(identity.display_name.as_deref())
    .bind(&email)
    .execute(&state.db)
    .await;

    match members {
        Err(e) => tracing::warn!(error = %e, %email, "could not link reservation memberships"),
        Ok(r) if r.rows_affected() > 0 => tracing::info!(
            %email, oid = %identity.name, shares = r.rows_affected(),
            "linked shared bookings to the object id behind an address"
        ),
        Ok(_) => {}
    }

    // A booking made for this person before they had ever signed in.
    // `user_name` holds their address; from now on it holds their
    // object id, which is what every other row in the table holds and
    // what the ledger and the audit log key off.
    //
    // Matched on `user_email` rather than on `user_name` so that the
    // repair also reaches a row whose stored id was already something
    // else readable — a pre-cutover address or student id — for the same
    // person. `user_name <> $1` is what makes it a no-op afterwards.
    let owned = sqlx::query(
        "UPDATE reservations
            SET user_name    = $1,
                user_display = COALESCE($2, user_display)
          WHERE lower(user_email) = $3
            AND user_name <> $1",
    )
    .bind(&identity.name)
    .bind(identity.display_name.as_deref())
    .bind(&email)
    .execute(&state.db)
    .await;

    match owned {
        Err(e) => tracing::warn!(error = %e, %email, "could not link bookings made by address"),
        Ok(r) if r.rows_affected() > 0 => tracing::info!(
            %email, oid = %identity.name, bookings = r.rows_affected(),
            "linked bookings made for an address to the object id behind it"
        ),
        Ok(_) => {}
    }
}

// ---------------------------------------------------------------------
// GET /api/admin/reservations
// ---------------------------------------------------------------------
//
// The ledger, a page at a time.
//
// The administrator's Reservations tab used to be drawn from the same
// `GET /api/reservations` everything else reads, filtered in the
// browser: the whole table crossed the tunnel on every page load and
// again every thirty seconds, and every matching row became a card in
// the DOM. That is fine with fifty bookings and untenable with fifty
// thousand — and how many there are is a setting rather than a
// constant: `reservations.retention_days` is 30 by default, but it is
// the faculty's number to choose (導入方針 5.1) and **0 means keep
// everything for ever**. A tab that only works while somebody keeps
// that number small is a tab with a trap in it.
//
// So the filtering, the sorting, the counting and the slicing are all
// done in PostgreSQL, which has an index and a query planner, and the
// browser is handed the page it is about to draw and a total. The cost
// of opening this tab is now set by the page size, not by the age of
// the installation.
//
// It is a separate endpoint rather than parameters on the shared one
// because the two answer different questions. `GET /api/reservations`
// is "what is happening now" for everybody; this is "what has ever
// happened" for an administrator. Splitting them is what let the shared
// list be bounded to `LIST_WINDOW` without taking history away from the
// one reader that wants it.

/// Rows per page when the client does not say. The tab's own selector
/// offers 25 / 50 / 100.
const PAGE_SIZE_DEFAULT: i64 = 25;

/// The most any one request may ask for. A ceiling rather than a
/// courtesy: the size of this answer is the only thing standing between
/// a long-running installation and the behaviour this endpoint exists
/// to stop.
const PAGE_SIZE_MAX: i64 = 200;

#[derive(Deserialize)]
pub struct PageQuery {
    /// Free text, matched case-insensitively against everything an
    /// operator would recognise a booking by. Absent or empty means no
    /// filter.
    #[serde(default)]
    pub q: Option<String>,
    /// A printer id, or absent for the whole fleet.
    #[serde(default)]
    pub printer: Option<String>,
    /// One status, or absent for all of them.
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
    /// One booking to land on, instead of a page number. The server
    /// works out which page of *these* filters in *this* order holds it
    /// and answers with that page; `offset` is ignored when it is
    /// present and a row is found.
    ///
    /// This is what makes a deep link to the ledger possible at all:
    /// `LEDGER_ORDER` is two blocks running in opposite directions with
    /// a `CASE` between them, so where a row falls is something only the
    /// database can say. A caller that had to guess would page through
    /// the whole table looking for one id.
    ///
    /// Honoured by `admin_page` (the calendar's *Open in the ledger*
    /// button, and the booking link in a student's e-mail opened by an
    /// administrator) and by `mine_page`, which ranks among the caller's
    /// own bookings only — so that link finds nothing for anybody else.
    #[serde(default)]
    pub locate: Option<Uuid>,
}

/// One page of the ledger, with what the pager needs to describe itself.
#[derive(Serialize)]
pub struct RecordPage {
    /// Rows matching the filters, ignoring the page — so the tab can say
    /// "26–50 of 412" and know whether there is a next page. Counted in
    /// the same statement shape as the page itself, so the two cannot
    /// disagree about what the filters mean.
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
    pub items: Vec<Reservation>,
}

/// The three filters, always present and always bound, with NULL meaning
/// "no filter" — the same arrangement as `incidents::list`, and for the
/// same reason: SQL built in step with its bind list is SQL that cannot
/// end up asking for a parameter nobody passed.
///
/// `$1` is an already-wrapped `ILIKE` pattern (see [`like_pattern`]),
/// `$2` a printer id, `$3` a status.
const RECORD_FILTER: &str = "WHERE ($1::text IS NULL OR (
                   COALESCE(r.user_display, '') ILIKE $1
                OR COALESCE(r.user_email, '')   ILIKE $1
                OR r.user_name                  ILIKE $1
                OR COALESCE(r.purpose, '')      ILIKE $1
                OR COALESCE(r.material, '')     ILIKE $1
                OR COALESCE(f.filename, '')     ILIKE $1))
            AND ($2::text IS NULL OR r.printer_id = $2)
            AND ($3::text IS NULL OR r.status = $3)";

/// The order both reservation ledgers come back in — the administrator's
/// Reservations tab and the student's own, which is the same ledger
/// narrowed to the caller and must read the same way.
///
/// **Undecided first.** A `pending` booking is a question somebody is
/// waiting on an answer to, and it is the only status on this table that
/// is. Sorted in with the rest it sinks as soon as a slot further in the
/// future is booked, which is how a request for next month ends up
/// behind a term of settled bookings on a tab whose first page is all
/// anybody reads. Deciding it — approve or deny — is what drops it back
/// into the run of everything else, in its place by date and in that
/// block's own direction.
///
/// Then **`created_at`, not `start_time`**: when the booking was asked
/// for. The card's own head line says which slot it is for; the ledger
/// is a record of requests arriving, and ordering it by the slot put a
/// booking made this morning for December above one made last week for
/// tomorrow.
///
/// **The two blocks run in opposite directions**, which is why the
/// `CASE` is there and not a second sort in the browser.
///
/// Pending is a **work queue**, so it is oldest first: the request that
/// has been waiting longest is the one at the top, and a booking cannot
/// be starved by newer ones arriving above it. Answer them down the list
/// and the list empties.
///
/// Everything settled is a **history**, so it is newest first: an
/// operator asking "what happened this week" starts from the recent end,
/// and the oldest booking in the system is the last thing they want on
/// page one.
///
/// The `CASE` is NULL for every settled row, so that term cannot order
/// them — `r.created_at DESC` under it does. For a pending row it is the
/// timestamp itself, ascending, and the `DESC` under it never gets a
/// look in because two rows reaching it have the same `created_at`
/// anyway.
///
/// `id` is the tie-break and it is load-bearing rather than tidy — two
/// bookings can be made in the same second, and an ORDER BY that does
/// not fully determine the order lets OFFSET show one row on two pages
/// and skip another entirely. Migration 0025 indexes these four
/// expressions in exactly this order and in these directions.
const LEDGER_ORDER: &str = "ORDER BY (r.status = 'pending') DESC,
                                     CASE WHEN r.status = 'pending'
                                          THEN r.created_at END ASC,
                                     r.created_at DESC,
                                     r.id DESC";

/// Wrap a search term as a `%term%` pattern with the wildcards in it
/// escaped.
///
/// Without the escaping a search for `_` matches every row and one for
/// `100%` matches nothing that does not literally end there — the
/// operator's text is a search term, not a pattern language they were
/// never told they were writing in. Backslash is PostgreSQL's default
/// `ILIKE` escape character, so escaping it too is what keeps a typed
/// backslash meaning a backslash.
pub(crate) fn like_pattern(term: &str) -> String {
    let mut out = String::with_capacity(term.len() + 2);
    out.push('%');
    for ch in term.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

// ---------------------------------------------------------------------
// DELETE /api/admin/reservations/:id
// ---------------------------------------------------------------------

/// Remove a booking from the ledger outright. Administrators only.
///
/// Every other way a booking ends *closes* it — `cancelled`, `voided`,
/// `released`, `completed` — because 導入方針 5.1's ledger is the record
/// of who had which machine, and a slot somebody gave back is a fact
/// about that day rather than an absence. That reasoning is about
/// bookings people made. It says nothing about the rows this system's
/// own drills leave behind: exercising the bulk grid, the cancel path or
/// the release sweep writes real rows that are then closed and stay,
/// and a ledger whose first page is a fortnight of `e2e` purposes is a
/// ledger nobody reads. Eight such rows dated 2027 were what sent a
/// reader looking for a bug in the booking panel.
///
/// So this is the one operation that destroys a row, and three things
/// keep it honest.
///
/// **The audit line carries the whole booking**, not a reference to it.
/// After this runs there is no row to look up, so a detail naming only
/// the id would record that something was deleted and nothing about
/// what — which is precisely the accountability 7.1 asks for.
///
/// **A booking running right now is deleted like any other.** It used to
/// be refused, on the reasoning that deleting it takes the controls off
/// whoever is standing at the printer with no cancellation to stop the
/// print or switch the plug off. That is true and it is still what
/// happens — but this endpoint exists for the rows a *drill* leaves
/// behind, and a drill's booking is live for exactly as long as the
/// drill is: refusing it meant the one cleanup tool could not clean up
/// after the one thing it is for, and left the tester voiding rows by
/// hand first. Deleting a booking somebody is really using remains the
/// wrong tool — cancel or void does the operational half — and the
/// confirm dialog says so.
///
/// **Nothing else is touched.** No print is stopped and no plug is
/// switched: this is a records action and not an operational one. What
/// the row's own foreign keys do is deliberate and already decided —
/// members go with it (`ON DELETE CASCADE`, they are part of the
/// booking), while an incident and a queued notification are detached
/// and kept (`ON DELETE SET NULL`), because "this machine has jammed
/// four times this term" outlives whichever booking was on it.
#[derive(sqlx::FromRow)]
struct DeletedRow {
    printer_id: String,
    user_name: String,
    user_email: Option<String>,
    user_display: Option<String>,
    start_time: DateTime<Utc>,
    end_time: DateTime<Utc>,
    status: String,
    purpose: Option<String>,
    material: Option<String>,
    photo_name: Option<String>,
}

// ---------------------------------------------------------------------
// PUT /api/admin/reservations/:id/times
// ---------------------------------------------------------------------

/// Move a booking: a new `start_time`, a new `end_time`, or both.
/// Administrators only.
///
/// Everything else that changes when a machine is held moves one end of
/// the slot and asks somebody first — an extension is a request, because
/// the minutes come off whoever is next. This is the operator's own
/// correction: a class moved to the other side of the afternoon, a slot
/// typed with the wrong date, a machine held from 9 when it was meant to
/// be 10. Doing it by hand meant cancelling the booking and making
/// another one, which loses the check-in, the completion report, the
/// people it was shared with and its place in the ledger.
///
/// Four things it refuses, and each is the difference between a
/// correction and a mess.
///
/// **A booking that has already ended.** An actual end
/// ([`Reservation::ended_at`], migration 0021) is a record of when a
/// machine stopped being held, and new times would contradict it: a slot
/// cancelled at 15:40 cannot then be moved to Thursday. Setting the
/// booking back to `approved` or `denied` clears the actual end and is
/// the way back in — which is also the moment the overlap check runs
/// again, on the whole window.
///
/// **An end that is not after its start**, and a slot longer than
/// `max_slot_hours` or shorter than `min_slot_minutes` — the same two
/// bounds [`create`] clamps to, refused here rather than clamped because
/// an administrator typing a time means it, and silently moving it to
/// something else is worse than saying no.
///
/// **A collision**, checked exactly as approving one does and only for
/// an `approved` booking, since that is the only status that occupies a
/// machine. A `pending` request may be moved onto occupied time — it
/// could be created there too, and the approval is where that is
/// decided.
///
/// One thing it does besides moving the times: it **drops a queued
/// extension request**. That request was for a specific end time on a
/// slot that no longer exists, and granting it afterwards would move the
/// booking to a time nobody asked for. The owner can ask again against
/// the slot they now have.
#[derive(Deserialize)]
pub struct TimesRequest {
    pub start_time: String,
    pub end_time: String,
}

pub async fn admin_set_times(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Path(id): Path<Uuid>,
    Json(payload): Json<TimesRequest>,
) -> Response {
    let row = match sqlx::query_as::<_, (String, String, Option<DateTime<Utc>>, DateTime<Utc>, DateTime<Utc>)>(
        "SELECT printer_id, status, ended_at, start_time, end_time
           FROM reservations WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return (StatusCode::NOT_FOUND, "Reservation not found.").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "failed to load reservation for a time change");
            return internal("Could not read the reservation.");
        }
    };
    let (printer_id, status, ended_at, was_start, was_end) = row;

    if ended_at.is_some() {
        return (
            StatusCode::CONFLICT,
            format!(
                "That booking is {status} and already has an actual end, so its times \
                 cannot be changed. Set it back to approved first. That gives the \
                 machine back for the rest of the slot, and checks the freed time \
                 against other bookings."
            ),
        )
            .into_response();
    }

    let start = match parse_start_time(&payload.start_time) {
        Some(when) => when,
        None => return bad_request("The start time is not a time this server understands."),
    };
    let end = match parse_start_time(&payload.end_time) {
        Some(when) => when,
        None => return bad_request("The end time is not a time this server understands."),
    };

    if end <= start {
        return bad_request("A booking has to end after it starts.");
    }
    let minutes = (end - start).num_minutes();
    let cfg = &state.config.reservations;
    if minutes < cfg.min_slot_minutes {
        return bad_request(&format!(
            "That slot is {minutes} minutes. The shortest booking here is {} minutes.",
            cfg.min_slot_minutes
        ));
    }
    if minutes > cfg.max_slot_hours * 60 {
        return bad_request(&format!(
            "That slot is {:.1} hours. The longest booking here is {} hours.",
            minutes as f64 / 60.0,
            cfg.max_slot_hours
        ));
    }

    if status == "approved" {
        match overlaps_approved(&state, &printer_id, start, end, Some(id)).await {
            Ok(true) => {
                audit::record(
                    &state.db,
                    &identity,
                    action::RESERVATION_TIMES,
                    Some(&id.to_string()),
                    Some(serde_json::json!({ "reason": "overlap" })),
                    Outcome::Denied,
                )
                .await;
                return (
                    StatusCode::CONFLICT,
                    "Those times overlap an already-approved booking on this printer.",
                )
                    .into_response();
            }
            Ok(false) => {}
            Err(resp) => return resp,
        }
    }

    let result = sqlx::query(
        "UPDATE reservations
            SET start_time = $2, end_time = $3, requested_end_time = NULL,
                idle_clock_at = NOW()
          WHERE id = $1",
    )
    .bind(id)
    .bind(start)
    .bind(end)
    .execute(&state.db)
    .await;

    match result {
        Ok(r) if r.rows_affected() == 0 => {
            (StatusCode::NOT_FOUND, "Reservation not found.").into_response()
        }
        Ok(_) => {
            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_TIMES,
                Some(&id.to_string()),
                Some(serde_json::json!({
                    "printer_id": printer_id,
                    "status": status,
                    "was_start": was_start,
                    "was_end": was_end,
                    "start_time": start,
                    "end_time": end,
                })),
                Outcome::Ok,
            )
            .await;
            (
                StatusCode::OK,
                Json(serde_json::json!({ "start_time": start, "end_time": end })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to change a reservation's times");
            internal("Could not change that booking's times.")
        }
    }
}

pub async fn admin_delete(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Path(id): Path<Uuid>,
) -> Response {
    let row = match sqlx::query_as::<_, DeletedRow>(
        "SELECT printer_id, user_name, user_email, user_display, start_time, end_time,
                status, purpose, material, photo_name
           FROM reservations WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return (StatusCode::NOT_FOUND, "Reservation not found.").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "failed to load reservation for deletion");
            return internal("Could not read the reservation.");
        }
    };

    match sqlx::query("DELETE FROM reservations WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await
    {
        Ok(result) if result.rows_affected() == 0 => {
            (StatusCode::NOT_FOUND, "Reservation not found.").into_response()
        }
        Ok(_) => {
            // The completion photo is named by the reservation id and is
            // part of the booking, so it goes with it — the same removal
            // the retention sweep does. Missing is the ordinary case.
            let _ = tokio::fs::remove_file(photo_dir(&state).join(id.to_string())).await;

            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_DELETE,
                Some(&id.to_string()),
                Some(serde_json::json!({
                    "printer_id": row.printer_id,
                    "owner": row.user_name,
                    "owner_email": row.user_email,
                    "owner_display": row.user_display,
                    "start_time": row.start_time,
                    "end_time": row.end_time,
                    "was": row.status,
                    "purpose": row.purpose,
                    "material": row.material,
                    "had_photo": row.photo_name.is_some(),
                })),
                Outcome::Ok,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to delete reservation");
            internal("Could not delete that booking.")
        }
    }
}

/// The offset of the page holding one booking, under the same filters
/// and the same order the page itself uses.
///
/// `row_number()` over `LEDGER_ORDER` is the only honest way to ask
/// this. The order is `(status = 'pending') DESC` over a `CASE` that is
/// ascending for pending rows and a `created_at DESC` under it for
/// settled ones — two directions in one `ORDER BY` — so "how many rows
/// come before this one" is not a comparison any caller can write.
/// Window functions are evaluated after `WHERE`, so the number counts
/// only rows the filters kept.
///
/// `None` means the row is not in the filtered ledger at all: deleted,
/// or filtered out. The page is then whatever was asked for.
async fn locate_offset(
    state: &AppState,
    pattern: Option<&str>,
    printer: Option<&str>,
    status: Option<&str>,
    id: Uuid,
    limit: i64,
    // `Some` narrows the ranking to the caller's own bookings, exactly as
    // `mine_page` narrows its page: (oid, lower-cased address). A booking
    // that is not theirs is then simply not found.
    mine: Option<(&str, Option<&str>)>,
) -> Result<Option<i64>, Response> {
    let narrow = if mine.is_some() {
        format!("AND {}", is_mine_clause("$5", "$6"))
    } else {
        String::new()
    };
    let query = format!(
        "SELECT pos FROM (
            SELECT r.id AS rid,
                   row_number() OVER ({LEDGER_ORDER}) - 1 AS pos
              FROM reservations r
              LEFT JOIN files f ON f.id = r.file_id
            {RECORD_FILTER}
            {narrow}
         ) ranked
         WHERE rid = $4"
    );
    let mut q = sqlx::query_scalar(&query)
        .bind(pattern)
        .bind(printer)
        .bind(status)
        .bind(id);
    if let Some((oid, email)) = mine {
        q = q.bind(oid).bind(email);
    }
    let position: Option<i64> = q.fetch_optional(&state.db).await.map_err(|e| {
        tracing::error!(error = %e, "failed to locate a booking in the ledger");
        internal("Could not read the reservation ledger.")
    })?;

    // Down to the start of the page it falls on: the caller asked to see
    // that booking, not to make it the first row.
    Ok(position.map(|pos| (pos / limit) * limit))
}

pub async fn admin_page(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Query(query): Query<PageQuery>,
) -> Result<Json<RecordPage>, Response> {
    // An empty box and an absent parameter are the same thing: the tab
    // sends whatever is typed in the search field, and "" is what it
    // holds when nobody has typed anything.
    let pattern = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(like_pattern);
    let printer = query.printer.as_deref().map(str::trim).filter(|p| !p.is_empty());
    let status = query.status.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let limit = query
        .limit
        .unwrap_or(PAGE_SIZE_DEFAULT)
        .clamp(1, PAGE_SIZE_MAX);
    // A page number, unless the caller named a booking — see
    // `locate_offset`. A row that no longer matches the filters (or no
    // longer exists) falls back to the offset that was asked for rather
    // than failing the read: the tab is still worth drawing.
    let offset = match query.locate {
        Some(id) => locate_offset(&state, pattern.as_deref(), printer, status, id, limit, None)
            .await?
            .unwrap_or_else(|| query.offset.unwrap_or(0).max(0)),
        None => query.offset.unwrap_or(0).max(0),
    };

    let total: i64 = sqlx::query_scalar(&format!(
        "SELECT COUNT(*)
           FROM reservations r
           LEFT JOIN files f ON f.id = r.file_id
         {RECORD_FILTER}"
    ))
    .bind(pattern.as_deref())
    .bind(printer)
    .bind(status)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "failed to count the reservation ledger");
        internal("Could not read the reservation ledger.")
    })?;

    // Undecided first, then by when the booking was asked for — see
    // LEDGER_ORDER, which `mine_page` uses too so the two ledgers cannot
    // read differently.
    let mut rows = sqlx::query_as::<_, Reservation>(&format!(
        "{SELECT_RESERVATION}
         {RECORD_FILTER}
          {LEDGER_ORDER}
          LIMIT $4 OFFSET $5"
    ))
    .bind(pattern.as_deref())
    .bind(printer)
    .bind(status)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "failed to page the reservation ledger");
        internal("Could not read the reservation ledger.")
    })?;

    attach_members(&state, &mut rows).await?;

    // Nothing is blanked: this endpoint is admin-only, and the tab's
    // whole purpose is to be the complete record. The two flags are
    // still computed, because an administrator books machines too and
    // the card offers them the owner's buttons when they do.
    let my_email = lower_email(&identity);
    for row in &mut rows {
        row.is_owner = row.user_name == identity.name;
        row.is_member = row
            .members
            .iter()
            .any(|m| is_this_person(m, &identity, &my_email));
    }

    Ok(Json(RecordPage {
        total,
        limit,
        offset,
        items: rows,
    }))
}

// ---------------------------------------------------------------------
// GET /api/reservations/mine
// ---------------------------------------------------------------------
//
// The same ledger [`admin_page`] serves, narrowed to the caller and open
// to everybody. It is what the student page's Reservations tab draws.
//
// Why not the live list. `GET /api/reservations` is bounded to
// `LIST_WINDOW` — two days of finished bookings — because it is polled
// every thirty seconds by every open page. That is the right shape for
// "have I got a machine this afternoon" and the wrong one for "what did
// I book last term", which is the question a person asks of their own
// history. So the split here is exactly the split the administrator's
// two endpoints make, for exactly the same reason, and the filtering,
// counting and slicing are PostgreSQL's.
//
// Why not `?scope=mine` on the admin endpoint. That route is
// `AdminIdentity`, and the thing standing between a student and every
// booking in the workshop should be the router, not a parameter the
// handler remembers to read. `is_mine_clause` is `AND`ed onto the same
// filter the ledger uses, so a caller cannot widen it by sending one.
//
// Nothing is blanked: every row this answers with is one the caller is
// on, as owner or as member, and both already see the file name and the
// purpose in the live list.

pub async fn mine_page(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Query(query): Query<PageQuery>,
) -> Result<Json<RecordPage>, Response> {
    // An empty box and an absent parameter are the same thing, as in the
    // ledger above: the tab sends whatever is in the search field.
    let pattern = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(like_pattern);
    let printer = query
        .printer
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    let status = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let limit = query
        .limit
        .unwrap_or(PAGE_SIZE_DEFAULT)
        .clamp(1, PAGE_SIZE_MAX);

    // Somebody invited by address who has since signed in is settled
    // here for the same reason `list` does it: this is a page they open
    // looking for the booking they were added to.
    link_by_address(&state, &identity).await;

    let my_email = lower_email(&identity);

    // The booking link in the student's own e-mail (`/?booking=<id>`)
    // lands here. Ranked among the caller's bookings only, so a link to
    // somebody else's is not found and the tab opens at the first page.
    let offset = match query.locate {
        Some(id) => locate_offset(
            &state,
            pattern.as_deref(),
            printer,
            status,
            id,
            limit,
            Some((identity.name.as_str(), my_email.as_deref())),
        )
        .await?
        .unwrap_or_else(|| query.offset.unwrap_or(0).max(0)),
        None => query.offset.unwrap_or(0).max(0),
    };
    // The three filters are $1-$3 (RECORD_FILTER); the identity follows
    // them, and the page bounds follow that.
    let mine = is_mine_clause("$4", "$5");

    let total: i64 = sqlx::query_scalar(&format!(
        "SELECT COUNT(*)
           FROM reservations r
           LEFT JOIN files f ON f.id = r.file_id
         {RECORD_FILTER}
           AND {mine}"
    ))
    .bind(pattern.as_deref())
    .bind(printer)
    .bind(status)
    .bind(&identity.name)
    .bind(my_email.as_deref())
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "failed to count a personal reservation ledger");
        internal("Could not read your bookings.")
    })?;

    // The same order `admin_page` uses, from the same constant: this is
    // that ledger narrowed to the caller, and a student's own pending
    // booking is the row they opened the tab to look at.
    let mut rows = sqlx::query_as::<_, Reservation>(&format!(
        "{SELECT_RESERVATION}
         {RECORD_FILTER}
           AND {mine}
          {LEDGER_ORDER}
          LIMIT $6 OFFSET $7"
    ))
    .bind(pattern.as_deref())
    .bind(printer)
    .bind(status)
    .bind(&identity.name)
    .bind(my_email.as_deref())
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "failed to page a personal reservation ledger");
        internal("Could not read your bookings.")
    })?;

    attach_members(&state, &mut rows).await?;

    for row in &mut rows {
        // Owner by stored id or by the address the booking was made for
        // — the same two-sided test the live list makes, and the reason
        // a booking made on somebody's behalf is theirs before their
        // first sign-in.
        row.is_owner = row.user_name == identity.name
            || (my_email.is_some()
                && row.user_email.as_deref().map(str::to_ascii_lowercase) == my_email);
        row.is_member = row
            .members
            .iter()
            .any(|m| is_this_person(m, &identity, &my_email));
    }

    Ok(Json(RecordPage {
        total,
        limit,
        offset,
        items: rows,
    }))
}

/// The caller's address, lower-cased, for matching against stored ones.
fn lower_email(identity: &Identity) -> Option<String> {
    identity.email.as_deref().map(str::to_ascii_lowercase)
}

/// Is this member row the caller? By object id if it has one, otherwise
/// by the address it was added under.
fn is_this_person(member: &Member, identity: &Identity, my_email: &Option<String>) -> bool {
    member.oid.as_deref() == Some(identity.name.as_str())
        || (my_email.is_some() && member.email == *my_email.as_ref().unwrap())
}

// ---------------------------------------------------------------------
// GET /api/reservations/settings
// ---------------------------------------------------------------------

/// The numbers the booking dialog needs to fill itself in: how long to
/// suggest, what it may be changed to, and whether a file is required.
///
/// It exists so the browser can size a slot from a plate's prediction
/// without a round trip per keystroke, and so those numbers live in
/// `config.toml` rather than in a constant in the JavaScript — the
/// frontend used to carry its own copy of `slot_hours`, which was wrong
/// the moment anybody edited the file.
#[derive(Serialize)]
pub struct Settings {
    pub slot_hours: i64,
    pub default_slot_minutes: i64,
    pub max_slot_hours: i64,
    pub min_slot_minutes: i64,
    /// Flat minutes added to the slicer's estimate. Live from the
    /// settings page, not from the file this process started with.
    pub estimate_leeway_minutes: i64,
    /// After how many idle minutes a booking **nobody has checked into**
    /// is given back; 0 when that rule is switched off. Sent so the
    /// booking dialog can say the rule exists before somebody books a
    /// machine and walks away from it. (The sibling rule — an idle
    /// machine somebody *did* check into — is not here: by the time it
    /// applies, the dialog is long closed.)
    pub auto_release_unused_minutes: i64,
    pub round_to_minutes: i64,
    /// What the dialog offers under "material"
    /// (KUAS_3D_Printer_Requirements §1.1). Served rather than hardcoded
    /// in the frontend so the dropdown and the server's own check cannot
    /// disagree — the same arrangement as the printer-model list.
    pub materials: Vec<String>,
    /// Largest photo of a finished print (§1.3), in megabytes.
    pub photo_max_mb: u64,
    /// True only when a file can actually be asked for, i.e. when
    /// `require_file` is set *and* uploading is switched on.
    pub require_file: bool,
    /// Mirrors `files.enabled`, so the dialog knows whether to offer a
    /// file picker at all.
    pub files_enabled: bool,
    /// Every new booking is approved as it is made. The dialog says so
    /// before the person presses the button, and the bookings list stops
    /// promising an approval that is never coming.
    pub auto_approve: bool,
    /// Whether the booker may set their own slot length. When false the
    /// dialog shows the derived length and does not let it be edited —
    /// and the server derives it regardless of what arrives, so the
    /// disabled input is a courtesy, not the control.
    pub allow_custom_duration: bool,
    /// How many other people a booking may be shared with, so the card
    /// can stop offering the field rather than letting somebody type an
    /// address the server will refuse.
    pub max_members: i64,
    /// True while AWS e-mail notifications are **off**: the booking
    /// dialog then ends in a `mailto:` step to `workshop_address`, and
    /// the booking is only made when that button is pressed. Live from
    /// the settings switch, like the flags above.
    pub mail_confirm: bool,
    /// The workshop's mailbox the `mailto:` is addressed to.
    pub workshop_address: String,
}

pub async fn settings(State(state): State<Arc<AppState>>, _identity: Identity) -> Json<Settings> {
    let cfg = &state.config.reservations;
    let files_enabled = state.files_enabled().await;
    // Live from the settings page, not from the file this process
    // started with — both of these are switchable without a restart.
    let flags = state.reservation_flags().await;
    Json(Settings {
        auto_approve: flags.auto_approve,
        allow_custom_duration: flags.allow_custom_duration,
        slot_hours: cfg.slot_hours,
        default_slot_minutes: cfg.default_slot_minutes(),
        max_slot_hours: cfg.max_slot_hours,
        min_slot_minutes: cfg.min_slot_minutes,
        estimate_leeway_minutes: flags.estimate_leeway_minutes,
        auto_release_unused_minutes: if flags.auto_release_unused {
            flags.auto_release_unused_minutes
        } else {
            0
        },
        round_to_minutes: cfg.round_to_minutes,
        materials: flags.materials.clone(),
        photo_max_mb: cfg.photo_max_mb,
        require_file: cfg.require_file && files_enabled,
        files_enabled,
        max_members: cfg.max_members,
        mail_confirm: !state.notifications_enabled().await
            && !state.config.notifications.workshop_address.trim().is_empty(),
        workshop_address: state.config.notifications.workshop_address.trim().to_string(),
    })
}

// ---------------------------------------------------------------------
// POST /api/reservations
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateRequest {
    pub printer_id: String,
    /// Ignored when the identity provider already tells us who the
    /// caller is (`auth.mode = "proxy"`). Kept for `none` mode, where
    /// the student still types their ID.
    #[serde(default)]
    pub user: Option<String>,
    /// Book the machine **for somebody else**, by their e-mail address.
    /// Administrators only; see [`resolve_booker`]. Absent, blank, or
    /// the caller's own address all mean the ordinary thing.
    #[serde(default)]
    pub on_behalf_of: Option<String>,
    /// The start of the slot, as an RFC 3339 instant — the frontend
    /// sends `Date.toISOString()`, so the browser's own time zone is
    /// resolved before it ever reaches us.
    ///
    /// Optional only so that `start_now` can stand in for it; a request
    /// carrying neither is refused here with a sentence rather than by
    /// serde with a 422.
    #[serde(default)]
    pub start_time: Option<String>,
    /// "Start it now": the slot begins at the instant the server reads
    /// this request, and `start_time` is ignored.
    ///
    /// The point is that no clock but ours is consulted. A browser can
    /// only name a start to the *minute* and can only name it before it
    /// sends, so "now" as a timestamp is in the past by the time it
    /// arrives — which is the whole reason this flag exists rather than
    /// the frontend sending `Date.now()`.
    #[serde(default)]
    pub start_now: bool,
    /// The uploaded file this slot is for. Required while uploading is
    /// on and `reservations.require_file` is set.
    #[serde(default)]
    pub file_id: Option<Uuid>,
    /// Which plate of it, 1-based. Defaults to the first sliced plate.
    #[serde(default)]
    pub plate: Option<u32>,
    /// How long to hold the machine. Omitted means "use the suggestion",
    /// which is the slicer's prediction plus leeway, or `slot_hours`
    /// when there is no prediction to work from.
    #[serde(default)]
    pub duration_minutes: Option<i64>,
    /// What the machine is wanted for — a course code, a project name
    /// (KUAS_3D_Printer_Requirements §1.1). Required on a new booking;
    /// optional in the payload only so that the refusal comes from this
    /// file, with a sentence in it, rather than from serde with a 422.
    #[serde(default)]
    pub purpose: Option<String>,
    /// What it will be printed in. One of `reservations.materials`, and
    /// required for the same reason.
    #[serde(default)]
    pub material: Option<String>,
    /// Whose filament it will use — `own` or `university`. Required on a
    /// new booking, and optional in the payload only so that the refusal
    /// comes from this file with a sentence in it rather than from serde
    /// with a 422.
    #[serde(default)]
    pub filament_source: Option<String>,
}

/// The two answers to "whose filament", and the whole vocabulary: the
/// column's CHECK holds the same pair, so anything reaching the database
/// has been through here.
const FILAMENT_SOURCES: [&str; 2] = ["own", "university"];

/// How far behind our own clock a requested start may be and still be
/// read as "now" rather than as the past.
///
/// Two minutes: one for `datetime-local`'s minute granularity (the
/// earliest start a browser can express is the current minute with the
/// seconds cut off, which is already in the past), one for the round
/// trip and for the browser's clock not being ours. `start_now` skips
/// this entirely — it carries no timestamp to be stale.
const START_PAST_GRACE_SECONDS: i64 = 120;

/// Is this a request for a slot that has been and gone?
///
/// Pure, and the whole of the rule, so `cargo test` can hold it to the
/// case that broke: the earliest start a `datetime-local` picker can
/// offer is the current minute with its seconds cut off, and that value
/// must be bookable for the picker's own minimum to mean anything.
fn start_is_in_the_past(start: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    start < now - chrono::Duration::seconds(START_PAST_GRACE_SECONDS)
}

/// Longest purpose a booking may carry.
///
/// It is a line on a schedule, not a project description: long enough
/// for "Keystone 26KXX — gearbox housing rev 3", short enough that the
/// card it is drawn on stays a card.
const MAX_PURPOSE_CHARS: usize = 200;

/// What a booking ends up knowing about the print it was made for.
struct BookedJob {
    file_id: Uuid,
    plate: i32,
    /// `None` when the slicer wrote no `prediction` for that plate,
    /// which happens on hand-assembled 3MFs.
    estimate_seconds: Option<i64>,
}

/// Resolve the file and plate on a booking request.
///
/// `Ok(None)` means the request legitimately carries no job: uploading
/// is off, or it is on and not required. Everything else is a refusal
/// the caller can act on.
async fn resolve_job(
    state: &Arc<AppState>,
    identity: &Identity,
    payload: &CreateRequest,
) -> Result<Option<BookedJob>, Response> {
    let files_enabled = state.files_enabled().await;

    let Some(file_id) = payload.file_id else {
        if files_enabled && state.config.reservations.require_file {
            return Err(bad_request(
                "A booking needs the sliced .3mf it is for. Upload one in the booking \
                 dialog, or pick one you have already uploaded.",
            ));
        }
        return Ok(None);
    };

    if !files_enabled {
        return Err(bad_request(
            "Sending files to the printers is switched off, so a booking cannot name one.",
        ));
    }

    // Same rule as files.rs: your own file, or anything if you are an
    // admin. Missing and not-yours answer alike, so a stranger cannot
    // learn that a file id exists.
    let row = sqlx::query_as::<_, (String, serde_json::Value)>(
        "SELECT owner, plates FROM files WHERE id = $1",
    )
    .bind(file_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "failed to load a file for a booking");
        internal("Could not read that file.")
    })?;

    let (owner, plates) = match row {
        Some(row) => row,
        None => return Err((StatusCode::NOT_FOUND, "No such file.").into_response()),
    };
    if owner != identity.name && !identity.is_admin {
        return Err((StatusCode::NOT_FOUND, "No such file.").into_response());
    }

    // Inspected at upload time and stored as JSON; a file that somehow
    // has none is still bookable, just without an estimate.
    let plates: Vec<Plate> = serde_json::from_value(plates).unwrap_or_default();
    let chosen = match payload.plate {
        Some(wanted) => match plates.iter().find(|p| p.index == wanted) {
            Some(plate) => Some(plate),
            None => {
                return Err(bad_request(&format!(
                    "That file has no plate {wanted} in it."
                )))
            }
        },
        None => plates.first(),
    };

    Ok(Some(BookedJob {
        file_id,
        plate: chosen.map(|p| p.index as i32).unwrap_or(1),
        estimate_seconds: chosen
            .and_then(|p| p.prediction_seconds)
            .map(|s| s.min(i64::MAX as u64) as i64),
    }))
}

/// Whose booking this is: the three columns that name the owner.
struct Booker {
    /// What goes in `user_name` — the durable key. The Entra `oid` when
    /// it is known, and the lower-cased address when it is not, which is
    /// a booking waiting for its owner's first sign-in to settle it
    /// ([`link_by_address`]).
    id: String,
    email: Option<String>,
    display: Option<String>,
}

/// Decide whose booking this is.
///
/// Normally the caller's own, and that is not negotiable for a
/// non-admin: the signed token says who they are and a client-supplied
/// name is not evidence of anything.
///
/// An **administrator** may name somebody else, because they already
/// do this work by hand — a student without a laptop asks at the desk,
/// a technician blocks a machine out for a class — and the alternative
/// is a booking recorded under the administrator's own name, which is
/// exactly the thing the ledger (導入方針 5.1) exists to prevent. It is
/// refused rather than ignored for a non-admin: silently booking under
/// their own name would be a slot they did not ask for, on a machine
/// they thought they were giving to somebody else.
///
/// The address may belong to somebody who has **never signed in**, and
/// that case is the normal one — a first-year who has not opened the
/// site yet. It is not an error and it is not a refusal:
///
///   * known to the directory (migration 0015) → the booking is keyed
///     by their `oid` straight away and carries their real name;
///   * unknown → it is keyed by the address, shows the address, and is
///     re-keyed to their `oid` on their first sign-in. Their permission
///     to drive the machine does not wait for that, because every check
///     matches the address as well.
///
/// What is deliberately *not* offered is booking for an address nobody
/// can be sure of. It is validated as an address, and if it is a typo
/// the booking sits under a string until somebody notices — the same
/// failure mode as a mistyped share, and the same remedy, which is that
/// the dialog resolves the address to a name before the button is
/// pressed.
async fn resolve_booker(
    state: &Arc<AppState>,
    identity: &Identity,
    payload: &CreateRequest,
) -> Result<Booker, Response> {
    let mine = Booker {
        id: identity.name.clone(),
        email: identity.email.clone(),
        display: identity.display_name.clone(),
    };

    // `none` mode has no identity provider and no directory to consult;
    // the student types an ID and that is the whole of it.
    if state.config.auth.mode != AuthMode::Proxy {
        return Ok(mine);
    }

    let asked = payload.on_behalf_of.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    if asked.is_empty() {
        return Ok(mine);
    }
    if identity.email.as_deref().is_some_and(|e| e.eq_ignore_ascii_case(&asked)) {
        return Ok(mine);
    }

    if !identity.is_admin {
        tracing::warn!(
            identity = %identity.name, %asked,
            "rejected an attempt to book a machine under another person's address"
        );
        return Err((
            StatusCode::FORBIDDEN,
            "Only an administrator can book a machine for somebody else.",
        )
            .into_response());
    }

    if let Err(why) = crate::config::validate_email_entry(
        &asked,
        "The person to book for",
        "Book for the address they sign in with, e.g. someone@kuas.ac.jp.",
    ) {
        return Err(bad_request(&why));
    }

    match crate::routes::people::by_email(&state.db, &asked).await {
        Ok(Some(person)) => Ok(Booker {
            id: person.oid,
            // The address as typed, not the one on file: they are the
            // same address, and echoing what was entered is what makes
            // the card recognisable to whoever entered it.
            email: Some(asked),
            display: person.display_name,
        }),
        // Nobody by that address has been here. Key it by the address
        // and let their first sign-in settle it.
        Ok(None) => Ok(Booker { id: asked.clone(), email: Some(asked), display: None }),
        // Fail closed. A booking silently recorded under the
        // administrator's own name is worse than one that was not made:
        // the machine is held by the wrong person and nobody is told.
        Err(e) => {
            tracing::error!(error = %e, "directory lookup failed while booking for somebody else");
            Err(internal("Could not look up who that address belongs to."))
        }
    }
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Json(payload): Json<CreateRequest>,
) -> Response {
    let cfg = &state.config;

    if payload.printer_id.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "A printer must be selected.").into_response();
    }
    if !state.has_printer(&payload.printer_id).await {
        return (StatusCode::BAD_REQUEST, "Unknown printer.").into_response();
    }

    // Whose booking is this? The caller's, unless an administrator has
    // named somebody else — see `resolve_booker`.
    let booker = match resolve_booker(&state, &identity, &payload).await {
        Ok(booker) => booker,
        Err(response) => return response,
    };
    let for_somebody_else = booker.id != identity.name;

    let owner = match cfg.auth.mode {
        // The signed token already told us who the caller is, and
        // `resolve_booker` has already refused any name a non-admin
        // supplied. Never trust a client-supplied name otherwise.
        AuthMode::Proxy => booker.id.clone(),
        // No identity provider, so the student still identifies
        // themselves with their ID. Development only.
        AuthMode::None => {
            let typed = payload
                .user
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_uppercase();
            if !state.user_id_pattern.is_match(&typed) {
                return (
                    StatusCode::BAD_REQUEST,
                    "Invalid student ID. Expected 4 digits, 1 letter, 3 digits (e.g. 2000A000).",
                )
                    .into_response();
            }
            typed
        }
    };

    // "Start now" is stamped here and nowhere else — see `start_now`.
    // Everything downstream (the overlap check, the grace window, the
    // three at-the-machine buttons) then works from an instant that is
    // by construction not in the past, whatever the network did on the
    // way here.
    let start = if payload.start_now {
        Utc::now()
    } else {
        let raw = payload.start_time.as_deref().unwrap_or("");
        match parse_start_time(raw) {
            Some(dt) => dt,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    "Invalid start time. Expected an RFC 3339 instant, e.g. \
                     2026-08-21T11:00:00Z.",
                )
                    .into_response()
            }
        }
    };

    // A start slightly behind our clock is not somebody booking the
    // past. `datetime-local` names a minute and nothing finer, so the
    // earliest value a browser can offer is the current minute with its
    // seconds zeroed — already up to 59.999 s old at the moment it is
    // offered, before the form is filled in or the request is sent. A
    // strict `start < now` refused exactly that value, so the one time
    // the picker's own minimum was chosen was the one time the booking
    // was refused. The grace covers that minute, the submit, and a
    // little browser/server clock skew; anything older is a real
    // request for a slot that has been and gone.
    if !payload.start_now && start_is_in_the_past(start, Utc::now()) {
        return (
            StatusCode::BAD_REQUEST,
            "Reservations cannot be made in the past.",
        )
            .into_response();
    }

    // A machine an administrator has taken out of service is not
    // bookable (§1.4). Checked before anything expensive, and before the
    // overlap check, so the answer is about the printer rather than
    // about the hour somebody asked for.
    match crate::routes::incidents::maintenance_note(&state, &payload.printer_id).await {
        Ok(Some(note)) => {
            return (
                StatusCode::CONFLICT,
                format!(
                    "{} is out of service and cannot be booked. {}",
                    payload.printer_id,
                    if note.trim().is_empty() {
                        "No reason was recorded.".to_string()
                    } else {
                        note
                    }
                ),
            )
                .into_response()
        }
        Ok(None) => {}
        // Fail open, deliberately, and the opposite way round from
        // `may_control`: a database hiccup should not stop the workshop
        // booking machines, and the worst case is a booking on a printer
        // somebody has to be told about by hand.
        Err(e) => {
            tracing::error!(error = %e, "maintenance check failed; allowing the booking");
        }
    }

    // A machine that is reporting a fault right now is not bookable
    // either — but only by the people who cannot do anything about it.
    // An administrator *has* to be able to book a machine in this state:
    // clearing a jam means holding the printer while you clear it, and
    // the alternative is taking it out of service first and putting it
    // back afterwards for what may be five minutes' work.
    //
    // So this is a gate on `is_admin` rather than on the booking, and
    // the browser puts a confirmation in front of the administrator who
    // passes it — the refusal an ordinary user gets is what tells them
    // something is wrong, and an admin who is not told would book a
    // faulted machine without noticing.
    //
    // Fails open the same way the maintenance check above does, and for
    // the same reason: no telemetry frame is not evidence of a fault.
    // Offline is not a fault either — see `fault_note`.
    if !identity.is_admin {
        if let Some(fault) = crate::routes::printers::fault_note(&state, &payload.printer_id).await
        {
            return (
                StatusCode::CONFLICT,
                format!(
                    "{} is reporting a fault and cannot be booked until it is dealt with: {}. \
                     Report it from the printer's page, or ask an administrator.",
                    payload.printer_id, fault
                ),
            )
                .into_response();
        }
    }

    let flags = state.reservation_flags().await;

    // What the machine is for, and what goes in it (§1.1). Both are
    // asked of every booking: "who had printer-04 on Tuesday and why" is
    // the question the ledger exists to answer, and a material nobody
    // recorded is a spool nobody can account for.
    let purpose = payload.purpose.as_deref().unwrap_or("").trim().to_owned();
    if purpose.is_empty() {
        return bad_request(
            "Say what the printer is for: a course code, or the name of the project. \
             \"Keystone 26KXX\", \"personal project\".",
        );
    }
    if purpose.chars().count() > MAX_PURPOSE_CHARS {
        return bad_request(&format!(
            "That purpose is longer than {MAX_PURPOSE_CHARS} characters. It goes on a line of \
             the schedule, so keep it to a phrase."
        ));
    }

    // The material, when one is asked for at all.
    //
    // The question is hidden from every interface for the moment
    // (`materialAsked()` in `html/js/shared.js`), so **no material is
    // accepted as no material** and the column is left NULL — a booking
    // nobody was asked the question must not be recorded as having
    // answered it. One that *is* sent is still matched case-insensitively
    // against the configured list, and the stored value is the list's own
    // spelling, so a booking made from a stale dropdown that still says
    // "pla" is recorded as "PLA" — which is what makes turning the
    // question back on a frontend change alone.
    let asked_material = payload.material.as_deref().unwrap_or("").trim().to_owned();
    let material: Option<String> = if asked_material.is_empty() {
        None
    } else {
        match flags
            .materials
            .iter()
            .find(|m| m.eq_ignore_ascii_case(&asked_material))
        {
            Some(known) => Some(known.clone()),
            None => {
                return bad_request(&format!(
                    "Choose the material this will be printed in. This workshop stocks: {}.",
                    flags.materials.join(", ")
                ))
            }
        }
    };

    // Whose spool it is. Asked alongside the material and stored beside
    // it: the material says what is on the machine, this says who it
    // came from, and the store-room needs the second to account for
    // what leaves the shelf.
    let filament_source = payload
        .filament_source
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let filament_source = match FILAMENT_SOURCES
        .iter()
        .find(|s| **s == filament_source)
    {
        Some(known) => (*known).to_owned(),
        None => {
            return bad_request(
                "Say whether this print uses your own filament or the university's.",
            )
        }
    };

    let job = match resolve_job(&state, &identity, &payload).await {
        Ok(job) => job,
        Err(response) => return response,
    };

    // How long the machine is held.
    //
    // Normally a typed duration wins over the suggestion — the student
    // may know something the slicer does not — and is only kept inside
    // the operator's bounds. With `allow_custom_duration` off the
    // suggestion is the answer and whatever the client sent is
    // discarded: the browser disables that field, and a disabled field
    // is a courtesy to the person, not a control over the request. Only
    // the start time is theirs to choose then.
    let derived = match job.as_ref().and_then(|j| j.estimate_seconds) {
        Some(estimate) => cfg
            .reservations
            .slot_minutes_for(estimate, flags.estimate_leeway_minutes),
        None => cfg.reservations.default_slot_minutes(),
    };
    let minutes = match payload.duration_minutes {
        Some(typed) if flags.allow_custom_duration => cfg.reservations.clamp_minutes(typed),
        Some(typed) => {
            if typed != derived {
                tracing::debug!(
                    typed, derived,
                    "ignoring a client-sent duration: reservations.allow_custom_duration is off"
                );
            }
            derived
        }
        None => derived,
    };
    let end = start + chrono::Duration::minutes(minutes);

    // "If the estimated print time exceeds the reservation window, the
    // reservation is rejected" (KUAS_3D_Printer_Requirements §1.1).
    //
    // This used to be a warning under the duration box and nothing more,
    // on the reasoning that somebody might mean to stop a print early.
    // The requirement is the other way round, and it is the better rule
    // for a shared fleet: a slot that cannot hold its own print ends
    // with a machine still running when the next person's booking
    // starts, and the handover in `may_control` then takes the controls
    // away from the person whose plate is on the bed.
    if let Some(estimate) = job.as_ref().and_then(|j| j.estimate_seconds) {
        if minutes * 60 < estimate {
            let needed = cfg
                .reservations
                .slot_minutes_for(estimate, flags.estimate_leeway_minutes);
            // A plate that cannot fit inside the longest bookable slot
            // is a different conversation, and saying "book 26 hours"
            // when 24 is the ceiling would be advice that cannot be
            // taken.
            return if estimate > cfg.reservations.max_slot_hours * 3600 {
                bad_request(&format!(
                    "This plate takes {}, which is longer than the {} h a booking can run. \
                     Ask the workshop before starting it.",
                    human_minutes((estimate + 59) / 60),
                    cfg.reservations.max_slot_hours
                ))
            } else {
                bad_request(&format!(
                    "The slot is shorter than the print. This plate takes {}, so book at \
                     least {}.",
                    human_minutes((estimate + 59) / 60),
                    human_minutes(needed)
                ))
            };
        }
    }

    // Pending requests may overlap each other — the admin picks a
    // winner. Only an already-approved booking blocks the slot.
    match overlaps_approved(&state, &payload.printer_id, start, end, None).await {
        Ok(true) => {
            return (
                StatusCode::CONFLICT,
                "That time block is already reserved on this printer.",
            )
                .into_response()
        }
        Ok(false) => {}
        Err(resp) => return resp,
    }

    // With automatic approval on, the slot is granted as it is asked
    // for. The overlap check above has already established that it
    // collides with nothing approved, which is the same test an admin
    // would have applied by hand — so this skips the queue, not the
    // rule. Every booking is still audited to whoever made it (5.1).
    let status = if flags.auto_approve { "approved" } else { "pending" };

    let id = Uuid::new_v4();
    let result = sqlx::query(
        "INSERT INTO reservations
             (id, printer_id, user_name, user_display, user_email,
              start_time, end_time, status,
              file_id, plate, estimate_seconds,
              purpose, material, filament_source)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(id)
    .bind(&payload.printer_id)
    .bind(&owner)
    // Denormalised for display, and about the *booker* rather than the
    // caller — the two differ when an administrator books for somebody
    // else. Both null in `none` mode (no e-mail, no name), and the name
    // is null for a person the directory has never seen, which the
    // frontend renders as the address.
    .bind(booker.display.as_deref())
    .bind(booker.email.as_deref())
    .bind(start)
    .bind(end)
    .bind(status)
    .bind(job.as_ref().map(|j| j.file_id))
    .bind(job.as_ref().map(|j| j.plate))
    .bind(job.as_ref().and_then(|j| j.estimate_seconds))
    .bind(&purpose)
    .bind(material.as_deref())
    .bind(&filament_source)
    .execute(&state.db)
    .await;

    match result {
        Ok(_) => {
            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_CREATE,
                Some(&id.to_string()),
                Some(serde_json::json!({
                    "printer_id": payload.printer_id,
                    "owner": owner,
                    // 5.1 wants an operation attributable. The audit row
                    // already names the administrator who pressed the
                    // button; this names who they pressed it for, so the
                    // two are never confused for one person.
                    "on_behalf_of": for_somebody_else.then(|| booker.email.clone()),
                    "start_time": start,
                    "end_time": end,
                    "minutes": minutes,
                    "status": status,
                    "file_id": job.as_ref().map(|j| j.file_id),
                    "plate": job.as_ref().map(|j| j.plate),
                    "estimate_seconds": job.as_ref().and_then(|j| j.estimate_seconds),
                    "purpose": purpose,
                    "material": material,
                    "filament_source": filament_source,
                })),
                Outcome::Ok,
            )
            .await;

            // Only a *pending* booking is worth an e-mail here. An
            // auto-approved one was granted while the booker watched the
            // dialog close, and telling them again by post is noise; a
            // queued one is a decision sitting on somebody else's desk,
            // and nothing else on this system would tell them it is
            // there.
            if status == "pending" {
                let printer = payload.printer_id.clone();
                let who = booker
                    .display
                    .clone()
                    .or_else(|| booker.email.clone())
                    .unwrap_or_else(|| booker.id.clone());
                state
                    .notify_admins(|_| {
                        let (subject, body) = templates::reservation_requested(
                            &state.config.server.public_url,
                            &printer,
                            &who,
                            start,
                            end,
                        );
                        notify::Mail {
                            kind: "reservation.requested".into(),
                            to_email: String::new(),
                            to_oid: None,
                            subject,
                            body,
                            reservation_id: Some(id),
                            printer_id: Some(printer.clone()),
                        }
                    })
                    .await;
            }

            // The status goes back with the id: the dialog closes on
            // this response, and "requested" and "booked" are different
            // things to tell somebody.
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "id": id,
                    "status": status,
                    // So the dialog can say "booked for so-and-so"
                    // rather than "booked", which is a different thing
                    // to be told.
                    "booked_for": for_somebody_else.then(|| booker.email.clone()),
                })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to insert reservation");
            internal("Could not save the reservation.")
        }
    }
}

// ---------------------------------------------------------------------
// PUT /api/reservations/:id   (admin only)
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct UpdateStatusRequest {
    pub status: String,
}

pub async fn update_status(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateStatusRequest>,
) -> Response {
    let status = payload.status.trim().to_lowercase();
    if !SETTABLE_STATUSES.contains(&status.as_str()) {
        return (
            StatusCode::BAD_REQUEST,
            format!("Status must be one of: {}.", SETTABLE_STATUSES.join(", ")),
        )
            .into_response();
    }

    // `user_name` and `user_email` come back too, because this is the
    // one transition the booker has to be told about and an `oid` is not
    // something an e-mail can be delivered to.
    let target = sqlx::query_as::<_, (String, DateTime<Utc>, DateTime<Utc>, String, Option<String>)>(
        "SELECT printer_id, start_time, end_time, user_name, user_email
           FROM reservations WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await;

    let (printer_id, start, end, owner_id, owner_email) = match target {
        Ok(Some(row)) => row,
        Ok(None) => return (StatusCode::NOT_FOUND, "Reservation not found.").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "failed to load reservation");
            return internal("Could not read the reservation.");
        }
    };

    // Approving is the only transition that can create a double booking.
    if status == "approved" {
        match overlaps_approved(&state, &printer_id, start, end, Some(id)).await {
            Ok(true) => {
                audit::record(
                    &state.db,
                    &identity,
                    action::RESERVATION_STATUS,
                    Some(&id.to_string()),
                    Some(serde_json::json!({ "status": status, "reason": "overlap" })),
                    Outcome::Denied,
                )
                .await;
                return (
                    StatusCode::CONFLICT,
                    "Cannot approve: this overlaps an already-approved reservation.",
                )
                    .into_response();
            }
            Ok(false) => {}
            Err(resp) => return resp,
        }
    }

    // A booking that is over has no pending extension. The approval
    // queue looks for a `requested_end_time`, not for a status, so a
    // denied or voided slot that still carried one went on asking an
    // administrator for a decision about time on a machine nobody
    // holds — and granting it would have moved the end time of a dead
    // booking. The booker's own cancel already clears it (`cancel`
    // below), for exactly this reason; the administrator's two closing
    // statuses now do the same.
    //
    // And the actual end (migration 0021) moves with the status.
    // `voided` is an administrator taking a machine back, so it ends the
    // booking where it stands; `approved` and `denied` put it back in
    // play, so they clear it — the first re-running the overlap check
    // above, because the tail it gives back may have been booked by
    // somebody else while it was free.
    let sql = if status == "voided" {
        format!(
            "UPDATE reservations SET status = $1, requested_end_time = NULL,
                    {SET_ENDED_AT}, idle_clock_at = NOW(), {SET_STATUS_STAMP} WHERE id = $2"
        )
    } else if CLOSED_STATUSES.contains(&status.as_str()) {
        // `denied` — closed, so the extension request goes, but the
        // booking never held the machine and has no actual end.
        format!(
            "UPDATE reservations SET status = $1, requested_end_time = NULL,
                    {CLEAR_ENDED_AT}, idle_clock_at = NOW(), {SET_STATUS_STAMP} WHERE id = $2"
        )
    } else {
        // `approved`. The extension request stays: it is a decision
        // nobody has made yet, and approving the booking is not making
        // it.
        format!(
            "UPDATE reservations SET status = $1,
                    {CLEAR_ENDED_AT}, idle_clock_at = NOW(), {SET_STATUS_STAMP} WHERE id = $2"
        )
    };
    let result = sqlx::query(&sql)
        .bind(&status)
        .bind(id)
        .execute(&state.db)
        .await;

    match result {
        Ok(r) if r.rows_affected() == 0 => {
            (StatusCode::NOT_FOUND, "Reservation not found.").into_response()
        }
        Ok(_) => {
            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_STATUS,
                Some(&id.to_string()),
                Some(serde_json::json!({ "status": status, "printer_id": printer_id })),
                Outcome::Ok,
            )
            .await;

            // Three of the five statuses are answers to a person who is
            // waiting for one. `released` is not among them: the idle
            // sweep sends its own, which can say *why* the slot went
            // back, and `pending` is a booking being put back in the
            // queue rather than a decision.
            let owner_address = owner_email
                .clone()
                .or_else(|| owner_id.contains('@').then(|| owner_id.clone()));
            if let Some(address) = owner_address {
                let message = match status.as_str() {
                    "approved" => Some(templates::reservation_approved(
                        &state.config.server.public_url,
                        &printer_id,
                        start,
                        end,
                    )),
                    "denied" => Some(templates::reservation_refused(
                        &state.config.server.public_url,
                        &printer_id,
                        start,
                        end,
                        false,
                    )),
                    "voided" => Some(templates::reservation_refused(
                        &state.config.server.public_url,
                        &printer_id,
                        start,
                        end,
                        true,
                    )),
                    _ => None,
                };
                if let Some((subject, body)) = message {
                    state
                        .notify(notify::Mail {
                            kind: format!("reservation.{status}"),
                            to_email: address,
                            to_oid: Some(owner_id.clone()),
                            subject,
                            body,
                            reservation_id: Some(id),
                            printer_id: Some(printer_id.clone()),
                        })
                        .await;
                }
            }

            (StatusCode::OK, "Status updated.").into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to update reservation status");
            internal("Could not update the reservation.")
        }
    }
}

// ---------------------------------------------------------------------
// The booker's own controls: cancel, extend, share
// ---------------------------------------------------------------------

/// The fields every one of the operations below has to reason about
/// before it will touch a booking.
#[derive(sqlx::FromRow)]
struct Target {
    user_name: String,
    /// The booker's address, needed alongside `user_name` for the same
    /// reason [`is_mine_clause`] needs it: a booking an administrator made for
    /// somebody who had not signed in yet is keyed by the address until
    /// they do, and its owner must be able to cancel it before then.
    user_email: Option<String>,
    printer_id: String,
    start_time: DateTime<Utc>,
    end_time: DateTime<Utc>,
    status: String,
    requested_end_time: Option<DateTime<Utc>>,
    /// When somebody said they were at the machine (§1.2). Null until
    /// they do, and [`complete`] refuses until it is set: a completion
    /// report on a slot nobody attended is a report about nothing, and
    /// closing one switches the machine off.
    started_at: Option<DateTime<Utc>>,
    /// When the §1.3 report was filed, if it has been. Null on a booking
    /// a sweep closed — those land on `completed` or `out_of_time` with
    /// no report at all — and [`complete`] keys `COMPLETION_WINDOW` off
    /// it: the day to correct a report starts when one exists, so a
    /// booking that has never been reported on stays open.
    completed_at: Option<DateTime<Utc>>,
}

async fn load_target(state: &Arc<AppState>, id: Uuid) -> Result<Target, Response> {
    sqlx::query_as::<_, Target>(
        "SELECT user_name, user_email, printer_id, start_time, end_time, status,
                requested_end_time, started_at, completed_at
           FROM reservations WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "failed to load reservation");
        internal("Could not read the reservation.")
    })?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "Reservation not found.").into_response())
}

/// May this caller *manage* the booking — cancel it, extend it, decide
/// who is on it?
///
/// The owner and an administrator, and deliberately not a member. Being
/// given the controls on somebody's slot is not the same as being given
/// the slot: a member who could cancel it, or add three more people to
/// it, would be an owner under another name. What a member gets is on
/// the machine, and it is in `may_control`.
fn owns(target: &Target, identity: &Identity) -> bool {
    if identity.is_admin || target.user_name == identity.name {
        return true;
    }
    // The booking was made for this address before its owner had ever
    // signed in, so nothing has stamped their `oid` on it yet. It is
    // still theirs.
    match (target.user_email.as_deref(), identity.email.as_deref()) {
        (Some(booked), Some(mine)) => booked.eq_ignore_ascii_case(mine),
        _ => false,
    }
}

fn not_yours() -> Response {
    (
        StatusCode::FORBIDDEN,
        "Only the person who made this booking can change it.",
    )
        .into_response()
}

/// Is this booking still the reason the machine is busy?
///
/// The window in which an act on a booking — giving it back, closing it
/// out — is allowed to reach the hardware: stop what is on the plate,
/// and cut the mains. Outside it the booking is a record and nothing
/// more, and the machine is somebody else's.
///
/// **The bounds are the slot itself.** There used to be a grace at the
/// far end — `reservations.control_grace_minutes`, the same one
/// `may_control` gave a print that had run over — and it is gone with
/// the setting: a booking's slot now ends when it says it does, the
/// sweep in `main.rs` closes it there, stops the print and queues the
/// mains off, and a machine is never running outside a reservation. A
/// window in which a *closed* booking could still reach the hardware
/// would have been the same hole by another name.
///
/// This is the check `complete` was missing. `cancel` refuses a booking
/// whose end has passed and so never reached past it; a completion is
/// accepted after the slot — that is how a guessed weight gets
/// corrected, for the day `COMPLETION_WINDOW` allows — and without this
/// bound, filing one would have stopped whatever was printing on that
/// machine at the time and switched it off.
///
/// Mirrored by `cancelWillStopPrint()` in `html/js/reserve.js`.
fn holds_machine_now(
    start_time: DateTime<Utc>,
    end_time: DateTime<Utc>,
    now: DateTime<Utc>,
) -> bool {
    start_time <= now && now < end_time
}

/// Has check-in already closed the door on cancelling?
///
/// **Cancel is the owner's word for "nothing happened here, take the
/// slot back", and after check-in that is no longer true.** Check-in
/// switches the machine's mains on (§1.2) and stamps `started_at`; from
/// that moment the slot *was* used, §1.3 wants the record of it, and
/// the way to end the booking is the completion report — which does the
/// same two things to the machine that cancelling does (stop what is
/// printing, switch the mains off once cool) and additionally writes the
/// record. So a cancel after check-in is not a different ending, it is
/// the same ending with the paperwork skipped.
///
/// `bookingActions` in `reserve.js` has offered Cancel only before
/// check-in since that reasoning was written, and Register-completion in
/// its seat afterwards. **This is the same rule at the endpoint**, which
/// is where a rule has to live: a page that stops drawing a button stops
/// nothing at all for a caller holding a valid `id_token` and a `curl`,
/// or for an older tab that still has the button on it.
///
/// **Administrators are not exempt**, for once with a remedy to point
/// at: `owns` is true for any admin, but ending somebody else's live
/// booking from outside is `voided`, which is its own status on its own
/// endpoint (`PUT /api/admin/reservations/{id}/status`) precisely so the
/// log says who ended the slot. An admin cancelling a checked-in booking
/// would be filing that act under the booker's own word for it.
///
/// Pure, so `cargo test` covers the rule without a database.
/// Mirrored by `cancelClosedByCheckin()` in `html/js/reserve.js`.
pub fn cancel_is_closed_by_checkin(started_at: Option<DateTime<Utc>>) -> bool {
    started_at.is_some()
}

/// The decision behind [`stop_print_for`], as a pure function over one
/// telemetry frame and the booking's own fields.
///
/// Split out for the same reason `fault_in_frame` in `printers.rs` is:
/// it is the part that can be got wrong, and this way `cargo test`
/// exercises it on the Pi without a database or a printer.
fn cancel_stops_print(
    status: &str,
    start_time: DateTime<Utc>,
    end_time: DateTime<Utc>,
    now: DateTime<Utc>,
    frame: Option<&serde_json::Value>,
) -> bool {
    // A pending request never held the machine. Cancelling one must not
    // reach into a print that is somebody else's, or nobody's.
    if status != "approved" {
        return false;
    }
    // And neither must a booking that is over. Cancelling tomorrow's
    // slot stops nothing today, and closing out last term's stops
    // nothing either — see `holds_machine_now`.
    if !holds_machine_now(start_time, end_time, now) {
        return false;
    }
    let Some(frame) = frame else {
        // No telemetry at all is not evidence of a print. Same direction
        // as the idle sweep: silence means we do not know.
        return false;
    };
    // Online *and* busy, exactly as `main.rs`'s idle sweep reads it:
    // `busy` latches true on a machine that lost power mid-print, so
    // `online` is what separates printing from having been printing.
    let online = frame.get("online").and_then(serde_json::Value::as_bool) == Some(true);
    let busy = frame.get("busy").and_then(serde_json::Value::as_bool) == Some(true);
    online && busy
}

/// Stop the job a cancelled booking left running.
///
/// Giving a machine back while your own print is on the plate used to
/// leave the printer running for whoever booked it next — and the moment
/// the row read `cancelled` the person who *started* that job had no
/// controls left to stop it with. Cancelling now ends the print as well,
/// which is what "I do not need this slot after all" means when there is
/// something on the bed.
///
/// Four conditions, and all of them are load-bearing:
///
///   * **The booking was `approved`.** A `pending` request never held
///     the machine, so cancelling one must not reach into a print that
///     belongs to somebody else — or to nobody.
///   * **The slot covers this moment.** Cancelling tomorrow's booking
///     stops nothing today. `cancel` has already refused a slot that
///     ended, so only the start needs testing here.
///   * **The printer is online and busy**, read from the same two
///     telemetry fields the idle sweep uses in `main.rs`: `busy` latches
///     true on a machine powered off mid-print, so `online` is what
///     separates "printing" from "was printing when the lights went
///     out".
///   * **The command actually goes out**, or nothing is claimed. A
///     `send` with no monitor task listening is a stop that will never
///     arrive.
///
/// Audited as `printer.stop` in its own right, naming the reservation
/// that caused it: 導入方針 5.1 wants the machine's log to say who
/// stopped a job, and "the cancel of booking X" is that answer. The
/// identity is the caller's — a person pressed this, even if what they
/// pressed said Cancel.
///
/// Note what is deliberately *not* checked: whether the job on the plate
/// is the one this booking was for. Nothing on a Bambu machine says
/// which booking started a print, and during an approved slot the holder
/// owns the machine — a job running under their booking is theirs to
/// end. Returns whether a stop was sent, so the caller can say so.
async fn stop_print_for(
    state: &Arc<AppState>,
    identity: &Identity,
    id: Uuid,
    target: &Target,
    reason: &str,
) -> bool {
    let frame = state.telemetry_of(&target.printer_id).await;
    if !cancel_stops_print(
        &target.status,
        target.start_time,
        target.end_time,
        Utc::now(),
        frame.as_ref(),
    ) {
        return false;
    }

    let detail = Some(serde_json::json!({
        // Which act ended the print: giving the slot back, or closing it
        // out. Both mean "I am finished with this machine" and both end
        // what is on the plate; the log should say which.
        "reason": reason,
        "reservation_id": id.to_string(),
    }));

    match state.command_tx.send(PrinterCommand {
        printer_id: target.printer_id.clone(),
        command: CommandType::Stop,
    }) {
        Ok(_) => {
            audit::record(
                &state.db,
                identity,
                action::PRINTER_STOP,
                Some(&target.printer_id),
                detail,
                Outcome::Ok,
            )
            .await;
            true
        }
        Err(e) => {
            // No monitor task for this printer. The booking is still
            // cancelled — that part succeeded and is the caller's own
            // slot — but the print is not stopped, and saying it was
            // would send somebody home from a running machine.
            tracing::error!(
                printer = %target.printer_id,
                error = %e,
                "no monitor task to receive the stop for a cancelled booking"
            );
            audit::record(
                &state.db,
                identity,
                action::PRINTER_STOP,
                Some(&target.printer_id),
                detail,
                Outcome::Error,
            )
            .await;
            false
        }
    }
}

// ---------------------------------------------------------------------
// DELETE /api/reservations/:id   — the booker gives the slot back
// ---------------------------------------------------------------------

#[derive(Serialize)]
pub struct CancelResult {
    /// True when a print was running under this booking and a stop went
    /// out to the machine with the cancellation.
    pub stopped: bool,
    /// True when the machine's mains power has been queued to go off as
    /// soon as it is cool enough. Not "the power is off": a hotend that
    /// has just stopped printing is at 200 °C and cutting mains there
    /// cooks the filament in the heatbreak, so the switch waits. See
    /// `drain_power_offs` in `main.rs`.
    pub powering_off: bool,
}

/// Cancel a booking.
///
/// Not a `DELETE` of the row, despite the verb: the ledger is the record
/// of who had which machine (導入方針 5.1), and a slot somebody gave
/// back is a fact about the day rather than an absence. The row stays
/// with status `cancelled`, which is distinct from the administrator's
/// `voided` precisely so the log can say who ended it.
///
/// It never needs approving, whatever `auto_approve` says. Handing a
/// machine back takes nothing from anybody — it is the one operation
/// here that only ever makes the schedule emptier.
///
/// **Only before check-in.** [`cancel_is_closed_by_checkin`] refuses it
/// afterwards: from that moment the slot was used and ending it is the
/// completion report's job, which does everything below *and* writes
/// §1.3's record. That leaves the two halves that follow reachable only
/// in one narrow case — a booking nobody checked into on a machine that
/// is on and printing anyway, because somebody left the plug on and
/// started a job at the panel. Narrow is not impossible, and the cost of
/// keeping them is a check that answers "no" in every other case, so
/// they stay.
///
/// **It stops the print, too**, when the slot is running now and the
/// machine is printing — see [`stop_print_for`] for the conditions. The
/// alternative was the worse half of both: a job left running on a
/// machine the schedule says is free, started by somebody who no longer
/// has a control to stop it with. The answer says whether a stop went
/// out, because a caller who is told the print was stopped and finds it
/// still running is worse off than one who is told to walk over.
///
/// **And it switches the machine off, once it has cooled.** Cancelling a
/// running slot is somebody leaving, and the whole point of tying power
/// to attendance (§1.2, §1.3) is that a printer is not left running for
/// hours after the person has gone. It cannot happen here: the print has
/// just been stopped and the hotend is at printing temperature. So the
/// request is queued on [`AppState::pending_power_off`] and the sweep in
/// `main.rs` carries it out under the same interlock the switch uses —
/// which means a machine that stops answering **holds** the power-off
/// rather than being cut anyway. Queued only for a slot that covers this
/// moment: cancelling tomorrow's booking must not switch a machine off
/// today.
pub async fn cancel(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<Uuid>,
) -> Response {
    let target = match load_target(&state, id).await {
        Ok(t) => t,
        Err(response) => return response,
    };

    if !owns(&target, &identity) {
        return not_yours();
    }
    if CLOSED_STATUSES.contains(&target.status.as_str()) {
        return bad_request(&format!(
            "That booking is already {}; there is nothing to cancel.",
            target.status
        ));
    }
    // A slot that has run out is history. Cancelling it would rewrite
    // what happened rather than change what is going to.
    if target.end_time <= Utc::now() {
        return bad_request("That booking has already ended.");
    }
    // And once somebody has checked in, the slot was used: ending it is
    // the completion report's job, which does everything this endpoint
    // does to the machine and writes §1.3's record as well. See
    // [`cancel_is_closed_by_checkin`] for why an administrator is not
    // exempt — voiding is the word for ending somebody else's booking.
    if cancel_is_closed_by_checkin(target.started_at) {
        return bad_request(
            "You have already checked in at that machine, so the booking is ended by \
             registering the completion instead. That stops anything printing and switches \
             the machine off, the same as cancelling, and records how it went.",
        );
    }

    let result = sqlx::query(&format!(
        "UPDATE reservations
            SET status = 'cancelled', requested_end_time = NULL,
                {SET_STATUS_STAMP}, {SET_ENDED_AT}
          WHERE id = $1"
    ))
    .bind(id)
    .execute(&state.db)
    .await;

    match result {
        Ok(_) => {
            // The row first, the machine second. A stop sent before the
            // update would, if the update then failed, have ended a
            // print for a booking that is still live.
            let stopped =
                stop_print_for(&state, &identity, id, &target, "reservation.cancel").await;

            // And the machine goes off when it is cool. Only for a slot
            // that is running: a booking cancelled the day before it
            // starts says nothing about the printer now.
            let now = Utc::now();
            let running = target.start_time <= now && target.end_time > now;
            let mut powering_off = false;
            if running {
                if let Some(plug) = state.plugs.view_for_printer(&target.printer_id).await {
                    if plug.on == Some(true) {
                        state
                            .queue_power_off(
                                &target.printer_id,
                                crate::PendingPowerOff {
                                    plug_id: plug.id.clone(),
                                    via: "cancel",
                                    reservation_id: Some(id),
                                    identity: identity.clone(),
                                    queued_at: now,
                                },
                            )
                            .await;
                        powering_off = true;
                    }
                }
            }

            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_CANCEL,
                Some(&id.to_string()),
                Some(serde_json::json!({
                    "printer_id": target.printer_id,
                    "owner": target.user_name,
                    "was": target.status,
                    "start_time": target.start_time,
                    "end_time": target.end_time,
                    // An admin cancelling on somebody's behalf is a
                    // different event from a person cancelling their own,
                    // and the reviewer should not have to compare two
                    // columns to see which this was.
                    "on_behalf": identity.name != target.user_name,
                    "stopped_print": stopped,
                    "powering_off": powering_off,
                })),
                Outcome::Ok,
            )
            .await;
            (
                StatusCode::OK,
                Json(CancelResult {
                    stopped,
                    powering_off,
                }),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to cancel reservation");
            internal("Could not cancel the reservation.")
        }
    }
}

// ---------------------------------------------------------------------
// POST /api/reservations/:id/extend
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ExtendRequest {
    /// Minutes to add to the end of the slot. Positive; shortening a
    /// booking is not this endpoint's job.
    pub minutes: i64,
}

#[derive(Serialize)]
pub struct ExtendResult {
    /// True when the extra time is already the booking. False when it
    /// has been queued for an administrator.
    pub granted: bool,
    pub end_time: DateTime<Utc>,
    pub requested_end_time: Option<DateTime<Utc>>,
}

/// Ask for more time on a booking.
///
/// Unlike cancelling, this *is* a request: the minutes come off whoever
/// is next on that machine. So it follows the same rule a new booking
/// does — `reservations.auto_approve` on means it is granted as it is
/// asked for, off means it waits in the queue — and either way it has to
/// clear the overlap check first. Automatic approval skips the queue,
/// not the rule.
///
/// Two cases collapse into "granted at once":
///
///   * automatic approval is on;
///   * the booking is still **pending**, so nothing has been granted
///     that could be quietly widened. Moving the end of a request an
///     administrator has not looked at yet is just editing the request.
///
/// A booking whose slot has run out is refused. It used to be extendable
/// for as long as `control_grace_minutes`, the window in which its owner
/// still had the controls because their print was still running; both
/// are gone. The slot's end is now enforced — the sweep closes the
/// booking and stops the print there — so extra minutes bolted onto a
/// finished booking would cover nothing.
pub async fn extend(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<Uuid>,
    Json(payload): Json<ExtendRequest>,
) -> Response {
    let cfg = &state.config.reservations;

    let target = match load_target(&state, id).await {
        Ok(t) => t,
        Err(response) => return response,
    };
    if !owns(&target, &identity) {
        return not_yours();
    }
    if CLOSED_STATUSES.contains(&target.status.as_str()) {
        return bad_request(&format!(
            "That booking is {}, so it cannot be extended.",
            target.status
        ));
    }
    if payload.minutes <= 0 {
        return bad_request("An extension is a number of minutes to add, and it must be positive.");
    }

    // A slot that has run out cannot be lengthened. It used to be
    // extendable for as long as `control_grace_minutes`, which was the
    // window in which its owner still had the controls because their
    // print was still on the plate; that window is gone — the sweep in
    // `main.rs` closes the booking at its end and the print with it — so
    // there is nothing left for the extra minutes to cover.
    let now = Utc::now();
    if target.end_time <= now {
        return bad_request("That booking has already ended. Book the machine again instead.");
    }

    let new_end = target.end_time + chrono::Duration::minutes(payload.minutes);
    // An extension that lands in the past is somebody typing into a page
    // that has been open a while, not a slot anybody can use.
    if new_end <= now {
        return bad_request("That would still put the end of the booking in the past.");
    }

    // The cap is on the whole slot, not on the extension: a two-hour
    // booking stretched by an hour at a time must not be able to walk
    // past `max_slot_hours` in steps.
    let total = (new_end - target.start_time).num_minutes();
    let ceiling = cfg.max_slot_hours * 60;
    if total > ceiling {
        return bad_request(&format!(
            "A booking cannot run longer than {} hours in total, and that would make it {}. \
             Ask an administrator if this plate really needs the machine that long.",
            cfg.max_slot_hours,
            human_minutes(total),
        ));
    }

    // Against the whole slot, not just the added minutes: a pending
    // booking may never have been checked against the schedule at all.
    match overlaps_approved(&state, &target.printer_id, target.start_time, new_end, Some(id)).await {
        Ok(true) => {
            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_EXTEND,
                Some(&id.to_string()),
                Some(serde_json::json!({ "minutes": payload.minutes, "refused": "overlap" })),
                Outcome::Denied,
            )
            .await;
            return (
                StatusCode::CONFLICT,
                "Somebody else has that machine booked straight after you, so it cannot run on.",
            )
                .into_response();
        }
        Ok(false) => {}
        Err(response) => return response,
    }

    let flags = state.reservation_flags().await;
    let granted = flags.auto_approve || target.status == "pending" || identity.is_admin;

    let result = if granted {
        sqlx::query(
            "UPDATE reservations SET end_time = $1, requested_end_time = NULL,
                    idle_clock_at = NOW() WHERE id = $2",
        )
        .bind(new_end)
        .bind(id)
        .execute(&state.db)
        .await
    } else {
        // Asking again replaces the last ask rather than queueing a
        // second one — that is what a person means when they ask again.
        sqlx::query(
            "UPDATE reservations SET requested_end_time = $1, idle_clock_at = NOW()
              WHERE id = $2",
        )
            .bind(new_end)
            .bind(id)
            .execute(&state.db)
            .await
    };

    match result {
        Ok(_) => {
            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_EXTEND,
                Some(&id.to_string()),
                Some(serde_json::json!({
                    "printer_id": target.printer_id,
                    "owner": target.user_name,
                    "minutes": payload.minutes,
                    "was_end": target.end_time,
                    "new_end": new_end,
                    "granted": granted,
                })),
                Outcome::Ok,
            )
            .await;

            // Granted extensions are silent: the person asking is
            // standing at the machine and just watched it happen. A
            // queued one is a decision on somebody else's desk.
            if !granted {
                let printer = target.printer_id.clone();
                let who = identity
                    .display_name
                    .clone()
                    .or_else(|| identity.email.clone())
                    .unwrap_or_else(|| identity.name.clone());
                state
                    .notify_admins(|_| {
                        let (subject, body) = templates::extension_requested(
                            &state.config.server.public_url,
                            &printer,
                            &who,
                            new_end,
                        );
                        notify::Mail {
                            kind: "reservation.extension_requested".into(),
                            to_email: String::new(),
                            to_oid: None,
                            subject,
                            body,
                            reservation_id: Some(id),
                            printer_id: Some(printer.clone()),
                        }
                    })
                    .await;
            }

            Json(ExtendResult {
                granted,
                end_time: if granted { new_end } else { target.end_time },
                requested_end_time: (!granted).then_some(new_end),
            })
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to extend reservation");
            internal("Could not extend the reservation.")
        }
    }
}

// ---------------------------------------------------------------------
// PUT /api/reservations/:id/extension   (admin only)
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ExtensionDecision {
    /// `true` grants the extra time, `false` refuses it. Either way the
    /// request is cleared; the booking is never left asking.
    pub approve: bool,
}

/// Rule on a queued extension.
///
/// The overlap check runs **again** here rather than being trusted from
/// when the extension was asked for. Minutes, hours or a night may have
/// passed, and somebody else may have been given that machine in the
/// meantime — approving on a stale check is how a double booking is
/// made.
pub async fn decide_extension(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Path(id): Path<Uuid>,
    Json(payload): Json<ExtensionDecision>,
) -> Response {
    let target = match load_target(&state, id).await {
        Ok(t) => t,
        Err(response) => return response,
    };

    let Some(requested) = target.requested_end_time else {
        return bad_request("There is no extension waiting on that booking.");
    };

    if payload.approve {
        match overlaps_approved(&state, &target.printer_id, target.start_time, requested, Some(id))
            .await
        {
            Ok(true) => {
                audit::record(
                    &state.db,
                    &identity,
                    action::RESERVATION_EXTENSION,
                    Some(&id.to_string()),
                    Some(serde_json::json!({ "approve": true, "refused": "overlap" })),
                    Outcome::Denied,
                )
                .await;
                return (
                    StatusCode::CONFLICT,
                    "That machine has been booked by somebody else in the meantime, so the \
                     extension cannot be granted.",
                )
                    .into_response();
            }
            Ok(false) => {}
            Err(response) => return response,
        }
    }

    let result = if payload.approve {
        sqlx::query(
            "UPDATE reservations SET end_time = requested_end_time, requested_end_time = NULL,
                    idle_clock_at = NOW()
              WHERE id = $1",
        )
        .bind(id)
        .execute(&state.db)
        .await
    } else {
        sqlx::query(
            "UPDATE reservations SET requested_end_time = NULL, idle_clock_at = NOW()
              WHERE id = $1",
        )
            .bind(id)
            .execute(&state.db)
            .await
    };

    match result {
        Ok(_) => {
            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_EXTENSION,
                Some(&id.to_string()),
                Some(serde_json::json!({
                    "printer_id": target.printer_id,
                    "owner": target.user_name,
                    "approve": payload.approve,
                    "was_end": target.end_time,
                    "requested_end": requested,
                })),
                Outcome::Ok,
            )
            .await;

            // Either way the booker is owed the answer: they asked for
            // time and are planning around whether they have it.
            let address = target
                .user_email
                .clone()
                .or_else(|| target.user_name.contains('@').then(|| target.user_name.clone()));
            if let Some(address) = address {
                let end = if payload.approve { requested } else { target.end_time };
                let (subject, body) = templates::extension_decided(
                    &state.config.server.public_url,
                    &target.printer_id,
                    end,
                    payload.approve,
                );
                state
                    .notify(notify::Mail {
                        kind: "reservation.extension_decided".into(),
                        to_email: address,
                        to_oid: Some(target.user_name.clone()),
                        subject,
                        body,
                        reservation_id: Some(id),
                        printer_id: Some(target.printer_id.clone()),
                    })
                    .await;
            }

            (
                StatusCode::OK,
                if payload.approve { "Extension granted." } else { "Extension refused." },
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to decide a reservation extension");
            internal("Could not record the decision.")
        }
    }
}

// ---------------------------------------------------------------------
// POST / DELETE /api/reservations/:id/members
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct MemberRequest {
    pub email: String,
}

/// Share a booking with somebody, by e-mail address.
///
/// The address is all the owner has: nobody knows a labmate's Entra
/// object id, and there is no user directory here to search. So the
/// entry is the address, and the `oid` behind it is stamped on that
/// person's next sign-in ([`link_by_address`]) — the same arrangement, and
/// the same two states (pending, confirmed), as the administrator list.
///
/// The invitation works before it is confirmed. `may_control` matches on
/// address or object id, so somebody added while they are walking to the
/// lab has the controls when they open the page. Confirmation is the
/// record of a meeting, not a step in a workflow.
pub async fn add_member(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<Uuid>,
    Json(payload): Json<MemberRequest>,
) -> Response {
    let target = match load_target(&state, id).await {
        Ok(t) => t,
        Err(response) => return response,
    };
    if !owns(&target, &identity) {
        return not_yours();
    }
    if CLOSED_STATUSES.contains(&target.status.as_str()) {
        return bad_request(&format!(
            "That booking is {}, so there is nothing to share.",
            target.status
        ));
    }
    if target.end_time <= Utc::now() {
        return bad_request("That booking has already ended.");
    }

    let email = payload.email.trim().to_ascii_lowercase();
    if let Err(why) = crate::config::validate_email_entry(
        &email,
        "The person to share with",
        "Share a booking with the address they sign in with, e.g. someone@kuas.ac.jp.",
    ) {
        return bad_request(&why);
    }

    // Adding the booker to their own booking would be a member row that
    // grants exactly what they already have, and a second name on the
    // card for one person.
    if identity.email.as_deref().is_some_and(|e| e.eq_ignore_ascii_case(&email))
        && target.user_name == identity.name
    {
        return bad_request("You already have this booking.");
    }

    let max = state.config.reservations.max_members;
    let count: Result<i64, _> =
        sqlx::query_scalar("SELECT COUNT(*) FROM reservation_members WHERE reservation_id = $1")
            .bind(id)
            .fetch_one(&state.db)
            .await;
    match count {
        Ok(n) if n >= max => {
            return bad_request(&format!(
                "A booking can be shared with at most {max} other people."
            ))
        }
        Ok(_) => {}
        Err(e) => {
            tracing::error!(error = %e, "failed to count reservation members");
            return internal("Could not read who the booking is shared with.");
        }
    }

    // If this address has ever signed in, the chip carries their name
    // from the moment it is added rather than from their next visit.
    // That is the directory's whole job (migration 0015): the fact was
    // learned once, at sign-in, and every form that names a person by
    // address reads it.
    let known = crate::routes::people::by_email(&state.db, &email)
        .await
        .unwrap_or_else(|e| {
            // A name, not the share. The member row works either way.
            tracing::warn!(error = %e, "directory lookup failed while sharing a booking");
            None
        });

    let result = sqlx::query(
        "INSERT INTO reservation_members
             (reservation_id, email, oid, display_name, added_by, linked_at)
         VALUES ($1, $2, $3, $4, $5, CASE WHEN $3::text IS NULL THEN NULL ELSE NOW() END)
         ON CONFLICT (reservation_id, email) DO NOTHING",
    )
    .bind(id)
    .bind(&email)
    .bind(known.as_ref().map(|p| p.oid.as_str()))
    .bind(known.as_ref().and_then(|p| p.display_name.as_deref()))
    .bind(&identity.name)
    .execute(&state.db)
    .await;

    match result {
        Ok(r) if r.rows_affected() == 0 => {
            (StatusCode::CONFLICT, "That person is already on this booking.").into_response()
        }
        Ok(_) => {
            // Sharing a slot is somebody engaging with it, so the
            // release countdown starts again — the member table is a
            // second table and would otherwise leave the booking's own
            // clock untouched.
            bump_idle_clock(&state, id).await;
            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_MEMBER_ADD,
                Some(&id.to_string()),
                Some(serde_json::json!({
                    "printer_id": target.printer_id,
                    "owner": target.user_name,
                    "email": email,
                    "oid": known.as_ref().map(|p| &p.oid),
                    "start_time": target.start_time,
                    "end_time": target.end_time,
                })),
                Outcome::Ok,
            )
            .await;

            // The one notification that is not about a decision: being
            // given the controls on somebody else's machine is not
            // something the site can tell you, because you were not on
            // it when it happened.
            let owner = identity
                .display_name
                .clone()
                .or_else(|| identity.email.clone())
                .unwrap_or_else(|| identity.name.clone());
            let (subject, body) = templates::member_added(
                &state.config.server.public_url,
                &target.printer_id,
                &owner,
                target.start_time,
                target.end_time,
            );
            state
                .notify(notify::Mail {
                    kind: "reservation.member_added".into(),
                    to_email: email.clone(),
                    to_oid: known.as_ref().map(|p| p.oid.clone()),
                    subject,
                    body,
                    reservation_id: Some(id),
                    printer_id: Some(target.printer_id.clone()),
                })
                .await;

            (StatusCode::CREATED, "Added to the booking.").into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to add a reservation member");
            internal("Could not share the booking.")
        }
    }
}

/// Take somebody off a booking.
///
/// The owner or an admin may remove anyone; a member may remove
/// *themselves*, because leaving a job you were added to should not
/// require finding the person who added you.
pub async fn remove_member(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<Uuid>,
    Json(payload): Json<MemberRequest>,
) -> Response {
    let target = match load_target(&state, id).await {
        Ok(t) => t,
        Err(response) => return response,
    };

    let email = payload.email.trim().to_ascii_lowercase();
    let leaving_myself = identity
        .email
        .as_deref()
        .is_some_and(|mine| mine.eq_ignore_ascii_case(&email));

    if !owns(&target, &identity) && !leaving_myself {
        return not_yours();
    }

    let result = sqlx::query(
        "DELETE FROM reservation_members WHERE reservation_id = $1 AND email = $2",
    )
    .bind(id)
    .bind(&email)
    .execute(&state.db)
    .await;

    match result {
        Ok(r) if r.rows_affected() == 0 => {
            (StatusCode::NOT_FOUND, "That person is not on this booking.").into_response()
        }
        Ok(_) => {
            bump_idle_clock(&state, id).await;
            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_MEMBER_REMOVE,
                Some(&id.to_string()),
                Some(serde_json::json!({
                    "printer_id": target.printer_id,
                    "owner": target.user_name,
                    "email": email,
                    "left": leaving_myself && target.user_name != identity.name,
                })),
                Outcome::Ok,
            )
            .await;
            (StatusCode::OK, "Removed from the booking.").into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to remove a reservation member");
            internal("Could not update who the booking is shared with.")
        }
    }
}

// ---------------------------------------------------------------------
// POST /api/reservations/:id/checkin   — "I am at the machine"
// ---------------------------------------------------------------------

/// Start a booking at the printer.
///
// ---------------------------------------------------------------------
// Mains power, tied to attendance (KUAS_3D_Printer_Requirements §1.2, §1.3)
// ---------------------------------------------------------------------
//
// A student has no mains switch of their own and is not getting one:
// `POST /api/plugs/{id}/power` is administrator-only and stays that way,
// and `mayActuate()` draws the toggle for nobody else. What they have
// instead is the two moments that already say where they are — arriving
// at the machine switches it on, and closing the booking out (or giving
// it back) switches it off — so power follows the record of attendance
// rather than
// being a separate thing to remember. Nobody has to think about mains
// power at all, which is the point: a printer left on overnight and a
// printer switched off at its own rocker are both problems this removes.
//
// Four properties are load-bearing.
//
// **The record survives a plug that did not answer.** Check-in is §1.2's
// log entry and it is true whatever the hardware did; a plug that failed
// is something the person can fix by pressing the button on it. So
// attendance is written first and the response says separately what the
// power did. Completion is the same way round.
//
// **A power-off still runs the operator's interlock**, the same
// [`power_off_block`] — printing, transferring, hot nozzle,
// unverifiable — because it is the same act with the same costs.
//
// **But a refusal defers it rather than refusing the person.** This was
// the wrong way round at first: a completion was rejected with a 409
// while the machine was busy, hot or silent, on the reasoning that the
// report is a power-off and a power-off has an interlock. Read from
// where the person is standing that is backwards. They have finished; a
// hotend at 210 °C is the *normal* state two minutes after a print; and
// what was being refused was not the switch but the record §1.3 asks
// for. Telling somebody to come back in ten minutes to file a report is
// how reports stop being filed. So a block queues the switch on
// [`AppState::pending_power_off`] and `drain_power_offs` carries it out
// when the machine is safe — exactly what [`cancel`] does, because it is
// exactly the same act: somebody is finished with the machine and
// leaving.
//
// **And nothing on this path can be acknowledged**, `Unverifiable`
// included. The operator's switch takes `acknowledge: "unverifiable"`
// from somebody who has looked at the machine; the queue takes nothing
// from anybody, because by the time it runs there is nobody there. It
// holds a printer that is not answering for as long as it stays silent,
// and gives up after `POWER_OFF_WINDOW` rather than guessing. The
// browser still says so as it asks: leave the printer's own switch on,
// and let the site switch it off.

/// The plug that powers a machine, if one is linked *and* it is
/// currently switched on.
///
/// A plug that is already off is `None` on purpose, and that is what
/// keeps a completion editable. Somebody who guessed at the weight and
/// came back an hour later to correct it would otherwise be refused:
/// the machine they switched off is now unreachable and therefore
/// `Unverifiable`, so the interlock would be guarding a printer with no
/// power left to cut.
async fn live_plug_for(state: &Arc<AppState>, printer_id: &str) -> Option<crate::tapo::PlugView> {
    let view = state.plugs.view_for_printer(printer_id).await?;
    (view.on == Some(true)).then_some(view)
}

/// Why this machine's mains power must not be cut right now, read from
/// the same two facts the operator's switch reads.
async fn power_off_block_for(state: &Arc<AppState>, printer_id: &str) -> Option<PowerBlock> {
    let frame = state.telemetry_of(printer_id).await;
    let transferring = state.transfers.is_busy(printer_id).await;
    power_off_block(frame.as_ref(), transferring)
}

/// Switch a machine's plug, and audit it under the person who caused it.
///
/// Returns the sentence to show if the plug refused or could not be
/// reached; `None` on success. The caller reports it rather than failing
/// the booking operation that triggered it — see the note above.
async fn switch_machine(
    state: &Arc<AppState>,
    identity: &Identity,
    plug_id: &str,
    printer_id: &str,
    on: bool,
    why: &str,
) -> Option<String> {
    let detail = serde_json::json!({
        "plug": plug_id,
        "on": on,
        "printer_id": printer_id,
        // Which of the two moments moved the switch. The operator's own
        // presses carry no `via`, so the log separates "somebody pressed
        // the toggle" from "somebody arrived at the machine".
        "via": why,
    });
    match state.plugs.set_power(plug_id, on).await {
        Ok(_) => {
            audit::record(
                &state.db,
                identity,
                action::PLUG_POWER,
                Some(plug_id),
                Some(detail),
                Outcome::Ok,
            )
            .await;
            None
        }
        Err(e) => {
            audit::record(
                &state.db,
                identity,
                action::PLUG_POWER,
                Some(plug_id),
                Some(detail),
                Outcome::Error,
            )
            .await;
            tracing::warn!(
                plug = %plug_id, printer = %printer_id, on, via = %why, error = %e,
                "could not switch a machine's mains power"
            );
            // The plug's own sentence, meant for a person.
            Some(e.to_string())
        }
    }
}

/// KUAS_3D_Printer_Requirements §1.2: the student presses "I am at the
/// printer" on their booking, the system checks that the person signed
/// in is the person who booked it, and a usage-start log is recorded.
/// (A QR label on each machine used to land here too; it was removed in
/// November 2026.)
///
/// Three things it deliberately is not:
///
///   * **not a gate on the controls.** `may_control` already grants
///     those for the length of the slot. Checking in records attendance; it does
///     not confer anything.
///   * **not repeatable.** The first press wins and later ones answer
///     with the same row, so walking past the printer twice does not
///     rewrite when the slot began.
///   * **not the owner's alone.** Whoever the booking was shared with
///     may check in — they are on the same job, at the same machine —
///     and the audit row says which of them it was.
pub async fn check_in(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<Uuid>,
) -> Response {
    let target = match load_target(&state, id).await {
        Ok(t) => t,
        Err(response) => return response,
    };

    // Owner, admin, or somebody the slot was shared with.
    if !owns(&target, &identity) && !is_member_of(&state, id, &identity).await {
        return not_yours();
    }
    if target.status != "approved" {
        return bad_request(&format!(
            "That booking is {}, and only an approved booking can be started.",
            target.status
        ));
    }

    // The window is exactly the slot, and it used to be a quarter of an
    // hour wider at the front. `checkin_lead_minutes` let somebody who
    // walked over at 13:58 for a 14:00 booking start it, which was the
    // right rule while check-in was a log entry and nothing else. It
    // stopped being right when check-in started switching the machine's
    // mains power on: a Bambu homes as it powers up, and a printer
    // brought up before its slot does that under whatever the *previous*
    // booking has left on the plate — with the person pressing the
    // button in no position to know. Late is not extended past the end
    // either: a slot that has run out is history, and the row would then
    // record a start after its own finish.
    let now = Utc::now();
    if now < target.start_time {
        return bad_request(&format!(
            "That booking has not started yet. It begins at {}.",
            target.start_time.to_rfc3339()
        ));
    }
    if now > target.end_time {
        return bad_request("That booking has already ended.");
    }

    // The first scan is the one that counts, and whether *this* scan was
    // it is decided by the database rather than by comparing timestamps:
    // an earlier attempt at this compared the stored time against `now`
    // with a few seconds of tolerance, which reports every scan inside
    // that tolerance as the first one.
    //
    // So the UPDATE is conditional. A row back means this scan set the
    // time; no row means somebody — possibly this same person a minute
    // ago — already had, and the stored value is read instead.
    let first_scan: Result<Option<(DateTime<Utc>,)>, _> = sqlx::query_as(
        "UPDATE reservations SET started_at = NOW(), idle_clock_at = NOW()
          WHERE id = $1 AND started_at IS NULL
          RETURNING started_at",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await;

    let started = match first_scan {
        Ok(Some((at,))) => Ok((at, true)),
        Ok(None) => sqlx::query_as::<_, (DateTime<Utc>,)>(
            "SELECT started_at FROM reservations WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&state.db)
        .await
        .map(|(at,)| (at, false)),
        Err(e) => Err(e),
    };

    let (started_at, first) = match started {
        Ok(pair) => pair,
        Err(e) => {
            tracing::error!(error = %e, "failed to record a check-in");
            return internal("Could not record the start of that booking.");
        }
    };

    // §1.2's other half: arriving at the machine is what switches it on.
    //
    // Only when the plug is not already on — a second scan, or an
    // administrator who powered the machine up ahead of the class, must
    // not cost a pointless KLAP session and an audit row saying nothing
    // happened. Attendance is already written by this point and is not
    // undone by a plug that refuses; the answer says which.
    // Somebody is at this machine, so a power-off queued by an earlier
    // cancellation is off: it was queued on the reasoning that nobody
    // was coming back, and here they are.
    state
        .drop_power_off(&target.printer_id, "somebody checked in at the machine")
        .await;

    let mut powered_on: Option<bool> = None;
    let mut power_error: Option<String> = None;
    if let Some(plug) = state.plugs.view_for_printer(&target.printer_id).await {
        if plug.on != Some(true) {
            power_error = switch_machine(
                &state,
                &identity,
                &plug.id,
                &target.printer_id,
                true,
                "checkin",
            )
            .await;
            powered_on = Some(power_error.is_none());
        }
    }

    audit::record(
        &state.db,
        &identity,
        action::RESERVATION_CHECKIN,
        Some(&id.to_string()),
        Some(serde_json::json!({
            "printer_id": target.printer_id,
            "owner": target.user_name,
            "started_at": started_at,
            // Who actually turned up, when a slot is shared.
            "by": identity.name,
            "first": first,
            // Somebody scanning at 14:35 for a 14:00 booking is
            // not an error, but it is the kind of thing an
            // operations review wants to be able to count.
            "late_minutes": (started_at - target.start_time).num_minutes().max(0),
            "powered_on": powered_on,
        })),
        Outcome::Ok,
    )
    .await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "started_at": started_at,
            "first": first,
            "printer_id": target.printer_id,
            // Null when this machine is on no plug, or was
            // already on: there was nothing to switch and the
            // page says nothing about power.
            "powered_on": powered_on,
            "power_error": power_error,
        })),
    )
.into_response()

}

/// Is this caller on the booking as a member, rather than as its owner?
///
/// The same two-sided match `holds_now` uses: an `oid` OR the address
/// the person was invited under, because the `oid` is only stamped on
/// their next sign-in and access must not wait for it.
async fn is_member_of(state: &Arc<AppState>, id: Uuid, identity: &Identity) -> bool {
    let email = lower_email(identity);
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM reservation_members
          WHERE reservation_id = $1
            AND (oid = $2 OR ($3::text IS NOT NULL AND email = $3))",
    )
    .bind(id)
    .bind(&identity.name)
    .bind(email.as_deref())
    .fetch_one(&state.db)
    .await
    .map(|n| n > 0)
    .unwrap_or_else(|e| {
        tracing::error!(error = %e, "membership check failed");
        false
    })
}

// ---------------------------------------------------------------------
// POST /api/reservations/:id/complete   — how it went
// ---------------------------------------------------------------------

/// Statuses a completion may record. Fixed vocabulary, unlike the
/// material list: the reporting reads these, and "partial" has to keep
/// meaning the same thing next term.
const OUTCOMES: [&str; 3] = ["success", "failed", "partial"];

/// Close out a booking: whether it worked, what it used, and optionally
/// a photograph of what came off the plate.
///
/// KUAS_3D_Printer_Requirements §1.3. Multipart rather than JSON because
/// of the photo — a small form with one optional file in it is the shape
/// the browser already knows how to send, and base64 in a JSON body
/// would cost a third more bytes over a phone's connection for nothing.
///
/// It does **not** end the slot. The booking keeps its window, because
/// the window is what the ledger records and because the plate is often
/// still cooling when somebody fills this in; freeing the machine early
/// is what cancelling is for. Completion can be filled in again — a
/// student who guessed at the weight and then went and looked should be
/// able to correct it — and every submission is audited.
pub async fn complete(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<Uuid>,
    mut multipart: axum::extract::Multipart,
) -> Response {
    let target = match load_target(&state, id).await {
        Ok(t) => t,
        Err(response) => return response,
    };

    if !owns(&target, &identity) && !is_member_of(&state, id, &identity).await {
        return not_yours();
    }
    // `completed` is the one closed status this endpoint still accepts:
    // registering a completion closes the booking, and the card stays on
    // screen for a day precisely so a weight somebody guessed at can be
    // corrected — which is another POST to here.
    if !REPORTABLE_CLOSED.contains(&target.status.as_str())
        && CLOSED_STATUSES.contains(&target.status.as_str())
    {
        return bad_request(&format!(
            "That booking was {}; there is nothing to report on.",
            target.status
        ));
    }
    // The same window check-in uses, which is now exactly the slot: a
    // booking that has not begun has nothing to report on, and closing
    // one switches the machine off.
    if target.start_time > Utc::now() {
        return bad_request("That booking has not started yet.");
    }
    // And attendance before completion (§1.2 before §1.3). A completion
    // on a slot nobody ever started is a report about nothing — and,
    // since it is the thing that cuts mains power, it would be a power-off
    // for a machine this system was never told anybody went to.
    if target.started_at.is_none() {
        return bad_request(
            "Press \"I am at the printer\" first. A completion can only be registered on a \
             booking somebody has started.",
        );
    }
    // And a day after the report was *filed*, that is that. The report
    // is the record of what happened at the machine (§1.3), not a
    // document to be revised for the month the row survives — and it is
    // exactly as long as the booking stays on the home page, so the
    // window and the card that offers it end together.
    //
    // The clock starts at the first filing, not at the end of the slot.
    // A booking a sweep closed carries no report at all (`completed_at`
    // is null on both `out_of_time` and a swept `completed`), and
    // expiring a window on a report nobody had yet been asked for would
    // close §1.3's record before it could be written. So an unreported
    // booking stays open until somebody reports on it.
    //
    // **Administrators are not exempt**, and the message deliberately
    // offers no remedy. They hold the API right — `owns` is true for any
    // admin — but no page offers the form on somebody else's booking:
    // the admin record card renders a completion read-only, and
    // `completePanel` is drawn on your own cards. A sentence saying "ask
    // an administrator" would have promised a fix nobody can carry out.
    if let Some(filed) = target.completed_at {
        if Utc::now() > filed + COMPLETION_WINDOW {
            return bad_request(
                "That report was filed more than a day ago, so it can no longer be changed.",
            );
        }
    }


    let limit = state.config.reservations.photo_max_mb.saturating_mul(1024 * 1024);
    let mut outcome: Option<String> = None;
    let mut grams: Option<f32> = None;
    let mut notes: Option<String> = None;
    let mut photo: Option<(String, String, Vec<u8>)> = None;

    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(e) => {
                tracing::warn!(error = %e, "malformed completion form");
                return bad_request(&format!(
                    "That form did not arrive intact. A photo must be under {} MB.",
                    state.config.reservations.photo_max_mb
                ));
            }
        };

        match field.name().unwrap_or("").to_owned().as_str() {
            "outcome" => {
                let value = field.text().await.unwrap_or_default().trim().to_ascii_lowercase();
                if !OUTCOMES.contains(&value.as_str()) {
                    return bad_request(
                        "Say how it went: success, failed, or partial.",
                    );
                }
                outcome = Some(value);
            }
            "material_grams" => {
                let raw = field.text().await.unwrap_or_default();
                let raw = raw.trim();
                if !raw.is_empty() {
                    match raw.parse::<f32>() {
                        // A spool is a kilogram. Anything outside this
                        // is a typo — a decimal point in the wrong place
                        // — and storing it would poison the only number
                        // anybody could use to plan a filament order.
                        Ok(v) if v >= 0.0 && v <= 100_000.0 => grams = Some(v),
                        _ => {
                            return bad_request(
                                "The filament used should be a number of grams, e.g. 42.5.",
                            )
                        }
                    }
                }
            }
            "notes" => {
                let text = field.text().await.unwrap_or_default();
                let text = text.trim();
                if !text.is_empty() {
                    if text.chars().count() > 2000 {
                        return bad_request("Those notes are longer than 2000 characters.");
                    }
                    notes = Some(text.to_owned());
                }
            }
            "photo" => {
                let name = field.file_name().unwrap_or("photo.jpg").to_owned();
                let content_type = field
                    .content_type()
                    .unwrap_or("application/octet-stream")
                    .to_owned();
                // An image, and only an image. The file is served back
                // to a browser, so anything else here would be this
                // system hosting arbitrary content under its own origin.
                if !content_type.starts_with("image/") {
                    return bad_request(
                        "The attachment has to be a photograph (a JPEG or a PNG from a phone).",
                    );
                }
                let mut bytes: Vec<u8> = Vec::new();
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            if bytes.len() as u64 + chunk.len() as u64 > limit {
                                return (
                                    StatusCode::PAYLOAD_TOO_LARGE,
                                    format!(
                                        "That photo is over the {} MB limit.",
                                        state.config.reservations.photo_max_mb
                                    ),
                                )
                                    .into_response();
                            }
                            bytes.extend_from_slice(&chunk);
                        }
                        Ok(None) => break,
                        Err(e) => {
                            tracing::warn!(error = %e, "photo upload cut short");
                            return bad_request("The photo did not arrive intact.");
                        }
                    }
                }
                if !bytes.is_empty() {
                    photo = Some((name, content_type, bytes));
                }
            }
            // Anything else in the form is ignored, the same way the
            // file upload ignores extra fields.
            _ => {}
        }
    }

    let Some(outcome) = outcome else {
        return bad_request("Say how it went: success, failed, or partial.");
    };

    // The photo goes to disk before the row moves, so a row can never
    // promise a picture that is not there. The reverse — bytes on disk
    // with no row — costs one orphaned file and is swept with the
    // booking.
    if let Some((_, _, bytes)) = photo.as_ref() {
        let dir = photo_dir(&state);
        if let Err(e) = tokio::fs::create_dir_all(&dir).await {
            tracing::error!(error = %e, dir = %dir.display(), "cannot create the photo directory");
            return internal("The server has nowhere to put that photo.");
        }
        if let Err(e) = tokio::fs::write(dir.join(id.to_string()), bytes).await {
            tracing::error!(error = %e, "failed to write a completion photo");
            return internal("Could not save that photo.");
        }
    }

    // COALESCE on the photo columns: filling the form in a second time
    // without re-attaching the picture should not throw the picture
    // away.
    // `status = 'completed'` (migration 0020). It used to stay
    // `approved`, which said the opposite of what had happened: the
    // booking kept the printer's controls, kept holding the machine
    // against other bookings, and kept counting down towards an idle
    // release — on a machine this very request is about to switch off.
    let result = sqlx::query(
        "UPDATE reservations
            SET completed_at     = NOW(),
                status           = 'completed',
                -- The day this booking stays on the home page is counted
                -- from here (migration 0023).
                status_changed_at = NOW(),
                requested_end_time = NULL,
                -- The booking stops holding the machine here, not at the
                -- end time it was booked to (migration 0021).
                ended_at         = LEAST(end_time, GREATEST(start_time, NOW())),
                outcome          = $2,
                material_grams   = $3,
                completion_notes = $4,
                photo_name       = COALESCE($5, photo_name),
                photo_type       = COALESCE($6, photo_type)
          WHERE id = $1",
    )
    .bind(id)
    .bind(&outcome)
    .bind(grams)
    .bind(notes.as_deref())
    .bind(photo.as_ref().map(|(name, _, _)| name.as_str()))
    .bind(photo.as_ref().map(|(_, kind, _)| kind.as_str()))
    .execute(&state.db)
    .await;

    match result {
        Ok(_) => {
            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_COMPLETE,
                Some(&id.to_string()),
                Some(serde_json::json!({
                    "printer_id": target.printer_id,
                    "owner": target.user_name,
                    "by": identity.name,
                    "outcome": outcome,
                    "material_grams": grams,
                    "photo": photo.as_ref().map(|(name, _, _)| name),
                    "notes": notes.is_some(),
                })),
                Outcome::Ok,
            )
            .await;

            // §1.3's other half, and it is the same act cancelling is:
            // somebody is finished with the machine and leaving.
            //
            // It used to be the other way round — a completion was
            // *refused* while the printer was busy, hot, receiving a
            // file or not answering, on the reasoning that the report is
            // a power-off and a power-off has an interlock. That reads
            // backwards from where the person is standing. They have
            // finished; a machine still at 210 °C is the *normal* state
            // two minutes after a print, and telling somebody to come
            // back later to file a report is how reports stop being
            // filed. Worse, the report is the record §1.3 asks for and
            // it was being lost to a condition that has nothing to do
            // with it.
            //
            // So it does what `cancel` does. The report is written; a
            // print still running under this booking is stopped; and the
            // machine goes off — now if it is safe, and otherwise on the
            // queue that `drain_power_offs` drains under the strict
            // interlock, which holds on a printer that is not answering
            // rather than cutting mains to it.
            let stopped =
                stop_print_for(&state, &identity, id, &target, "reservation.complete").await;

            // Whatever this request queues below replaces it, and if it
            // queues nothing then there is nothing left to wait for.
            state
                .drop_power_off(&target.printer_id, "the booking was closed out")
                .await;

            let mut powered_off: Option<bool> = None;
            let mut powering_off = false;
            let mut power_error: Option<String> = None;
            // Only a plug that is on: one already off has nothing to cut
            // and nothing to check, which is also what keeps a
            // completion editable — see `live_plug_for`.
            // ...and only while this booking is still the reason the
            // machine is on. A completion is accepted long after the
            // slot — that is how a guessed weight gets corrected, and
            // the Reservations tab on the student page now hands them
            // every booking they have ever made — so without this the
            // record of a print from last term would cut the mains on
            // whatever is standing on that plate today.
            let holds = holds_machine_now(target.start_time, target.end_time, Utc::now());
            if let Some(plug) = live_plug_for(&state, &target.printer_id)
                .await
                .filter(|_| holds)
            {
                // Read now rather than before the form was parsed: a
                // photo crossing a phone's connection is long enough for
                // a machine to start doing something, and the stop above
                // has not reached the telemetry yet either.
                match power_off_block_for(&state, &target.printer_id).await {
                    Some(block) => {
                        state
                            .queue_power_off(
                                &target.printer_id,
                                crate::PendingPowerOff {
                                    plug_id: plug.id.clone(),
                                    via: "completion",
                                    reservation_id: Some(id),
                                    identity: identity.clone(),
                                    queued_at: Utc::now(),
                                },
                            )
                            .await;
                        powering_off = true;
                        tracing::info!(
                            printer = %target.printer_id, block = block.code(),
                            "completion queued the power-off rather than cutting mains now"
                        );
                    }
                    None => {
                        power_error = switch_machine(
                            &state,
                            &identity,
                            &plug.id,
                            &target.printer_id,
                            false,
                            "completion",
                        )
                        .await;
                        powered_off = Some(power_error.is_none());
                        // A plug that would not answer is not a reason to
                        // give up on switching the machine off: queue it
                        // and let the sweep retry within the window.
                        if power_error.is_some() {
                            state
                                .queue_power_off(
                                    &target.printer_id,
                                    crate::PendingPowerOff {
                                        plug_id: plug.id.clone(),
                                        via: "completion",
                                        reservation_id: Some(id),
                                        identity: identity.clone(),
                                        queued_at: Utc::now(),
                                    },
                                )
                                .await;
                            powering_off = true;
                        }
                    }
                }
            }

            (
                StatusCode::OK,
                Json(serde_json::json!({
                    // A print was running under this booking and a stop
                    // went out with the report, exactly as it does with a
                    // cancellation.
                    "stopped": stopped,
                    // True when mains went off with this request. Null
                    // when this machine is on no plug, or its plug was
                    // already off: there was nothing to switch.
                    "powered_off": powered_off,
                    // True when it could not go off yet — the machine is
                    // printing, hot, taking a file, or not answering — and
                    // is queued to go off as soon as it can.
                    "powering_off": powering_off,
                    "power_error": power_error,
                })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to record a completion");
            internal("Could not record how that print went.")
        }
    }
}

/// Where completion photos live: beside the spool, not in it.
///
/// A separate directory because the two are swept by different rules and
/// have different owners — the spool is design data under a per-person
/// quota (導入方針 7.1), and a photo is a line of the usage record. The
/// file is named by the reservation id and nothing else, so a name a
/// student chose never becomes a path this server opens.
fn photo_dir(state: &Arc<AppState>) -> std::path::PathBuf {
    state.config.spool_dir().join("photos")
}

// ---------------------------------------------------------------------
// GET /api/reservations/:id/photo
// ---------------------------------------------------------------------

/// The photo attached to a completed booking.
///
/// Visible to the booking's own people and to administrators — the same
/// rule as the file name and the purpose. A photograph taken in a
/// workshop has a room in it as well as a printed part.
pub async fn photo(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<Uuid>,
) -> Response {
    let target = match load_target(&state, id).await {
        Ok(t) => t,
        Err(response) => return response,
    };
    if !owns(&target, &identity) && !is_member_of(&state, id, &identity).await {
        return (StatusCode::NOT_FOUND, "No photo on that booking.").into_response();
    }

    let kind: Option<(Option<String>,)> =
        sqlx::query_as("SELECT photo_type FROM reservations WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .unwrap_or(None);
    let kind = kind
        .and_then(|(k,)| k)
        .unwrap_or_else(|| "application/octet-stream".to_string());

    match tokio::fs::read(photo_dir(&state).join(id.to_string())).await {
        Ok(bytes) => (
            [
                (axum::http::header::CONTENT_TYPE, kind),
                // It is a picture of somebody's work on a shared
                // machine, not a public asset.
                (
                    axum::http::header::CACHE_CONTROL,
                    "private, max-age=300".to_string(),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "No photo on that booking.").into_response(),
    }
}

// ---------------------------------------------------------------------
// POST /api/admin/reservations/bulk   (admin only)
// ---------------------------------------------------------------------
//
// One press, many bookings: a grid of printers by days.
//
// The work this replaces is real and was being done by hand — a class of
// twenty needs five machines for four afternoons, a technician blocks the
// whole fleet out for a maintenance morning — and doing it through the
// ordinary dialog is twenty passes over a form whose every field is the
// same except two. Twenty passes is also twenty chances to mistype the
// purpose, so the ledger ends up with four spellings of one class.
//
// Four decisions shape it, and each one is the difference between a grid
// that is usable and one that is not:
//
//   * **It is a cross product, not a list.** The caller sends the
//     printers and the starts; the server pairs every printer with every
//     start. That is what the operator is actually asking for, and
//     making the browser enumerate 40 pairs into a request body is a way
//     to disagree with the server about what was asked.
//
//   * **Conflicts are skipped and reported, not fatal.** In a grid of
//     five machines by four days, one machine being booked on one
//     afternoon is the normal case, and refusing all twenty over it
//     leaves the operator to work out which one and re-send by hand.
//     Every skipped slot comes back with the reason it was skipped, so
//     "skipped" is never silent. `all_or_nothing` is there for the
//     caller who genuinely means all twenty or none — a room booked for
//     an exam — and it refuses without writing anything.
//
//   * **The batch is checked against itself.** Two slots in one request
//     can overlap on the same machine as easily as one can overlap a
//     booking already in the table, and only checking the database
//     would let a request quietly double-book a printer against itself.
//
//   * **It creates `approved` bookings, whatever `auto_approve` says.**
//     The queue exists so that an administrator decides; this *is* an
//     administrator deciding, and writing twenty rows into a queue for
//     the same person to approve twenty times is a workflow with no
//     step in it. Nobody else can reach this endpoint.
//
// What it deliberately does **not** carry is a file and a plate.
// `reservations.require_file` is a rule about a student's own print —
// "book the machine for the thing you are actually going to print" — and
// an administrator blocking a machine out for a class on Thursday has no
// plate yet and should not have to invent one. The slot length is
// therefore always explicit here, because there is no slicer estimate to
// derive it from.

/// Does this slot land on a machine another slot in the same request
/// already holds?
///
/// A pure function over the batch so `cargo test` covers it without a
/// database or a printer — the same standing arrangement as
/// `cancel_stops_print` and `fault_in_frame`. It is easy to get wrong in
/// the direction that matters: `<=` where `<` belongs makes two slots
/// that merely touch (09:00-11:00 and 11:00-13:00) read as a conflict,
/// and a grid of back-to-back sessions would then book only every other
/// one and report the rest as already reserved.
fn collides_with_batch(
    planned: &[(String, DateTime<Utc>, DateTime<Utc>)],
    printer_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> bool {
    planned
        .iter()
        .any(|(p, s, e)| p == printer_id && *s < end && *e > start)
}

/// The most slots one press may make.
///
/// Nine printers times a fortnight of daily slots is 126, so this is
/// comfortably above any grid the workshop can actually mean and well
/// below the point where one request is holding a connection open long
/// enough to matter.
const MAX_BULK_SLOTS: usize = 200;

#[derive(Deserialize)]
pub struct BulkRequest {
    /// The machines. Every one is paired with every start below.
    pub printer_ids: Vec<String>,
    /// The starts, as RFC 3339 instants — the browser sends
    /// `Date.toISOString()`, so "14:00 on these four days" is resolved
    /// in the operator's own time zone before it reaches us, exactly as
    /// a single booking's `start_time` is.
    pub starts: Vec<String>,
    /// How long each slot runs. Required: there is no file here to take
    /// a slicer's estimate from.
    pub duration_minutes: i64,
    /// The same three facts every booking carries (§1.1). One set for
    /// the whole grid, which is most of the point.
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub material: Option<String>,
    #[serde(default)]
    pub filament_source: Option<String>,
    /// Whose bookings these are. Absent or the caller's own address
    /// means the administrator is booking for themselves.
    #[serde(default)]
    pub on_behalf_of: Option<String>,
    /// Refuse the whole request if any slot cannot be made, instead of
    /// making the ones that can. Nothing is written either way until
    /// every slot has been checked.
    #[serde(default)]
    pub all_or_nothing: bool,
}

/// One slot that could not be made, and why — in a sentence the operator
/// can act on rather than a code they have to look up.
#[derive(Serialize)]
pub struct BulkSkip {
    pub printer_id: String,
    pub start_time: DateTime<Utc>,
    pub reason: String,
}

#[derive(Serialize)]
pub struct BulkCreated {
    pub id: Uuid,
    pub printer_id: String,
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct BulkResult {
    /// The id shared by every audit row this press wrote, so the whole
    /// batch is findable from any one booking in it.
    pub batch: Uuid,
    pub created: Vec<BulkCreated>,
    pub skipped: Vec<BulkSkip>,
    /// Who the bookings are for, when that is not the caller. The dialog
    /// says "booked for so-and-so", which is a different thing to be
    /// told from "booked".
    pub booked_for: Option<String>,
}

pub async fn bulk_create(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Json(payload): Json<BulkRequest>,
) -> Response {
    let cfg = &state.config;

    // --- the grid ----------------------------------------------------
    //
    // De-duplicated before it is measured against the cap: a printer or
    // a day named twice is a slip in the picker, not a request for two
    // overlapping bookings, and letting it through would produce a
    // "conflicts with a booking in this same request" skip that reads
    // like a bug in the grid.
    let mut printer_ids: Vec<String> = Vec::new();
    for id in &payload.printer_ids {
        let id = id.trim();
        if id.is_empty() {
            continue;
        }
        if !printer_ids.iter().any(|seen| seen == id) {
            printer_ids.push(id.to_owned());
        }
    }
    if printer_ids.is_empty() {
        return bad_request("Choose at least one printer.");
    }
    for id in &printer_ids {
        if !state.has_printer(id).await {
            return bad_request(&format!("Unknown printer: {id}."));
        }
    }

    let mut starts: Vec<DateTime<Utc>> = Vec::new();
    for raw in &payload.starts {
        let Some(when) = parse_start_time(raw) else {
            return bad_request(&format!(
                "Invalid start time {raw:?}. Expected an RFC 3339 instant, \
                 e.g. 2026-09-21T11:00:00Z."
            ));
        };
        if !starts.contains(&when) {
            starts.push(when);
        }
    }
    if starts.is_empty() {
        return bad_request("Choose at least one day.");
    }
    starts.sort();

    let total = printer_ids.len().saturating_mul(starts.len());
    if total > MAX_BULK_SLOTS {
        return bad_request(&format!(
            "That is {total} bookings ({} printers by {} start times). \
             The most one press can make is {MAX_BULK_SLOTS}.",
            printer_ids.len(),
            starts.len()
        ));
    }

    // --- the fields every slot shares --------------------------------

    let flags = state.reservation_flags().await;

    if payload.duration_minutes <= 0 {
        return bad_request("Say how long each booking should run.");
    }
    // Clamped, never refused, exactly as a single booking's typed
    // duration is: the operator's bounds are the authority and a number
    // outside them is a slip, not a request to be argued with.
    let minutes = cfg.reservations.clamp_minutes(payload.duration_minutes);

    let purpose = payload.purpose.as_deref().unwrap_or("").trim().to_owned();
    if purpose.is_empty() {
        return bad_request(
            "Say what the printers are for: a course code, or the name of the project. \
             \"Keystone 26KXX\", \"open lab session\".",
        );
    }
    if purpose.chars().count() > MAX_PURPOSE_CHARS {
        return bad_request(&format!(
            "That purpose is longer than {MAX_PURPOSE_CHARS} characters. It goes on a line of \
             the schedule, so keep it to a phrase."
        ));
    }

    // Same rule as the single create: absent is absent, and a name that
    // is not on the list is still refused.
    let asked_material = payload.material.as_deref().unwrap_or("").trim().to_owned();
    let material: Option<String> = if asked_material.is_empty() {
        None
    } else {
        match flags
            .materials
            .iter()
            .find(|m| m.eq_ignore_ascii_case(&asked_material))
        {
            Some(known) => Some(known.clone()),
            None => {
                return bad_request(&format!(
                    "Choose the material these will be printed in. This workshop stocks: {}.",
                    flags.materials.join(", ")
                ))
            }
        }
    };

    let asked_source = payload
        .filament_source
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let filament_source = match FILAMENT_SOURCES.iter().find(|s| **s == asked_source) {
        Some(known) => (*known).to_owned(),
        None => {
            return bad_request(
                "Say whether these prints use your own filament or the university's.",
            )
        }
    };

    // In `none` mode there is no directory and no signed identity, so a
    // grid booked for "somebody" would be a grid booked for nobody. It
    // is a development mode and this is an administrator's tool.
    if cfg.auth.mode != AuthMode::Proxy {
        return bad_request(
            "Bulk booking needs the identity provider. This server is running in local \
             development mode.",
        );
    }

    // Whose bookings these are. Reuses the single-booking path exactly,
    // so an address that has never signed in behaves here the way it
    // does there: keyed by the address and re-keyed on their first
    // sign-in, rather than refused.
    let stand_in = CreateRequest {
        printer_id: printer_ids[0].clone(),
        user: None,
        on_behalf_of: payload.on_behalf_of.clone(),
        start_time: None,
        start_now: false,
        file_id: None,
        plate: None,
        duration_minutes: None,
        purpose: None,
        material: None,
        filament_source: None,
    };
    let booker = match resolve_booker(&state, &identity, &stand_in).await {
        Ok(booker) => booker,
        Err(response) => return response,
    };
    let for_somebody_else = booker.id != identity.name;

    // --- which machines are unavailable at all ------------------------
    //
    // Out of service is a fact about the machine, not about the hour, so
    // it is read once per printer rather than once per slot. It fails
    // *open* here for the same reason it does on a single booking: a
    // database hiccup should not stop the workshop booking machines.
    let mut unavailable: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for id in &printer_ids {
        match crate::routes::incidents::maintenance_note(&state, id).await {
            Ok(Some(note)) => {
                let note = note.trim().to_owned();
                unavailable.insert(
                    id.clone(),
                    if note.is_empty() {
                        format!("{id} is out of service. No reason was recorded.")
                    } else {
                        format!("{id} is out of service: {note}")
                    },
                );
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!(error = %e, printer = %id,
                    "maintenance check failed during a bulk booking; allowing it");
            }
        }
    }
    // A machine reporting a fault is deliberately *not* skipped: an
    // administrator has to be able to hold a faulted machine in order to
    // clear it, which is exactly the rule `create` applies. The browser
    // draws the warning; the server does not overrule the press.

    // --- decide every slot before writing any of them ------------------

    let now = Utc::now();
    let mut planned: Vec<(String, DateTime<Utc>, DateTime<Utc>)> = Vec::new();
    let mut skipped: Vec<BulkSkip> = Vec::new();

    for start in &starts {
        for printer_id in &printer_ids {
            let start = *start;
            let end = start + chrono::Duration::minutes(minutes);

            if start < now {
                skipped.push(BulkSkip {
                    printer_id: printer_id.clone(),
                    start_time: start,
                    reason: "That time has already passed.".to_owned(),
                });
                continue;
            }
            if let Some(why) = unavailable.get(printer_id) {
                skipped.push(BulkSkip {
                    printer_id: printer_id.clone(),
                    start_time: start,
                    reason: why.clone(),
                });
                continue;
            }
            // Against the batch itself first: it needs no round trip,
            // and a request that collides with itself is a mistake in
            // the grid rather than a busy machine.
            if collides_with_batch(&planned, printer_id, start, end) {
                skipped.push(BulkSkip {
                    printer_id: printer_id.clone(),
                    start_time: start,
                    reason: "Overlaps another slot in this same request.".to_owned(),
                });
                continue;
            }
            match overlaps_approved(&state, printer_id, start, end, None).await {
                Ok(true) => {
                    skipped.push(BulkSkip {
                        printer_id: printer_id.clone(),
                        start_time: start,
                        reason: "Already reserved by somebody else.".to_owned(),
                    });
                    continue;
                }
                Ok(false) => {}
                // Fail closed on a broken overlap check, unlike the
                // maintenance read above: the cost of guessing wrong
                // here is two people holding one machine.
                Err(response) => return response,
            }
            planned.push((printer_id.clone(), start, end));
        }
    }

    if payload.all_or_nothing && !skipped.is_empty() {
        let listed: Vec<String> = skipped
            .iter()
            .take(5)
            .map(|s| format!("{} at {}", s.printer_id, s.start_time.to_rfc3339()))
            .collect();
        return (
            StatusCode::CONFLICT,
            format!(
                "Nothing was booked: {} of {total} slots are not available ({}{}). \
                 Clear them, or switch off \"all or nothing\".",
                skipped.len(),
                listed.join("; "),
                if skipped.len() > listed.len() { "; …" } else { "" }
            ),
        )
            .into_response();
    }
    if planned.is_empty() {
        return (
            StatusCode::CONFLICT,
            format!("None of those {total} slots are available."),
        )
            .into_response();
    }

    // --- write them ---------------------------------------------------
    //
    // One transaction, so a grid is never half-made by a connection that
    // died in the middle of it. The checks above were made outside it,
    // exactly as `create` makes its own — one process writes here and an
    // administrator is not racing themselves.
    let batch = Uuid::new_v4();
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!(error = %e, "could not open a transaction for a bulk booking");
            return internal("Could not save the reservations.");
        }
    };

    let mut created: Vec<BulkCreated> = Vec::new();
    for (printer_id, start, end) in &planned {
        let id = Uuid::new_v4();
        let result = sqlx::query(
            "INSERT INTO reservations
                 (id, printer_id, user_name, user_display, user_email,
                  start_time, end_time, status,
                  purpose, material, filament_source)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'approved', $8, $9, $10)",
        )
        .bind(id)
        .bind(printer_id)
        .bind(&booker.id)
        .bind(booker.display.as_deref())
        .bind(booker.email.as_deref())
        .bind(start)
        .bind(end)
        .bind(&purpose)
        .bind(material.as_deref())
        .bind(&filament_source)
        .execute(&mut *tx)
        .await;

        if let Err(e) = result {
            tracing::error!(error = %e, "failed to insert a bulk reservation");
            return internal("Could not save the reservations.");
        }
        created.push(BulkCreated {
            id,
            printer_id: printer_id.clone(),
            start_time: *start,
            end_time: *end,
        });
    }

    if let Err(e) = tx.commit().await {
        tracing::error!(error = %e, "failed to commit a bulk booking");
        return internal("Could not save the reservations.");
    }

    // --- the record (5.1) ---------------------------------------------
    //
    // One row per booking, so a reviewer looking at any single slot finds
    // the row that made it, and one row for the press itself, so
    // "why is the whole fleet held on Thursday" has an answer that is not
    // forty identical rows. The `batch` id joins them.
    for row in &created {
        audit::record(
            &state.db,
            &identity,
            action::RESERVATION_CREATE,
            Some(&row.id.to_string()),
            Some(serde_json::json!({
                "printer_id": row.printer_id,
                "owner": booker.id,
                "on_behalf_of": for_somebody_else.then(|| booker.email.clone()),
                "start_time": row.start_time,
                "end_time": row.end_time,
                "minutes": minutes,
                "status": "approved",
                "purpose": purpose,
                "material": material,
                "filament_source": filament_source,
                "batch": batch,
            })),
            Outcome::Ok,
        )
        .await;
    }
    audit::record(
        &state.db,
        &identity,
        action::RESERVATION_BULK,
        Some(&batch.to_string()),
        Some(serde_json::json!({
            "printers": printer_ids,
            "starts": starts,
            "minutes": minutes,
            "requested": total,
            "created": created.len(),
            "skipped": skipped.len(),
            "all_or_nothing": payload.all_or_nothing,
            "owner": booker.id,
            "on_behalf_of": for_somebody_else.then(|| booker.email.clone()),
            "purpose": purpose,
            "material": material,
            "filament_source": filament_source,
        })),
        Outcome::Ok,
    )
    .await;

    tracing::info!(
        %batch, requested = total, created = created.len(), skipped = skipped.len(),
        "bulk booking"
    );

    // One e-mail for the whole batch, and only when the bookings are for
    // somebody else — an administrator who booked for themselves watched
    // it happen. Twenty separate "your booking was approved" messages
    // for one press would be noise, and noise is what stops the next
    // real one being read.
    if for_somebody_else {
        if let Some(address) = booker.email.clone() {
            let slots: Vec<(String, DateTime<Utc>, DateTime<Utc>)> = created
                .iter()
                .map(|row| (row.printer_id.clone(), row.start_time, row.end_time))
                .collect();
            let by = identity
                .display_name
                .clone()
                .or_else(|| identity.email.clone())
                .unwrap_or_else(|| identity.name.clone());
            let (subject, body) = templates::reservations_booked_for(
                &state.config.server.public_url,
                &by,
                &slots,
            );
            state
                .notify(notify::Mail {
                    kind: "reservation.bulk".into(),
                    to_email: address,
                    to_oid: Some(booker.id.clone()),
                    subject,
                    body,
                    reservation_id: created.first().map(|row| row.id),
                    printer_id: None,
                })
                .await;
        }
    }

    (
        StatusCode::CREATED,
        Json(BulkResult {
            batch,
            created,
            skipped,
            booked_for: for_somebody_else.then(|| booker.email.clone()).flatten(),
        }),
    )
        .into_response()
}

/// "3 h 15 m", for the one refusal that has to quote a length back.
fn human_minutes(minutes: i64) -> String {
    let (h, m) = (minutes / 60, minutes % 60);
    if h == 0 {
        format!("{m} m")
    } else if m == 0 {
        format!("{h} h")
    } else {
        format!("{h} h {m} m")
    }
}

// ---------------------------------------------------------------------

/// Read the start of a slot as a real instant.
///
/// The frontend sends `Date.toISOString()`, which carries an offset, so
/// a slot booked for 14:00 in Kyoto is stored as 05:00 UTC and comes
/// back as 14:00 in Kyoto.
///
/// The naive `YYYY-MM-DDTHH:MM` form that `<input type="datetime-local">`
/// produces is still accepted, because a stale cached page or a script
/// written against the old API would otherwise fail confusingly. It is
/// interpreted in the *server's* local zone, which is the campus zone —
/// the previous code read it as UTC, which silently moved every booking
/// nine hours into the night.
fn parse_start_time(raw: &str) -> Option<DateTime<Utc>> {
    let raw = raw.trim();

    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }

    // `datetime-local` omits seconds when they are zero.
    let padded = if raw.len() == 16 { format!("{raw}:00") } else { raw.to_owned() };
    let naive = chrono::NaiveDateTime::parse_from_str(&padded, "%Y-%m-%dT%H:%M:%S").ok()?;

    chrono::Local
        .from_local_datetime(&naive)
        .earliest()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Does an approved booking already occupy this printer in `[start, end)`?
/// `exclude` skips the row being approved so it does not clash with itself.
async fn overlaps_approved(
    state: &AppState,
    printer_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    exclude: Option<Uuid>,
) -> Result<bool, Response> {
    let count: Result<i64, _> = sqlx::query_scalar(
        "SELECT COUNT(*) FROM reservations
          WHERE printer_id = $1
            AND status = 'approved'
            AND start_time < $2
            AND end_time   > $3
            AND ($4::uuid IS NULL OR id <> $4)",
    )
    .bind(printer_id)
    .bind(end)
    .bind(start)
    .bind(exclude)
    .fetch_one(&state.db)
    .await;

    count.map(|c| c > 0).map_err(|e| {
        tracing::error!(error = %e, "overlap check failed");
        internal("Could not check for conflicting reservations.")
    })
}

fn internal(message: &'static str) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, message).into_response()
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, message.to_owned()).into_response()
}

#[cfg(test)]
mod tests {
    use super::{
        cancel_is_closed_by_checkin, cancel_stops_print, collides_with_batch, parse_start_time,
        start_is_in_the_past, START_PAST_GRACE_SECONDS,
    };
    use chrono::{DateTime, Duration, Local, TimeZone, Timelike, Utc};

    #[test]
    fn rfc3339_keeps_the_instant_the_browser_meant() {
        // 14:00 in Kyoto is 05:00 UTC. Storing 14:00 UTC — which is what
        // the old naive parse did — moved every booking nine hours into
        // the night and left students unable to drive their printer
        // during the slot they had actually booked.
        let parsed = parse_start_time("2026-08-21T14:00:00+09:00").expect("parses");
        assert_eq!(parsed, Utc.with_ymd_and_hms(2026, 8, 21, 5, 0, 0).unwrap());

        // A plain Z instant is taken as written.
        let utc = parse_start_time("2026-08-21T05:00:00Z").expect("parses");
        assert_eq!(utc, parsed);
    }

    #[test]
    fn naive_times_are_read_in_the_campus_zone() {
        // The legacy `datetime-local` shape, with and without seconds.
        let expected = Local
            .with_ymd_and_hms(2026, 8, 21, 14, 0, 0)
            .single()
            .expect("unambiguous local time")
            .with_timezone(&Utc);

        assert_eq!(parse_start_time("2026-08-21T14:00").expect("parses"), expected);
        assert_eq!(parse_start_time("2026-08-21T14:00:00").expect("parses"), expected);
    }

    #[test]
    fn rubbish_is_rejected() {
        assert!(parse_start_time("").is_none());
        assert!(parse_start_time("tomorrow").is_none());
        assert!(parse_start_time("2026-13-45T99:99").is_none());
    }

    // --- cancelling a booking stops the print on it ------------------

    fn frame(online: bool, busy: bool) -> serde_json::Value {
        serde_json::json!({ "online": online, "busy": busy })
    }

    #[test]
    fn a_running_booking_on_a_printing_machine_is_stopped() {
        let now = Utc::now();
        assert!(cancel_stops_print(
            "approved",
            now - Duration::minutes(30),
            now + Duration::minutes(30),
            now,
            Some(&frame(true, true)),
        ));
    }

    #[test]
    fn a_pending_request_never_held_the_machine() {
        // The whole point: cancelling a request nobody approved must not
        // stop a print that belongs to somebody else, or to nobody.
        let now = Utc::now();
        assert!(!cancel_stops_print(
            "pending",
            now - Duration::minutes(30),
            now + Duration::minutes(30),
            now,
            Some(&frame(true, true)),
        ));
    }

    #[test]
    fn cancelling_a_future_slot_stops_nothing_today() {
        let now = Utc::now();
        assert!(!cancel_stops_print(
            "approved",
            now + Duration::hours(3),
            now + Duration::hours(5),
            now,
            Some(&frame(true, true)),
        ));
    }

    #[test]
    fn an_idle_machine_is_left_alone() {
        let now = Utc::now();
        assert!(!cancel_stops_print(
            "approved",
            now - Duration::minutes(30),
            now + Duration::minutes(30),
            now,
            Some(&frame(true, false)),
        ));
    }

    #[test]
    fn a_machine_that_lost_power_mid_print_is_not_printing() {
        // `busy` latches true when the link drops so the panel can still
        // show what was running. Reading that alone as "printing" would
        // fire a stop at a machine that is not there.
        let now = Utc::now();
        assert!(!cancel_stops_print(
            "approved",
            now - Duration::minutes(30),
            now + Duration::minutes(30),
            now,
            Some(&frame(false, true)),
        ));
    }

    #[test]
    fn no_telemetry_is_not_evidence_of_a_print() {
        let now = Utc::now();
        assert!(!cancel_stops_print(
            "approved",
            now - Duration::minutes(30),
            now + Duration::minutes(30),
            now,
            None,
        ));
    }

    #[test]
    fn a_finished_booking_stops_nothing() {
        // The one the Reservations tab on the student page made
        // reachable: a completion filed against a booking from last term
        // must not reach into whatever is printing on that machine now.
        let now = Utc::now();
        assert!(!cancel_stops_print(
            "approved",
            now - Duration::days(60),
            now - Duration::days(60) + Duration::hours(3),
            now,
            Some(&frame(true, true)),
        ));
    }

    #[test]
    fn a_slot_that_has_ended_reaches_no_machine() {
        // There is no grace any more: twenty minutes past the end is
        // twenty minutes past the end, the sweep has already closed the
        // booking and stopped the print, and a completion filed now is
        // a record and nothing else.
        let now = Utc::now();
        assert!(!cancel_stops_print(
            "approved",
            now - Duration::hours(4),
            now - Duration::minutes(20),
            now,
            Some(&frame(true, true)),
        ));
    }

    #[test]
    fn the_last_minute_of_a_slot_still_holds_its_machine() {
        let now = Utc::now();
        assert!(cancel_stops_print(
            "approved",
            now - Duration::hours(4),
            now + Duration::minutes(1),
            now,
            Some(&frame(true, true)),
        ));
    }

    // --- a start time that is only just behind our clock --------------

    #[test]
    fn the_current_minute_with_its_seconds_cut_off_is_not_the_past() {
        // What a `datetime-local` picker offers as its earliest value,
        // at the worst moment in the minute to offer it. A strict
        // `start < now` refused exactly this.
        let now = Utc::now()
            .with_second(59)
            .unwrap()
            .with_nanosecond(900_000_000)
            .unwrap();
        let picked = now.with_second(0).unwrap().with_nanosecond(0).unwrap();
        assert!(!start_is_in_the_past(picked, now));
    }

    #[test]
    fn a_slot_that_has_been_and_gone_is_still_refused() {
        let now = Utc::now();
        assert!(start_is_in_the_past(now - Duration::minutes(5), now));
        assert!(start_is_in_the_past(now - Duration::hours(3), now));
    }

    #[test]
    fn the_grace_is_a_couple_of_minutes_and_no_more() {
        let now = Utc::now();
        assert!(!start_is_in_the_past(
            now - Duration::seconds(START_PAST_GRACE_SECONDS),
            now
        ));
        assert!(start_is_in_the_past(
            now - Duration::seconds(START_PAST_GRACE_SECONDS + 1),
            now
        ));
    }

    // --- the bulk grid, checked against itself ------------------------

    fn planned(
        rows: &[(&str, i64, i64)],
        base: DateTime<Utc>,
    ) -> Vec<(String, DateTime<Utc>, DateTime<Utc>)> {
        rows.iter()
            .map(|(printer, from_h, to_h)| {
                (
                    (*printer).to_owned(),
                    base + Duration::hours(*from_h),
                    base + Duration::hours(*to_h),
                )
            })
            .collect()
    }

    #[test]
    fn a_grid_collides_with_itself_only_on_the_same_machine() {
        let base = Utc::now();
        let batch = planned(&[("printer-01", 9, 11)], base);

        assert!(collides_with_batch(
            &batch,
            "printer-01",
            base + Duration::hours(10),
            base + Duration::hours(12),
        ));
        // Same hours, different machine: the whole point of a grid.
        assert!(!collides_with_batch(
            &batch,
            "printer-02",
            base + Duration::hours(10),
            base + Duration::hours(12),
        ));
    }

    #[test]
    fn back_to_back_slots_do_not_collide() {
        // A morning and an afternoon session on one machine is the
        // ordinary way a class is booked. Read as a conflict, a grid of
        // them would book every other slot and report the rest as taken.
        let base = Utc::now();
        let batch = planned(&[("printer-01", 9, 11)], base);
        assert!(!collides_with_batch(
            &batch,
            "printer-01",
            base + Duration::hours(11),
            base + Duration::hours(13),
        ));
        assert!(!collides_with_batch(
            &batch,
            "printer-01",
            base + Duration::hours(7),
            base + Duration::hours(9),
        ));
    }

    #[test]
    fn an_empty_batch_collides_with_nothing() {
        let base = Utc::now();
        assert!(!collides_with_batch(
            &[],
            "printer-01",
            base,
            base + Duration::hours(2),
        ));
    }

    #[test]
    fn a_slot_wholly_inside_another_collides() {
        let base = Utc::now();
        let batch = planned(&[("printer-01", 9, 17)], base);
        assert!(collides_with_batch(
            &batch,
            "printer-01",
            base + Duration::hours(11),
            base + Duration::hours(12),
        ));
    }

    /// Cancel is the owner's word for "nothing happened here". Check-in
    /// is what makes that untrue: the mains went on, the slot was used,
    /// and §1.3 wants the record — so the ending is the completion
    /// report, which does the same two things to the machine and writes
    /// the record as well.
    ///
    /// The page has offered Cancel only before check-in for a while;
    /// this is the rule at the endpoint, where a caller with a token and
    /// a `curl` — or an older tab still carrying the button — cannot get
    /// round it by not being the page.
    #[test]
    fn cancelling_is_over_once_somebody_has_checked_in() {
        assert!(!cancel_is_closed_by_checkin(None));
        assert!(cancel_is_closed_by_checkin(Some(Utc::now())));
        // Whenever they checked in: it is the fact, not its age. A
        // booking checked into a minute ago and one checked into this
        // morning are both slots that were used.
        assert!(cancel_is_closed_by_checkin(Some(Utc::now() - Duration::hours(6))));
    }
}
