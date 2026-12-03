//! What went wrong, and machines that are out of service.
//!
//! KUAS_3D_Printer_Requirements §1.4 is one workflow with four steps:
//! a print failure, a filament runout or a printer error is recorded;
//! the student notifies the administrator; and the administrator may
//! extend the reservation, stop the job, mark the printer as under
//! maintenance, or approve an exception.
//!
//! Two of those four already existed before this module — `extend` in
//! `reservations.rs` and `stop` in `printers.rs` — and they were reached
//! from the printer panel like any other control. What was missing was
//! the *record* and the *machine*:
//!
//!   * an **incident** is the report. It is a message with a state:
//!     open until an administrator says what was done about it. It is
//!     not a second audit log — every transition is written to
//!     `audit_log` as well — it is the queue somebody empties.
//!   * **maintenance** is a machine taken out of service. A printer with
//!     a row in `printer_maintenance` cannot be booked and its controls
//!     are refused to everybody except an administrator, who still needs
//!     them to clear the fault.
//!
//! ## Who may report
//!
//! Anybody signed in. A student who walks past a printer with filament
//! spilling out of it should be able to say so whether or not they had
//! booked it, and the alternative — only the holder of the slot may
//! report a fault — means the machine stays broken until its next
//! booking. Every report carries who made it, so a nuisance report is
//! attributable rather than prevented.
//!
//! ## Who may resolve, and who may take a machine out
//!
//! Administrators only, and that is 導入方針 4.2: deciding that a
//! machine is fit to use again is exactly the kind of authorisation this
//! application keeps for itself.
//!
//! ## Who is told, and this is the half that was missing
//!
//! Closing a report is a message to the person who filed it, and until
//! September 2026 it was not delivered. The administrators' words for
//! it: *"even when the administrator presses [Issue Resolved], the
//! user-side display remains as [Issue Reported]."* That was accurate
//! and it was not a bug in this file — `resolve` has always stamped
//! `resolved_at`. It was that **the student page had nowhere to show a
//! report at all.** The only reporting-shaped thing on it was the fleet
//! tooltip's "N open", which is fetched once at page load and never
//! again, so a report opened at 10:00 read "1 open" until the tab was
//! closed however many administrators had dealt with it.
//!
//! Three things answer it, and they are deliberately on three different
//! surfaces because a person looks in three different places:
//!
//!   * this list is polled by the student page, which draws **Your
//!     fault reports** with an Open/Closed badge, who closed it and what
//!     they wrote;
//!   * the same reports are drawn under the booking they were filed
//!     against, which is where somebody who reported a failed print
//!     looks;
//!   * and the e-mail (`templates::incident_resolved`) names the
//!     administrator and says where on the site it now shows as closed.
//!
//! Which is why `resolved_by_display`/`resolved_by_email` exist
//! (migration 0019): `resolved_by` is an `oid`, and "somebody closed
//! it" is not the answer the reporter was waiting for.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use crate::audit::{self, action, Outcome};
use crate::auth::{AdminIdentity, Identity};
use crate::notify::{self, templates};
use crate::AppState;

/// What a report can be about. Three named kinds from the requirement
/// plus `other`, because a fault nobody anticipated is still a fault and
/// a form that cannot describe it is a form people work around.
const KINDS: [&str; 4] = ["print_failure", "filament_runout", "printer_error", "other"];

/// Longest note on a report or a resolution.
const MAX_NOTE_CHARS: usize = 2000;

// ---------------------------------------------------------------------

#[derive(Serialize, sqlx::FromRow)]
pub struct Incident {
    pub id: Uuid,
    pub reservation_id: Option<Uuid>,
    pub printer_id: String,
    pub kind: String,
    pub note: Option<String>,
    /// The stored reporter — an Entra `oid`. Never shown; the two fields
    /// below are, exactly as on a reservation row (migrations 0005-0007).
    pub reported_by: String,
    pub reporter_display: Option<String>,
    pub reporter_email: Option<String>,
    pub created_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolved_by: Option<String>,
    /// The administrator who closed it, as a person. Denormalised at
    /// write time (migration 0019) for the same reason the reporter is:
    /// `resolved_by` is an `oid` and a GUID is shown to nobody.
    pub resolved_by_display: Option<String>,
    pub resolved_by_email: Option<String>,
    pub resolution: Option<String>,
    /// True for the caller's own reports, so the page can say "yours"
    /// without reimplementing an oid match.
    #[sqlx(skip)]
    pub is_mine: bool,
}

const SELECT_INCIDENT: &str = "SELECT id, reservation_id, printer_id, kind, note,
                reported_by, reporter_display, reporter_email,
                created_at, resolved_at, resolved_by,
                resolved_by_display, resolved_by_email, resolution
           FROM reservation_incidents";

/// Is this report the caller's own?
///
/// Two-sided, exactly like `IS_MINE` on a reservation: the `oid` it was
/// filed under, **or** the address it was filed with. A report made
/// before the directory had settled somebody's `oid` — or after Entra
/// changed their address — is still theirs either way, and the student
/// page's "your fault reports" section is the reader that would
/// otherwise silently lose it.
/// A function rather than a constant for the same reason
/// `reservations::is_mine_clause` is one: the clause is used at two
/// different points in two different bind lists — `list` binds the
/// identity first, `mine_page` binds it after the three filters — and
/// two copies would be two copies to keep right. The arguments are
/// placeholder names this module writes itself; nothing a caller sends
/// reaches them.
fn report_is_mine(oid: &str, email: &str) -> String {
    format!("(reported_by = {oid} OR ({email}::text IS NOT NULL AND lower(reporter_email) = {email}))")
}

// ---------------------------------------------------------------------
// GET /api/incidents
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ListQuery {
    /// `?open=true` for the administrator's queue. Omitted means
    /// everything, which is what the history view wants.
    #[serde(default)]
    pub open: Option<bool>,
    /// `?printer=printer-04` for the panel beside one machine.
    #[serde(default)]
    pub printer: Option<String>,
}

/// List reports.
///
/// An administrator sees the fleet's; everybody else sees their own. Not
/// because a fault is private — it plainly is not, and the *open* ones
/// are shown against the machine to everybody through `GET /api/printers` — but
/// because this list carries free text somebody typed in a hurry, and
/// the useful version of it for a student is "did the thing I reported
/// get looked at".
pub async fn list(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Query(query): Query<ListQuery>,
) -> Result<Json<Vec<Incident>>, Response> {
    // Every filter is always in the statement and always bound, with
    // NULL meaning "no filter". Building the SQL and the bind list in
    // step is how a query ends up asking for $2 and being handed one
    // parameter.
    //
    // `$1` and `$2` are the caller's own id and address. An admin sees
    // the fleet's reports and so does not restrict on them; they are
    // bound regardless, because `is_mine` below is computed from the
    // same pair and the two must not be able to disagree.
    let my_email = identity
        .email
        .as_deref()
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty());
    let mut sql = SELECT_INCIDENT.to_owned();
    sql.push_str(" WHERE ($3::text IS NULL OR printer_id = $3)");
    if !identity.is_admin {
        sql.push_str(&format!(" AND {}", report_is_mine("$1", "$2")));
    }
    if query.open.unwrap_or(false) {
        sql.push_str(" AND resolved_at IS NULL");
    }
    sql.push_str(" ORDER BY created_at DESC LIMIT 500");

    let mut rows = sqlx::query_as::<_, Incident>(&sql)
        .bind(&identity.name)
        .bind(my_email.as_deref())
        .bind(query.printer.as_deref())
        .fetch_all(&state.db)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "failed to list incidents");
            internal("Could not read the fault reports.")
        })?;

    for row in &mut rows {
        mark_mine(row, &identity.name, my_email.as_deref());
    }
    Ok(Json(rows))
}

/// Whose report is this? The same two-sided test [`report_is_mine`] makes
/// in SQL, applied to a row already in hand — an administrator's list is
/// the whole fleet's and still has to know which of them are their own.
fn mark_mine(row: &mut Incident, oid: &str, my_email: Option<&str>) {
    row.is_mine = row.reported_by == oid
        || match (row.reporter_email.as_deref(), my_email) {
            (Some(theirs), Some(mine)) => theirs.eq_ignore_ascii_case(mine),
            _ => false,
        };
}

// ---------------------------------------------------------------------
// GET /api/admin/incidents   (admin only)
// ---------------------------------------------------------------------
//
// The ledger, and the same split the reservations tab makes: `list`
// above is what is happening now — polled by both pages, capped, drawn
// beside a machine — and this is the history, which has no ceiling and
// so is paged, filtered and counted in PostgreSQL rather than in the
// browser. A fault reported in April is a fact about a machine that an
// operator deciding whether it keeps failing needs to be able to find.

/// Default and largest page. The same numbers the reservation ledger
/// uses; a fleet of nine machines does not report faults faster.
const PAGE_SIZE_DEFAULT: i64 = 25;
const PAGE_SIZE_MAX: i64 = 200;

#[derive(Deserialize)]
pub struct PageQuery {
    /// Free text over the reporter, the description, the resolution and
    /// the printer id.
    #[serde(default)]
    pub q: Option<String>,
    /// A printer id, or absent for the whole fleet.
    #[serde(default)]
    pub printer: Option<String>,
    /// `open`, `closed`, or absent for both. Not a column: "open" is
    /// `resolved_at IS NULL`, which is the one piece of state a report
    /// has.
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

/// One page of reports, with what the pager needs to describe itself.
#[derive(Serialize)]
pub struct ReportPage {
    /// Rows matching the filters, ignoring the page. Counted through the
    /// same `WHERE`, so the count and the page cannot disagree about
    /// what the filters mean.
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
    pub items: Vec<Incident>,
}

/// Every filter always in the statement and always bound, NULL meaning
/// "no filter" — as in `list` above and in the reservation ledger.
/// `$1` is an already-wrapped `ILIKE` pattern, `$2` a printer id, `$3`
/// `open`/`closed`.
const REPORT_FILTER: &str = "WHERE ($1::text IS NULL OR (
                   COALESCE(reporter_display, '') ILIKE $1
                OR COALESCE(reporter_email, '')   ILIKE $1
                OR COALESCE(note, '')             ILIKE $1
                OR COALESCE(resolution, '')       ILIKE $1
                OR printer_id                     ILIKE $1))
            AND ($2::text IS NULL OR printer_id = $2)
            AND ($3::text IS NULL
                 OR ($3 = 'open'   AND resolved_at IS NULL)
                 OR ($3 = 'closed' AND resolved_at IS NOT NULL))";

/// The order both fault-report ledgers come back in — the Fault reports
/// tab and the student's own, which is the same ledger narrowed to the
/// caller.
///
/// **The two blocks run in opposite directions**, exactly as the
/// reservation ledger's do (`LEDGER_ORDER` in `routes/reservations.rs`),
/// and for the same reason.
///
/// **Open on top**, because an open report is the only row here that is
/// somebody's outstanding work: a machine is broken and nobody has yet
/// said what was done about it. The home tab used to carry a card of
/// exactly these; deleting it left the tab to be both the queue and the
/// history, which it can only be if the queue is the part you land on.
///
/// **Open runs oldest-reported first.** It was newest first, which is
/// the order a feed of news wants and the wrong one for a queue that
/// empties by being answered: a report nobody has got to yet is pushed
/// further down the list by every report filed after it, and the machine
/// that has been broken longest ends up hardest to find. Answer from the
/// top and the list empties. The order does not move while a report
/// stays open, which is the other half of what makes it a queue.
///
/// **Closed ones follow by `resolved_at`**, most recently dealt with
/// first — a history, read from the recent end, and `resolved_at` is the
/// stamp that changed last.
///
/// One ORDER BY cannot say "ascending here, descending there" with a
/// plain column, so the `CASE` says it: NULL on every closed row, where
/// it cannot order anything and `resolved_at DESC` under it does, and
/// the timestamp itself on an open one. `created_at DESC` under both
/// keeps two reports closed in the same operation in a stable sequence,
/// and `id` settles the rest — an ORDER BY that does not fully determine
/// the order lets OFFSET show one row on two pages and skip another.
/// Migration 0026 indexes these five expressions in exactly this order
/// and in these directions.
const REPORT_ORDER: &str = "ORDER BY (resolved_at IS NULL) DESC,
                                     CASE WHEN resolved_at IS NULL
                                          THEN created_at END ASC,
                                     resolved_at DESC,
                                     created_at DESC,
                                     id DESC";

pub async fn admin_page(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Query(query): Query<PageQuery>,
) -> Result<Json<ReportPage>, Response> {
    // An empty box and an absent parameter are the same thing: the tab
    // sends whatever is in the search field, and "" is what it holds
    // when nobody has typed anything.
    let pattern = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(crate::routes::reservations::like_pattern);
    let printer = query
        .printer
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    let status = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| *s == "open" || *s == "closed");

    let limit = query
        .limit
        .unwrap_or(PAGE_SIZE_DEFAULT)
        .clamp(1, PAGE_SIZE_MAX);
    let offset = query.offset.unwrap_or(0).max(0);

    let total: i64 = sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM reservation_incidents {REPORT_FILTER}"
    ))
    .bind(pattern.as_deref())
    .bind(printer)
    .bind(status)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "failed to count the fault report ledger");
        internal("Could not read the fault reports.")
    })?;

    // Open first and oldest-reported among themselves, then closed by
    // when they were closed — see REPORT_ORDER, which `mine_page` uses
    // too so the two ledgers cannot read differently.
    let mut rows = sqlx::query_as::<_, Incident>(&format!(
        "{SELECT_INCIDENT}
         {REPORT_FILTER}
          {REPORT_ORDER}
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
        tracing::error!(error = %e, "failed to page the fault report ledger");
        internal("Could not read the fault reports.")
    })?;

    let my_email = identity
        .email
        .as_deref()
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty());
    for row in &mut rows {
        mark_mine(row, &identity.name, my_email.as_deref());
    }

    Ok(Json(ReportPage {
        total,
        limit,
        offset,
        items: rows,
    }))
}

// ---------------------------------------------------------------------
// GET /api/incidents/mine   (the caller's own, paged)
// ---------------------------------------------------------------------
//
// The ledger [`admin_page`] serves, narrowed to the caller and open to
// everybody — the student page's Fault reports tab.
//
// `list` above already answers "your own" for a non-admin, but it is the
// live view: capped at 500 rows, unpaged, unfiltered, and polled every
// thirty seconds to keep "your fault reports" under the bookings panel
// current. A tab whose whole purpose is to be the history of what you
// reported wants the paged, filtered, counted version, and that is this.
//
// Own reports only, whether or not the caller is an administrator: an
// administrator reading *their own* reports is asking the same question
// a student is, and the whole fleet's is what `/api/admin/incidents` is
// for.

pub async fn mine_page(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Query(query): Query<PageQuery>,
) -> Result<Json<ReportPage>, Response> {
    let pattern = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(crate::routes::reservations::like_pattern);
    let printer = query
        .printer
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    let status = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| *s == "open" || *s == "closed");

    let limit = query
        .limit
        .unwrap_or(PAGE_SIZE_DEFAULT)
        .clamp(1, PAGE_SIZE_MAX);
    let offset = query.offset.unwrap_or(0).max(0);

    let my_email = identity
        .email
        .as_deref()
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty());
    // The three filters are $1-$3 (REPORT_FILTER); the identity follows
    // them, and the page bounds follow that.
    let mine = report_is_mine("$4", "$5");

    let total: i64 = sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM reservation_incidents {REPORT_FILTER} AND {mine}"
    ))
    .bind(pattern.as_deref())
    .bind(printer)
    .bind(status)
    .bind(&identity.name)
    .bind(my_email.as_deref())
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "failed to count a personal fault report ledger");
        internal("Could not read your fault reports.")
    })?;

    // The same order `admin_page` uses, from the same constant.
    let mut rows = sqlx::query_as::<_, Incident>(&format!(
        "{SELECT_INCIDENT}
         {REPORT_FILTER}
           AND {mine}
          {REPORT_ORDER}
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
        tracing::error!(error = %e, "failed to page a personal fault report ledger");
        internal("Could not read your fault reports.")
    })?;

    // Every row here is the caller's, but the flag is set from the same
    // pair the SQL matched on rather than hardcoded to true: the card
    // this feeds is shared with the administrator's ledger, and one of
    // the two computing it and the other assuming it is how they drift.
    for row in &mut rows {
        mark_mine(row, &identity.name, my_email.as_deref());
    }

    Ok(Json(ReportPage {
        total,
        limit,
        offset,
        items: rows,
    }))
}

// ---------------------------------------------------------------------
// POST /api/incidents
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ReportRequest {
    pub printer_id: String,
    /// The booking this happened during, when there is one. Optional:
    /// a machine can be found broken by somebody who did not book it,
    /// and that report is worth just as much.
    #[serde(default)]
    pub reservation_id: Option<Uuid>,
    pub kind: String,
    #[serde(default)]
    pub note: Option<String>,
}

pub async fn report(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Json(payload): Json<ReportRequest>,
) -> Response {
    if !state.has_printer(&payload.printer_id).await {
        return (StatusCode::BAD_REQUEST, "Unknown printer.").into_response();
    }
    let kind = payload.kind.trim().to_ascii_lowercase();
    if !KINDS.contains(&kind.as_str()) {
        return bad_request(&format!(
            "Say what happened: one of {}.",
            KINDS.join(", ")
        ));
    }
    let note = payload.note.as_deref().unwrap_or("").trim().to_owned();
    if note.chars().count() > MAX_NOTE_CHARS {
        return bad_request(&format!(
            "That description is longer than {MAX_NOTE_CHARS} characters."
        ));
    }
    // `other` with nothing written under it is a report nobody can act
    // on. The three named kinds say enough on their own.
    if kind == "other" && note.is_empty() {
        return bad_request("Describe what went wrong.");
    }

    let id = Uuid::new_v4();
    let result = sqlx::query(
        "INSERT INTO reservation_incidents
             (id, reservation_id, printer_id, kind, note,
              reported_by, reporter_display, reporter_email)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(id)
    .bind(payload.reservation_id)
    .bind(&payload.printer_id)
    .bind(&kind)
    .bind(if note.is_empty() { None } else { Some(&note) })
    .bind(&identity.name)
    .bind(identity.display_name.as_deref())
    .bind(identity.email.as_deref())
    .execute(&state.db)
    .await;

    match result {
        Ok(_) => {
            audit::record(
                &state.db,
                &identity,
                action::INCIDENT_REPORT,
                Some(&id.to_string()),
                Some(serde_json::json!({
                    "printer_id": payload.printer_id,
                    "reservation_id": payload.reservation_id,
                    "kind": kind,
                    "note": note,
                })),
                Outcome::Ok,
            )
            .await;

            // Anybody signed in may report a fault, including somebody
            // who merely walked past the machine — so this is the one
            // notification whose whole value is that it reaches a person
            // who is *not* looking at the site.
            let reporter = identity
                .display_name
                .clone()
                .or_else(|| identity.email.clone())
                .unwrap_or_else(|| identity.name.clone());
            let printer = payload.printer_id.clone();
            state
                .notify_admins(|_| {
                    let (subject, body) = templates::incident_reported(
                        &state.config.server.public_url,
                        &printer,
                        &reporter,
                        &kind,
                        &note,
                    );
                    notify::Mail {
                        kind: "incident.reported".into(),
                        to_email: String::new(),
                        to_oid: None,
                        subject,
                        body,
                        reservation_id: payload.reservation_id,
                        printer_id: Some(printer.clone()),
                    }
                })
                .await;

            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "id": id })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to record an incident");
            internal("Could not record that report.")
        }
    }
}

// ---------------------------------------------------------------------
// PUT /api/incidents/:id   (admin only)
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ResolveRequest {
    /// What was done about it. Free text, and required: "resolved" with
    /// nothing beside it tells the next person nothing, and this table
    /// is read months later by somebody deciding whether a machine has a
    /// recurring fault.
    pub resolution: String,
}

/// Close a report.
///
/// This is §1.4's "approve exceptions" as well as its "record": an
/// administrator writing "extended their booking by an hour" or "spool
/// replaced, machine back in service" is the approval, and it is where
/// somebody looking at the machine next term will find it.
pub async fn resolve(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Path(id): Path<Uuid>,
    Json(payload): Json<ResolveRequest>,
) -> Response {
    let resolution = payload.resolution.trim().to_owned();
    if resolution.is_empty() {
        return bad_request("Say what was done about it.");
    }
    if resolution.chars().count() > MAX_NOTE_CHARS {
        return bad_request(&format!(
            "That is longer than {MAX_NOTE_CHARS} characters."
        ));
    }

    // Only an open report. Closing one twice would overwrite the first
    // administrator's answer with the second's.
    // `RETURNING` rather than a second `SELECT`: the reporter is told
    // their fault was closed, and reading who they were in a separate
    // query would be a second chance for the row to change underneath.
    let result = sqlx::query_as::<_, (String, String, Option<String>)>(
        "UPDATE reservation_incidents
            SET resolved_at = NOW(), resolved_by = $2, resolution = $3,
                resolved_by_display = $4, resolved_by_email = $5
          WHERE id = $1 AND resolved_at IS NULL
      RETURNING printer_id, reported_by, reporter_email",
    )
    .bind(id)
    .bind(&identity.name)
    .bind(&resolution)
    .bind(identity.display_name.as_deref())
    .bind(identity.email.as_deref())
    .fetch_optional(&state.db)
    .await;

    match result {
        Ok(None) => (
            StatusCode::CONFLICT,
            "That report is not open. It has already been dealt with, or it does not exist.",
        )
            .into_response(),
        Ok(Some((printer_id, reported_by, reporter_email))) => {
            audit::record(
                &state.db,
                &identity,
                action::INCIDENT_RESOLVE,
                Some(&id.to_string()),
                Some(serde_json::json!({ "resolution": resolution })),
                Outcome::Ok,
            )
            .await;

            // Closing the loop with whoever bothered to report it is
            // most of what makes the next person bother.
            let address = reporter_email
                .clone()
                .or_else(|| reported_by.contains('@').then(|| reported_by.clone()));
            if let Some(address) = address {
                let closed_by = identity
                    .display_name
                    .clone()
                    .or_else(|| identity.email.clone())
                    .unwrap_or_default();
                let (subject, body) = templates::incident_resolved(
                    &state.config.server.public_url,
                    &printer_id,
                    &resolution,
                    &closed_by,
                );
                state
                    .notify(notify::Mail {
                        kind: "incident.resolved".into(),
                        to_email: address,
                        to_oid: Some(reported_by.clone()),
                        subject,
                        body,
                        reservation_id: None,
                        printer_id: Some(printer_id.clone()),
                    })
                    .await;
            }

            (StatusCode::OK, "Report closed.").into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to resolve an incident");
            internal("Could not close that report.")
        }
    }
}

// ---------------------------------------------------------------------
// DELETE /api/admin/incidents/:id   (admin only)
// ---------------------------------------------------------------------

/// The whole report, read before it is destroyed so the audit line can
/// carry it. `resolve` needs three columns; this needs all of them.
#[derive(sqlx::FromRow)]
struct DeletedIncident {
    printer_id: String,
    reservation_id: Option<Uuid>,
    kind: String,
    note: Option<String>,
    reported_by: String,
    reporter_display: Option<String>,
    reporter_email: Option<String>,
    created_at: DateTime<Utc>,
    resolved_at: Option<DateTime<Utc>>,
    resolution: Option<String>,
}

/// Really remove a report.
///
/// The same tool `DELETE /api/admin/reservations/{id}` is, and for the
/// same narrow reason: **for the rows this system's own drills leave
/// behind**, not for reports people made. A fault somebody took the
/// trouble to report is *closed*, with a sentence saying what was done —
/// that sentence is §1.4's "approve exceptions" and it is what somebody
/// reads next term when deciding whether a machine has a recurring
/// fault. Deleting it throws that away and tells the reporter nothing.
///
/// So, mirroring the booking delete: the audit line carries the **whole
/// report**, because there is nothing left to look up afterwards;
/// nothing operational happens, since an incident holds no machine and
/// blocks no booking (`printer_maintenance` is the thing that does);
/// and no notification goes out, because the reporter is not being
/// answered — the report is being taken back as though it had never been
/// filed.
///
/// Queued notifications about it are already detached: `notifications`
/// references the reservation, not the incident.
pub async fn admin_delete(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Path(id): Path<Uuid>,
) -> Response {
    let row = match sqlx::query_as::<_, DeletedIncident>(
        "SELECT printer_id, reservation_id, kind, note, reported_by,
                reporter_display, reporter_email, created_at, resolved_at, resolution
           FROM reservation_incidents WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return (StatusCode::NOT_FOUND, "Report not found.").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "failed to load a fault report for deletion");
            return internal("Could not read that report.");
        }
    };

    match sqlx::query("DELETE FROM reservation_incidents WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await
    {
        Ok(result) if result.rows_affected() == 0 => {
            (StatusCode::NOT_FOUND, "Report not found.").into_response()
        }
        Ok(_) => {
            audit::record(
                &state.db,
                &identity,
                action::INCIDENT_DELETE,
                Some(&id.to_string()),
                Some(serde_json::json!({
                    "printer_id": row.printer_id,
                    "reservation_id": row.reservation_id,
                    "kind": row.kind,
                    "note": row.note,
                    "reported_by": row.reported_by,
                    "reporter_display": row.reporter_display,
                    "reporter_email": row.reporter_email,
                    "created_at": row.created_at,
                    "was": if row.resolved_at.is_some() { "closed" } else { "open" },
                    "resolved_at": row.resolved_at,
                    "resolution": row.resolution,
                })),
                Outcome::Ok,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to delete a fault report");
            internal("Could not delete that report.")
        }
    }
}

// ---------------------------------------------------------------------
// Maintenance
// ---------------------------------------------------------------------

#[derive(Serialize, sqlx::FromRow, Clone)]
pub struct Maintenance {
    pub printer_id: String,
    pub note: Option<String>,
    /// Denormalised for display, exactly as everywhere else: the id is
    /// an `oid` and nobody should have to read a GUID to find out who
    /// took a machine out of service.
    pub set_by_display: Option<String>,
    pub set_by_email: Option<String>,
    pub set_at: DateTime<Utc>,
}

/// Every machine currently out of service, keyed by printer id.
///
/// One query for the whole fleet: `GET /api/printers` calls this on
/// every page load, and nine round trips for a table that is empty on a
/// healthy fleet would be silly.
pub async fn all_maintenance(
    state: &Arc<AppState>,
) -> Result<std::collections::HashMap<String, Maintenance>, sqlx::Error> {
    let rows = sqlx::query_as::<_, Maintenance>(
        "SELECT printer_id, note, set_by_display, set_by_email, set_at
           FROM printer_maintenance",
    )
    .fetch_all(&state.db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.printer_id.clone(), row))
        .collect())
}

/// Is this one machine out of service, and why?
///
/// `Ok(None)` is the normal answer. The error is passed back rather than
/// swallowed so each caller can decide which way to fail — booking fails
/// open, control fails closed.
pub async fn maintenance_note(
    state: &Arc<AppState>,
    printer_id: &str,
) -> Result<Option<String>, sqlx::Error> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT note FROM printer_maintenance WHERE printer_id = $1")
            .bind(printer_id)
            .fetch_optional(&state.db)
            .await?;
    Ok(row.map(|(note,)| note.unwrap_or_default()))
}

#[derive(Deserialize)]
pub struct MaintenanceRequest {
    /// True takes the machine out of service; false puts it back.
    pub out_of_service: bool,
    /// Why. Required when taking a machine out — a printer greyed out
    /// with no reason on it generates exactly the questions this is
    /// meant to answer — and ignored when putting one back.
    #[serde(default)]
    pub note: Option<String>,
}

/// `PUT /api/printers/{id}/maintenance` — take a machine out of service,
/// or put it back (KUAS_3D_Printer_Requirements §1.4).
///
/// Two consequences, and both are deliberate:
///
///   * **no new bookings.** Existing ones are left alone rather than
///     cancelled: whose slot it was is a fact about the day, an
///     administrator can void the ones that matter, and silently
///     deleting somebody's booking to fix a machine is how people lose
///     trust in a schedule.
///   * **no controls except an administrator's.** Whoever is fixing it
///     needs the lights and the movement commands, and everybody else
///     driving a machine that is mid-repair is the thing being
///     prevented.
pub async fn set_maintenance(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Path(printer_id): Path<String>,
    Json(payload): Json<MaintenanceRequest>,
) -> Response {
    if !state.has_printer(&printer_id).await {
        return (StatusCode::NOT_FOUND, "Unknown printer.").into_response();
    }

    let note = payload.note.as_deref().unwrap_or("").trim().to_owned();
    if payload.out_of_service && note.is_empty() {
        return bad_request(
            "Say why the machine is out of service. It is shown to everybody who tries to \
             book it.",
        );
    }
    if note.chars().count() > MAX_NOTE_CHARS {
        return bad_request(&format!(
            "That is longer than {MAX_NOTE_CHARS} characters."
        ));
    }

    let result = if payload.out_of_service {
        sqlx::query(
            "INSERT INTO printer_maintenance
                 (printer_id, note, set_by, set_by_display, set_by_email)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (printer_id) DO UPDATE
                 SET note = EXCLUDED.note,
                     set_by = EXCLUDED.set_by,
                     set_by_display = EXCLUDED.set_by_display,
                     set_by_email = EXCLUDED.set_by_email,
                     set_at = NOW()",
        )
        .bind(&printer_id)
        .bind(&note)
        .bind(&identity.name)
        .bind(identity.display_name.as_deref())
        .bind(identity.email.as_deref())
        .execute(&state.db)
        .await
    } else {
        sqlx::query("DELETE FROM printer_maintenance WHERE printer_id = $1")
            .bind(&printer_id)
            .execute(&state.db)
            .await
    };

    match result {
        Ok(_) => {
            audit::record(
                &state.db,
                &identity,
                action::PRINTER_MAINTENANCE,
                Some(&printer_id),
                Some(serde_json::json!({
                    "out_of_service": payload.out_of_service,
                    "note": note,
                })),
                Outcome::Ok,
            )
            .await;
            tracing::info!(
                printer = %printer_id,
                out_of_service = payload.out_of_service,
                "maintenance state changed"
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "printer_id": printer_id,
                    "out_of_service": payload.out_of_service,
                    "note": note,
                })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to change the maintenance state");
            internal("Could not change the maintenance state of that printer.")
        }
    }
}

// ---------------------------------------------------------------------

fn internal(message: &'static str) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, message).into_response()
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, message.to_owned()).into_response()
}
