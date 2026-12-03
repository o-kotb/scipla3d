//! The directory: who this system has seen, by address.
//!
//! ## Why there is one
//!
//! Everywhere a human is named here, they are named by **e-mail
//! address** — the administrator list, the people a booking is shared
//! with, and the person an administrator books a machine for. That is
//! deliberate and is not going to change: an address is what one student
//! knows about another and what an operator can be asked for, and nobody
//! knows anybody's Entra object id.
//!
//! Everything *stored*, though, is the `oid` (migrations 0005-0007),
//! because an address can change and an object id cannot. So every one
//! of those lists had the same gap: a typed address was a string until
//! its owner happened to sign in, and each list learned that separately.
//! Add a colleague to the admin list and the settings page showed the
//! address with "pending" on it; share a booking and the chip showed an
//! address; and the two never told each other, so a person confirmed on
//! one page was still pending on the other.
//!
//! The directory closes that. Every sign-in records the `oid`, the
//! address and the display name from the same token
//! ([`AppState::note_person`](crate::AppState::note_person)), so an
//! address typed *anywhere* resolves to a name as soon as its owner has
//! ever been on the site, whatever brought them there.
//!
//! ## What that removes
//!
//! The **pending / confirmed** vocabulary, everywhere it was shown. It
//! was a workflow state for something that is not a workflow: a name
//! showing means we have seen this person, and no name means we have
//! not. That is the whole of it, and it needs no badge.
//!
//! ## What it is not
//!
//! Not a user table, and not a source of authority. Nobody is created
//! here, nothing is granted here, and a row appearing does not make
//! somebody a user of anything — admin rights still come from
//! `auth.admins` (導入方針 4.2) and printer control still comes from a
//! booking. It is a record of sightings, kept so that the interface can
//! show a person instead of a string.
//!
//! Not a searchable staff list either. [`lookup`] answers about **one
//! address the caller already knows**, exactly as sharing a booking with
//! that address would have told them; there is no prefix search and no
//! listing for a non-admin, so it discloses nothing that typing the
//! address into the share box did not already.

use axum::{
    extract::{Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::sync::Arc;

use crate::auth::{AdminIdentity, Identity};
use crate::AppState;

/// One person, as the directory holds them.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Person {
    pub oid: String,
    /// Lower-cased, as stored. `None` for a token that carried no
    /// address, which is legal and rare.
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

/// Record a sign-in.
///
/// One row per object id, updated in place. `COALESCE` on the two
/// nullable columns so that a token which happens to omit a name cannot
/// erase one we already had — a directory that forgets people is worse
/// than one that is a fortnight stale.
///
/// Called from the auth middleware behind a cache, so in the steady
/// state this runs **once per person per process lifetime**: see
/// [`AppState::note_person`](crate::AppState::note_person).
pub async fn record(
    db: &PgPool,
    oid: &str,
    email: Option<&str>,
    display_name: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO people (oid, email, display_name)
              VALUES ($1, $2, $3)
         ON CONFLICT (oid) DO UPDATE
                 SET email        = COALESCE(EXCLUDED.email, people.email),
                     display_name = COALESCE(EXCLUDED.display_name, people.display_name),
                     last_seen_at = NOW()",
    )
    .bind(oid)
    .bind(email)
    .bind(display_name)
    .execute(db)
    .await
    .map(|_| ())
}

/// Who answers to this address?
///
/// The address is lower-cased by the caller. `email` is not unique — an
/// address released by one person and issued to another would otherwise
/// refuse the second person's sign-in — so the most recently seen holder
/// wins, which is the only defensible answer to "who is this now".
pub async fn by_email(db: &PgPool, email: &str) -> Result<Option<Person>, sqlx::Error> {
    sqlx::query_as::<_, Person>(
        "SELECT oid, email, display_name, first_seen_at, last_seen_at
           FROM people
          WHERE email = $1
          ORDER BY last_seen_at DESC
          LIMIT 1",
    )
    .bind(email)
    .fetch_optional(db)
    .await
}

/// Everyone whose address is in this list, plus anyone whose `oid` is —
/// the second half so that an administrator whose address Entra has
/// since changed is still found, through the `oid` on their
/// `admin_links` row.
///
/// Ordered most recently seen first, and the caller takes the first
/// match per address. That is the same rule [`by_email`] applies and for
/// the same reason: `email` is not unique, so two rows can answer to one
/// address and the current holder is the one who was here last.
pub async fn by_emails_or_oids(
    db: &PgPool,
    emails: &[String],
    oids: &[String],
) -> Result<Vec<Person>, sqlx::Error> {
    sqlx::query_as::<_, Person>(
        "SELECT oid, email, display_name, first_seen_at, last_seen_at
           FROM people
          WHERE email = ANY($1) OR oid = ANY($2)
          ORDER BY last_seen_at DESC",
    )
    .bind(emails)
    .bind(oids)
    .fetch_all(db)
    .await
}

// ---------------------------------------------------------------------
// GET /api/people?email=...
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LookupQuery {
    pub email: String,
}

/// What a form shows next to an address box: the person, or the fact
/// that nobody by that address has been here.
///
/// `oid` is deliberately absent. It is the internal key; a form that
/// resolves a name has no use for it, and there is no reason to hand a
/// GUID to a page that would only have to hide it again.
#[derive(Serialize)]
pub struct PersonView {
    /// Echoed back lower-cased, so a caller can tell a stale answer from
    /// a current one when somebody types quickly.
    pub email: String,
    /// False when nobody by that address has ever signed in. Not an
    /// error and not a refusal — a booking or a share made for them
    /// works, and attaches to them the moment they arrive.
    pub known: bool,
    pub display_name: Option<String>,
    pub last_seen_at: Option<DateTime<Utc>>,
}

/// Resolve one address to a person, for any signed-in caller.
///
/// Open to everyone because sharing a booking is: the share box takes an
/// address and the resulting chip shows the name, so refusing to show it
/// half a second earlier would protect nothing. One address per call,
/// exact match, no listing.
pub async fn lookup(
    State(state): State<Arc<AppState>>,
    _identity: Identity,
    Query(query): Query<LookupQuery>,
) -> Json<PersonView> {
    let email = query.email.trim().to_ascii_lowercase();
    let found = if email.is_empty() {
        None
    } else {
        by_email(&state.db, &email).await.unwrap_or_else(|e| {
            // A directory that cannot be read costs a name, not a
            // feature: every form here works with an unresolved address.
            tracing::warn!(error = %e, "could not read the directory");
            None
        })
    };

    Json(PersonView {
        known: found.is_some(),
        display_name: found.as_ref().and_then(|p| p.display_name.clone()),
        last_seen_at: found.as_ref().map(|p| p.last_seen_at),
        email,
    })
}

// ---------------------------------------------------------------------
// GET /api/admin/people
// ---------------------------------------------------------------------

/// The whole directory, most recently seen first.
///
/// Admin-only, and it exists for one thing: the suggestions under
/// "Reservation under" in the booking dialog, so that an administrator
/// booking a machine for a student picks a name rather than typing an
/// address from memory. That is a listing of everyone who has used the
/// system, which is an act of administration — hence the same door the
/// ledger and the whole-fleet file listing are behind.
pub async fn list(
    State(state): State<Arc<AppState>>,
    AdminIdentity(_): AdminIdentity,
) -> Json<Vec<Person>> {
    let rows = sqlx::query_as::<_, Person>(
        "SELECT oid, email, display_name, first_seen_at, last_seen_at
           FROM people
          ORDER BY last_seen_at DESC",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_else(|e| {
        tracing::error!(error = %e, "could not list the directory");
        Vec::new()
    });

    Json(rows)
}
