//! The settings page: who administers the system, and the booking rules.
//!
//! ## Administrators are addresses, and identities are object ids
//!
//! 導入方針 4.2 puts authorisation here rather than with the identity
//! provider, so this application keeps its own list of who may approve a
//! reservation, drive a printer and read the ledger. That list is
//! **e-mail addresses**, because an operator has to be able to read it,
//! type into it and recognise the people in it — and because an address
//! is what somebody can be asked for.
//!
//! Everything the system *stores* about a person is an Entra `oid`:
//! reservations, uploaded files and every line of the audit log key off
//! it (migrations 0005–0007), since an address can change and an object
//! id cannot. The two only meet when that person actually signs in and
//! the token carries both.
//!
//! ## The page shows a name, and that is the whole status
//!
//! An entry used to be **pending** or **confirmed** — a badge saying
//! whether this particular list had yet seen the address arrive with a
//! signed token. Two things were wrong with it. It was a workflow state
//! for something that is not a workflow: nothing waits on confirmation,
//! the rights are granted the moment its owner signs in either way, and
//! "pending" next to a colleague who uses the site daily read as a
//! failure. And it was per-list, so somebody confirmed here was still
//! pending on a shared booking.
//!
//! The directory (`routes/people.rs`, migration 0015) records every
//! sign-in once, for everybody, so the honest answer is simply the
//! person's name: a name means they have been here, and no name means
//! they have not. That is what the settings page draws, and there is no
//! badge left to explain.
//!
//! `admin_links` (migration 0008) is still written, for the one thing
//! the directory cannot do: it remembers which `oid` answered to a
//! *particular listed address*, which is what keeps an administrator
//! working after Entra changes their address — at which point the
//! directory holds the new address and no longer matches the old one in
//! `config.toml`.
//!
//! ## Everything here is written to `config.toml` first
//!
//! Same contract as the layout editor and the upload switch: if the file
//! write fails, nothing has changed and the caller is told. Only once it
//! is safely on disk does the in-memory value move, so a restart can
//! never disagree with what the administrator was just shown.

use axum::{extract::State, http::StatusCode, response::{IntoResponse, Response}, Json};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, sync::Arc};

use crate::audit::{self, action, Outcome};
use crate::auth::AdminIdentity;
use crate::config::{
    normalise_materials, validate_admin_entry, ReservationFlags, MAX_LEEWAY_MINUTES,
};
use crate::AppState;

// ---------------------------------------------------------------------
// GET / PUT /api/admin/administrators
// ---------------------------------------------------------------------

/// One row of the administrator list, as the settings page draws it.
#[derive(Serialize)]
pub struct AdminEntry {
    /// The address exactly as it stands in `config.toml`.
    pub email: String,
    /// What to call them, from the directory. `None` means nobody by
    /// that address has ever signed in — which is not a problem and not
    /// a pending state: they become an administrator the moment they do.
    pub display_name: Option<String>,
    /// When they were last seen on the site, from the same place. The
    /// thing an operator actually wants from this column: telling a
    /// working administrator from one who has not been near the system
    /// in a year.
    pub last_seen_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The Entra object id, when it is known. Shown small and late — it
    /// is the internal key, and no operator should have to read a GUID
    /// to do their job.
    pub oid: Option<String>,
    /// True for the caller's own row, so the page can say "you" and
    /// warn before they remove themselves.
    pub is_you: bool,
}

/// The list, each address resolved to a person where one is known.
///
/// Two sources, in that order. The **directory** answers "who is this
/// address", which is the question, and it is current. `admin_links`
/// answers the older, narrower one — "which `oid` once answered to this
/// listed address" — and is the fallback for the case the directory
/// cannot cover: an administrator whose address Entra has since changed,
/// whose directory row now carries the new address and would not be
/// found by the old one on the list. Looking them up by that recorded
/// `oid` as well is what keeps their name on the page.
async fn entries(state: &Arc<AppState>, caller: &crate::auth::Identity) -> Vec<AdminEntry> {
    let links = state.admin_links().await;
    let mine = caller.email.as_deref().map(str::to_ascii_lowercase);
    let listed = state.admins().await;

    let keys: Vec<String> = listed.iter().map(|a| a.to_ascii_lowercase()).collect();
    let oids: Vec<String> = keys.iter().filter_map(|k| links.get(k).map(|l| l.oid.clone())).collect();

    let people = crate::routes::people::by_emails_or_oids(&state.db, &keys, &oids)
        .await
        .unwrap_or_else(|e| {
            // Costs the names on this page and nothing else. Every entry
            // still lists, and still grants exactly what it granted.
            tracing::warn!(error = %e, "could not read the directory for the administrator list");
            Vec::new()
        });

    listed
        .into_iter()
        .map(|email| {
            let key = email.to_ascii_lowercase();
            let link = links.get(&key);
            let person = people
                .iter()
                .find(|p| p.email.as_deref() == Some(key.as_str()))
                .or_else(|| {
                    link.and_then(|l| people.iter().find(|p| p.oid == l.oid))
                });

            AdminEntry {
                is_you: mine.as_deref() == Some(key.as_str())
                    || link.is_some_and(|l| l.oid == caller.name),
                display_name: person.and_then(|p| p.display_name.clone()),
                last_seen_at: person.map(|p| p.last_seen_at),
                oid: person.map(|p| p.oid.clone()).or_else(|| link.map(|l| l.oid.clone())),
                email,
            }
        })
        .collect()
}

pub async fn list_admins(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
) -> Json<Vec<AdminEntry>> {
    Json(entries(&state, &identity).await)
}

#[derive(Deserialize)]
pub struct AdminsRequest {
    pub admins: Vec<String>,
}

/// Replace the administrator list.
///
/// The whole list is sent, not a diff, for the same reason the layout
/// editor sends the whole fleet: two people with the page open should
/// not be able to interleave an add and a remove into a list neither of
/// them chose.
///
/// Three refusals, and each is a door that cannot be reopened from the
/// other side:
///
///   * an **empty** list would leave nobody able to approve a
///     reservation and nobody able to reach this page to fix it;
///   * an entry that is **not an address** — a student id, a display
///     name, the old `"*"` wildcard — can never match a caller, so it is
///     an admin who does not exist, and the loader would refuse the file
///     on the next restart anyway;
///   * **removing yourself while you are the only administrator** is the
///     empty list wearing a hat. Removing yourself when others remain is
///     allowed: handing over is a normal thing to do.
pub async fn replace_admins(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Json(request): Json<AdminsRequest>,
) -> Response {
    let before = state.admins().await;

    // Normalise before checking, so "  Someone@KUAS.ac.jp " and
    // "someone@kuas.ac.jp" cannot both end up on the list and confuse
    // the confirmed/pending display.
    let mut admins: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for entry in &request.admins {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if let Err(why) = validate_admin_entry(entry) {
            return refuse(&state, &identity, &before, &request.admins, why).await;
        }
        if seen.insert(entry.to_ascii_lowercase()) {
            admins.push(entry.to_owned());
        }
    }

    if admins.is_empty() {
        return refuse(
            &state,
            &identity,
            &before,
            &request.admins,
            "At least one administrator must remain. An empty list locks this page for \
             everyone, including you."
                .to_string(),
        )
        .await;
    }

    match state.set_admins(admins.clone()).await {
        Ok(()) => {
            audit::record(
                &state.db,
                &identity,
                action::ADMINS_UPDATE,
                None,
                // Both lists in full. "Who may administer this system"
                // is the one entry in the log where the reviewer should
                // not have to reconstruct the state from a diff.
                Some(serde_json::json!({ "before": before, "after": admins })),
                Outcome::Ok,
            )
            .await;
            Json(entries(&state, &identity).await).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "could not write the administrator list");
            audit::record(
                &state.db,
                &identity,
                action::ADMINS_UPDATE,
                None,
                Some(serde_json::json!({ "before": before, "attempted": admins })),
                Outcome::Error,
            )
            .await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not save the administrator list.",
            )
                .into_response()
        }
    }
}

/// A refused change, logged as denied and explained to the caller.
///
/// Refusals are audited as well as failures: an attempt to empty the
/// admin list is exactly the kind of thing 導入方針 5.1's reviewer wants
/// to see, whether or not it succeeded.
async fn refuse(
    state: &Arc<AppState>,
    identity: &crate::auth::Identity,
    before: &[String],
    attempted: &[String],
    why: String,
) -> Response {
    audit::record(
        &state.db,
        identity,
        action::ADMINS_UPDATE,
        None,
        Some(serde_json::json!({ "before": before, "attempted": attempted, "refused": why })),
        Outcome::Denied,
    )
    .await;
    (StatusCode::BAD_REQUEST, why).into_response()
}

// ---------------------------------------------------------------------
// GET / PUT /api/admin/reservation-rules
// ---------------------------------------------------------------------

pub async fn reservation_rules(
    State(state): State<Arc<AppState>>,
    AdminIdentity(_): AdminIdentity,
) -> Json<ReservationFlags> {
    Json(state.reservation_flags().await)
}

/// Change the booking rules: automatic approval, custom slot lengths,
/// the margin added to a print's estimate, and the material list.
///
/// All in one call, because the settings page saves them together and a
/// half-applied set is a state nobody asked for.
///
/// Two of the four are numbers and lists rather than switches, so they
/// are checked here before anything is written. The margin is bounded
/// because a day of slack on every booking is a fleet that cannot be
/// shared, and the material list is refused empty for the same reason
/// the administrator list is: the booking form asks for a material, and
/// with none on offer that is a locked door rather than a smaller rule.
pub async fn update_reservation_rules(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Json(mut flags): Json<ReservationFlags>,
) -> Response {
    let before = state.reservation_flags().await;

    if flags.estimate_leeway_minutes < 0 || flags.estimate_leeway_minutes > MAX_LEEWAY_MINUTES {
        return refuse_rules(
            &state,
            &identity,
            &flags,
            format!(
                "The margin must be between 0 and {MAX_LEEWAY_MINUTES} minutes. It is added to \
                 every booking."
            ),
        )
        .await;
    }
    // Two rules, two numbers, and neither is switched off by being
    // zeroed any more: each carries its own boolean, so a 0 here is a
    // typo rather than an intention.
    for minutes in [flags.auto_release_unused_minutes, flags.auto_release_idle_minutes] {
        if !(1..=MAX_LEEWAY_MINUTES).contains(&minutes) {
            return refuse_rules(
                &state,
                &identity,
                &flags,
                format!(
                    "An automatic release must be between 1 and {MAX_LEEWAY_MINUTES} minutes. A \
                     booking closed after more than a day of idleness is a booking that has \
                     already ended. Untick it to switch it off."
                ),
            )
            .await;
        }
    }
    match normalise_materials(&flags.materials) {
        Ok(materials) => flags.materials = materials,
        Err(why) => return refuse_rules(&state, &identity, &flags, why).await,
    }

    let detail = serde_json::json!({
        "auto_approve": flags.auto_approve,
        "allow_custom_duration": flags.allow_custom_duration,
        "estimate_leeway_minutes": flags.estimate_leeway_minutes,
        "auto_release_unused": flags.auto_release_unused,
        "auto_release_unused_minutes": flags.auto_release_unused_minutes,
        "auto_release_idle": flags.auto_release_idle,
        "auto_release_idle_minutes": flags.auto_release_idle_minutes,
        "materials": flags.materials,
        // The margin is the one setting here that silently changes every
        // booking made afterwards, so the log says what it was.
        "estimate_leeway_minutes_before": before.estimate_leeway_minutes,
    });

    match state.set_reservation_flags(flags.clone()).await {
        Ok(()) => {
            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_RULES,
                None,
                Some(detail),
                Outcome::Ok,
            )
            .await;
            Json(flags).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "could not write the booking rules");
            audit::record(
                &state.db,
                &identity,
                action::RESERVATION_RULES,
                None,
                Some(detail),
                Outcome::Error,
            )
            .await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not save the booking rules.",
            )
                .into_response()
        }
    }
}

/// A refused rule change, logged as denied and explained to the caller —
/// the same contract as [`refuse`] above.
async fn refuse_rules(
    state: &Arc<AppState>,
    identity: &crate::auth::Identity,
    attempted: &ReservationFlags,
    why: String,
) -> Response {
    audit::record(
        &state.db,
        identity,
        action::RESERVATION_RULES,
        None,
        Some(serde_json::json!({ "attempted": attempted, "refused": why })),
        Outcome::Denied,
    )
    .await;
    (StatusCode::BAD_REQUEST, why).into_response()
}

// ---------------------------------------------------------------------
// GET / PUT /api/admin/notifications
// ---------------------------------------------------------------------

/// What the settings page shows about e-mail.
///
/// The credential is deliberately **not** in this: an administrator
/// needs to know whether mail is going out and who it comes from, and
/// nothing on a web page needs the SES secret key. `configured` is the
/// honest summary of the rest — the switch can be turned on with an
/// empty credential in the file, and the operator should be told that
/// before they wonder why nothing arrives.
#[derive(Serialize)]
pub struct NotificationSettings {
    /// False while the feature is dormant (`notify::SES_AVAILABLE`): the
    /// Settings page then draws no card at all.
    pub available: bool,
    pub enabled: bool,
    /// Whether there is a usable sender and credential behind the
    /// switch. False means every message will queue and fail.
    pub configured: bool,
    pub from_address: String,
    pub from_name: String,
    pub reply_to: String,
    /// How many messages are waiting, and how many were abandoned. The
    /// second number is the one worth putting in front of somebody: a
    /// notification nobody received is invisible everywhere else.
    pub queued: i64,
    pub failed: i64,
}

async fn notification_settings(state: &Arc<AppState>) -> NotificationSettings {
    let cfg = &state.config.notifications;
    let counts = sqlx::query_as::<_, (i64, i64)>(
        "SELECT COUNT(*) FILTER (WHERE sent_at IS NULL AND failed_at IS NULL),
                COUNT(*) FILTER (WHERE failed_at IS NOT NULL)
           FROM notifications",
    )
    .fetch_one(&state.db)
    .await
    .unwrap_or((0, 0));

    NotificationSettings {
        available: crate::notify::SES_AVAILABLE,
        enabled: state.notifications_enabled().await,
        configured: !cfg.from_address.trim().is_empty()
            && !cfg.aws_access_key_id.trim().is_empty()
            && !cfg.aws_secret_access_key.trim().is_empty(),
        from_address: cfg.from_address.clone(),
        from_name: cfg.from_name.clone(),
        reply_to: cfg.reply_to.clone(),
        queued: counts.0,
        failed: counts.1,
    }
}

pub async fn notifications(
    State(state): State<Arc<AppState>>,
    AdminIdentity(_): AdminIdentity,
) -> Json<NotificationSettings> {
    Json(notification_settings(&state).await)
}

#[derive(Deserialize)]
pub struct NotificationRequest {
    pub enabled: bool,
}

/// Turn e-mail notifications on or off.
///
/// Same contract as the file-upload switch: written to `config.toml`
/// before the in-memory value moves, effective without a restart.
///
/// Turning it on with no credential behind it is **allowed**, and
/// deliberately so — the alternative is a settings page that refuses a
/// click for a reason the operator cannot see from the page. The
/// `configured` flag in the response is how they are told instead.
pub async fn update_notifications(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Json(request): Json<NotificationRequest>,
) -> Response {
    // Dormant: there is no switch to turn on (see `notify::SES_AVAILABLE`).
    if request.enabled && !crate::notify::SES_AVAILABLE {
        return (
            StatusCode::CONFLICT,
            "AWS e-mail sending is not available in this build.",
        )
            .into_response();
    }
    match state.set_notifications_enabled(request.enabled).await {
        Ok(()) => {
            audit::record(
                &state.db,
                &identity,
                action::NOTIFICATION_SETTINGS,
                None,
                Some(serde_json::json!({ "enabled": request.enabled })),
                Outcome::Ok,
            )
            .await;
            Json(notification_settings(&state).await).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "could not write the notifications switch");
            audit::record(
                &state.db,
                &identity,
                action::NOTIFICATION_SETTINGS,
                None,
                Some(serde_json::json!({ "enabled": request.enabled })),
                Outcome::Error,
            )
            .await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not save that setting.",
            )
                .into_response()
        }
    }
}
