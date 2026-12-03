//! Scipla3D control server.
//!
//! One process serves the whole system: the static frontend, the REST
//! API, the telemetry WebSocket, the PostgreSQL ledger, and the MQTT
//! links to the printers. One port to open in the firewall, one service
//! to restart, one config file to edit.
//!
//! Start here, then: `config.rs` (settings) -> `auth.rs` (who may do
//! what) -> `routes/` (the API) -> `bambu.rs` (the printers).

// One telemetry frame carries around forty-five fields, and `json!`
// recurses once per key. The default limit of 128 is not enough to
// expand it; this is the remedy serde_json's own diagnostic suggests.
#![recursion_limit = "256"]

mod audit;
mod auth;
mod bambu;
mod camera;
mod config;
mod db;
mod errors;
mod ftps;
mod notify;
mod routes;
mod tapo;
mod threemf;
mod token;
mod transfer;

use std::future::IntoFuture;
use anyhow::{Context, Result};
use regex::Regex;
use sqlx::PgPool;
use chrono::{DateTime, Utc};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::sync::{broadcast, Mutex, RwLock};
use tower_http::trace::TraceLayer;

use config::{Config, PrinterConfig};

/// Room for bursts of telemetry before a slow browser starts dropping
/// frames. Dropping is fine — the next update supersedes the last.
const BROADCAST_CAPACITY: usize = 256;

pub struct AppState {
    pub config: Config,
    pub db: PgPool,
    pub telemetry_tx: broadcast::Sender<String>,
    pub command_tx: broadcast::Sender<bambu::PrinterCommand>,
    /// Latest frame per printer, so a browser that has just connected
    /// gets the current picture instead of an empty panel, and so the
    /// control routes can refuse a command the machine's state forbids.
    pub telemetry: bambu::TelemetrySnapshot,

    /// What is on its way to each printer's SD card.
    ///
    /// Sending a file takes as long as the printers' Wi-Fi takes, which
    /// is far longer than a proxy will hold a request open — so the
    /// print endpoint answers at once and the transfer reports itself
    /// through here instead. See `transfer.rs`.
    pub transfers: Arc<transfer::Transfers>,

    /// Compiled once from `reservations.user_id_pattern`.
    pub user_id_pattern: Regex,

    /// The chamber cameras. Holds a link to a printer only while
    /// somebody is watching that printer, which is the whole point of
    /// it being a hub rather than a set of always-on tasks.
    pub camera: Arc<camera::CameraHub>,

    /// The smart plugs that switch mains power to the printers. Holds
    /// the configured list and the live state its poll loops keep
    /// current; the power endpoint goes through it. See `tapo.rs`.
    pub plugs: Arc<tapo::Plugs>,

    /// The live fleet. Seeded from `config.printers` at startup and
    /// replaced whenever an admin saves the layout editor, so adding a
    /// printer does not need a restart. `config.printers` is only the
    /// initial value and must not be read after startup.
    printers: RwLock<Vec<PrinterConfig>>,

    /// Owns the per-printer MQTT tasks and keeps them in step with the
    /// list above.
    supervisor: Mutex<bambu::PrinterSupervisor>,

    /// Whether files may be sent to the printers at all.
    ///
    /// Seeded from `files.enabled` and flipped by the admin page. Like
    /// the fleet, it lives here rather than being read back out of
    /// `config` so that turning it off takes effect without a restart —
    /// which is what makes it usable as the compliance control 導入方針
    /// 7.1's exception was granted on.
    files_enabled: RwLock<bool>,

    /// Whether e-mail notifications are sent at all.
    ///
    /// Seeded from `notifications.enabled` and flipped by the admin
    /// page, exactly like `files_enabled` above and for the same
    /// reason: a workshop that is being spammed must be able to stop
    /// it without a restart of a machine that is driving printers.
    ///
    /// It gates the **queue**, not just the send. Filling the outbox
    /// while it is off would mean that turning it on delivers a
    /// term's worth of stale mail in one burst, which is worse than
    /// never having been told.
    notifications_enabled: RwLock<bool>,

    /// Validates the Entra `id_token`, which in `auth.mode = "proxy"` is
    /// the only source of identity there is. `None` in `none` mode.
    /// `None` otherwise, which is the signal to `auth.rs` to stay on the
    /// header-only path. Holds a JWKS cache, so it is shared, not rebuilt
    /// per request.
    pub token_validator: Option<Arc<token::TokenValidator>>,

    /// Who may administer the system, by e-mail address.
    ///
    /// Seeded from `auth.admins` and replaced from the settings page,
    /// for the same reason the fleet and `files_enabled` live here:
    /// adding a colleague must not need a restart of a machine that is
    /// driving printers. `config.auth.admins` is the initial value only
    /// and must not be read after startup.
    admins: RwLock<Vec<String>>,

    /// The `oid` seen behind each address on that list, from
    /// `admin_links` (migration 0008).
    ///
    /// Cached because it is consulted on every single request and
    /// changes about once per person, ever. Keyed by lower-cased
    /// address; the value is the `oid` and the display name that came
    /// with it.
    admin_links: RwLock<HashMap<String, AdminLink>>,

    /// What the directory (migration 0015) already says about each
    /// person, so that a sign-in telling us nothing new costs no write.
    ///
    /// Keyed by `oid`. A write-suppressor and **not** a read cache —
    /// every lookup goes to the database, because the directory is read
    /// on a form field and has to be current, while it is written on
    /// every single request and must not be.
    ///
    /// Steady state is one write per person per hour: see
    /// [`SEEN_REFRESH`] for why it is not one per process lifetime.
    seen_people: RwLock<HashMap<String, SeenPerson>>,

    /// The two booking switches the settings page owns.
    reservation_flags: RwLock<config::ReservationFlags>,

    /// When this process started.
    ///
    /// The floor under every idle clock: a restart has observed nothing
    /// yet, and without this the first sweep after one would find a
    /// fleet of machines it has never seen print and release every
    /// booking on it.
    pub started_at: DateTime<Utc>,

    /// When each printer was last seen **doing something**, keyed by id.
    ///
    /// Written by the idle sweep, which samples the telemetry snapshot
    /// once a minute. It used to be a local map holding only "last seen
    /// printing"; it is shared now because two other readers need it —
    /// `GET /api/reservations` computes each live booking's release
    /// deadline from it, so the countdown on the card and the sweep that
    /// enforces it cannot disagree.
    ///
    /// And it is *activity*, not printing. A machine whose reported
    /// status changes at all — someone loading filament at the panel, a
    /// job preparing, a job finishing, a printer coming back onto the
    /// network — is a machine somebody is using, and the release exists
    /// for a slot **nobody turned up for**.
    printer_activity: RwLock<HashMap<String, PrinterActivity>>,

    /// Machines waiting to be switched off once they are cool enough.
    ///
    /// Cancelling a running booking stops the print, and a printer that
    /// has just stopped printing has a 200 °C hotend — so the power-off
    /// cannot happen there and then. The entry sits here until the same
    /// interlock the switch uses says it is safe, and is dropped if the
    /// machine is put back to work in the meantime. See
    /// [`spawn_idle_release`].
    pending_power_off: RwLock<HashMap<String, PendingPowerOff>>,
}

/// The last state one printer was seen in, and when it last changed.
#[derive(Debug, Clone)]
struct PrinterActivity {
    /// `online` plus the frame's own `status` word. Two fields rather
    /// than the whole frame because a frame carries a nozzle temperature
    /// and a progress percentage, which change constantly on a machine
    /// nobody is anywhere near — reading those as activity would mean
    /// the release never fired during a print's cooldown.
    signature: (bool, String),
    at: DateTime<Utc>,
}

/// A machine that is to be switched off as soon as it is safe to.
#[derive(Debug, Clone)]
pub struct PendingPowerOff {
    pub plug_id: String,
    /// Which act queued it — `"cancel"` or `"completion"`. It lands in
    /// the audit row's `via` field, the same one an immediate switch
    /// writes, so one query over the log answers "what moved this
    /// switch" without the queue flattening two different presses into
    /// one word.
    pub via: &'static str,
    /// The booking whose cancellation or completion queued it, for the
    /// audit row.
    pub reservation_id: Option<uuid::Uuid>,
    /// Who caused it. The switch is credited to them, not to the system:
    /// a person pressed Cancel and this is the rest of that press.
    pub identity: auth::Identity,
    pub queued_at: DateTime<Utc>,
}

/// How long a queued power-off waits for its machine to become safe
/// before it is abandoned.
///
/// A hotend is cool in minutes, so anything beyond this is a machine
/// that never came back or one somebody has quietly started using
/// without the site knowing. Cutting mains an hour later, on a printer
/// whose state we have been unable to read the whole time, is the
/// opposite of what the interlock is for.
const POWER_OFF_WINDOW: chrono::Duration = chrono::Duration::hours(2);

/// How stale a person's `last_seen_at` may get before their next request
/// writes it again.
///
/// The settings page shows it as "last signed in", so it cannot simply
/// be written once per process: this service is restarted on a deploy
/// and otherwise runs for months, and a date frozen at the last deploy
/// would be a claim about a person rather than a fact. An hour is a
/// write per person per hour at worst — nothing next to the telemetry
/// this process already writes — and is accurate enough for the question
/// it is asked, which is "has this administrator been near the system
/// this term".
const SEEN_REFRESH: Duration = Duration::from_secs(3600);

/// What was last written to the directory for one person, and when.
#[derive(Debug, Clone)]
struct SeenPerson {
    email: Option<String>,
    display_name: Option<String>,
    written: std::time::Instant,
}

/// One administrator's internal id, behind a listed address.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AdminLink {
    pub oid: String,
    pub display_name: Option<String>,
    pub confirmed_at: chrono::DateTime<chrono::Utc>,
    pub last_seen_at: chrono::DateTime<chrono::Utc>,
}

impl AppState {
    /// A snapshot of the fleet. Cloned rather than held under the lock,
    /// so a slow request cannot block a config save.
    pub async fn printers(&self) -> Vec<PrinterConfig> {
        self.printers.read().await.clone()
    }

    /// Is this a printer we actually manage? Guards every path that
    /// takes a printer id from the client.
    pub async fn has_printer(&self, id: &str) -> bool {
        self.printers.read().await.iter().any(|p| p.id == id)
    }

    /// One printer's configuration, cloned.
    pub async fn printer(&self, id: &str) -> Option<PrinterConfig> {
        self.printers.read().await.iter().find(|p| p.id == id).cloned()
    }

    /// The latest telemetry frame for a printer, parsed. `None` while a
    /// printer has never reported — which is itself the answer to
    /// "can I drive this machine right now".
    pub async fn telemetry_of(&self, id: &str) -> Option<serde_json::Value> {
        let raw = self.telemetry.read().await.get(id).cloned()?;
        serde_json::from_str(&raw).ok()
    }

    /// Every frame we hold, for the WebSocket's opening burst.
    pub async fn telemetry_frames(&self) -> Vec<String> {
        self.telemetry.read().await.values().cloned().collect()
    }

    /// When this printer was last seen doing something, if it has been
    /// seen at all since this process started.
    pub async fn printer_activity_at(&self, id: &str) -> Option<DateTime<Utc>> {
        self.printer_activity.read().await.get(id).map(|a| a.at)
    }

    /// When an idle booking on this printer would be released, given the
    /// slot's start, the last time the booking itself was touched, and
    /// the threshold in force.
    ///
    /// The **same arithmetic the sweep uses**, so the countdown on a
    /// booking card and the sweep that enforces it cannot disagree —
    /// the standing arrangement `slot_minutes_for`/`suggestedMinutes()`
    /// draws. `None` when the feature is off.
    pub async fn idle_release_at(
        &self,
        printer_id: &str,
        start_time: DateTime<Utc>,
        idle_clock_at: Option<DateTime<Utc>>,
        minutes: i64,
    ) -> Option<DateTime<Utc>> {
        if minutes <= 0 {
            return None;
        }
        let since = [self.started_at, start_time]
            .into_iter()
            .chain(self.printer_activity_at(printer_id).await)
            .chain(idle_clock_at)
            .max()?;
        Some(since + chrono::Duration::minutes(minutes))
    }

    /// Queue a machine to be switched off as soon as it is safe to.
    ///
    /// Replaces any entry already there: the newest cancellation is the
    /// one whose identity should be on the audit row.
    pub async fn queue_power_off(&self, printer_id: &str, pending: PendingPowerOff) {
        tracing::info!(
            printer = %printer_id, plug = %pending.plug_id,
            "queued a power-off for when the machine is cool"
        );
        self.pending_power_off
            .write()
            .await
            .insert(printer_id.to_string(), pending);
    }

    /// Forget a queued power-off, because something has happened that
    /// means the machine is wanted after all — somebody checked in on
    /// it, or an administrator worked its switch by hand.
    pub async fn drop_power_off(&self, printer_id: &str, why: &str) {
        if self
            .pending_power_off
            .write()
            .await
            .remove(printer_id)
            .is_some()
        {
            tracing::info!(printer = %printer_id, why, "dropped a queued power-off");
        }
    }

    /// Is this machine waiting to be switched off? Read by the
    /// reservations list so a card can say so.
    pub async fn power_off_pending(&self, printer_id: &str) -> bool {
        self.pending_power_off.read().await.contains_key(printer_id)
    }

    /// Whether the upload-and-print feature is currently on.
    pub async fn files_enabled(&self) -> bool {
        *self.files_enabled.read().await
    }

    /// Turn the upload-and-print feature on or off.
    ///
    /// Written to the config file first, for the same reason
    /// [`Self::replace_printers`] does: if the write fails nothing has
    /// changed, and a restart can never disagree with what the
    /// administrator was just shown.
    pub async fn set_files_enabled(&self, enabled: bool) -> Result<()> {
        config::write_files_enabled(&self.config.path, enabled)?;
        *self.files_enabled.write().await = enabled;
        tracing::info!(enabled, "upload-and-print switched");
        Ok(())
    }

    // -----------------------------------------------------------------
    // Notifications
    // -----------------------------------------------------------------

    /// Whether e-mail notifications are currently being sent. Never, while
    /// [`notify::SES_AVAILABLE`] keeps the feature dormant.
    pub async fn notifications_enabled(&self) -> bool {
        notify::SES_AVAILABLE && *self.notifications_enabled.read().await
    }

    /// Turn e-mail notifications on or off.
    ///
    /// Same contract as [`Self::set_files_enabled`]: the file is written
    /// before the in-memory value moves, so a failed write changes
    /// nothing and a restart can never disagree with the settings page.
    pub async fn set_notifications_enabled(&self, enabled: bool) -> Result<()> {
        if enabled && !notify::SES_AVAILABLE {
            anyhow::bail!("AWS e-mail sending is not available in this build.");
        }
        config::write_notifications_enabled(&self.config.path, enabled)?;
        *self.notifications_enabled.write().await = enabled;
        tracing::info!(enabled, "notifications switched");
        Ok(())
    }

    /// Queue one notification, if notifications are on.
    ///
    /// The single door every caller goes through, so that the switch is
    /// checked in one place rather than at each of a dozen call sites —
    /// the same standing arrangement as `may_control`. Silent when off,
    /// and never an error: a notification that cannot be queued must not
    /// fail the booking that caused it.
    pub async fn notify(&self, mail: notify::Mail) {
        if !self.notifications_enabled().await {
            return;
        }
        notify::queue(&self.db, mail).await;
    }

    /// Queue one notification for every administrator who has an
    /// address, which is all of them — `auth.admins` *is* a list of
    /// addresses.
    pub async fn notify_admins(&self, make: impl Fn(&str) -> notify::Mail) {
        if !self.notifications_enabled().await {
            return;
        }
        let links = self.admin_links().await;
        let recipients: Vec<(String, Option<String>)> = self
            .admins()
            .await
            .into_iter()
            .map(|address| {
                let oid = links.get(&address.to_lowercase()).map(|l| l.oid.clone());
                (address, oid)
            })
            .collect();
        notify::queue_many(&self.db, &recipients, make).await;
    }

    // -----------------------------------------------------------------
    // Administrators
    // -----------------------------------------------------------------

    /// The admin list as it stands, by e-mail address.
    pub async fn admins(&self) -> Vec<String> {
        self.admins.read().await.clone()
    }

    /// Every listed address whose `oid` has been seen.
    pub async fn admin_links(&self) -> HashMap<String, AdminLink> {
        self.admin_links.read().await.clone()
    }

    // -----------------------------------------------------------------
    // The directory
    // -----------------------------------------------------------------

    /// Note that this person has been here.
    ///
    /// Called on every authenticated request, which is why the first
    /// thing it does is decide not to write. Two guards and a cache:
    ///
    ///   * an identity with **neither an address nor a name** is not a
    ///     person we have learned anything about — `none` mode's
    ///     `dev_identity`, in practice — and recording it would put a
    ///     configuration string in a column of object ids;
    ///   * an identity whose **id is its own address** is from before
    ///     the token cutover (0005-0007) and names no object id, so
    ///     there is nothing here to pair;
    ///   * anything already on file exactly as it stands, and written
    ///     within [`SEEN_REFRESH`], is skipped — so the steady state is
    ///     no query at all.
    ///
    /// A failure is a shrug. The directory makes the interface show a
    /// name instead of an address; nothing depends on it being written,
    /// and a database hiccup must not cost somebody a page load.
    pub async fn note_person(&self, identity: &auth::Identity) {
        if identity.email.is_none() && identity.display_name.is_none() {
            return;
        }
        let email = identity.email.as_deref().map(str::to_ascii_lowercase);
        if email.as_deref().is_some_and(|e| identity.name.eq_ignore_ascii_case(e)) {
            return;
        }

        {
            let seen = self.seen_people.read().await;
            if seen.get(&identity.name).is_some_and(|had| {
                had.email.as_deref() == email.as_deref()
                    && had.display_name.as_deref() == identity.display_name.as_deref()
                    && had.written.elapsed() < SEEN_REFRESH
            }) {
                return;
            }
        }

        match routes::people::record(
            &self.db,
            &identity.name,
            email.as_deref(),
            identity.display_name.as_deref(),
        )
        .await
        {
            Ok(()) => {
                self.seen_people.write().await.insert(
                    identity.name.clone(),
                    SeenPerson {
                        email,
                        display_name: identity.display_name.clone(),
                        written: std::time::Instant::now(),
                    },
                );
            }
            Err(e) => tracing::warn!(error = %e, oid = %identity.name, "could not record a sign-in"),
        }
    }

    /// Decide whether this caller is an administrator, and record the
    /// `oid` behind their address the first time it can be seen.
    ///
    /// Two ways in, and both matter:
    ///
    ///   * the caller's **e-mail address** is on the operator's list.
    ///     This is the normal path and the one an operator reasons
    ///     about — addresses are what a person can read and type.
    ///   * the caller's **`oid`** is the one already recorded for an
    ///     address on the list. This is what keeps an administrator
    ///     working after their address is changed in Entra: the list
    ///     still names the old address, but the person behind it is the
    ///     same object id and this recognises them.
    ///
    /// The list stays the authority either way — take an address off it
    /// and the rights go, `admin_links` row included — so the `oid` path
    /// can only ever recognise somebody the operator has already named.
    ///
    /// `none` mode arrives with `is_admin` already true and is left
    /// alone; there is no identity provider to have an opinion about.
    async fn resolve_admin(&self, mut identity: auth::Identity) -> auth::Identity {
        if identity.is_admin {
            return identity;
        }

        let admins = self.admins.read().await.clone();
        let email = identity.email.as_deref().map(str::to_ascii_lowercase);

        // By address.
        if let Some(email) = email.as_deref() {
            if admins.iter().any(|a| a.eq_ignore_ascii_case(email)) {
                identity.is_admin = true;
                self.confirm_admin(email, &identity).await;
                return identity;
            }
        }

        // By the object id recorded for a listed address.
        let links = self.admin_links.read().await;
        let matched = admins.iter().any(|a| {
            links
                .get(&a.to_ascii_lowercase())
                .is_some_and(|link| link.oid == identity.name)
        });
        drop(links);

        if matched {
            identity.is_admin = true;
            tracing::debug!(
                oid = %identity.name,
                "administrator recognised by object id; their e-mail address has changed"
            );
        }
        identity
    }

    /// Record which `oid` answered to a listed address — the moment a
    /// pending entry becomes a confirmed one.
    ///
    /// Called on every admin request, so it does nothing at all in the
    /// common case: the row is already cached with this `oid`, and only
    /// `last_seen_at` would move. That is deliberately not written on
    /// every request — a timestamp accurate to the process lifetime is
    /// worth exactly one write per restart, not one per API call.
    async fn confirm_admin(&self, email: &str, identity: &auth::Identity) {
        // In `header` mode without token validation the "identity" is
        // the address itself, not an object id. Recording that would
        // make the settings page claim a confirmation it has not seen.
        if identity.name.eq_ignore_ascii_case(email) {
            return;
        }

        {
            let links = self.admin_links.read().await;
            if links
                .get(email)
                .is_some_and(|link| link.oid == identity.name
                    && link.display_name.as_deref() == identity.display_name.as_deref())
            {
                return;
            }
        }

        let row = sqlx::query_as::<_, (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>)>(
            "INSERT INTO admin_links (email, oid, display_name)
                  VALUES ($1, $2, $3)
             ON CONFLICT (email) DO UPDATE
                     SET oid = EXCLUDED.oid,
                         display_name = COALESCE(EXCLUDED.display_name, admin_links.display_name),
                         last_seen_at = NOW()
               RETURNING confirmed_at, last_seen_at",
        )
        .bind(email)
        .bind(&identity.name)
        .bind(identity.display_name.as_deref())
        .fetch_one(&self.db)
        .await;

        match row {
            Ok((confirmed_at, last_seen_at)) => {
                self.admin_links.write().await.insert(
                    email.to_owned(),
                    AdminLink {
                        oid: identity.name.clone(),
                        display_name: identity.display_name.clone(),
                        confirmed_at,
                        last_seen_at,
                    },
                );
                tracing::info!(%email, oid = %identity.name, "administrator confirmed");
            }
            // Not fatal: they are still an admin, the settings page just
            // keeps showing them as pending until the next sign-in.
            Err(e) => tracing::warn!(error = %e, %email, "could not record the administrator link"),
        }
    }

    /// Replace the admin list and persist it.
    ///
    /// Config file first, as everywhere else here: if the write fails
    /// nothing has changed and the caller reports it, so a restart can
    /// never disagree with what the operator was just shown.
    ///
    /// Links for addresses that have been removed go with them. Leaving
    /// them behind would keep an `oid` on file that grants nothing, and
    /// re-adding the address later should re-confirm rather than
    /// silently inherit whatever was recorded a year ago.
    pub async fn set_admins(&self, admins: Vec<String>) -> Result<()> {
        config::write_admins(&self.config.path, &admins)?;

        let keep: Vec<String> = admins.iter().map(|a| a.to_ascii_lowercase()).collect();
        if let Err(e) = sqlx::query("DELETE FROM admin_links WHERE email <> ALL($1)")
            .bind(&keep)
            .execute(&self.db)
            .await
        {
            tracing::warn!(error = %e, "could not prune admin links for removed addresses");
        }
        self.admin_links.write().await.retain(|email, _| keep.contains(email));

        *self.admins.write().await = admins;
        Ok(())
    }

    // -----------------------------------------------------------------
    // Booking switches
    // -----------------------------------------------------------------

    pub async fn reservation_flags(&self) -> config::ReservationFlags {
        self.reservation_flags.read().await.clone()
    }

    /// The one number the whole booking dialog turns on, read live.
    ///
    /// Kept as its own accessor because most callers want only this and
    /// cloning the material list to add a margin would be silly.
    pub async fn estimate_leeway_minutes(&self) -> i64 {
        self.reservation_flags.read().await.estimate_leeway_minutes
    }

    pub async fn set_reservation_flags(&self, flags: config::ReservationFlags) -> Result<()> {
        config::write_reservation_flags(&self.config.path, &flags)?;
        tracing::info!(
            auto_approve = flags.auto_approve,
            allow_custom_duration = flags.allow_custom_duration,
            leeway_minutes = flags.estimate_leeway_minutes,
            auto_release_unused = flags.auto_release_unused,
            auto_release_unused_minutes = flags.auto_release_unused_minutes,
            auto_release_idle = flags.auto_release_idle,
            auto_release_idle_minutes = flags.auto_release_idle_minutes,
            materials = flags.materials.len(),
            "booking rules changed"
        );
        *self.reservation_flags.write().await = flags;
        Ok(())
    }

    /// Persist a new fleet and bring the running monitors in line.
    ///
    /// The config file is written first: if that fails nothing has
    /// changed, and the caller reports the error. Only once it is safely
    /// on disk does the in-memory list move, so a restart can never
    /// disagree with what the operator was just shown.
    pub async fn replace_printers(
        &self,
        printers: Vec<PrinterConfig>,
        plugs: Vec<config::PlugConfig>,
        plug_links: &HashMap<String, Option<String>>,
    ) -> Result<()> {
        config::write_printers(&self.config.path, &printers, plug_links)?;

        *self.printers.write().await = printers.clone();
        self.supervisor.lock().await.reconcile(&printers);
        // A camera pointed at an address that is no longer this
        // printer's is worse than no camera at all.
        self.camera.reconcile(&printers).await;
        // And the mains switch is drawn inside a printer's own panel, so
        // a plug pointed at another machine has to move with the fleet.
        // `plugs` is the same list the caller validated, so the running
        // server ends up holding exactly what was written.
        if !plug_links.is_empty() {
            self.plugs.relink(plugs).await;
        }

        Ok(())
    }
}

/// The confirmed administrator links, from the database.
///
/// A failure here is not fatal: every listed address still grants admin
/// by address, which is the path essentially everyone takes. Only the
/// "confirmed" badge and the recognise-by-`oid` fallback are lost, and
/// both come back on the next sign-in.
async fn load_admin_links(db: &PgPool) -> HashMap<String, AdminLink> {
    let rows = sqlx::query_as::<_, (String, String, Option<String>,
                                    chrono::DateTime<chrono::Utc>,
                                    chrono::DateTime<chrono::Utc>)>(
        "SELECT email, oid, display_name, confirmed_at, last_seen_at FROM admin_links",
    )
    .fetch_all(db)
    .await;

    match rows {
        Ok(rows) => rows
            .into_iter()
            .map(|(email, oid, display_name, confirmed_at, last_seen_at)| {
                (email, AdminLink { oid, display_name, confirmed_at, last_seen_at })
            })
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "could not read admin_links; every entry will show as pending");
            HashMap::new()
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // rustls needs a crypto provider chosen before any TLS is set up,
    // and both sqlx and rumqttc pull it in.
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();

    // Bootstrap logging first so config errors are reported properly;
    // reconfigured below once the config says what level to use.
    let config = match Config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration error: {e:#}");
            std::process::exit(1);
        }
    };

    init_logging(&config.logging);
    config.warn_about_issues();

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        auth_mode = ?config.auth.mode,
        printers = config.printers.len(),
        "starting Scipla3D control server"
    );
    // Parses the compiled-in tables, so a corrupt file fails here rather
    // than the first time a printer reports something.
    tracing::info!("{}", errors::describe());

    let db = db::connect(&config.database).await?;
    tracing::info!("database connected and migrations applied");

    let user_id_pattern = Regex::new(&config.reservations.user_id_pattern)
        .context("invalid reservations.user_id_pattern")?;

    let (telemetry_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
    let (command_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
    let telemetry: bambu::TelemetrySnapshot = Default::default();

    let mut supervisor = bambu::PrinterSupervisor::new(
        telemetry_tx.clone(),
        command_tx.clone(),
        telemetry.clone(),
    );
    supervisor.reconcile(&config.printers);

    // Records what this machine can serve — the `[camera]` switch and
    // whether ffmpeg is installed — before any telemetry frame is built,
    // because the `camera` capability in those frames is what makes the
    // panel appear in the browser.
    let camera = camera::init(&config.camera).await;

    // The smart plugs. Built before `config` is moved into the state;
    // its poll loops are started once the state exists, below. It gets
    // the telemetry channel because a plug's state is pushed to the
    // browser on the same socket the printers use — the power toggle
    // lives in the printer control panel and has to correct itself when
    // somebody presses the button on the plug itself.
    let plugs = tapo::Plugs::new(&config.tapo, telemetry_tx.clone());

    let addr: SocketAddr = format!("{}:{}", config.server.bind, config.server.port)
        .parse()
        .context("server.bind / server.port do not form a valid socket address")?;

    // Build the token validator before `config` is moved into the state.
    // Its constructor restores the key set left on disk by the last run,
    // so the process can already identify callers before this warm-up
    // finishes — or at all, if Microsoft is unreachable right now, which
    // is exactly the state a Pi is in for the first seconds after a
    // power cut. The warm-up runs in the background and turns those
    // restored keys into confirmed-current ones.
    let token_validator = if config.auth.mode == config::AuthMode::Proxy {
        let tv = token::TokenValidator::new(
            &config.auth.entra_tenant_id,
            &config.auth.entra_client_id,
            config.auth.token_leeway_secs,
            Some(config.auth.jwks_cache_path.trim())
                .filter(|p| !p.is_empty())
                .map(std::path::PathBuf::from),
        );
        let warm = tv.clone();
        tokio::spawn(async move {
            if let Err(e) = warm.refresh().await {
                tracing::warn!(
                    error = %e,
                    "initial Entra JWKS load failed; any key set restored from disk is still in \
                     use, and this is retried on the first token naming a key it does not hold"
                );
            }
        });
        Some(tv)
    } else {
        None
    };

    // Which object ids have answered to the listed addresses so far.
    // Read once at startup rather than per request; `confirm_admin`
    // keeps it in step from then on.
    let admin_links = load_admin_links(&db).await;
    tracing::info!(
        listed = config.auth.admins.len(),
        confirmed = admin_links.len(),
        "administrators"
    );

    let state = Arc::new(AppState {
        printers: RwLock::new(config.printers.clone()),
        supervisor: Mutex::new(supervisor),
        files_enabled: RwLock::new(config.files.enabled),
        notifications_enabled: RwLock::new(config.notifications.enabled),
        admins: RwLock::new(config.auth.admins.clone()),
        admin_links: RwLock::new(admin_links),
        seen_people: RwLock::new(HashMap::new()),
        reservation_flags: RwLock::new(config::ReservationFlags {
            auto_approve: config.reservations.auto_approve,
            allow_custom_duration: config.reservations.allow_custom_duration,
            estimate_leeway_minutes: config.reservations.estimate_leeway_minutes,
            auto_release_unused: config.reservations.auto_release_unused,
            auto_release_unused_minutes: config.reservations.auto_release_unused_minutes,
            auto_release_idle: config.reservations.auto_release_idle,
            auto_release_idle_minutes: config.reservations.auto_release_idle_minutes,
            // Normalised once here rather than on every read, so the
            // dropdown and the server's own check see the same list even
            // if the file was hand-edited with a duplicate in it.
            materials: config::normalise_materials(&config.reservations.materials)
                .unwrap_or_else(|_| config.reservations.materials.clone()),
        }),
        token_validator,
        config,
        db,
        transfers: transfer::Transfers::new(telemetry_tx.clone()),
        telemetry_tx,
        command_tx,
        telemetry,
        user_id_pattern,
        camera,
        plugs,
        started_at: Utc::now(),
        printer_activity: RwLock::new(HashMap::new()),
        pending_power_off: RwLock::new(HashMap::new()),
    });

    state.plugs.spawn().await;
    spawn_cleanup(state.clone());
    spawn_idle_release(state.clone());
    notify::spawn_drain(state.clone());

    let app = routes::router(state.clone())
        // Auth wraps everything, including the static files: 導入方針 5.5
        // requires access to be restricted, and an unauthenticated admin
        // page would leak the fleet layout even without working APIs.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::middleware,
        ))
        // Access log (導入方針 5.1). Outside the auth layer, so rejected
        // requests are logged too.
        .layer(TraceLayer::new_for_http())
        .with_state(state)
        // Needed by the auth layer to see the peer address.
        .into_make_service_with_connect_info::<SocketAddr>();

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("could not bind {addr}"))?;

    tracing::info!(%addr, "listening");

    // Graceful, but bounded. `with_graceful_shutdown` waits for every
    // response still in flight, and two of ours never end on their own:
    // a camera stream and a WebSocket both stay open for as long as
    // somebody is watching. Waiting for those means waiting forever,
    // which systemd resolves at `TimeoutStopSec` with SIGKILL — no
    // clean database shutdown, and a twenty-second stall on every
    // deploy. Seen in the journal as "State 'stop-sigterm' timed out.
    // Killing." every time the service was restarted with a camera
    // open.
    //
    // So: let real requests finish, then stop regardless. A dropped
    // camera stream costs a viewer one reconnect.
    let (signalled, shutdown_started) = tokio::sync::oneshot::channel();
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            let _ = signalled.send(());
        })
        // `serve` is IntoFuture, not Future, and select! needs the
        // latter.
        .into_future();
    tokio::pin!(server);

    tokio::select! {
        result = &mut server => {
            result.context("server error")?;
            tracing::info!("shut down cleanly");
        }
        _ = async {
            let _ = shutdown_started.await;
            tokio::time::sleep(SHUTDOWN_GRACE).await;
        } => {
            tracing::warn!(
                seconds = SHUTDOWN_GRACE.as_secs(),
                "connections still open after the grace period — stopping anyway"
            );
        }
    }

    Ok(())
}

/// How long in-flight requests get after a SIGTERM. Comfortably inside
/// the unit's `TimeoutStopSec`, so systemd never has to use SIGKILL.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

// ---------------------------------------------------------------------

fn init_logging(cfg: &config::LoggingConfig) {
    use tracing_subscriber::{fmt, prelude::*, EnvFilter};

    // `SCIPLA3D_LOG` has already been folded into `cfg.level`; RUST_LOG
    // still wins, for one-off debugging without editing the config.
    let filter = EnvFilter::try_from_env("RUST_LOG")
        .unwrap_or_else(|_| EnvFilter::new(format!("scipla3d={0},tower_http=info,sqlx=warn", cfg.level)));

    let registry = tracing_subscriber::registry().with(filter);
    if cfg.json {
        registry.with(fmt::layer().json()).init();
    } else {
        registry.with(fmt::layer()).init();
    }
}

/// Housekeeping: drop expired reservations and over-age audit rows.
///
/// 導入方針 5.1 requires a defined log retention period; both windows
/// come from the config so the faculty's agreed value is the one used.
fn spawn_cleanup(state: Arc<AppState>) {
    let interval = Duration::from_secs(
        state.config.reservations.cleanup_interval_hours.max(1) * 3600,
    );

    tokio::spawn(async move {
        loop {
            let reservation_days = state.config.reservations.retention_days;
            if reservation_days > 0 {
                // RETURNING, not a bare DELETE: a booking may carry a
                // photograph of what came off the plate
                // (KUAS_3D_Printer_Requirements 1.3), and the row going
                // is what makes that file an orphan. The ids come back
                // so the files can go with them in the same pass.
                let result = sqlx::query_scalar::<_, uuid::Uuid>(
                    "DELETE FROM reservations
                      WHERE end_time < NOW() - ($1 || ' days')::INTERVAL
                      RETURNING id",
                )
                .bind(reservation_days.to_string())
                .fetch_all(&state.db)
                .await;

                match result {
                    Ok(gone) => {
                        let photos = state.config.spool_dir().join("photos");
                        for id in &gone {
                            // Missing is the normal case — most bookings
                            // have no photo — so a failure to remove one
                            // is a shrug, not an error.
                            let _ = tokio::fs::remove_file(photos.join(id.to_string())).await;
                        }
                        tracing::info!(
                            removed = gone.len(),
                            older_than_days = reservation_days,
                            "reservation cleanup complete"
                        );
                    }
                    Err(e) => tracing::error!(error = %e, "reservation cleanup failed"),
                }
            }

            let audit_days = state.config.logging.audit_retention_days;
            if audit_days > 0 {
                let result = sqlx::query(
                    "DELETE FROM audit_log WHERE at < NOW() - ($1 || ' days')::INTERVAL",
                )
                .bind(audit_days.to_string())
                .execute(&state.db)
                .await;

                match result {
                    Ok(r) => tracing::info!(
                        removed = r.rows_affected(),
                        older_than_days = audit_days,
                        "audit log cleanup complete"
                    ),
                    Err(e) => tracing::error!(error = %e, "audit log cleanup failed"),
                }
            }

            sweep_spool(&state).await;
            // After the spool, never before: this reads the ledger the
            // sweep above has just pruned.
            sweep_printer_cards(&state).await;

            tokio::time::sleep(interval).await;
        }
    });
}

/// How often the idle-release sweep looks, and therefore how finely it
/// can tell when a machine stopped printing.
///
/// A minute is far below any threshold worth setting — the setting is in
/// tens of minutes — and it is what bounds the sampling error: a print
/// that started and finished entirely between two ticks would go
/// unseen, and no print is that short.
const IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Give a booking back when nobody uses the machine.
///
/// **Two independent rules, each a switch with its own number**, and
/// which one a booking is under is decided by `started_at`:
///
///   * `reservations.auto_release_unused` / `_minutes` — a slot **nobody
///     checked into** whose machine has done nothing. The case it exists
///     for is a booking not turned up for: on a nine-machine fleet that
///     holds a printer for its whole window while somebody stands next
///     to it unable to book one. It closes the row `released`.
///   * `reservations.auto_release_idle` / `_minutes` — a slot somebody
///     **did** check into and then stopped using. It closes the row
///     `completed`, because that slot *was* used: the machine is handed
///     back the same way, and the §1.3 report is still owed on it.
///
/// They used to be one number with a tick-box under it forcing both to
/// the same value, which meant a workshop wanting a short no-show timer
/// and a long attended one could not say so. Both default off — each
/// takes a booking away from somebody, so each is switched on
/// deliberately.
///
/// Rather than hooking the telemetry writer, this samples the same
/// snapshot the rest of the server reads. Each tick records which
/// machines are printing *now*; a booking is released when its printer
/// has not been printing since the later of three instants:
///
///   * the **slot's start** — idleness before it began is not this
///     booking's;
///   * the **last time that machine was seen printing**;
///   * this **process's own start**, which is what stops a restart
///     releasing a fleet's worth of bookings in its first minute,
///     having observed nothing yet.
///
/// **A printer that is not online is idle**, and that is the point of
/// the rule rather than a gap in it: a machine somebody switched off, or
/// one that never came up, is not printing anybody's job, and holding a
/// slot open on it costs the person standing next to it a booking. It
/// used to be exempt, on the reasoning that an unreachable machine is a
/// fault rather than a no-show; a fault is a reason to release the slot
/// too, and an admin can always book the machine back.
///
/// The one thing `online` still decides is what counts as *printing*.
/// `gcode_state` is deliberately kept when the link drops — an operator
/// wants to see what was running — so a machine powered off mid-print
/// reports `busy` for ever. Taking that at face value would exempt
/// exactly the case this change is for, so a printer counts as printing
/// only while it is online **and** busy.
///
/// ## Two things reset the clock that did not
///
/// **Any change in what the machine reports**, not only a print. The
/// third instant used to be "last seen printing", which meant that a
/// person standing at the panel loading filament, a job preparing, a job
/// finishing, or a printer rejoining the network all counted as nothing
/// happening. It is now the last change in `(online, status)` — the
/// frame's own status word, the one the fleet is coloured by. Deliberately
/// *not* the whole frame: a nozzle temperature and a progress percentage
/// change every few seconds on a machine nobody is near, and reading
/// those as activity would mean the release never fired at all.
///
/// **And touching the booking**, through `reservations.idle_clock_at`
/// (migration 0020). Without it, re-approving a released slot released
/// it again inside a minute — every time, because nothing an
/// administrator did moved any of the three instants and the sweep found
/// the same idle machine it had found a minute earlier. Every write that
/// says somebody is engaged with the booking stamps it: an approval, an
/// extension, a share, a check-in, and the Reset button on the card.
///
/// ## It also drains the queued power-offs
///
/// Cancelling a running booking stops the print and asks for the machine
/// to be switched off — which cannot happen at that moment, because a
/// printer that has just stopped printing has a 200 °C hotend and
/// cutting mains there cooks the heatbreak. The request waits in
/// [`AppState::pending_power_off`] and this loop retries it under the
/// same interlock the switch itself uses, so "not connected" **holds**
/// the power-off rather than forcing it. It is dropped if the machine
/// goes back to work, and abandoned after [`POWER_OFF_WINDOW`].
///
/// It lives here rather than in a task of its own because the two want
/// exactly the same tick: a snapshot of the fleet, once a minute.
fn spawn_idle_release(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(IDLE_SWEEP_INTERVAL).await;

            let flags = state.reservation_flags().await;
            // Two independent rules, each with its own switch and its
            // own number: one for a slot nobody checked into, one for a
            // slot somebody did and then left the machine idle. Which
            // one applies to a booking is decided per row, by
            // `started_at`.
            let unused_on = flags.auto_release_unused;
            let idle_on = flags.auto_release_idle;
            let now = Utc::now();

            // Record what the fleet is doing whether or not the feature
            // is on, so switching it on does not immediately release
            // every booking on a fleet it has never observed.
            let mut printing: HashSet<String> = HashSet::new();
            let mut known: HashSet<String> = HashSet::new();
            for printer in state.printers().await {
                let Some(frame) = state.telemetry_of(&printer.id).await else {
                    continue;
                };
                // Every machine in the fleet counts, online or not: a
                // printer that is switched off is not printing anybody's
                // job either. `known` is therefore "is this a printer we
                // have at all", which keeps a booking on an id that has
                // since left `config.toml` from being swept.
                known.insert(printer.id.clone());

                let online = frame.get("online").and_then(serde_json::Value::as_bool) == Some(true);
                let busy = frame.get("busy").and_then(serde_json::Value::as_bool) == Some(true);
                let status = frame
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();

                // Activity is a *change*, so a machine sitting in one
                // state does not keep resetting its own clock. A printer
                // seen for the first time is recorded without being
                // counted as having just done something — its `at` is
                // the process start, which is the floor anyway.
                {
                    let mut seen = state.printer_activity.write().await;
                    match seen.get_mut(&printer.id) {
                        Some(prev) if prev.signature == (online, status.clone()) => {}
                        Some(prev) => {
                            prev.signature = (online, status.clone());
                            prev.at = now;
                        }
                        None => {
                            seen.insert(
                                printer.id.clone(),
                                PrinterActivity {
                                    signature: (online, status.clone()),
                                    at: state.started_at,
                                },
                            );
                        }
                    }
                }

                // Printing means online *and* busy. `gcode_state` is
                // kept when the link drops so the panel can still show
                // what was running, which means `busy` latches true on a
                // machine powered off mid-print — and reading that as
                // "still printing" would exempt the very case this rule
                // is for.
                if online && busy {
                    printing.insert(printer.id.clone());
                }
            }

            drain_power_offs(&state, &printing, now).await;
            // Independent of both automatic releases: this one is about
            // the clock on the booking, not about an idle machine, and
            // it runs whether or not either of them is switched on.
            sweep_out_of_time(&state, &printing, now).await;

            // Both rules off: there is nothing for the ledger read
            // below to find. The out-of-time sweep above has already
            // run, because that one is the booking's own clock rather
            // than an optional rule.
            if !unused_on && !idle_on {
                continue;
            }

            let live = sqlx::query_as::<_, (uuid::Uuid, String, String, Option<String>, DateTime<Utc>, DateTime<Utc>, Option<DateTime<Utc>>, Option<DateTime<Utc>>)>(
                "SELECT id, printer_id, user_name, user_email, start_time, end_time,
                        idle_clock_at, started_at
                   FROM reservations
                  WHERE status = 'approved'
                    AND start_time <= NOW()
                    AND end_time    > NOW()",
            )
            .fetch_all(&state.db)
            .await;

            let live = match live {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::error!(error = %e, "idle-release sweep could not read the ledger");
                    continue;
                }
            };

            for (id, printer_id, owner, owner_email, start_time, end_time, idle_clock_at, started_at)
                in live
            {
                // Printing now, or a booking on a printer that is not
                // in the fleet any more: neither is an unused booking.
                if printing.contains(&printer_id) || !known.contains(&printer_id) {
                    continue;
                }
                // Which of the two rules this booking is under, and
                // whether that one is switched on at all. `started_at`
                // is the whole test: it is stamped by check-in, which is
                // also what switched the machine's mains on.
                let attended = started_at.is_some();
                let (rule_on, minutes) = if attended {
                    (idle_on, flags.auto_release_idle_minutes)
                } else {
                    (unused_on, flags.auto_release_unused_minutes)
                };
                if !rule_on || minutes <= 0 {
                    continue;
                }

                let idle_since = [state.started_at, start_time]
                    .into_iter()
                    .chain(state.printer_activity_at(&printer_id).await)
                    .chain(idle_clock_at)
                    .max()
                    .unwrap_or(now);
                let idle_for = (now - idle_since).num_minutes();
                if idle_for < minutes {
                    continue;
                }

                // Nothing is printing here by definition — the sweep
                // skipped every machine that is — so this is never
                // `out_of_time`: either nobody came (`released`) or
                // somebody came, used the slot and left it idle, which
                // is a slot that *was* used and therefore `completed`,
                // with the §1.3 report still owed on it.
                let status = closing_status(attended, false);

                // `AND status = 'approved'` again: the sweep read the
                // ledger a moment ago and somebody may have approved,
                // voided or cancelled since.
                let released = sqlx::query(
                    "UPDATE reservations SET status = $2, requested_end_time = NULL,
                            ended_at = LEAST(end_time, GREATEST(start_time, NOW())),
                            -- Migration 0023: the home page keeps this
                            -- booking for a day from here, so its owner
                            -- finds out the machine was taken back.
                            status_changed_at = NOW()
                      WHERE id = $1 AND status = 'approved'",
                )
                .bind(id)
                .bind(status)
                .execute(&state.db)
                .await;

                match released {
                    Ok(r) if r.rows_affected() == 0 => {}
                    Ok(_) => {
                        // The machine, second. A booking somebody had
                        // checked into left a printer powered on, and
                        // releasing the slot without switching it off
                        // would leave exactly the machine this rule
                        // exists to hand back: on, hot and nobody's.
                        // Nothing is printing here by definition — the
                        // sweep skipped every machine that is — so the
                        // stop half never fires, and it is the same call
                        // anyway so the two endings cannot drift.
                        let identity = system_identity();
                        let (stopped, powering_off) = release_machine_for(
                            &state,
                            &identity,
                            id,
                            &printer_id,
                            attended,
                            false,
                            "idle_release",
                            "reservation.release",
                            now,
                        )
                        .await;
                        tracing::info!(
                            reservation = %id, printer = %printer_id, idle_for, powering_off,
                            status, "closed an idle booking"
                        );
                        audit::record(
                            &state.db,
                            &identity,
                            // Which of the two the log says, because the
                            // point of having both words is that the
                            // record says what ended the slot: nobody
                            // came, or somebody came and stopped using
                            // the machine.
                            if attended {
                                audit::action::RESERVATION_AUTO_COMPLETE
                            } else {
                                audit::action::RESERVATION_RELEASE
                            },
                            Some(&id.to_string()),
                            Some(serde_json::json!({
                                "printer_id": printer_id,
                                "owner": owner,
                                "status": status,
                                "idle_minutes": idle_for,
                                "threshold_minutes": minutes,
                                "checked_in": attended,
                                "stopped_print": stopped,
                                "powering_off": powering_off,
                            })),
                            audit::Outcome::Ok,
                        )
                        .await;

                        // The booking was taken back by a timer, not by
                        // a person, so nothing on the site would ever
                        // have told its owner. This is the only
                        // notification here that is not the answer to
                        // something somebody asked for, and it is the
                        // one most worth sending.
                        let address = owner_email
                            .clone()
                            .or_else(|| owner.contains('@').then(|| owner.clone()));
                        if let Some(address) = address {
                            // Two endings, two letters. An unused slot
                            // is simply given back; an attended one is
                            // closed with the report still owed, and the
                            // mail is the only thing that will say so to
                            // somebody who has already walked away.
                            let (subject, body) = if attended {
                                notify::templates::reservation_idle_completed(
                                    &state.config.server.public_url,
                                    &printer_id,
                                    start_time,
                                    end_time,
                                    idle_for,
                                    powering_off,
                                )
                            } else {
                                notify::templates::reservation_released(
                                    &state.config.server.public_url,
                                    &printer_id,
                                    start_time,
                                    end_time,
                                    idle_for,
                                    powering_off,
                                )
                            };
                            state
                                .notify(notify::Mail {
                                    kind: if attended {
                                        "reservation.idle_completed".into()
                                    } else {
                                        "reservation.released".into()
                                    },
                                    to_email: address,
                                    to_oid: Some(owner.clone()),
                                    subject,
                                    body,
                                    reservation_id: Some(id),
                                    printer_id: Some(printer_id.clone()),
                                })
                                .await;
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, reservation = %id, "could not release a booking");
                    }
                }
            }
        }
    });
}

/// The status a sweep closes a booking into: `released`, `completed` or
/// `out_of_time`.
///
/// Two facts decide it, and between them they say what actually happened
/// at the machine — which is the whole reason these are three words and
/// not one.
///
///   * **`attended`** is `started_at.is_some()`: did anybody check in?
///     Check-in is what switches the mains on (§1.2), so a slot with no
///     check-in is a slot in front of a dark printer. Nothing was
///     printed, nothing was used, nobody owes a report — `released`, the
///     word that has always meant an unused slot.
///   * **`printing`** is the machine actually printing at the moment the
///     sweep closed it — `online` **and** `busy`, the same test the rest
///     of this loop uses. Only then did the system have to reach into
///     somebody's session and stop a running job: that is
///     `out_of_time`, and it is the *only* thing that word now means.
///     It used to mean "checked in and the slot ran out", which covered
///     the ordinary case of somebody finishing at 15:55 on a 16:00 slot
///     and reading, to them, as a telling-off for nothing.
///   * Checked in and **not** printing is a slot that was used and then
///     simply ended. The machine is handed back the same way, but the
///     session itself was unremarkable, so the booking is `completed` —
///     with **no completion report on it**, which the card then asks
///     for. §1.3's record is still owed; it is the ending that was
///     ordinary, not the paperwork.
///
/// Pure, so `cargo test` covers the table without a database or a fleet.
pub fn closing_status(attended: bool, printing: bool) -> &'static str {
    match (attended, printing) {
        (false, _) => "released",
        (true, true) => "out_of_time",
        (true, false) => "completed",
    }
}

/// What a booking's ending does to its machine, wherever the ending came
/// from.
///
/// Two sweeps end bookings without anybody pressing anything — the idle
/// release and the out-of-time close — and both owe the fleet the same
/// two things the booker's own Cancel and Register-completion do: **stop
/// what is on the plate**, and **switch the mains off once it is cool**.
/// A slot that ends while its machine is left powered is the case §1.2
/// and §1.3 exist to prevent, and it does not stop being that case
/// because a timer rather than a person ended it.
///
/// `attended` is `started_at.is_some()`, which is the only thing that
/// says whether this system ever switched that machine on. A booking
/// nobody checked into leaves a dark printer: a plug reading `on` under
/// it belongs to somebody else's doing, and cutting it would be this
/// system reaching past its own booking.
///
/// The power-off goes through [`AppState::queue_power_off`] rather than
/// the switch, so the interlock in [`drain_power_offs`] holds it until
/// the hotend is cool and drops it entirely if the machine goes back to
/// work. Returns what actually happened, for the audit row and the mail.
async fn release_machine_for(
    state: &Arc<AppState>,
    identity: &auth::Identity,
    id: uuid::Uuid,
    printer_id: &str,
    attended: bool,
    printing: bool,
    via: &'static str,
    reason: &'static str,
    now: DateTime<Utc>,
) -> (bool, bool) {
    if !attended {
        return (false, false);
    }

    let mut stopped = false;
    if printing {
        match state.command_tx.send(bambu::PrinterCommand {
            printer_id: printer_id.to_string(),
            command: bambu::CommandType::Stop,
        }) {
            Ok(_) => {
                stopped = true;
                audit::record(
                    &state.db,
                    identity,
                    audit::action::PRINTER_STOP,
                    Some(printer_id),
                    Some(serde_json::json!({
                        "reason": reason,
                        "reservation_id": id.to_string(),
                    })),
                    audit::Outcome::Ok,
                )
                .await;
            }
            Err(e) => {
                // No monitor task for this printer. The booking is
                // closed either way; the print is not stopped, and the
                // log must not say it was.
                tracing::error!(
                    printer = %printer_id, error = %e, reason,
                    "no monitor task to receive the stop for a booking the system ended"
                );
                audit::record(
                    &state.db,
                    identity,
                    audit::action::PRINTER_STOP,
                    Some(printer_id),
                    Some(serde_json::json!({
                        "reason": reason,
                        "reservation_id": id.to_string(),
                    })),
                    audit::Outcome::Error,
                )
                .await;
            }
        }
    }

    let mut powering_off = false;
    if let Some(plug) = state.plugs.view_for_printer(printer_id).await {
        if plug.on == Some(true) {
            state
                .queue_power_off(
                    printer_id,
                    PendingPowerOff {
                        plug_id: plug.id.clone(),
                        via,
                        reservation_id: Some(id),
                        identity: identity.clone(),
                        queued_at: now,
                    },
                )
                .await;
            powering_off = true;
        }
    }

    (stopped, powering_off)
}

/// Close the bookings whose time has run out, and take the machine back.
///
/// The schedule's whole promise is that a printer belongs to one booking
/// at a time, and until this existed nothing kept it past the end of a
/// slot: a booking somebody had checked into stayed `approved` with its
/// end in the past, kept the controls for `control_grace_minutes`, and a
/// print started in its last ten minutes ran on into the next person's
/// window on a machine they could not stop. **There should be no case
/// where a printer is in use outside a reservation**, so the slot's end
/// is enforced rather than merely recorded.
///
/// Which of **three** closing statuses a slot ends in is
/// [`closing_status`]'s decision, off two facts — did anybody check in,
/// and was the machine printing when the clock ran out:
///
///   * **never checked in ⇒ `released`.** The machine was never
///     switched on, so there is nothing to stop and nothing to switch
///     off; the slot simply went unused, which is the word `released`
///     already meant.
///   * **checked in, printing ⇒ `out_of_time`.** This is the only thing
///     that word means now: the system had to reach into a running job
///     and stop it. The print is stopped under the same conditions
///     `cancel` stops one, and the mains are queued through
///     [`AppState::queue_power_off`] so that the hotend cools before the
///     switch — the interlock in `drain_power_offs` decides when, and a
///     machine that has gone back to work drops the request entirely.
///   * **checked in, idle ⇒ `completed`.** Somebody used the slot and
///     finished inside it; the clock running out is bookkeeping, not an
///     incident, and calling that "out of time" told a person who did
///     everything right that they had overrun. The machine is handed
///     back exactly the same way. **No completion report is written** —
///     `completed_at` stays null — so the card keeps asking for one, and
///     the report stays fileable until it is.
///
/// Deliberately **no grace**, and there is no longer one to have:
/// `control_grace_minutes` is deleted — from `may_control`, from
/// `holds_machine_now`, from the settings payload and from the config —
/// so the controls end with the slot at both ends. What is left
/// afterwards is the paperwork: the §1.3 report, for a day
/// (`COMPLETION_WINDOW`), reaching no machine. The sweep's minute of
/// granularity is the only slack there is.
///
/// `out_of_time` is closed but still reportable (`REPORTABLE_CLOSED` in
/// `routes/reservations.rs`): the slot was used, §1.3 wants to know how
/// it went, and the system ending it is not a reason to lose the record.
async fn sweep_out_of_time(state: &Arc<AppState>, printing: &HashSet<String>, now: DateTime<Utc>) {
    let expired = sqlx::query_as::<_, (uuid::Uuid, String, String, Option<String>, DateTime<Utc>, DateTime<Utc>, Option<DateTime<Utc>>)>(
        "SELECT id, printer_id, user_name, user_email, start_time, end_time, started_at
           FROM reservations
          WHERE status = 'approved'
            AND end_time <= NOW()",
    )
    .fetch_all(&state.db)
    .await;

    let expired = match expired {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "out-of-time sweep could not read the ledger");
            return;
        }
    };

    for (id, printer_id, owner, owner_email, start_time, end_time, started_at) in expired {
        let attended = started_at.is_some();
        let busy = printing.contains(&printer_id);
        let status = closing_status(attended, busy);

        // `AND status = 'approved'` again: the read above is a moment
        // old, and the booking may have been completed, cancelled or
        // voided since. `ended_at` is clamped into the slot exactly as
        // every other closing path clamps it, which here means the
        // slot's own end.
        let closed = sqlx::query(
            "UPDATE reservations
                SET status = $2, requested_end_time = NULL,
                    ended_at = LEAST(end_time, GREATEST(start_time, NOW())),
                    status_changed_at = NOW()
              WHERE id = $1 AND status = 'approved'",
        )
        .bind(id)
        .bind(status)
        .execute(&state.db)
        .await;

        match closed {
            Ok(r) if r.rows_affected() == 0 => continue,
            Ok(_) => {}
            Err(e) => {
                tracing::error!(error = %e, reservation = %id, "could not close a booking that ran out of time");
                continue;
            }
        }

        let identity = system_identity();

        // The row first, the machine second — the same order `cancel`
        // uses, so a failed update can never have already ended a print
        // for a booking that is still live.
        let (stopped, powering_off) = release_machine_for(
            state,
            &identity,
            id,
            &printer_id,
            attended,
            busy,
            "out_of_time",
            "reservation.out_of_time",
            now,
        )
        .await;

        tracing::info!(
            reservation = %id, printer = %printer_id, status, stopped, powering_off,
            "closed a booking whose time ran out"
        );
        audit::record(
            &state.db,
            &identity,
            match status {
                "out_of_time" => audit::action::RESERVATION_OUT_OF_TIME,
                "completed" => audit::action::RESERVATION_AUTO_COMPLETE,
                _ => audit::action::RESERVATION_RELEASE,
            },
            Some(&id.to_string()),
            Some(serde_json::json!({
                "printer_id": printer_id,
                "owner": owner,
                "status": status,
                // Which of the three this was, in the log rather than
                // inferred from the status by whoever reads it.
                "checked_in": attended,
                "was_printing": busy,
                "start_time": start_time,
                "end_time": end_time,
                "stopped_print": stopped,
                "powering_off": powering_off,
            })),
            audit::Outcome::Ok,
        )
        .await;

        // Nobody pressed anything, so nothing on the site would ever
        // have told the owner their slot is over and their machine is
        // going off.
        //
        // Only for a slot that ended recently. A booking re-approved
        // long after its window, or a backlog found after the service
        // was down for a day, is history being tidied up — telling
        // somebody in November that their September slot has run out is
        // noise, and a burst of it is what `notify.enabled` defaulting
        // off exists to prevent. Migration 0027 closed the backlog that
        // existed when this shipped for the same reason.
        if now - end_time > chrono::Duration::hours(24) {
            continue;
        }
        let address = owner_email
            .clone()
            .or_else(|| owner.contains('@').then(|| owner.clone()));
        if let Some(address) = address {
            let (subject, body) = match status {
                // A print was stopped mid-job: that is news, and the
                // plate has something on it that has to come off.
                "out_of_time" => notify::templates::reservation_out_of_time(
                    &state.config.server.public_url,
                    &printer_id,
                    start_time,
                    end_time,
                    stopped,
                ),
                // Used and ended without drama, and the report is owed.
                "completed" => notify::templates::reservation_slot_completed(
                    &state.config.server.public_url,
                    &printer_id,
                    start_time,
                    end_time,
                    powering_off,
                ),
                _ => notify::templates::reservation_unused(
                    &state.config.server.public_url,
                    &printer_id,
                    start_time,
                    end_time,
                ),
            };
            state
                .notify(notify::Mail {
                    kind: match status {
                        "out_of_time" => "reservation.out_of_time".into(),
                        "completed" => "reservation.slot_completed".into(),
                        _ => "reservation.unused".into(),
                    },
                    to_email: address,
                    to_oid: Some(owner.clone()),
                    subject,
                    body,
                    reservation_id: Some(id),
                    printer_id: Some(printer_id.clone()),
                })
                .await;
        }
    }
}

/// Switch off every machine that is waiting to be, and can safely be.
///
/// Queued by [`routes::reservations::cancel`]: stopping somebody's print
/// leaves a hot machine that nobody is coming back to, and the point of
/// tying power to attendance is that a printer is not left running for
/// hours after the person has gone. It cannot be done at the moment of
/// the cancellation — the hotend is at printing temperature and cutting
/// mains there stops the fan and cooks the filament in the heatbreak —
/// so it waits here.
///
/// Three outcomes per tick, and each is deliberate.
///
/// **Dropped** if the printer is printing again. Somebody has started a
/// job at the machine since, and a power-off queued by a cancellation
/// half an hour ago must not end it. This is checked before the
/// interlock, which would also refuse, because the difference matters:
/// the interlock says "not yet" and this says "not at all".
///
/// **Held** while [`power_off_block`] refuses. That includes
/// `Unverifiable` — a printer that is not answering — and holding rather
/// than forcing is the whole rule: the machine may be mid-print with a
/// dropped link, and a reading we cannot take is not permission. It is
/// the same conservatism the switch itself has, with the acknowledgement
/// removed, because there is nobody here to acknowledge anything.
///
/// **Abandoned** after [`POWER_OFF_WINDOW`], with a line in the log. A
/// machine still unreadable two hours later is not one to cut mains to
/// on the strength of a cancellation nobody remembers.
async fn drain_power_offs(state: &Arc<AppState>, printing: &HashSet<String>, now: DateTime<Utc>) {
    let pending: Vec<(String, PendingPowerOff)> = state
        .pending_power_off
        .read()
        .await
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    for (printer_id, entry) in pending {
        if printing.contains(&printer_id) {
            state.drop_power_off(&printer_id, "the machine is printing again").await;
            continue;
        }
        if now - entry.queued_at > POWER_OFF_WINDOW {
            tracing::warn!(
                printer = %printer_id, plug = %entry.plug_id,
                "abandoning a queued power-off: the machine never became safe to switch off"
            );
            state.drop_power_off(&printer_id, "it waited too long").await;
            continue;
        }

        // Nothing to do if somebody has already switched it off — at the
        // plug's own button, or from the administrator's toggle.
        match state.plugs.view_for_printer(&printer_id).await {
            Some(plug) if plug.on == Some(true) => {}
            Some(_) => {
                state.drop_power_off(&printer_id, "the plug is already off").await;
                continue;
            }
            None => {
                state.drop_power_off(&printer_id, "the printer has no plug any more").await;
                continue;
            }
        }

        let frame = state.telemetry_of(&printer_id).await;
        let transferring = state.transfers.is_busy(&printer_id).await;
        if let Some(block) = routes::plugs::power_off_block(frame.as_ref(), transferring) {
            tracing::debug!(
                printer = %printer_id, block = block.code(),
                "queued power-off is still waiting"
            );
            continue;
        }

        let detail = serde_json::json!({
            "plug": entry.plug_id,
            "on": false,
            "printer_id": printer_id,
            // The same field an immediate switch writes, carried from
            // whichever act queued this one.
            "via": entry.via,
            "reservation": entry.reservation_id,
            "waited_minutes": (now - entry.queued_at).num_minutes(),
        });
        match state.plugs.set_power(&entry.plug_id, false).await {
            Ok(_) => {
                tracing::info!(
                    printer = %printer_id, plug = %entry.plug_id,
                    waited_minutes = (now - entry.queued_at).num_minutes(),
                    "switched a cancelled booking's machine off once it had cooled"
                );
                audit::record(
                    &state.db,
                    &entry.identity,
                    audit::action::PLUG_POWER,
                    Some(&entry.plug_id),
                    Some(detail),
                    audit::Outcome::Ok,
                )
                .await;
                state.drop_power_off(&printer_id, "switched off").await;
            }
            Err(e) => {
                // Left queued: a plug that did not answer this minute
                // may answer the next, and the window bounds the retry.
                tracing::warn!(
                    printer = %printer_id, plug = %entry.plug_id, error = %e,
                    "a queued power-off failed; will retry"
                );
            }
        }
    }
}

/// The actor for something this server did on its own.
///
/// 導入方針 7.1 wants every operation attributable, and "the system, on
/// a timer" is an honest answer where inventing an administrator would
/// not be. `is_admin` is false: nothing here is a permission check, and
/// a row in the log claiming admin rights nobody exercised would be
/// misleading.
fn system_identity() -> auth::Identity {
    auth::Identity {
        name: "system".to_string(),
        email: None,
        display_name: Some("Scipla3D".to_string()),
        is_admin: false,
        remote_ip: "-".to_string(),
    }
}

/// Age out uploaded design data, and reconcile the spool with the ledger.
///
/// 導入方針 5.1 wants a defined retention period for what the system
/// keeps; the exception that allows uploads at all was granted on the
/// understanding that files do not accumulate forever. Retention counts
/// from the last time a file was printed, so something a student still
/// uses each week survives while a one-off does not.
///
/// The second half is the untidy but necessary part: a crash between
/// writing the bytes and inserting the row, or between deleting the row
/// and unlinking the file, leaves a file nobody owns. Those are
/// unattributable design data, which is exactly what 7.1 does not want
/// sitting on the disk, so they go too.
/// Age files off the printers' SD cards, using the spool ledger as the
/// authority.
///
/// The rule is one line: **a managed file with no row behind it does
/// not belong on a card.** Retention falls out of that for free —
/// [`sweep_spool`] has just deleted the expired rows, so their card
/// copies are orphans by the time this runs — and so does a file the
/// owner deleted from the site, which used to stay on the machine for
/// ever with nothing tracking it.
///
/// Three things keep this safe to run unattended:
///
/// * It touches **only** `files.printer_dir`, and does nothing at all
///   when that is empty. The card root is where people put their own
///   files by hand, and this must never be what deletes one.
/// * A file is removed only on a definite `COUNT(*) = 0`. A database
///   error is not permission to delete somebody's print.
/// * A printer that is unreachable, printing, or simply slow is skipped
///   and tried again next time. Nothing here is urgent.
async fn sweep_printer_cards(state: &Arc<AppState>) {
    let managed = state.config.files.printer_dir.trim_matches('/').to_owned();
    if managed.is_empty() {
        return;
    }
    // A ledger that is not this spool's owner would read every managed
    // file on every card as an orphan, exactly as it does on disk.
    if !sweep_may_delete(state).await {
        return;
    }

    for printer in state.printers().await.iter() {
        // A machine receiving a file is left alone entirely. The
        // sweeper opens a second FTPS session to list and delete, and
        // the firmware's server is one small embedded process — there
        // is nothing to gain from competing with an upload somebody is
        // waiting on.
        if state.transfers.is_busy(&printer.id).await {
            continue;
        }

        let busy = state
            .telemetry_of(&printer.id)
            .await
            .and_then(|f| f.get("busy").and_then(serde_json::Value::as_bool))
            == Some(true);

        if let Err(e) = sweep_one_card(state, printer, &managed, busy).await {
            tracing::debug!(printer = %printer.id, error = ?e, "card sweep skipped");
        }
    }
}

/// `busy` narrows what this does, it does not skip the machine.
///
/// Making the directory is safe at any time — it is one FTP command on
/// a connection this system opens mid-print anyway to list a card.
/// *Deleting* is not: an owner who removes a file from the site while
/// their print is running would otherwise have the copy the machine is
/// reading pulled out from under it. So a printing machine gets its
/// directory and keeps its files until the job is over.
async fn sweep_one_card(
    state: &Arc<AppState>,
    printer: &config::PrinterConfig,
    managed: &str,
    busy: bool,
) -> anyhow::Result<()> {
    let mut ftp = crate::ftps::Ftps::connect(&printer.ip, &printer.access_code).await?;

    // Make the directory rather than wait for the first upload to make
    // it, so a card that has just been formatted or swapped in already
    // has the shape this system expects. `MKD` on one that exists is a
    // no-op.
    if let Err(e) = ftp.ensure_dir(managed).await {
        tracing::debug!(printer = %printer.id, error = ?e, "could not create the managed directory");
    }

    if busy {
        ftp.quit().await;
        return Ok(());
    }

    let entries = ftp.list(managed).await;

    // Two levels, because an upload lands in its uploader's own
    // directory: `<managed>/<uploader>/<file>`, which is exactly what
    // the ledger's `stored_name` holds. Loose files directly under the
    // managed directory are the shape uploads had before that, and are
    // checked the same way — their rows still name them that way, so a
    // pre-existing card copy is not read as an orphan.
    let mut removed = 0usize;
    if let Ok(entries) = entries {
        for entry in entries {
            if entry.directory {
                let Ok(inner) = ftp.list(&format!("{managed}/{}", entry.name)).await else {
                    continue;
                };
                for file in inner.iter().filter(|e| !e.directory) {
                    let relative = format!("{}/{}", entry.name, file.name);
                    if remove_if_orphan(state, &mut ftp, printer, managed, &relative).await {
                        removed += 1;
                    }
                }
            } else if remove_if_orphan(state, &mut ftp, printer, managed, &entry.name).await {
                removed += 1;
            }
        }
    }

    ftp.quit().await;
    if removed > 0 {
        tracing::info!(printer = %printer.id, removed, "card cleanup complete");
    }
    Ok(())
}

/// Remove one card file if no `files` row names it, and say whether it
/// went. `relative` is the path under the managed directory, which is
/// what the ledger stores.
async fn remove_if_orphan(
    state: &Arc<AppState>,
    ftp: &mut crate::ftps::Ftps,
    printer: &config::PrinterConfig,
    managed: &str,
    relative: &str,
) -> bool {
    let known: Result<i64, _> =
        sqlx::query_scalar("SELECT COUNT(*) FROM files WHERE stored_name = $1")
            .bind(relative)
            .fetch_one(&state.db)
            .await;

    // Only on a definite "no such row". A database error is not
    // permission to delete somebody's print.
    if !matches!(known, Ok(0)) {
        return false;
    }

    match ftp.delete(&format!("{managed}/{relative}")).await {
        Ok(()) => {
            tracing::info!(
                printer = %printer.id, file = %relative,
                "removed a card file with no ledger entry"
            );
            true
        }
        // A file the machine has open as its current task is locked by
        // the firmware. It will be gone next sweep.
        Err(e) => {
            tracing::debug!(
                printer = %printer.id, file = %relative, error = ?e,
                "could not remove a card file"
            );
            false
        }
    }
}

/// Completion photos, which sit beside the uploads rather than among
/// them (`routes::reservations::photo_dir`) and are swept with the
/// bookings they belong to.
const PHOTOS_DIR: &str = "photos";

/// The name of the ledger that owns the spool, written into the spool
/// directory the first time a sweep runs there.
const SPOOL_OWNER_FILE: &str = ".ledger";

/// Whether this process's database is the one that owns the spool, and
/// therefore whether the sweepers may delete anything at all.
///
/// This exists because of 4 September 2026, when eleven uploads were
/// deleted off the live Pi with no way to get them back. A second
/// server had been started by hand to exercise the idle release, on a
/// scratch database and a *copy* of the live config — whose `files.dir`
/// therefore still named the live spool. That database's `files` table
/// was empty, so every file on disk read as an orphan with no row
/// behind it and `sweep_spool` removed the lot. The rows stayed, so the
/// library went on offering files whose bytes were gone, and
/// `backup.sh` dumps PostgreSQL and the config, not the spool.
///
/// Two checks, and that accident had to get past both:
///
/// * The spool carries the name of the database that owns it. A sweep
///   run against any other ledger deletes nothing — which is exactly
///   the scratch-database case, and costs a deliberate rename one log
///   line and one edit of the marker file.
/// * An **empty** ledger never sweeps a non-empty spool. A ledger with
///   no rows is not evidence that the files on disk are rubbish; it is
///   far more likely to be the wrong ledger.
///
/// Only deleting is gated. Uploads, listings and prints are untouched,
/// so a mismatch costs retention until somebody reads the log — the
/// safe direction, since the other one is unrecoverable.
async fn sweep_may_delete(state: &Arc<AppState>) -> bool {
    let dir = state.config.spool_dir();

    let owner: Result<String, _> = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&state.db)
        .await;
    let Ok(owner) = owner else {
        tracing::error!("could not name the database; sweeping nothing");
        return false;
    };

    let marker = dir.join(SPOOL_OWNER_FILE);
    match tokio::fs::read_to_string(&marker).await {
        Ok(found) if found.trim() == owner => {}
        Ok(found) => {
            tracing::error!(
                spool = %dir.display(), owner = %found.trim(), database = %owner,
                "the spool belongs to another ledger; sweeping nothing"
            );
            return false;
        }
        // No marker: claim it and carry on. A spool that predates this
        // check arrives here exactly once.
        Err(_) => {
            if tokio::fs::metadata(&dir).await.is_err() {
                return true; // No spool directory at all, nothing to protect.
            }
            if let Err(e) = tokio::fs::write(&marker, format!("{owner}\n")).await {
                tracing::error!(
                    error = %e, spool = %dir.display(),
                    "could not claim the spool; sweeping nothing"
                );
                return false;
            }
            tracing::info!(spool = %dir.display(), database = %owner, "claimed the spool");
        }
    }

    let rows: Result<i64, _> = sqlx::query_scalar("SELECT COUNT(*) FROM files")
        .fetch_one(&state.db)
        .await;
    let Ok(rows) = rows else {
        tracing::error!("could not count the file ledger; sweeping nothing");
        return false;
    };
    if rows == 0 && spool_holds_files(&dir).await {
        tracing::error!(
            spool = %dir.display(),
            "the ledger is empty and the spool is not; sweeping nothing"
        );
        return false;
    }

    true
}

/// Whether the spool holds at least one file a sweep would consider.
async fn spool_holds_files(dir: &std::path::Path) -> bool {
    !spool_files(dir).await.is_empty()
}

/// Every spool entry the orphan sweep may consider, named the way the
/// ledger names it.
///
/// Two levels, because an upload lives in its uploader's own directory
/// — `<uploader>/<file>`, which is the `stored_name` on its row — and a
/// loose file directly in the spool is the shape uploads had before
/// that, whose rows name it that way still.
///
/// Excluded, all for the same reason — no `files` row, so all of them
/// would otherwise read as orphans: `photos/`, which is the usage
/// record rather than design data and is swept with its bookings; the
/// ledger marker and every other dotfile; and part-written uploads,
/// which are dotfiles too.
async fn spool_files(dir: &std::path::Path) -> Vec<String> {
    let mut names = Vec::new();
    let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
        return names;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.starts_with('.') || name == PHOTOS_DIR {
            continue;
        }
        match entry.file_type().await {
            Ok(t) if t.is_file() => names.push(name),
            Ok(t) if t.is_dir() => {
                let Ok(mut inner) = tokio::fs::read_dir(entry.path()).await else {
                    continue;
                };
                while let Ok(Some(file)) = inner.next_entry().await {
                    let Some(leaf) = file.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if leaf.starts_with('.') {
                        continue;
                    }
                    if matches!(file.file_type().await, Ok(t) if t.is_file()) {
                        names.push(format!("{name}/{leaf}"));
                    }
                }
            }
            _ => {}
        }
    }
    names
}

async fn sweep_spool(state: &Arc<AppState>) {
    // The spool is deleted from here and nowhere else, so this is the
    // one place the ownership check has to hold.
    if !sweep_may_delete(state).await {
        return;
    }

    let days = state.config.files.retention_days;
    let dir = state.config.spool_dir();

    if days > 0 {
        let expired: Vec<(uuid::Uuid, String)> = sqlx::query_as(
            "DELETE FROM files
              WHERE last_used_at < NOW() - ($1 || ' days')::INTERVAL
              RETURNING id, stored_name",
        )
        .bind(days.to_string())
        .fetch_all(&state.db)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "file retention sweep failed");
            Vec::new()
        });

        for (id, stored_name) in &expired {
            let _ = tokio::fs::remove_file(dir.join(stored_name)).await;
            tracing::info!(%id, file = %stored_name, "removed an expired upload");
        }
        if !expired.is_empty() {
            tracing::info!(removed = expired.len(), older_than_days = days, "file cleanup complete");
        }
    }

    // Orphans: on disk, not in the ledger.
    for name in spool_files(&dir).await {
        let known: Result<i64, _> =
            sqlx::query_scalar("SELECT COUNT(*) FROM files WHERE stored_name = $1")
                .bind(&name)
                .fetch_one(&state.db)
                .await;
        // Only delete on a definite "no such row". A database error
        // must not be read as permission to delete somebody's file.
        if matches!(known, Ok(0)) {
            let _ = tokio::fs::remove_file(dir.join(&name)).await;
            tracing::warn!(file = %name, "removed an orphaned spool file with no ledger entry");
        }
    }
}

/// Let systemd stop the service without killing in-flight requests.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl-C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    tracing::info!("shutdown signal received");
}

#[cfg(test)]
mod tests {
    use super::closing_status;

    /// The three-way table, which is the whole of what a sweep decides.
    ///
    /// The case worth stating outright is the middle row: `out_of_time`
    /// means the system stopped a job that was running, and nothing
    /// else. A student who checked in, printed, cleared the plate and
    /// walked off at 15:55 on a 16:00 slot used to be closed
    /// `out_of_time` for it — a word the ledger reads as an overrun, on
    /// a session where nothing went wrong.
    #[test]
    fn a_sweep_closes_a_slot_by_what_happened_at_the_machine() {
        // Nobody came: the printer was never switched on.
        assert_eq!(closing_status(false, false), "released");
        // ...and it cannot have been printing under this booking, but
        // the answer does not depend on that either way.
        assert_eq!(closing_status(false, true), "released");

        // Somebody came and a job was still running when the clock ran
        // out. This is the only case that word covers.
        assert_eq!(closing_status(true, true), "out_of_time");

        // Somebody came and the machine was idle: an ordinary session
        // that ended. The report is still owed, which is the card's job
        // to say, not the status word's.
        assert_eq!(closing_status(true, false), "completed");
    }
}
