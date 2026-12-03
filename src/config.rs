//! Typed loader for `config.toml`.
//!
//! Everything the server needs to run lives in one file so a new
//! operator has exactly one place to edit. See `config.example.toml`
//! for the documented template.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Where to look for the config when `SCIPLA3D_CONFIG` is unset.
const DEFAULT_CONFIG_PATHS: &[&str] = &["config.toml", "/etc/scipla3d/config.toml"];

#[derive(Debug, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub reservations: ReservationConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub files: FilesConfig,
    #[serde(default)]
    pub camera: CameraConfig,
    #[serde(default)]
    pub printers: Vec<PrinterConfig>,
    #[serde(default)]
    pub tapo: TapoConfig,
    #[serde(default)]
    pub notifications: NotificationConfig,

    /// Directory holding the config file. Relative paths in the config
    /// resolve against it, so the server runs the same from any cwd.
    #[serde(skip)]
    pub base_dir: PathBuf,

    /// The file this was loaded from. The admin layout editor writes the
    /// `[[printers]]` section back here.
    #[serde(skip)]
    pub path: PathBuf,
}

// ---------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind: String,
    pub port: u16,
    pub static_dir: String,
    /// Where a browser reaches this system from outside — the address
    /// the Azure web tier answers on, not this process's own bind.
    ///
    /// Used for the site link at the foot of every notification e-mail:
    /// this server sits behind a reverse tunnel and cannot work out its
    /// own public name from the socket.
    pub public_url: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0".into(),
            port: 3000,
            static_dir: "../html".into(),
            public_url: String::new(),
        }
    }
}

// ---------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct DatabaseConfig {
    pub url: String,
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
}

fn default_max_connections() -> u32 {
    5
}


/// The minutes a fresh idle rule arrives with, and what a config file
/// written before the two rules were split falls back to.
///
/// Both automatic-release rules keep their number when their switch is
/// off, so this is only ever a starting point — half an hour is long
/// enough that a filament change or a plate swap does not trip it, and
/// short enough that a no-show is caught inside a two-hour slot.
pub const DEFAULT_IDLE_MINUTES: i64 = 30;

fn default_idle_minutes() -> i64 {
    DEFAULT_IDLE_MINUTES
}

// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    /// Behind the Entra ID authentication proxy. Production, and what
    /// this deployment has run since 28 August 2026.
    ///
    /// Identity comes from the **Microsoft-signed `id_token`** the proxy
    /// forwards, and from nothing else. It was written `"header"` when
    /// the `X-Forwarded-*` headers were the identity; that spelling is
    /// still accepted so an existing `config.toml` keeps loading, but
    /// the headers are no longer read — see `auth.rs`.
    #[serde(alias = "header")]
    Proxy,
    /// No authentication. Local development only.
    None,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    pub mode: AuthMode,
    pub dev_identity: String,
    pub admins: Vec<String>,

    pub trusted_proxies: Vec<String>,

    pub entra_tenant_id: String,
    pub entra_client_id: String,
    /// Header the bearer token arrives in. `Authorization` in practice.
    pub token_header: String,
    /// Clock-skew tolerance for `nbf`, in seconds. `exp` is deliberately
    /// not enforced (see `token.rs`).
    pub token_leeway_secs: u64,
    /// Where to keep a copy of Microsoft's signing keys.
    ///
    /// The keys are the only thing standing between a restart and a site
    /// that cannot identify anybody, and they are fetched over the
    /// internet. This deployment is built to come back from a power cut
    /// with nobody present, and a Pi that reboots before its uplink is
    /// up would otherwise start with no key set at all and 503 every
    /// request until Microsoft became reachable.
    ///
    /// So every successful fetch is written here and read back at
    /// startup. Entra signing keys live for years, so a copy from last
    /// month is worth enormously more than nothing; it is treated as
    /// usable but not as current, which means a token naming a key that
    /// is not in it still sends us to look for a newer set.
    ///
    /// Set empty to keep nothing on disk.
    pub jwks_cache_path: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            mode: AuthMode::None,
            dev_identity: "2000A000".into(),
            admins: Vec::new(),
            trusted_proxies: Vec::new(),
            entra_tenant_id: String::new(),
            entra_client_id: String::new(),
            token_header: "Authorization".into(),
            token_leeway_secs: 120,
            jwks_cache_path: "/var/lib/scipla3d/jwks.json".into(),
        }
    }
}

impl AuthConfig {
    /// Is this e-mail address on the operator's admin list?
    ///
    /// Matched case-insensitively, because e-mail addresses are
    /// case-insensitive in practice and nobody should lose the admin
    /// page over a capital letter.
    ///
    /// The list holds **addresses only**. There used to be a `"*"`
    /// wildcard granting admin to everyone the identity provider let
    /// through — the stand-in for the period right after the Entra ID
    /// cutover, when the real list had not been agreed and an empty one
    /// would have left nobody able to approve a reservation. It is gone,
    /// and [`Config::validate`] now *rejects* it rather than warning,
    /// so it cannot come back by editing a file.
    ///
    /// This answers only half the question. The other half is the `oid`
    /// behind the address, which lives in `admin_links` and is checked
    /// alongside this by `AppState::resolve_admin` — see migration 0008
    /// for why both exist.
    pub fn lists_email(&self, email: &str) -> bool {
        self.admins.iter().any(|a| a.eq_ignore_ascii_case(email))
    }
}

/// Check one entry for the admin list, returning why it is unusable.
///
/// Shared by the startup validation and by the settings page, so that a
/// value the API accepts is always one the loader will accept back — an
/// admin list that saves and then refuses to load would lock the admin
/// page behind the thing that broke it.
pub fn validate_admin_entry(entry: &str) -> Result<(), String> {
    let entry = entry.trim();

    if entry == "*" {
        return Err(
            "\"*\" is not an administrator. It used to mean \"everyone who signed in\", which is \
             not a list of people. Name the addresses instead."
                .into(),
        );
    }

    validate_email_entry(entry, "An administrator entry", "Administrators are listed by the \
         address they sign in with, e.g. someone@kuas.ac.jp.")
}

/// The shape check behind [`validate_admin_entry`], and behind adding
/// somebody to a reservation.
///
/// Both lists name people by e-mail address for the same reason — an
/// address is what a person can read, type and be asked for — and both
/// have the same failure worth catching: an entry that is not an address
/// can never match a caller, so it is a person who does not exist. The
/// wording differs because the two are typed on different pages by
/// different people, so the caller supplies it.
///
/// Deliberately not a full RFC 5322 parse. The job is to catch a student
/// id, a display name or a typo — not to adjudicate exotic addresses the
/// university does not issue.
pub fn validate_email_entry(entry: &str, subject: &str, advice: &str) -> Result<(), String> {
    let entry = entry.trim();

    if entry.is_empty() {
        return Err(format!("{subject} cannot be blank."));
    }
    if entry.chars().any(char::is_whitespace) {
        return Err(format!("\"{entry}\" has a space in it; an e-mail address does not."));
    }
    if entry.len() > 254 {
        return Err(format!("\"{entry}\" is too long to be an e-mail address."));
    }

    match entry.split_once('@') {
        Some((local, domain))
            if !local.is_empty() && domain.contains('.') && !domain.starts_with('.')
                && !domain.ends_with('.') => {}
        _ => return Err(format!("\"{entry}\" is not an e-mail address. {advice}")),
    }

    Ok(())
}


// ---------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct ReservationConfig {
    /// Slot length used when nothing better is known: no file on the
    /// booking, or a sliced plate the slicer left no prediction on.
    pub slot_hours: i64,
    /// Longest slot anyone may book, however long the print is. A
    /// 30-hour plate is a conversation with the workshop, not a form
    /// submission.
    pub max_slot_hours: i64,
    /// Shortest slot. A booking is also the window in which its owner
    /// may drive the machine, so a five-minute one is not useful.
    pub min_slot_minutes: i64,
    /// Flat margin added to the slicer's prediction, in minutes.
    ///
    /// It used to be a proportion of the print plus a flat part, which
    /// gave a twelve-hour plate an hour and three quarters of slack it
    /// never needed and a twenty-minute one three minutes it often did.
    /// The things the margin actually pays for — walking over, clearing
    /// the last plate, a filament change, a machine still cooling when
    /// the slot began — do not scale with the job, so neither does this.
    ///
    /// Owned by the settings page: it is the number an operator retunes
    /// after a busy week, so it is edited there and written back to
    /// `config.toml`, and the live value is read from `AppState` rather
    /// than from this struct.
    pub estimate_leeway_minutes: i64,
    /// Suggested slots are rounded up to a whole number of these, so
    /// the schedule reads in familiar blocks rather than in 3 h 07 m.
    pub round_to_minutes: i64,
    /// Require a sliced file on every new booking while uploading is
    /// switched on. With `files.enabled = false` there is no file to
    /// ask for and this is ignored.
    pub require_file: bool,
    /// Approve every new booking as it is made, instead of leaving it
    /// pending for an administrator. Off by default: 導入方針 4.2 puts
    /// authorisation here rather than with the identity provider, and
    /// somebody deciding who gets a machine is the point of the queue.
    /// Turned on when a workshop is busy enough that the queue is
    /// paperwork rather than a decision. Flipped from the settings page.
    pub auto_approve: bool,
    /// Let the booker type their own slot length. On by default, which
    /// is how this has always behaved: a student who knows their plate
    /// will run long should not have to argue with the form.
    ///
    /// Off means the slot is always the slicer's estimate plus leeway,
    /// and only the *start* time can be chosen — so a machine cannot be
    /// held for six hours by a twenty-minute print. The server derives
    /// the length itself in that case and ignores what the client sent,
    /// because a disabled input is a suggestion, not a control.
    pub allow_custom_duration: bool,
    /// **Give an unused booking back**: release an approved slot that
    /// nobody has checked into and whose machine has not printed for
    /// [`auto_release_unused_minutes`](Self::auto_release_unused_minutes).
    ///
    /// The case it exists for is a slot booked and not turned up for: on
    /// a nine-machine fleet a no-show holds a printer for its whole
    /// window while somebody stands next to it unable to book.
    ///
    /// **Being offline is not an exemption.** A machine that is switched
    /// off, or that never came up, is not printing anybody's job, so its
    /// slot is released like any other. `online` decides only what
    /// counts as *printing*: `gcode_state` is kept when the link drops,
    /// so a printer powered off mid-print would otherwise report itself
    /// busy for ever. (Check-in is what switches a machine on, so a
    /// machine still dark at its slot's start is one nobody has checked
    /// into — which is exactly this rule's half of the fleet.)
    ///
    /// The one real limit is the clock's start, which is the later of
    /// the slot beginning, the last time the machine was seen printing,
    /// this process's own start, and `idle_clock_at` — so a restart
    /// cannot release a fleet's worth of bookings in its first minute.
    ///
    /// A **switch and a number**, not a number with 0 meaning off: the
    /// settings page draws a tick-box with the minutes beside it, and a
    /// lone 0 in a box said "off" to nobody. Owned by the settings page.
    #[serde(default)]
    pub auto_release_unused: bool,
    /// The minutes behind [`auto_release_unused`](Self::auto_release_unused).
    /// Kept when the switch is off, so switching it back on does not
    /// lose the number the workshop had settled on.
    #[serde(default = "default_idle_minutes")]
    pub auto_release_unused_minutes: i64,
    /// **Close an idle booking somebody did check into**, after
    /// [`auto_release_idle_minutes`](Self::auto_release_idle_minutes) of
    /// the machine doing nothing.
    ///
    /// Independent of [`auto_release_unused`](Self::auto_release_unused)
    /// — two rules about two different situations, each with its own
    /// switch and its own number. This one is about the *machine*: a
    /// printer sitting idle for an hour is a printer somebody else could
    /// be using, whether or not its booker scanned the label. Check-in
    /// resets the clock, as does every other sign of life on the booking
    /// (`idle_clock_at`), so the person actually working at the machine
    /// is not caught by it — but somebody who checked in, printed
    /// nothing and went home is.
    ///
    /// Off makes attendance the whole rule: once somebody has checked
    /// in, the slot is theirs until it ends, idle or not. That suits a
    /// workshop where a booking is genuinely used for slicing, measuring
    /// and setting up between prints.
    ///
    /// **It closes the booking `completed`, not `released`.** Somebody
    /// was at that machine and it was powered on; the slot was used, so
    /// §1.3 still wants the report — which is why the card stays and
    /// keeps offering the form. `released` is for a slot nobody came to.
    ///
    /// Owned by the settings page.
    #[serde(default)]
    pub auto_release_idle: bool,
    /// The minutes behind [`auto_release_idle`](Self::auto_release_idle).
    #[serde(default = "default_idle_minutes")]
    pub auto_release_idle_minutes: i64,
    /// Superseded by the four fields above, and read exactly once: an
    /// `/etc/scipla3d/config.toml` written before the split still
    /// carries them, and a server that ignored them would silently
    /// switch a live workshop's release off.
    /// [`ReservationConfig::absorb_legacy_idle`] folds them in and the
    /// next settings save drops them from the file.
    #[serde(default)]
    pub auto_cancel_idle_minutes: Option<i64>,
    /// See [`auto_cancel_idle_minutes`](Self::auto_cancel_idle_minutes).
    #[serde(default)]
    pub auto_cancel_idle_after_checkin: Option<bool>,
    /// How many other people a booking may be shared with.
    ///
    /// Sharing hands the printer controls to somebody who did not book
    /// the machine, so it is bounded — a slot shared with the whole
    /// year group is not a shared slot, it is an open one. Eight is a
    /// project team; nobody has asked for more. It does not include the
    /// owner, and admins are unaffected either way.
    pub max_members: i64,
    /// What a plate may be printed in, as offered by the booking dialog
    /// (KUAS_3D_Printer_Requirements §1.1).
    ///
    /// A list rather than free text, because it is answered by everyone
    /// who books a machine and "PLA", "pla" and "PLA+" would be three
    /// materials by the end of term. It is an operator setting for the
    /// same reason the admin list is: the store room changes, and a new
    /// spool of ASA should not be a migration. Also owned by the
    /// settings page.
    pub materials: Vec<String>,
    /// Largest photo of a finished print (§1.3), in megabytes. A phone
    /// camera JPEG is 2-5 MB.
    pub photo_max_mb: u64,
    pub retention_days: i64,
    pub cleanup_interval_hours: u64,
    pub user_id_pattern: String,
}

impl Default for ReservationConfig {
    fn default() -> Self {
        Self {
            slot_hours: 2,
            max_slot_hours: 24,
            min_slot_minutes: 30,
            estimate_leeway_minutes: 30,
            round_to_minutes: 15,
            require_file: true,
            auto_approve: false,
            allow_custom_duration: true,
            max_members: 8,
            materials: [
                "PLA", "PLA-CF", "PETG", "ABS", "ASA", "TPU", "PC", "PA-CF", "PVA", "Other",
            ]
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
            photo_max_mb: 10,
            auto_release_unused: false,
            auto_release_unused_minutes: DEFAULT_IDLE_MINUTES,
            auto_release_idle: false,
            auto_release_idle_minutes: DEFAULT_IDLE_MINUTES,
            auto_cancel_idle_minutes: None,
            auto_cancel_idle_after_checkin: None,
            retention_days: 30,
            cleanup_interval_hours: 24,
            user_id_pattern: r"^\d{4}[A-Z]\d{3}$".into(),
        }
    }
}

/// The booking rules the settings page owns, carried together.
///
/// They live in `AppState` behind one lock rather than being read back
/// out of `Config`, for the same reason `files.enabled` does: changing
/// one has to take effect without a restart. They are saved as a group
/// because the page saves them as a group, and a half-applied set is a
/// state nobody asked for.
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
pub struct ReservationFlags {
    pub auto_approve: bool,
    pub allow_custom_duration: bool,
    /// Flat minutes on top of the slicer's estimate. See
    /// [`ReservationConfig::estimate_leeway_minutes`].
    pub estimate_leeway_minutes: i64,
    /// **Give an unused booking back.** The switch and its minutes; see
    /// [`ReservationConfig::auto_release_unused`].
    ///
    /// `#[serde(default)]` on all four, and here that means **off** —
    /// the opposite of the single setting these replaced, which
    /// defaulted on and therefore needed a `yes` default so an older
    /// page could not silently disable it. These two default off because
    /// each takes a booking away from somebody, so an omitted key is
    /// read as the safe answer rather than the live one. The numbers
    /// default to something usable rather than to zero, which validation
    /// now refuses: zero is a typo, and the boolean is how a rule is
    /// switched off.
    #[serde(default)]
    pub auto_release_unused: bool,
    #[serde(default = "default_idle_minutes")]
    pub auto_release_unused_minutes: i64,
    /// **Close an idle booking somebody checked into.** Independent of
    /// the pair above; see [`ReservationConfig::auto_release_idle`].
    #[serde(default)]
    pub auto_release_idle: bool,
    #[serde(default = "default_idle_minutes")]
    pub auto_release_idle_minutes: i64,
    /// What the booking dialog offers under "material".
    pub materials: Vec<String>,
}

/// Longest leeway the settings page will accept, in minutes.
///
/// A day of slack on every booking is not a margin, it is a fleet that
/// cannot be shared — and it is far more likely to be a typo than an
/// intention.
pub const MAX_LEEWAY_MINUTES: i64 = 24 * 60;

/// Most materials the list may hold. Long enough for every filament a
/// workshop stocks, short enough that the dialog is still a dropdown
/// somebody can read.
pub const MAX_MATERIALS: usize = 32;

/// Check and normalise a material list from the settings page.
///
/// Trimmed, de-duplicated case-insensitively (so "PLA" and "pla" cannot
/// both end up in the dropdown), and never empty: with no materials the
/// booking form has a required field nobody can answer, which is a
/// locked door rather than a smaller rule — the same reasoning that
/// refuses an empty administrator list.
pub fn normalise_materials(raw: &[String]) -> Result<Vec<String>, String> {
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for entry in raw {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.chars().count() > 40 {
            return Err(format!(
                "\"{entry}\" is too long for a material name. Keep them under 40 characters."
            ));
        }
        if seen.insert(entry.to_ascii_lowercase()) {
            out.push(entry.to_owned());
        }
    }
    if out.is_empty() {
        return Err("At least one material must remain. The booking form asks for one, \
                    and with an empty list nobody could answer it."
            .to_string());
    }
    if out.len() > MAX_MATERIALS {
        return Err(format!(
            "That is more than {MAX_MATERIALS} materials. The booking dialog offers this list \
             as a dropdown, and one that long is not a choice."
        ));
    }
    Ok(out)
}

impl ReservationConfig {
    /// Fold a pre-split `auto_cancel_idle_*` pair into the four fields
    /// that replaced it, once, at load.
    ///
    /// The old arrangement was one number (0 = off) with a tick-box
    /// under it saying whether the same number also ran after check-in.
    /// The two situations are different rules — nobody turned up, versus
    /// somebody turned up and the machine is idle — and an operator
    /// wanting a short no-show timer and a long attended one could not
    /// say so. So they are two switches with two numbers now, and this
    /// is the upgrade path:
    ///
    ///   * `auto_cancel_idle_minutes = 0` (the default, and what most
    ///     files carry) leaves both new rules off.
    ///   * a positive number switches the unused-booking rule on at that
    ///     number, and the attended rule on at the same number only if
    ///     `auto_cancel_idle_after_checkin` was set — which is exactly
    ///     what the old pair meant.
    ///
    /// Applied only while both new switches are off, so a file that has
    /// been through the settings page since is never overwritten by a
    /// stale key it still happens to carry. The next save drops both
    /// legacy keys from the document
    /// ([`write_reservation_flags`]), so this runs at most once per
    /// machine.
    fn absorb_legacy_idle(&mut self) {
        let minutes = self.auto_cancel_idle_minutes.take();
        let after = self.auto_cancel_idle_after_checkin.take();
        if self.auto_release_unused || self.auto_release_idle {
            return;
        }
        let Some(minutes) = minutes else { return };
        if minutes <= 0 {
            return;
        }
        self.auto_release_unused = true;
        self.auto_release_unused_minutes = minutes;
        // The old default was `true`: absent meant "keeps counting".
        self.auto_release_idle = after.unwrap_or(true);
        self.auto_release_idle_minutes = minutes;
    }

    /// How long a slot to suggest for a plate the slicer predicted at
    /// `estimate_seconds`: the prediction plus a flat margin, rounded up
    /// and kept inside the bounds above.
    ///
    /// This is a *suggestion*. The student may change it, and the
    /// server takes what they send — the point of the estimate is that
    /// the sensible answer is already filled in, not that it is forced.
    /// `leeway_minutes` is passed in rather than read off `self` because
    /// the settings page owns it: the live value is in `AppState`, and
    /// this struct still holds whatever the file said at startup.
    pub fn slot_minutes_for(&self, estimate_seconds: i64, leeway_minutes: i64) -> i64 {
        // div_ceil is still unstable for signed integers.
        let predicted = (estimate_seconds.max(0) + 59) / 60;
        let with_margin = predicted + leeway_minutes.clamp(0, MAX_LEEWAY_MINUTES);
        self.clamp_minutes(self.round_up_minutes(with_margin))
    }

    /// Round up to a whole number of `round_to_minutes`.
    pub fn round_up_minutes(&self, minutes: i64) -> i64 {
        let step = self.round_to_minutes.max(1);
        ((minutes.max(0) + step - 1) / step) * step
    }

    /// Keep a slot length — suggested or typed — inside the bounds the
    /// operator set. `validate` has already established that the
    /// bounds themselves make sense, so this cannot invert them.
    pub fn clamp_minutes(&self, minutes: i64) -> i64 {
        minutes.clamp(self.min_slot_minutes.max(1), self.max_slot_hours * 60)
    }

    /// The fallback slot, in the same units as everything above.
    pub fn default_slot_minutes(&self) -> i64 {
        self.clamp_minutes(self.slot_hours * 60)
    }
}

// ---------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
    pub json: bool,
    pub audit_retention_days: i64,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            json: false,
            audit_retention_days: 400,
        }
    }
}

// ---------------------------------------------------------------------

/// Sending a sliced file to a printer.
///
/// 導入方針 7.1 originally forbade moving design data through this
/// system at all; the faculty approved the exception in August 2026 so
/// that a student can start a print without standing at the machine.
/// The approval came with a condition, and `enabled` is it: an
/// administrator can switch the whole feature off from the admin page,
/// at which point every upload and print endpoint answers 403 and the
/// UI stops offering them. Nothing else about the system changes.
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct FilesConfig {
    /// The master switch. Written back to this file by the admin page.
    pub enabled: bool,
    /// Where uploaded files are kept. Relative paths resolve against
    /// the config file's directory.
    pub dir: String,
    /// Largest single upload, megabytes.
    pub max_size_mb: u64,
    /// Total a single user may keep on the server, megabytes. 0 is no
    /// limit.
    pub per_user_quota_mb: u64,
    /// Uploaded files are deleted this many days after their last use.
    /// 0 keeps them forever, which is not what 5.1 asks for.
    pub retention_days: i64,
    /// How the `project_file` command refers to a file already on the
    /// printer's SD card. The default is what current P1 and X1
    /// firmware accepts; it is configurable because it is the one part
    /// of this path that Bambu has changed before, and correcting it
    /// should not need a rebuild.
    pub print_url_prefix: Option<String>,
    /// Directory on the SD card this system owns, relative to the
    /// card's root.
    ///
    /// Everything uploaded from here lives in it, is listed from it,
    /// and is swept from it — so the card's root stays whatever a
    /// person put there by hand, and the managed files are separable
    /// from them at a glance. Verified on the hardware: the firmware
    /// starts a job from a subdirectory happily, given a `project_file`
    /// url of `ftp://<dir>/<name>`.
    ///
    /// Empty restores the old behaviour, the card root — which is where
    /// Bambu Studio puts files it sends over the LAN. **The card
    /// sweeper does nothing at all when this is empty**, because it
    /// will not take responsibility for deleting things it did not
    /// put there.
    pub printer_dir: String,
}

impl Default for FilesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dir: "/var/lib/scipla3d/files".into(),
            max_size_mb: 200,
            per_user_quota_mb: 1024,
            retention_days: 30,
            print_url_prefix: None,
            printer_dir: "scipla-system".into(),
        }
    }
}

impl FilesConfig {
    pub fn max_size_bytes(&self) -> u64 {
        self.max_size_mb.saturating_mul(1024 * 1024)
    }

    pub fn quota_bytes(&self) -> u64 {
        self.per_user_quota_mb.saturating_mul(1024 * 1024)
    }

    /// How to tell `family` where a file on its card is.
    ///
    /// An explicit `print_url_prefix` in the config wins, so a firmware
    /// change can be corrected without a rebuild. Left unset — which is
    /// the normal case — each family gets the form it was measured to
    /// accept.
    pub fn print_url_prefix_for(&self, family: crate::bambu::Family) -> &str {
        self.print_url_prefix
            .as_deref()
            .unwrap_or_else(|| family.print_url_prefix())
    }

    /// Where a file with this stored name lives on the printer's SD
    /// card, relative to its root.
    pub fn printer_path(&self, stored_name: &str) -> String {
        let dir = self.printer_dir.trim_matches('/');
        if dir.is_empty() {
            stored_name.to_owned()
        } else {
            format!("{dir}/{stored_name}")
        }
    }
}

// ---------------------------------------------------------------------

/// Chamber cameras.
///
/// A camera points at a room, not only at a plate, so it gets its own
/// switch rather than riding along with the rest of the printer
/// controls: `enabled = false` and no picture leaves any machine, whoever
/// asks. It is off in neither direction by accident — the default is on,
/// because a fleet dashboard with no view of the plate is the thing
/// people ask for first — but turning it off is one line and needs no
/// code change.
///
/// Nothing is recorded and nothing is stored. Frames are read from a
/// printer only while somebody is watching it and are forwarded
/// straight to that browser.
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct CameraConfig {
    /// Master switch. When false, every camera endpoint answers 403 and
    /// the panel disappears from the UI.
    pub enabled: bool,
    /// How long to hold a printer's camera open after the last viewer
    /// leaves. A page reload deselects and reselects within a second,
    /// and a reconnect costs a TLS handshake; a few seconds of grace
    /// avoids paying it twice. 0 disconnects immediately.
    pub linger_seconds: u64,
}

impl Default for CameraConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            linger_seconds: 10,
        }
    }
}

// ---------------------------------------------------------------------

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct PrinterConfig {
    pub id: String,
    #[serde(default)]
    pub model: Option<String>,
    /// Short name for this machine, shown wherever the fleet is listed.
    /// Defaults to the digits in `id` prefixed with P, so `printer-03`
    /// becomes `P3`.
    #[serde(default)]
    pub label: Option<String>,
    pub ip: String,
    pub serial: String,
    pub access_code: String,
}

/// Ids end up in URLs and as DOM element ids, so keep them to something
/// that is safe in both without escaping.
pub fn validate_printer_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 50 {
        bail!("printer id must be between 1 and 50 characters");
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("printer id \"{id}\" may only contain letters, digits, hyphens and underscores");
    }
    Ok(())
}

/// Checks a whole fleet before it is accepted or written out.
pub fn validate_printers(printers: &[PrinterConfig]) -> Result<()> {
    let mut seen = std::collections::HashSet::new();

    for printer in printers {
        validate_printer_id(&printer.id)?;
        if !seen.insert(printer.id.as_str()) {
            bail!("two printers share the id \"{}\"", printer.id);
        }
        if printer.ip.trim().is_empty() {
            bail!("printer \"{}\" has no IP address", printer.id);
        }
        if printer.serial.trim().is_empty() {
            bail!("printer \"{}\" has no serial number", printer.id);
        }
        if printer.access_code.trim().is_empty() {
            bail!("printer \"{}\" has no access code", printer.id);
        }
        validate_model(printer.model.as_deref(), &printer.id)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Smart plugs (TP-Link Tapo P110M over KLAP; see tapo.rs)
// ---------------------------------------------------------------------

/// The Tapo account and the plugs it owns. One account signs in to all
/// of them — a plug's KLAP auth hash is derived from these credentials,
/// so the same pair drives the whole fleet. Off unless `enabled` is set
/// and there is both an account and at least one plug; see
/// `tapo::Plugs::new`.
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct TapoConfig {
    pub enabled: bool,
    /// TP-Link ID e-mail. Third-party compatibility must be on for this
    /// account and 2FA off, or KLAP will not answer (docs/NETWORK.md).
    pub email: String,
    pub password: String,
    /// How often each plug is read. Floored at 5 s in `tapo.rs`.
    pub poll_seconds: u64,
    pub plugs: Vec<PlugConfig>,
}

impl Default for TapoConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            email: String::new(),
            password: String::new(),
            poll_seconds: 15,
            plugs: Vec::new(),
        }
    }
}

/// One plug. `printer` optionally names the machine it powers, which is
/// what the power-off interlock in `routes/plugs.rs` reads so a plug is
/// not cut under a running print. `mac` is documentation only — the
/// address is pinned by a DHCP reservation on the Pi, not from here.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct PlugConfig {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub printer: Option<String>,
    pub ip: String,
    #[serde(default)]
    pub mac: Option<String>,
}

impl PlugConfig {
    /// The name shown to a person: the configured one, or the id.
    pub fn display_name(&self) -> String {
        self.name
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.id.clone())
    }
}

// ---------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------

/// How the system sends e-mail, and whether it does at all.
///
/// **Why this is not SMTP.** The Information Center does not permit
/// outbound SMTP from the campus network, and building an internal mail
/// relay was quoted at over a million yen and no earlier than next term.
/// Nothing here needs a relay: Amazon SES takes a signed HTTPS request
/// on port 443, which is the same egress the Pi already uses to fetch
/// Microsoft's JWKS. So the requirement is met with a credential in this
/// file and no new hole in anybody's firewall.
///
/// **`enabled` is off by default and is a control, not a flag.** It is
/// the same contract as [`FilesConfig::enabled`]: flipped from the
/// settings page, written back to this file, effective without a
/// restart. While it is false nothing is sent and nothing is queued —
/// the outbox is not filled up in the background against the day
/// somebody turns it on, because a student receiving forty stale
/// notifications at once is worse than never having been told.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default)]
pub struct NotificationConfig {
    /// The master switch. Written back to this file by the admin page.
    pub enabled: bool,

    /// The address every notification comes from.
    ///
    /// This is checked against the IAM policy on the sending
    /// credential, which is conditioned on `ses:FromAddress` — so a
    /// typo here is not a badly-addressed e-mail, it is an
    /// `AccessDenied` from SES and a row that never sends. That is the
    /// intended direction: the credential can send as this address and
    /// as nothing else.
    pub from_address: String,

    /// The human-readable name shown beside the address. Sent as
    /// `Name <address>`.
    pub from_name: String,

    /// Where a reply goes, since `from_address` is a no-reply. Set it to
    /// whoever actually staffs the workshop, or leave it empty for none.
    pub reply_to: String,

    /// SES region. This is the region the *identity* is verified in, not
    /// where the Pi is — they have nothing to do with each other.
    pub aws_region: String,

    pub aws_access_key_id: String,
    pub aws_secret_access_key: String,

    /// Optional. Empty means "let SES apply the identity's default
    /// configuration set", which is how the live account is set up — and
    /// is the better arrangement, because it means bounce and complaint
    /// tracking is applied by SES rather than by whatever this client
    /// remembers to ask for.
    pub configuration_set: String,

    /// How often the outbox is drained.
    pub send_interval_seconds: u64,

    /// How many times one message is retried before it is abandoned.
    /// The backoff is exponential, so the default reaches roughly a day.
    pub max_attempts: i32,

    /// Notifications older than this are deleted. They are a record of
    /// what a person was told, not correspondence, and 導入方針 5.1 asks
    /// for a defined retention period on everything here. 0 keeps them.
    pub retention_days: i64,

    /// Where a student's own booking e-mail goes **while `enabled` is
    /// off** (AWS sending not yet approved). The booking dialog then ends
    /// in a `mailto:` button addressed here, and the booking is only
    /// made when that button is pressed. Not an administrator: the
    /// workshop's shared mailbox. Empty turns that step off as well.
    pub workshop_address: String,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            from_address: String::new(),
            from_name: "Scipla3D".to_string(),
            reply_to: String::new(),
            aws_region: "ap-northeast-3".to_string(),
            aws_access_key_id: String::new(),
            aws_secret_access_key: String::new(),
            configuration_set: String::new(),
            send_interval_seconds: 30,
            max_attempts: 8,
            retention_days: 90,
            workshop_address: String::new(),
        }
    }
}

impl NotificationConfig {
    /// The `From` header value: `Name <address>`, or the bare address
    /// when no name is set.
    pub fn from_header(&self) -> String {
        let name = self.from_name.trim();
        if name.is_empty() {
            self.from_address.trim().to_string()
        } else {
            format!("{name} <{}>", self.from_address.trim())
        }
    }
}

/// Checks the notification settings, but **only when they are on**.
///
/// An installation that never sends mail should not be made to hold a
/// well-formed SES credential, so an empty `[notifications]` table is
/// valid and inert. The moment `enabled` is true the same settings are
/// load-bearing, and a server that starts with half of them is one that
/// queues rows nobody will ever receive — which is silent, and is the
/// failure this refuses to boot into.
pub fn validate_notifications(cfg: &NotificationConfig) -> Result<()> {
    if !cfg.enabled {
        return Ok(());
    }
    if cfg.from_address.trim().is_empty() {
        bail!(
            "notifications.enabled is true but notifications.from_address is empty. \
             It must be an address SES has a verified identity for, and it must match the \
             ses:FromAddress condition on the sending credential."
        );
    }
    validate_email_entry(
        cfg.from_address.trim(),
        "notifications.from_address",
        "it must be a plain e-mail address, e.g. noreply@example.org",
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    if !cfg.reply_to.trim().is_empty() {
        validate_email_entry(
            cfg.reply_to.trim(),
            "notifications.reply_to",
            "leave it empty if replies should go nowhere",
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    }

    if cfg.aws_region.trim().is_empty() {
        bail!("notifications.enabled is true but notifications.aws_region is empty");
    }
    if cfg.aws_access_key_id.trim().is_empty() || cfg.aws_secret_access_key.trim().is_empty() {
        bail!(
            "notifications.enabled is true but the SES credential is incomplete \u{2014} \
             both notifications.aws_access_key_id and notifications.aws_secret_access_key \
             are needed. They belong to an IAM user allowed ses:SendEmail and nothing else."
        );
    }
    if cfg.max_attempts <= 0 {
        bail!("notifications.max_attempts must be positive");
    }
    if cfg.retention_days < 0 {
        bail!("notifications.retention_days cannot be negative; use 0 to keep them for ever");
    }
    Ok(())
}

/// Checks the plug list before it is accepted. Ids share the printer
/// rule — they end up in URLs and DOM ids — and every plug needs an
/// address to reach it at.
pub fn validate_plugs(cfg: &TapoConfig, printers: &[PrinterConfig]) -> Result<()> {
    validate_plug_links(&cfg.plugs, printers)?;
    // If the feature is switched on and there are plugs to drive, an
    // account is required — a plug cannot be reached without one, and a
    // silent no-op is worse than refusing to start.
    if cfg.enabled
        && !cfg.plugs.is_empty()
        && (cfg.email.trim().is_empty() || cfg.password.trim().is_empty())
    {
        bail!(
            "tapo.plugs are configured but tapo.email / tapo.password are not set. The plugs \
             sign in with a TP-Link account; set both, or set tapo.enabled = false."
        );
    }
    Ok(())
}

/// The half of [`validate_plugs`] that is about the plugs themselves
/// rather than the account behind them.
///
/// Split out because the Settings tab edits the mapping while the server
/// is running, and what it changes is exactly this: which machine each
/// plug powers. The credential check has nothing to say about that, and
/// a remap must not be refused because somebody has since blanked the
/// Tapo password.
pub fn validate_plug_links(plugs: &[PlugConfig], printers: &[PrinterConfig]) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    let mut powered = std::collections::HashMap::new();
    for plug in plugs {
        // Same charset rule as a printer id, for the same reason.
        validate_printer_id(&plug.id)
            .with_context(|| format!("plug id \"{}\"", plug.id))?;
        if !seen.insert(plug.id.as_str()) {
            bail!("two plugs share the id \"{}\"", plug.id);
        }
        if plug.ip.trim().is_empty() {
            bail!("plug \"{}\" has no IP address", plug.id);
        }
        // The link is load-bearing now, not documentation: the power
        // toggle is drawn inside that printer's control panel and the
        // power-off interlock reads that printer's telemetry. A plug
        // naming a machine that does not exist is a switch nobody can
        // see, and an interlock guarding nothing.
        if let Some(printer) = plug.printer.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
            if !printers.iter().any(|p| p.id == printer) {
                bail!(
                    "plug \"{}\" powers \"{printer}\", which is not a configured printer",
                    plug.id
                );
            }
            if let Some(other) = powered.insert(printer.to_string(), plug.id.clone()) {
                bail!(
                    "plugs \"{other}\" and \"{}\" both claim to power \"{printer}\"",
                    plug.id
                );
            }
        }
    }
    Ok(())
}

/// The model is chosen from a list, not typed.
///
/// It decides what the UI offers and — when the serial prefix is one we
/// have never seen — what the machine is assumed to be able to do, so a
/// typo used to mean a printer quietly missing its camera or its
/// chamber reading. Anything not in [`crate::bambu::MODELS`] is refused
/// here, which covers both the config file and the admin editor.
pub fn validate_model(model: Option<&str>, printer_id: &str) -> Result<()> {
    let Some(model) = model.map(str::trim).filter(|m| !m.is_empty()) else {
        // Omitted is allowed: the serial prefix decides, which is the
        // more reliable signal anyway.
        return Ok(());
    };
    if crate::bambu::Family::from_model(model).is_none() {
        let known: Vec<&str> = crate::bambu::MODELS.iter().map(|(name, _)| *name).collect();
        bail!(
            "printer \"{printer_id}\" has model \"{model}\", which is not one of: {}",
            known.join(", ")
        );
    }
    Ok(())
}

impl PrinterConfig {
    /// The short label, derived from the id when not configured.
    pub fn label(&self) -> String {
        self.label.clone().unwrap_or_else(|| {
            let digits: String = self.id.chars().filter(char::is_ascii_digit).collect();
            match digits.trim_start_matches('0') {
                // An id with no digits (or only zeros) has nothing to
                // derive from, so fall back to the id itself.
                "" if digits.is_empty() => self.id.clone(),
                "" => "P0".to_string(),
                n => format!("P{n}"),
            }
        })
    }
}

// ---------------------------------------------------------------------

impl Config {
    /// Read the config file, apply environment overrides, validate.
    pub fn load() -> Result<Self> {
        let path = Self::locate()?;
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading config file {}", path.display()))?;

        let mut cfg: Config = toml::from_str(&text)
            .with_context(|| format!("parsing config file {}", path.display()))?;

        cfg.base_dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        cfg.path = path.clone();

        // Before anything reads the idle rules: a file written before
        // the two automatic releases were split still carries the old
        // single `auto_cancel_idle_*` pair, and ignoring it would
        // silently switch a live workshop's release off.
        cfg.reservations.absorb_legacy_idle();

        cfg.apply_env_overrides()?;
        cfg.validate(&path)?;
        Ok(cfg)
    }

    fn locate() -> Result<PathBuf> {
        if let Ok(p) = std::env::var("SCIPLA3D_CONFIG") {
            let p = PathBuf::from(p);
            if !p.is_file() {
                bail!("SCIPLA3D_CONFIG points at {}, which does not exist", p.display());
            }
            return Ok(p);
        }
        for candidate in DEFAULT_CONFIG_PATHS {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return Ok(p);
            }
        }
        bail!(
            "no config file found (looked for {}). \
             Copy config.example.toml to config.toml, or set SCIPLA3D_CONFIG.",
            DEFAULT_CONFIG_PATHS.join(", ")
        )
    }

    fn apply_env_overrides(&mut self) -> Result<()> {
        if let Ok(v) = std::env::var("DATABASE_URL") {
            self.database.url = v;
        }
        if let Ok(v) = std::env::var("SCIPLA3D_BIND") {
            self.server.bind = v;
        }
        if let Ok(v) = std::env::var("SCIPLA3D_PORT") {
            self.server.port = v.parse().context("SCIPLA3D_PORT must be a port number")?;
        }
        if let Ok(v) = std::env::var("SCIPLA3D_LOG") {
            self.logging.level = v;
        }
        Ok(())
    }

    fn validate(&self, path: &Path) -> Result<()> {
        if self.database.url.contains("CHANGE_ME") {
            bail!("database.url in {} still contains CHANGE_ME", path.display());
        }

        // The tenant and client are not optional in proxy mode any more:
        // the signed token is the *only* identity, so a deployment
        // without them could not name a single caller. Better to refuse
        // to start, with the fix in the message, than to boot and 503
        // every request.
        if self.auth.mode == AuthMode::Proxy
            && (self.auth.entra_tenant_id.trim().is_empty()
                || self.auth.entra_client_id.trim().is_empty())
        {
            bail!(
                "auth.mode is \"proxy\" but auth.entra_tenant_id / auth.entra_client_id are not \
                 set. Identity comes from the signed Entra id_token and from nothing else, so \
                 without them no caller can be identified. Both are in every authorize URL and \
                 are not secrets."
            );
        }

        regex::Regex::new(&self.reservations.user_id_pattern)
            .context("reservations.user_id_pattern is not a valid regular expression")?;

        if self.reservations.slot_hours <= 0 {
            bail!("reservations.slot_hours must be positive");
        }
        if self.reservations.min_slot_minutes <= 0 {
            bail!("reservations.min_slot_minutes must be positive");
        }
        if self.reservations.max_slot_hours <= 0 {
            bail!("reservations.max_slot_hours must be positive");
        }
        // clamp_minutes() would panic on an inverted range, and a
        // configuration that cannot express any legal slot is a
        // configuration nobody meant to write.
        if self.reservations.max_slot_hours * 60 < self.reservations.min_slot_minutes {
            bail!(
                "reservations.max_slot_hours ({} h) is shorter than reservations.min_slot_minutes ({} min) \u{2014} no booking could satisfy both",
                self.reservations.max_slot_hours,
                self.reservations.min_slot_minutes
            );
        }
        if self.reservations.round_to_minutes <= 0 {
            bail!("reservations.round_to_minutes must be positive");
        }
        if self.reservations.estimate_leeway_minutes < 0 {
            bail!("reservations.estimate_leeway_minutes cannot be negative; use 0 for no margin");
        }
        if self.reservations.estimate_leeway_minutes > MAX_LEEWAY_MINUTES {
            bail!(
                "reservations.estimate_leeway_minutes is {} \u{2014} that is more than a day of slack on \
                 every booking; keep it under {}",
                self.reservations.estimate_leeway_minutes,
                MAX_LEEWAY_MINUTES
            );
        }
        if let Err(why) = normalise_materials(&self.reservations.materials) {
            bail!("reservations.materials: {why}");
        }
        for (name, minutes) in [
            ("auto_release_unused_minutes", self.reservations.auto_release_unused_minutes),
            ("auto_release_idle_minutes", self.reservations.auto_release_idle_minutes),
        ] {
            if !(1..=MAX_LEEWAY_MINUTES).contains(&minutes) {
                bail!(
                    "reservations.{name} is {minutes} \u{2014} it must be between 1 and {} \
                     minutes; switch the rule off with its own boolean rather than by \
                     zeroing the number",
                    MAX_LEEWAY_MINUTES
                );
            }
        }
        if self.reservations.photo_max_mb == 0 {
            bail!("reservations.photo_max_mb must be positive");
        }

        // Every administrator is one named address. The `"*"` wildcard
        // that used to stand in for "everyone who signed in" is refused
        // here rather than warned about, because a warning is what let
        // it stay in the live config for a month.
        for entry in &self.auth.admins {
            if let Err(why) = validate_admin_entry(entry) {
                bail!("auth.admins: {why}");
            }
        }

        if self.files.max_size_mb == 0 {
            bail!("files.max_size_mb must be positive; set files.enabled = false to turn uploads off");
        }

        // A long grace period is a camera left running with nobody
        // watching, which is the thing this feature is built to avoid.
        if self.camera.linger_seconds > 300 {
            bail!("camera.linger_seconds is {} — that is a camera left streaming with nobody watching; keep it under 300", self.camera.linger_seconds);
        }
        // Unset is the normal case: each family then gets the form it
        // was measured to accept. Set-but-blank is a mistake worth
        // catching, since it would send the printer a bare path.
        if matches!(self.files.print_url_prefix.as_deref(), Some(p) if p.trim().is_empty()) {
            bail!("files.print_url_prefix is set but empty — remove the line to use the per-model default");
        }

        validate_plugs(&self.tapo, &self.printers)?;
        validate_notifications(&self.notifications)?;

        Ok(())
    }

    /// Problems worth flagging that are not worth refusing to start over.
    ///
    /// Separate from `validate` because these are emitted through
    /// `tracing`, which is only configured once the log level has been
    /// read out of this very file.
    pub fn warn_about_issues(&self) {
        if self.auth.mode == AuthMode::None {
            tracing::warn!(
                "auth.mode is \"none\" — every caller is an admin. Development only."
            );
        }

        if self.auth.mode == AuthMode::Proxy && self.auth.admins.is_empty() {
            tracing::warn!(
                "auth.mode is \"header\" with an empty auth.admins list — nobody can approve a \
                 reservation or drive a printer"
            );
        }

        if self.auth.mode == AuthMode::Proxy && self.auth.trusted_proxies.is_empty() {
            tracing::warn!(
                "auth.mode is \"header\" with an empty trusted_proxies list — anyone who can \
                 reach this port can forge an identity, so the firewall is the only defence"
            );
        }

        if self.files.enabled && self.files.retention_days <= 0 {
            tracing::warn!(
                "files.enabled is true with no retention period — uploaded design data will be \
                 kept indefinitely, which 導入方針 5.1 asks against"
            );
        }

        if self.printers.is_empty() {
            tracing::warn!("no [[printers]] configured — telemetry will stay empty");
        }
        for printer in &self.printers {
            if printer.ip.contains("FILL_ME_IN")
                || printer.serial.contains("FILL_ME_IN")
                || printer.access_code.contains("FILL_ME_IN")
            {
                tracing::warn!(
                    printer = %printer.id,
                    "printer still has FILL_ME_IN placeholders — it will not connect"
                );
            }
        }
    }

    /// Absolute path to the static frontend directory.
    pub fn static_dir(&self) -> PathBuf {
        let p = PathBuf::from(&self.server.static_dir);
        if p.is_absolute() {
            p
        } else {
            self.base_dir.join(p)
        }
    }

    /// Absolute path to the uploaded-file spool.
    pub fn spool_dir(&self) -> PathBuf {
        let p = PathBuf::from(&self.files.dir);
        if p.is_absolute() {
            p
        } else {
            self.base_dir.join(p)
        }
    }
}

// ---------------------------------------------------------------------
// Writing the printer list back
// ---------------------------------------------------------------------

/// Replace the `[[printers]]` section of the config file with
/// `printers`, and point the plugs at them.
///
/// The admin layout editor is meant to remove the need to hand-edit the
/// config, not to take the file over — so this rewrites only those two
/// things and uses `toml_edit`, which preserves the comments,
/// formatting and ordering of everything else. Somebody who opens the
/// file afterwards should find their own notes intact.
///
/// `plug_links` is which machine each plug powers, keyed by plug id,
/// `None` for a plug that powers nothing this system knows about. It is
/// written here rather than through a call of its own because the
/// editor shows it as a column of the fleet: a printer being renamed and
/// the plug that feeds it being changed are one edit to an operator, and
/// two writes to one file is two chances to half-apply it. A plug the
/// file does not hold is refused rather than added — the plugs
/// themselves are `config.toml`'s, and a page that could invent one
/// would be a page that could point the interlock at an address nobody
/// has seen.
///
/// The write is atomic: a temporary file in the same directory is
/// flushed to disk and then renamed over the original, so an
/// interrupted save cannot leave a half-written config that the server
/// would refuse to start from.
pub fn write_printers(
    path: &Path,
    printers: &[PrinterConfig],
    plug_links: &std::collections::HashMap<String, Option<String>>,
) -> Result<()> {
    validate_printers(printers)?;

    let original = std::fs::read_to_string(path)
        .with_context(|| format!("reading {} before rewriting it", path.display()))?;

    let mut doc = original
        .parse::<toml_edit::DocumentMut>()
        .with_context(|| format!("{} is not valid TOML", path.display()))?;

    let mut array = toml_edit::ArrayOfTables::new();
    for printer in printers {
        array.push(printer_table(printer));
    }
    doc["printers"] = toml_edit::Item::ArrayOfTables(array);

    write_plug_links(&mut doc, plug_links)?;

    save(path, &doc)
}

/// Edit the `printer` key of each `[[tapo.plugs]]` table, in place.
///
/// Only that one key moves. A plug's address and name are facts off the
/// hardware and stay the file's alone; what the editor owns is the fact
/// about the *room* — which machine is on which plug — because that is
/// what changes when a machine is moved onto another plug.
fn write_plug_links(
    doc: &mut toml_edit::DocumentMut,
    links: &std::collections::HashMap<String, Option<String>>,
) -> Result<()> {
    if links.is_empty() {
        return Ok(());
    }

    let array = doc
        .get_mut("tapo")
        .and_then(|tapo| tapo.get_mut("plugs"))
        .and_then(|plugs| plugs.as_array_of_tables_mut())
        .context("the config file has no [[tapo.plugs]] section to edit")?;

    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for table in array.iter_mut() {
        let Some(id) = table.get("id").and_then(|v| v.as_str()).map(str::to_owned) else {
            continue;
        };
        let Some(printer) = links.get(&id) else { continue };
        seen.insert(id);
        match printer.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
            // A plug that powers nothing loses the key rather than
            // keeping an empty string: `printer = ""` reads like a
            // setting somebody meant something by.
            None => {
                table.remove("printer");
            }
            Some(printer) => {
                table["printer"] = toml_edit::value(printer);
            }
        }
    }

    for id in links.keys() {
        if !seen.contains(id) {
            anyhow::bail!("There is no plug called \"{id}\" in the configuration.");
        }
    }
    Ok(())
}

/// Turn the upload-and-print feature on or off, and persist it.
///
/// Same contract as [`write_printers`]: one setting is edited, the rest
/// of the file — including the comment explaining what the switch is
/// for — is left exactly as the operator wrote it.
pub fn write_files_enabled(path: &Path, enabled: bool) -> Result<()> {
    let original = std::fs::read_to_string(path)
        .with_context(|| format!("reading {} before rewriting it", path.display()))?;

    let mut doc = original
        .parse::<toml_edit::DocumentMut>()
        .with_context(|| format!("{} is not valid TOML", path.display()))?;

    // A config written before this feature existed has no [files]
    // table at all, so create one rather than failing.
    if !doc.contains_key("files") {
        let mut table = toml_edit::Table::new();
        table.set_implicit(false);
        doc["files"] = toml_edit::Item::Table(table);
    }
    doc["files"]["enabled"] = toml_edit::value(enabled);

    save(path, &doc)
}

/// Flip `notifications.enabled`, and persist it.
///
/// Same contract as [`write_files_enabled`], and for the same reason: the
/// file is written *before* the in-memory value moves, so a restart can
/// never disagree with what the operator was just shown. The credential
/// beside it is not touched — this writes one boolean and nothing else,
/// which is what keeps a settings-page click from being able to lose an
/// SES key somebody pasted in by hand.
pub fn write_notifications_enabled(path: &Path, enabled: bool) -> Result<()> {
    let original = std::fs::read_to_string(path)
        .with_context(|| format!("reading {} before rewriting it", path.display()))?;

    let mut doc = original
        .parse::<toml_edit::DocumentMut>()
        .with_context(|| format!("{} is not valid TOML", path.display()))?;

    // A config written before this feature existed has no
    // [notifications] table at all, so create one rather than failing.
    if !doc.contains_key("notifications") {
        let mut table = toml_edit::Table::new();
        table.set_implicit(false);
        doc["notifications"] = toml_edit::Item::Table(table);
    }
    doc["notifications"]["enabled"] = toml_edit::value(enabled);

    save(path, &doc)
}

/// Replace `auth.admins`, and persist it.
///
/// Same contract as [`write_printers`]: one setting is edited and the
/// rest of the file — the operator's own comments included — is left
/// exactly as they wrote it.
///
/// Entries are validated first and the list is refused if it would be
/// empty. An empty admin list is not a smaller permission, it is a
/// locked door: nobody could approve a reservation, and nobody could
/// reach the settings page to put an address back.
pub fn write_admins(path: &Path, admins: &[String]) -> Result<()> {
    if admins.is_empty() {
        anyhow::bail!("At least one administrator must remain.");
    }
    for entry in admins {
        if let Err(why) = validate_admin_entry(entry) {
            anyhow::bail!("{why}");
        }
    }

    let original = std::fs::read_to_string(path)
        .with_context(|| format!("reading {} before rewriting it", path.display()))?;
    let mut doc = original
        .parse::<toml_edit::DocumentMut>()
        .with_context(|| format!("{} is not valid TOML", path.display()))?;

    if !doc.contains_key("auth") {
        let mut table = toml_edit::Table::new();
        table.set_implicit(false);
        doc["auth"] = toml_edit::Item::Table(table);
    }

    // One address per line. The list is read by people far more often
    // than it is written, and a single long line is the version nobody
    // can review.
    let mut array = toml_edit::Array::new();
    for entry in admins {
        array.push(entry.trim());
    }
    array.set_trailing_comma(true);
    for item in array.iter_mut() {
        item.decor_mut().set_prefix("\n    ");
    }
    array.set_trailing("\n");
    doc["auth"]["admins"] = toml_edit::value(array);

    save(path, &doc)
}

/// Persist the booking rules the settings page owns.
///
/// Same contract again — and all of them in one write, because the
/// settings page saves them together and a half-applied set is a state
/// the operator never asked for.
///
/// Two removals are deliberate. `estimate_leeway_percent` was the other
/// half of the margin until it was replaced by a flat number, and
/// `checkin_lead_minutes` let somebody check in before their slot began
/// — which stopped being allowable when check-in started switching the
/// machine's mains power on (§1.2), because a machine powered up early
/// is a machine homing under somebody else's plate. A stale key left
/// behind in the file reads like a setting that still does something.
/// Nothing loads either of them any more, so both are deleted whenever
/// this function rewrites the table.
pub fn write_reservation_flags(path: &Path, flags: &ReservationFlags) -> Result<()> {
    let materials = normalise_materials(&flags.materials).map_err(|why| anyhow::anyhow!(why))?;
    if flags.estimate_leeway_minutes < 0 || flags.estimate_leeway_minutes > MAX_LEEWAY_MINUTES {
        anyhow::bail!(
            "The margin must be between 0 and {MAX_LEEWAY_MINUTES} minutes."
        );
    }
    for minutes in [flags.auto_release_unused_minutes, flags.auto_release_idle_minutes] {
        if !(1..=MAX_LEEWAY_MINUTES).contains(&minutes) {
            anyhow::bail!(
                "An automatic release must be between 1 and {MAX_LEEWAY_MINUTES} minutes. \
                 Untick it to switch it off."
            );
        }
    }

    let original = std::fs::read_to_string(path)
        .with_context(|| format!("reading {} before rewriting it", path.display()))?;
    let mut doc = original
        .parse::<toml_edit::DocumentMut>()
        .with_context(|| format!("{} is not valid TOML", path.display()))?;

    if !doc.contains_key("reservations") {
        let mut table = toml_edit::Table::new();
        table.set_implicit(false);
        doc["reservations"] = toml_edit::Item::Table(table);
    }
    doc["reservations"]["auto_approve"] = toml_edit::value(flags.auto_approve);
    doc["reservations"]["allow_custom_duration"] = toml_edit::value(flags.allow_custom_duration);
    doc["reservations"]["estimate_leeway_minutes"] = toml_edit::value(flags.estimate_leeway_minutes);
    doc["reservations"]["auto_release_unused"] = toml_edit::value(flags.auto_release_unused);
    doc["reservations"]["auto_release_unused_minutes"] =
        toml_edit::value(flags.auto_release_unused_minutes);
    doc["reservations"]["auto_release_idle"] = toml_edit::value(flags.auto_release_idle);
    doc["reservations"]["auto_release_idle_minutes"] =
        toml_edit::value(flags.auto_release_idle_minutes);

    // One material per line, like the administrator list: it is read far
    // more often than it is written.
    let mut array = toml_edit::Array::new();
    for entry in &materials {
        array.push(entry.as_str());
    }
    array.set_trailing_comma(true);
    for item in array.iter_mut() {
        item.decor_mut().set_prefix("\n    ");
    }
    array.set_trailing("\n");
    doc["reservations"]["materials"] = toml_edit::value(array);

    if let Some(table) = doc["reservations"].as_table_like_mut() {
        table.remove("estimate_leeway_percent");
        table.remove("checkin_lead_minutes");
        // The pre-split idle pair. `absorb_legacy_idle` read them once
        // at load and the four keys above now say the same thing with
        // two rules instead of one; leaving them behind would be two
        // spellings of the same setting in one file.
        table.remove("auto_cancel_idle_minutes");
        table.remove("auto_cancel_idle_after_checkin");
    }

    save(path, &doc)
}

/// Write a document over the config file, atomically, having first
/// checked that the real loader can still read it.
///
/// A temporary file in the same directory is flushed and renamed over
/// the original, so an interrupted save cannot leave a half-written
/// config that the server would refuse to start from.
fn save(path: &Path, doc: &toml_edit::DocumentMut) -> Result<()> {
    let rendered = doc.to_string();

    // Parse what we are about to write with the real loader. If this
    // fails the file is left untouched, so a bug here cannot take the
    // server down on its next restart.
    toml::from_str::<Config>(&rendered)
        .context("the regenerated config file would not load; nothing was written")?;

    let tmp = path.with_extension("toml.new");
    {
        use std::io::Write;
        let mut file = std::fs::File::create(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(rendered.as_bytes())
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", tmp.display()))?;
    }

    // Keep whatever mode the original had; it holds credentials.
    if let Ok(meta) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&tmp, meta.permissions());
    }

    std::fs::rename(&tmp, path)
        .with_context(|| format!("replacing {}", path.display()))?;

    Ok(())
}

/// One `[[printers]]` table, with the fields in a stable, readable order
/// so successive saves produce minimal diffs.
fn printer_table(printer: &PrinterConfig) -> toml_edit::Table {
    let mut table = toml_edit::Table::new();

    table["id"] = toml_edit::value(&printer.id);
    if let Some(model) = &printer.model {
        table["model"] = toml_edit::value(model);
    }
    if let Some(label) = &printer.label {
        table["label"] = toml_edit::value(label);
    }
    table["ip"] = toml_edit::value(&printer.ip);
    table["serial"] = toml_edit::value(&printer.serial);
    table["access_code"] = toml_edit::value(&printer.access_code);

    table
}

// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::{
        normalise_materials, validate_model, AuthConfig, AuthMode, ReservationConfig,
    };

    // The live `config.toml` on the Pi says `mode = "header"`, written
    // when the X-Forwarded headers *were* the identity. The variant is
    // now `Proxy`, and the old spelling has to keep parsing — the
    // alternative is a control server that refuses to start after a
    // deploy, on a machine reached only through a tunnel it is not
    // running.
    #[test]
    fn the_old_spelling_of_the_proxy_mode_still_loads() {
        #[derive(serde::Deserialize)]
        struct Wrapper {
            auth: AuthConfig,
        }
        let old: Wrapper = toml::from_str("[auth]\nmode = \"header\"").expect("parses");
        assert_eq!(old.auth.mode, AuthMode::Proxy);

        let new: Wrapper = toml::from_str("[auth]\nmode = \"proxy\"").expect("parses");
        assert_eq!(new.auth.mode, AuthMode::Proxy);

        let dev: Wrapper = toml::from_str("[auth]\nmode = \"none\"").expect("parses");
        assert_eq!(dev.auth.mode, AuthMode::None);

        // The mode that was deleted must not quietly resolve to
        // something permissive.
        assert!(toml::from_str::<Wrapper>("[auth]\nmode = \"basic\"").is_err());
    }

    #[test]
    fn only_models_on_the_list_are_accepted() {
        assert!(validate_model(Some("P1S"), "printer-01").is_ok());
        assert!(validate_model(Some("p2s"), "printer-08").is_ok());
        // Omitted is fine: the serial prefix is the better signal.
        assert!(validate_model(None, "printer-01").is_ok());
        assert!(validate_model(Some(""), "printer-01").is_ok());

        let bad = validate_model(Some("P1s Bambu"), "printer-03").unwrap_err().to_string();
        assert!(bad.contains("printer-03"));
        assert!(bad.contains("P1S"), "the message lists what is allowed: {bad}");
    }

    #[test]
    fn a_slot_covers_the_prediction_with_room_to_spare() {
        let cfg = ReservationConfig::default();
        let leeway = cfg.estimate_leeway_minutes; // 30 min, rounded to 15

        // 4552 s is the prediction in the sample slice_info.config in
        // threemf.rs: 76 min, +30 = 106, rounded up to 120.
        assert_eq!(cfg.slot_minutes_for(4552, leeway), 120);

        // Whatever the numbers, the slot must never be shorter than the
        // print it was sized for — that is the whole point of it.
        for seconds in [1, 60, 900, 4552, 36_000, 100_000] {
            let slot = cfg.slot_minutes_for(seconds, leeway);
            assert!(
                slot * 60 >= seconds.min(cfg.max_slot_hours * 3600),
                "a {seconds} s print got a {slot} min slot"
            );
        }
    }

    /// The margin is flat, not proportional — which is the whole reason
    /// it was changed. Forty-five minutes of slack is forty-five minutes
    /// on a half-hour print and on an eight-hour one; under the old
    /// proportional rule the long one got sixteen times the slack of the
    /// short one and nobody could say why.
    #[test]
    fn the_margin_does_not_scale_with_the_print() {
        let cfg = ReservationConfig::default();
        let extra = |seconds: i64| {
            cfg.slot_minutes_for(seconds, 45) - cfg.slot_minutes_for(seconds, 0)
        };

        assert_eq!(extra(1_800), 45);
        assert_eq!(extra(7_200), 45);
        assert_eq!(extra(28_800), 45);
    }

    #[test]
    fn the_bounds_hold_at_both_ends() {
        let cfg = ReservationConfig::default();
        let leeway = cfg.estimate_leeway_minutes;

        // A two-minute print still gets the minimum useful slot.
        assert_eq!(cfg.slot_minutes_for(120, 0), cfg.min_slot_minutes);
        // A three-day one is capped, and is somebody's conversation
        // with the workshop rather than a form submission.
        assert_eq!(cfg.slot_minutes_for(3 * 86_400, leeway), cfg.max_slot_hours * 60);

        // A typed duration is clamped the same way.
        assert_eq!(cfg.clamp_minutes(1), cfg.min_slot_minutes);
        assert_eq!(cfg.clamp_minutes(99_999), cfg.max_slot_hours * 60);
        assert_eq!(cfg.clamp_minutes(180), 180);
    }

    #[test]
    fn a_plate_with_no_prediction_falls_back_to_slot_hours() {
        let cfg = ReservationConfig::default();
        assert_eq!(cfg.default_slot_minutes(), cfg.slot_hours * 60);
    }

    #[test]
    fn the_material_list_is_tidied_and_never_left_empty() {
        let tidied = normalise_materials(&[
            "  PLA ".into(),
            "pla".into(),
            String::new(),
            "PETG".into(),
        ])
        .expect("a normal list");
        assert_eq!(tidied, vec!["PLA".to_string(), "PETG".to_string()]);

        // An empty list is a required field nobody can answer.
        assert!(normalise_materials(&[]).is_err());
        assert!(normalise_materials(&["   ".into()]).is_err());
    }
}
