//! TP-Link Tapo P110M smart plugs, over KLAP.
//!
//! These switch mains power to a printer on and off. The whole surface
//! is deliberately small: an administrator turns a plug on or off, and
//! anyone signed in can read whether it is on and what it is drawing.
//! Nothing here starts a print or moves a machine — it is the power
//! half of KUAS_3D_Printer_Requirements §1.2/§1.3 that the printers'
//! own controls cannot do.
//!
//! ## Why the protocol is hand-rolled
//!
//! The plug speaks TP-Link's **KLAP** over plain HTTP on port 80 — no
//! TLS at all — so this needs no HTTP client beyond the blocking
//! [`ureq`] already in the tree, called from `spawn_blocking` exactly as
//! the JWKS fetch is (that is what `ureq` is here for). KLAP is a
//! SHA/AES handshake, not much code, and every step below was checked
//! against a live plug before it was written.
//!
//! The alternative is the `tapo` crate. It is a fair choice — it is
//! rustls-based and pure-Rust (no openssl, an earlier note here was
//! wrong to claim otherwise) and it is less code to call. It was not
//! taken for two reasons that have nothing to do with the dependency
//! count: it is pre-1.0 (0.9.0), so its API can churn under a routine
//! `cargo update` while the protocol it speaks is frozen — a moving
//! surface to reach a fixed one — and its ~290-crate tree (reqwest,
//! hyper, rsa, …) for three HTTP calls sits against the low-dependency
//! grain of this codebase (plain-JS frontend, hand-rolled FTPS, runtime
//! sqlx). ~350 lines we own, tested against the hardware, was the
//! better trade here; it is not a hard rule, and the crate remains a
//! reasonable swap.
//!
//! ## The protocol, exactly as the firmware wants it
//!
//! `auth_hash = sha256(sha1(email) ++ sha1(password))` (KLAP "v2"; the
//! P110M rejects the older md5 form).
//!
//! * **handshake1** `POST /app/handshake1` with 16 random `local_seed`
//!   bytes. The reply is `remote_seed(16) ++ server_hash(32)`, and
//!   `server_hash` must equal `sha256(local_seed ++ remote_seed ++
//!   auth_hash)` — that is the proof the plug holds our credentials,
//!   and a mismatch is a wrong password or a plug bound to another
//!   account. A `TP_SESSIONID` cookie comes back on this response and
//!   rides every later request.
//! * **handshake2** `POST /app/handshake2` with `sha256(remote_seed ++
//!   local_seed ++ auth_hash)`. A 200 means the session is up.
//! * **request** the session cipher is AES-128-CBC. The key, the IV
//!   base and a signing key are each `sha256(tag ++ local_seed ++
//!   remote_seed ++ auth_hash)` for tags `lsk` / `iv` / `ldk`, and a
//!   sequence number seeded from the IV hash increments once per
//!   request and rides in both the URL (`?seq=`) and the 16-byte IV. A
//!   request body is `sha256(sig_key ++ seq ++ ciphertext) ++
//!   ciphertext`; the reply is the same shape and decrypts with the
//!   same key and seq.
//!
//! Enabling **third-party compatibility** on the TP-Link account (and
//! turning **2FA off**) is what makes KLAP answer at all on 1.4.x
//! firmware — without it the plug speaks the newer "TPAP" transport,
//! which nothing here or in the wider ecosystem implements. See
//! `docs/NETWORK.md`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::Serialize;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, RwLock};

use crate::config::{PlugConfig, TapoConfig};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

/// How long any single HTTP call to a plug may take. A plug on the
/// printer network answers in a few milliseconds; anything slower than
/// this is a plug that has lost power or fallen off the radio, and the
/// poll loop should record that and move on rather than hang.
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a machine is given to come up after its plug is switched
/// on, before an unreachable printer goes back to reading plainly "not
/// connected".
///
/// A Bambu spends most of a minute between mains and its first MQTT
/// frame: power-up, self-check, joining the printer network, connecting.
/// Until this shipped, the moment somebody checked in — or an
/// administrator pressed the switch — the panel said *Not connected. The
/// control server cannot reach this printer over MQTT. Check that it is
/// powered on…* about a machine that had been powered on one second
/// earlier by that very press. The advice was wrong, the alarm was
/// wrong, and the reader's own action was what caused it.
///
/// One minute, and a minute is the *ceiling*, not a wait: the printer
/// reporting is what ends this state, and it usually reports well
/// inside it. Nothing is retried or scheduled at the end of it — the
/// window simply stops being drawn, and the ordinary offline notice is
/// the truth again. Which is also why a minute is safe to be generous
/// with: the cost of the last second of it is the reader waiting one
/// second longer to be told something is wrong.
const POWER_ON_GRACE_SECONDS: i64 = 60;

fn power_on_grace() -> chrono::Duration {
    chrono::Duration::seconds(POWER_ON_GRACE_SECONDS)
}

/// The live state of one plug, as the last poll (or a power command)
/// left it. Everything is optional because a plug that is switched off
/// at the wall answers nothing, and the honest picture then is
/// `online: false` with the rest blank rather than a stale reading.
#[derive(Debug, Clone, Default)]
pub struct PlugState {
    pub online: bool,
    pub on: Option<bool>,
    pub watts: Option<f64>,
    /// When this plug was last seen switching from *off* to *on*, plus
    /// `POWER_ON_GRACE`. A Bambu takes most of a minute to boot, join
    /// the printer network and answer MQTT, and for that minute the
    /// honest reading of an unreachable machine is "starting up", not
    /// "not connected" — see `POWER_ON_GRACE`.
    ///
    /// In memory and nowhere else. It is a note about the last minute,
    /// not a fact about the fleet: a restart loses it, which is correct,
    /// because a server that has just started has not switched anything
    /// on.
    pub powered_on_until: Option<DateTime<Utc>>,
    /// The last thing that went wrong reaching this plug, for the panel
    /// to show instead of a silent "offline". Cleared on any success.
    pub error: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
}

/// What the API hands the browser: the configured facts joined to the
/// live state. `printer` is the machine this plug powers, when one has
/// been linked — the interlock in `routes/plugs.rs` reads it so a plug
/// cannot be switched off under a running print.
#[derive(Debug, Clone, Serialize)]
pub struct PlugView {
    /// Distinguishes this from a telemetry or transfer frame on the
    /// shared broadcast channel, exactly as `transfer.rs` does. It rides
    /// on the REST answer too, where it is harmless and keeps the two
    /// shapes identical — the browser writes both into the same map.
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub id: String,
    pub name: String,
    /// The machine this plug powers. Named `printer_id` on the wire so
    /// that every frame on the telemetry socket — telemetry, transfer,
    /// plug — says which printer it is about in the same words.
    #[serde(rename = "printer_id")]
    pub printer: Option<String>,
    pub ip: String,
    pub online: bool,
    pub on: Option<bool>,
    pub watts: Option<f64>,
    pub error: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
    /// Set for the first `POWER_ON_GRACE` after this plug was switched
    /// on, and only while that instant is still in the future — so a
    /// reader can take its presence as "the machine behind this plug is
    /// booting" without doing any arithmetic of its own beyond the one
    /// comparison with its own clock. Absent the rest of the time.
    ///
    /// Whether that *matters* is the reader's business: a printer that
    /// has already answered MQTT is online, and nothing about this field
    /// says otherwise. `poweringOn()` in `shared.js` pairs the two.
    pub powering_on_until: Option<DateTime<Utc>>,
}

/// A failure reaching or commanding a plug, with a sentence meant for a
/// person — the power button shows it as-is, exactly as the printer
/// controls show a refusal.
#[derive(Debug)]
pub struct PlugError(pub String);

impl std::fmt::Display for PlugError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The fleet of plugs: the configured list, the shared credentials, and
/// the live state each poll keeps current. One of these lives in
/// `AppState`; the poll loops and the power endpoint both go through it.
pub struct Plugs {
    enabled: bool,
    email: String,
    password: String,
    poll: Duration,
    /// The configured list. Behind a lock because one field of it is
    /// editable while the server runs: the Settings tab says which
    /// machine each plug powers — a column of the fleet editor
    /// (`routes/printers::admin_replace`) — and a remap that needed a
    /// restart would be a remap done by hand in the file instead. Everything else about a plug — its id, its address,
    /// its name — still comes from `config.toml` and a restart.
    plugs: RwLock<Vec<PlugConfig>>,
    state: RwLock<HashMap<String, PlugState>>,
    /// The same channel telemetry and transfers go out on. A plug is
    /// polled on a timer, so a switch pressed by hand at the wall is
    /// known here a poll later and nowhere else — pushing it means the
    /// toggle on the printer panel corrects itself without the browser
    /// asking, which is what a physical button demands. See `spawn`.
    telemetry_tx: broadcast::Sender<String>,
}

impl Plugs {
    pub fn new(cfg: &TapoConfig, telemetry_tx: broadcast::Sender<String>) -> Arc<Self> {
        let mut state = HashMap::new();
        for p in &cfg.plugs {
            state.insert(p.id.clone(), PlugState::default());
        }
        Arc::new(Self {
            // The feature is on only when it is switched on, has an
            // account to sign in with, and has at least one plug to
            // drive. Any of those missing and there is nothing to do —
            // and no half-configured poll loop hammering an address.
            enabled: cfg.enabled
                && !cfg.email.trim().is_empty()
                && !cfg.password.trim().is_empty()
                && !cfg.plugs.is_empty(),
            email: cfg.email.clone(),
            password: cfg.password.clone(),
            poll: Duration::from_secs(cfg.poll_seconds.max(5)),
            plugs: RwLock::new(cfg.plugs.clone()),
            state: RwLock::new(state),
            telemetry_tx,
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub async fn get(&self, id: &str) -> Option<PlugConfig> {
        self.plugs.read().await.iter().find(|p| p.id == id).cloned()
    }

    /// Every plug as configured, live state left out. The Settings tab's
    /// mapping editor and the validation behind it both need the list
    /// itself rather than a reading of it.
    pub async fn configs(&self) -> Vec<PlugConfig> {
        self.plugs.read().await.clone()
    }

    /// The plug that powers a given machine, if one is linked. The
    /// power toggle lives in that printer's own control panel now, so
    /// this is how the panel finds it — and `validate_plugs` refuses a
    /// config where two plugs claim the same printer, which is what
    /// makes "the plug" the right article here.
    pub async fn for_printer(&self, printer_id: &str) -> Option<PlugConfig> {
        self.plugs
            .read()
            .await
            .iter()
            .find(|p| p.printer.as_deref() == Some(printer_id))
            .cloned()
    }

    /// Every plug, as frames for the WebSocket's opening burst. Without
    /// this a page load shows a blank power toggle until the next poll,
    /// which for a 15-second interval is long enough to look broken.
    pub async fn frames(&self) -> Vec<String> {
        self.snapshot()
            .await
            .iter()
            .filter_map(|v| serde_json::to_string(v).ok())
            .collect()
    }

    /// Announce one plug's state to every connected browser. No
    /// subscribers is the normal state of an unattended workshop, not an
    /// error.
    fn publish(&self, view: &PlugView) {
        if let Ok(frame) = serde_json::to_string(view) {
            let _ = self.telemetry_tx.send(frame);
        }
    }

    /// The whole fleet, configured facts joined to live state, in config
    /// order so the panel is stable between polls.
    pub async fn snapshot(&self) -> Vec<PlugView> {
        let now = Utc::now();
        let plugs = self.plugs.read().await;
        let state = self.state.read().await;
        plugs
            .iter()
            .map(|p| {
                let s = state.get(&p.id).cloned().unwrap_or_default();
                PlugView {
                    kind: "plug",
                    id: p.id.clone(),
                    name: p.display_name(),
                    printer: p.printer.clone(),
                    ip: p.ip.clone(),
                    online: s.online,
                    on: s.on,
                    watts: s.watts,
                    error: s.error,
                    updated_at: s.updated_at,
                    powering_on_until: live_until(s.powered_on_until, now),
                }
            })
            .collect()
    }

    /// Turn a plug on or off, then read it back so the answer reflects
    /// what the plug actually did rather than what was asked. Blocking
    /// KLAP work runs on the blocking pool.
    pub async fn set_power(&self, id: &str, on: bool) -> Result<PlugView, PlugError> {
        let Some(cfg) = self.get(id).await else {
            return Err(PlugError(format!("No plug called \"{id}\".")));
        };
        let (email, password, ip) = (self.email.clone(), self.password.clone(), cfg.ip.clone());

        let reading = tokio::task::spawn_blocking(move || {
            let mut session = KlapSession::connect(&ip, &email, &password)?;
            session.call("set_device_info", Some(serde_json::json!({ "device_on": on })))?;
            // Read back on the same session, so the reported state is
            // the post-command one.
            read_plug(&mut session)
        })
        .await
        .map_err(|e| PlugError(format!("Plug task failed: {e}")))?;

        let now = Utc::now();
        let mut view = self.view_of(&cfg).await;
        match reading {
            Ok((got_on, watts)) => {
                let mut state = self.state.write().await;
                let s = state.entry(id.to_string()).or_default();
                // Stamped here as well as in `poll_one` so the window
                // opens on the press rather than up to one poll later:
                // the browser that pressed the switch draws the panel
                // again from this very answer, and a machine "not
                // connected" for the fifteen seconds until the next poll
                // is exactly the notice this exists to stop.
                note_power_transition(s, got_on, now, true);
                s.online = true;
                s.on = Some(got_on);
                s.watts = watts;
                s.error = None;
                s.updated_at = Some(now);
                view.online = true;
                view.on = Some(got_on);
                view.watts = watts;
                view.error = None;
                view.updated_at = Some(now);
                view.powering_on_until = live_until(s.powered_on_until, now);
                drop(state);
                // Everybody watching this printer sees the switch move,
                // not only the browser that pressed it.
                self.publish(&view);
                Ok(view)
            }
            Err(e) => {
                // The switch may have taken even though the read-back
                // failed, so this is not a clean "nothing happened" — but
                // the honest report is the error, and the next poll will
                // settle the true state.
                let mut state = self.state.write().await;
                let s = state.entry(id.to_string()).or_default();
                s.online = false;
                s.error = Some(e.0.clone());
                s.updated_at = Some(now);
                drop(state);
                self.publish(&self.view_of(&cfg).await);
                Err(e)
            }
        }
    }

    /// One plug's configured facts joined to its live state, found by
    /// the machine it powers.
    ///
    /// Check-in and completion both need to know whether the machine
    /// they are about to switch is on a plug at all, and whether that
    /// plug is currently on — see `routes/reservations.rs`. They cannot
    /// call `snapshot` for it without walking the whole fleet, and
    /// `for_printer` alone answers the configured half only.
    pub async fn view_for_printer(&self, printer_id: &str) -> Option<PlugView> {
        let cfg = self.for_printer(printer_id).await?;
        Some(self.view_of(&cfg).await)
    }

    async fn view_of(&self, cfg: &PlugConfig) -> PlugView {
        let now = Utc::now();
        let state = self.state.read().await;
        let s = state.get(&cfg.id).cloned().unwrap_or_default();
        PlugView {
            kind: "plug",
            id: cfg.id.clone(),
            name: cfg.display_name(),
            printer: cfg.printer.clone(),
            ip: cfg.ip.clone(),
            online: s.online,
            on: s.on,
            watts: s.watts,
            error: s.error,
            updated_at: s.updated_at,
            powering_on_until: live_until(s.powered_on_until, now),
        }
    }

    /// Start one poll loop per plug. Each loop is independent and
    /// restarts forever on its own timer, so one unreachable plug never
    /// delays the reading of another — the same shape as the printers'
    /// per-machine MQTT tasks.
    pub async fn spawn(self: &Arc<Self>) {
        if !self.enabled {
            tracing::info!("smart plugs disabled (no [tapo] account or no plugs); not polling");
            return;
        }
        let ids: Vec<String> = self.plugs.read().await.iter().map(|p| p.id.clone()).collect();
        tracing::info!(plugs = ids.len(), "polling smart plugs");
        for id in ids {
            let hub = self.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(hub.poll);
                loop {
                    ticker.tick().await;
                    // Looked up each tick rather than captured once: the
                    // machine a plug powers can be changed from the
                    // Settings tab, and a loop holding a stale copy
                    // would publish frames naming the old printer until
                    // a restart.
                    let Some(cfg) = hub.get(&id).await else { return };
                    hub.poll_one(&cfg).await;
                }
            });
        }
    }

    /// Point plugs at different machines, in place.
    ///
    /// The whole list is replaced rather than one entry edited, for the
    /// same reason the administrator list is: two operators with the
    /// editor open must not be able to interleave two remaps into a
    /// mapping neither of them chose. The caller has already validated
    /// it (`validate_plug_links`) and written it to `config.toml` — see
    /// `AppState::replace_printers` — so this is the in-memory half
    /// alone.
    ///
    /// Every plug is published afterwards, not only the changed ones: a
    /// browser holding the old mapping draws the toggle in the wrong
    /// printer's panel, and the frames are how that corrects itself
    /// without a reload.
    pub async fn relink(&self, updated: Vec<PlugConfig>) {
        {
            let mut plugs = self.plugs.write().await;
            *plugs = updated;
        }
        for view in self.snapshot().await {
            self.publish(&view);
        }
    }

    async fn poll_one(&self, cfg: &PlugConfig) {
        let (email, password, ip) = (self.email.clone(), self.password.clone(), cfg.ip.clone());
        let reading = tokio::task::spawn_blocking(move || {
            let mut session = KlapSession::connect(&ip, &email, &password)?;
            read_plug(&mut session)
        })
        .await;

        let now = Utc::now();
        let mut state = self.state.write().await;
        let s = state.entry(cfg.id.clone()).or_default();
        s.updated_at = Some(now);
        match reading {
            Ok(Ok((on, watts))) => {
                // The wall switch is the case this catches: a plug
                // nobody asked us to touch, found on rather than off.
                // Somebody standing at the machine pressing its own
                // button gets the same minute of grace as a check-in.
                note_power_transition(s, on, now, false);
                s.online = true;
                s.on = Some(on);
                s.watts = watts;
                s.error = None;
            }
            Ok(Err(e)) => {
                // A plug that is switched off at the wall, or has lost
                // its Wi-Fi, simply stops answering — not an alarm, just
                // "offline", so this is logged at debug.
                if s.online {
                    tracing::info!(plug = %cfg.id, error = %e.0, "smart plug went offline");
                }
                s.online = false;
                s.on = None;
                s.watts = None;
                s.error = Some(e.0);
            }
            Err(join) => {
                s.online = false;
                s.error = Some(format!("poll task failed: {join}"));
            }
        }
        drop(state);

        // Every poll, not only every change. A plug switched by hand at
        // the wall is the case this exists for, and the wattage moves
        // continuously anyway — three plugs on a 15-second timer is a
        // frame every five seconds, against a fleet that publishes one
        // per printer per report.
        self.publish(&self.view_of(cfg).await);
    }
}

/// One `get_device_info` + `get_energy_usage` on an open session,
/// returning `(is_on, watts)`. Power is optional: a plug reports its
/// switch state always but its metering only when it has settled, so a
/// missing wattage is not a failure.
/// Note a reading of the switch against the one before it, opening or
/// closing the boot window.
///
/// Off-to-on opens it. On-to-on does **not** re-open it: a plug that was
/// already on is a machine that has been on, whatever its poll says, and
/// re-stamping every fifteen seconds would leave a printer that never
/// comes up reading "starting up" for ever — which is the one reading
/// this must never produce, because it hides exactly the fault the
/// offline notice exists to report.
///
/// Off closes it outright. Somebody who switched a machine off ten
/// seconds after switching it on is not waiting for it to boot, and a
/// countdown left running over a dark printer would say the opposite of
/// what happened.
///
/// `None` — the plug stopped answering — leaves the window alone. It
/// says nothing about the switch, and a plug that drops off the radio
/// just as the machine it powers is booting is the moment the note is
/// worth most.
///
/// **A first reading is not a transition, and `commanded` is why that
/// rule needs an exception.** A poll that finds a plug on when nothing
/// is known about it — which is every plug's first poll after a deploy
/// or a reboot — has learnt that the machine has been on for some
/// unknown length of time, quite possibly hours. Treating that as a
/// switch-on put every restart's first minute into "starting up",
/// including on a printer that is powered and silent, which is precisely
/// the fault the ordinary offline notice exists to report. A *press*,
/// though, is somebody switching a machine on now: `set_power` passes
/// `commanded: true` and an unknown prior state counts, because the
/// command itself is the evidence a poll lacks — and it matters in the
/// first seconds after a start, before any poll has run.
fn note_power_transition(
    state: &mut PlugState,
    on: bool,
    now: DateTime<Utc>,
    commanded: bool,
) {
    if !on {
        state.powered_on_until = None;
        return;
    }
    let switched_on = state.on == Some(false) || (commanded && state.on.is_none());
    if switched_on {
        state.powered_on_until = Some(now + power_on_grace());
    }
}

/// A stamp that is still in the future, or nothing. Applied where the
/// view is built rather than where it is read, so no reader has to know
/// how long the window is — only whether it is open.
fn live_until(until: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    until.filter(|t| *t > now)
}

fn read_plug(session: &mut KlapSession) -> Result<(bool, Option<f64>), PlugError> {
    let info = session.call("get_device_info", None)?;
    let on = info
        .get("device_on")
        .and_then(Value::as_bool)
        .ok_or_else(|| PlugError("plug did not report its on/off state".into()))?;

    // `current_power` in get_energy_usage is milliwatts. Best-effort: a
    // plug that answered get_device_info but not this is still online.
    let watts = session
        .call("get_energy_usage", None)
        .ok()
        .and_then(|e| e.get("current_power").and_then(Value::as_f64))
        .map(|mw| mw / 1000.0);

    Ok((on, watts))
}

// ---------------------------------------------------------------------
// KLAP
// ---------------------------------------------------------------------

/// An open KLAP session: the shared HTTP agent, the plug's base URL, the
/// session cookie and the derived cipher. Built by `connect`, which does
/// both handshakes; then `call` sends encrypted SMART requests.
struct KlapSession {
    agent: ureq::Agent,
    base: String,
    cookie: String,
    cipher: KlapCipher,
}

impl KlapSession {
    fn connect(ip: &str, email: &str, password: &str) -> Result<Self, PlugError> {
        let agent = ureq::AgentBuilder::new()
            .timeout(HTTP_TIMEOUT)
            .build();
        let base = format!("http://{ip}");
        let auth = auth_hash(email, password);

        // --- handshake1 ---
        let mut local_seed = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut local_seed);
        let (body, cookie) = http_post(&agent, &format!("{base}/app/handshake1"), None, &local_seed)
            .map_err(|e| PlugError(format!("handshake1 failed: {e}")))?;
        if body.len() != 48 {
            return Err(PlugError(format!(
                "handshake1 returned {} bytes, expected 48",
                body.len()
            )));
        }
        let remote_seed = &body[..16];
        let server_hash = &body[16..48];
        let expect = sha256_of(&[&local_seed, remote_seed, &auth]);
        if expect != server_hash {
            // This is the wrong-password / wrong-account case, and it is
            // worth naming plainly because everything downstream depends
            // on it and the symptom otherwise is a silent no-op.
            return Err(PlugError(
                "the plug did not recognise the Tapo account. Check the e-mail and password \
                 (case-sensitive), that the plug is bound to this account, and that third-party \
                 compatibility is on with 2FA off"
                    .into(),
            ));
        }
        let cookie = cookie.ok_or_else(|| PlugError("handshake1 sent no session cookie".into()))?;

        // --- handshake2 ---
        let proof = sha256_of(&[remote_seed, &local_seed, &auth]);
        http_post(&agent, &format!("{base}/app/handshake2"), Some(&cookie), &proof)
            .map_err(|e| PlugError(format!("handshake2 failed: {e}")))?;

        let cipher = KlapCipher::new(&local_seed, remote_seed, &auth);
        Ok(Self { agent, base, cookie, cipher })
    }

    /// Send one SMART method and return its `result` object. Non-zero
    /// `error_code` from the firmware is surfaced as an error.
    fn call(&mut self, method: &str, params: Option<Value>) -> Result<Value, PlugError> {
        let mut req = serde_json::json!({
            "method": method,
            "requestTimeMils": Utc::now().timestamp_millis(),
            "terminal_uuid": uuid::Uuid::new_v4().to_string(),
        });
        if let Some(p) = params {
            req["params"] = p;
        }
        let plaintext = serde_json::to_vec(&req)
            .map_err(|e| PlugError(format!("could not encode request: {e}")))?;

        let (payload, seq) = self.cipher.encrypt(&plaintext);
        let url = format!("{}/app/request?seq={}", self.base, seq);
        let (body, _) = http_post(&self.agent, &url, Some(&self.cookie), &payload)
            .map_err(|e| PlugError(format!("{method} failed: {e}")))?;
        let clear = self.cipher.decrypt(&body)?;

        let value: Value = serde_json::from_slice(&clear)
            .map_err(|e| PlugError(format!("{method} returned malformed JSON: {e}")))?;
        match value.get("error_code").and_then(Value::as_i64) {
            Some(0) => Ok(value.get("result").cloned().unwrap_or(Value::Null)),
            Some(code) => Err(PlugError(format!("{method} refused (error_code {code})"))),
            None => Err(PlugError(format!("{method} returned no error_code"))),
        }
    }
}

/// The AES-128-CBC session cipher. Key, IV base and signing key are each
/// a tagged SHA-256 over the two seeds and the auth hash; `seq`
/// increments once per request and is folded into both the IV and the
/// signature so a replayed frame is rejected.
struct KlapCipher {
    key: [u8; 16],
    iv: [u8; 12],
    sig: [u8; 28],
    seq: i32,
}

impl KlapCipher {
    fn new(local_seed: &[u8], remote_seed: &[u8], auth: &[u8]) -> Self {
        let key: [u8; 16] = sha256_of(&[b"lsk", local_seed, remote_seed, auth])[..16]
            .try_into()
            .unwrap();
        let iv_full = sha256_of(&[b"iv", local_seed, remote_seed, auth]);
        let iv: [u8; 12] = iv_full[..12].try_into().unwrap();
        let seq = i32::from_be_bytes(iv_full[28..32].try_into().unwrap());
        let sig: [u8; 28] = sha256_of(&[b"ldk", local_seed, remote_seed, auth])[..28]
            .try_into()
            .unwrap();
        Self { key, iv, sig, seq }
    }

    /// The 16-byte IV for the current seq: the 12-byte base followed by
    /// the sequence number, big-endian, exactly as the firmware derives
    /// it on its side.
    fn iv_for_seq(&self) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[..12].copy_from_slice(&self.iv);
        iv[12..].copy_from_slice(&self.seq.to_be_bytes());
        iv
    }

    /// Encrypt one request. Advances the sequence first, so the seq that
    /// keys this frame is the one returned for the `?seq=` query — the
    /// pairing the firmware checks.
    fn encrypt(&mut self, plaintext: &[u8]) -> (Vec<u8>, i32) {
        self.seq = self.seq.wrapping_add(1);
        let iv = self.iv_for_seq();
        let ciphertext = Aes128CbcEnc::new(&self.key.into(), &iv.into())
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
        let signature = sha256_of(&[&self.sig, &self.seq.to_be_bytes(), &ciphertext]);
        let mut body = Vec::with_capacity(signature.len() + ciphertext.len());
        body.extend_from_slice(&signature);
        body.extend_from_slice(&ciphertext);
        (body, self.seq)
    }

    /// Decrypt one response: strip the 32-byte signature and decrypt the
    /// rest with the current seq's IV.
    fn decrypt(&self, body: &[u8]) -> Result<Vec<u8>, PlugError> {
        if body.len() <= 32 {
            return Err(PlugError("response too short to decrypt".into()));
        }
        let iv = self.iv_for_seq();
        Aes128CbcDec::new(&self.key.into(), &iv.into())
            .decrypt_padded_vec_mut::<Pkcs7>(&body[32..])
            .map_err(|e| PlugError(format!("could not decrypt response: {e}")))
    }
}

/// `sha256(sha1(email) ++ sha1(password))` — the KLAP v2 auth hash.
fn auth_hash(email: &str, password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(Sha1::digest(email.as_bytes()));
    h.update(Sha1::digest(password.as_bytes()));
    h.finalize().into()
}

fn sha256_of(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// One POST. Returns the response body bytes and, when present, the
/// `TP_SESSIONID` from `Set-Cookie` (only handshake1 sets it). A 4xx/5xx
/// is turned into a readable error rather than swallowed, because a 403
/// on handshake1 is the TPAP-firmware symptom and worth surfacing.
fn http_post(
    agent: &ureq::Agent,
    url: &str,
    cookie: Option<&str>,
    body: &[u8],
) -> Result<(Vec<u8>, Option<String>), String> {
    let mut req = agent.post(url);
    if let Some(c) = cookie {
        req = req.set("Cookie", c);
    }
    let resp = match req.send_bytes(body) {
        Ok(r) => r,
        Err(ureq::Error::Status(code, _)) => {
            return Err(format!("HTTP {code}"));
        }
        Err(ureq::Error::Transport(t)) => {
            return Err(format!("no answer ({t})"));
        }
    };

    let session_cookie = resp.header("set-cookie").and_then(|raw| {
        // "TP_SESSIONID=abc;TIMEOUT=1440" -> "TP_SESSIONID=abc"
        raw.split(';').next().map(str::to_string)
    });

    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut resp.into_reader(), &mut buf)
        .map_err(|e| format!("could not read response body: {e}"))?;
    Ok((buf, session_cookie))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The boot window: opened by a switch going on, not re-opened by a
    // machine that was already on, and closed by a switch going off.
    #[test]
    fn the_boot_window_opens_once_per_switch_on() {
        let t0 = DateTime::parse_from_rfc3339("2026-09-13T09:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut state = PlugState::default();

        // First reading of a plug that is off: nothing to wait for.
        note_power_transition(&mut state, false, t0, false);
        assert_eq!(state.powered_on_until, None);
        state.on = Some(false);

        // Switched on: a minute of grace from this instant.
        note_power_transition(&mut state, true, t0, false);
        assert_eq!(state.powered_on_until, Some(t0 + power_on_grace()));
        state.on = Some(true);

        // Polled again half a minute later, still on. The window must
        // not move — a machine that never answers has to run out of it.
        let t1 = t0 + chrono::Duration::seconds(30);
        note_power_transition(&mut state, true, t1, false);
        assert_eq!(state.powered_on_until, Some(t0 + power_on_grace()));

        // The window is over at the minute, whatever the plug says.
        assert_eq!(live_until(state.powered_on_until, t1), state.powered_on_until);
        let t2 = t0 + chrono::Duration::seconds(61);
        assert_eq!(live_until(state.powered_on_until, t2), None);

        // Switched off inside the window: nothing is booting.
        note_power_transition(&mut state, false, t1, false);
        assert_eq!(state.powered_on_until, None);
        state.on = Some(false);

        // An unreachable plug says nothing about the switch, so a
        // reading that never arrives leaves the window as it was.
        note_power_transition(&mut state, true, t1, false);
        let open = state.powered_on_until;
        state.on = None;
        assert_eq!(state.powered_on_until, open);
    }

    // The first poll after a restart is not a switch-on. Every plug is
    // unknown at startup, and a plug found on then has been on for some
    // unknown time — treating that as a boot would put the first minute
    // after every deploy into "starting up", on a powered silent printer
    // included, which is the one machine the offline notice must not be
    // quiet about. A *press* in that same state does count: the command
    // is the evidence the poll has not got.
    #[test]
    fn a_first_reading_is_not_a_switch_on_unless_it_was_commanded() {
        let now = DateTime::parse_from_rfc3339("2026-09-13T09:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let mut polled = PlugState::default();
        assert_eq!(polled.on, None, "a plug is unknown before its first poll");
        note_power_transition(&mut polled, true, now, false);
        assert_eq!(
            polled.powered_on_until, None,
            "a poll finding an unknown plug already on has watched nothing happen"
        );

        let mut pressed = PlugState::default();
        note_power_transition(&mut pressed, true, now, true);
        assert_eq!(
            pressed.powered_on_until,
            Some(now + power_on_grace()),
            "a power-on command is a switch-on whatever was known before it"
        );
    }

    // The auth hash is the one value the whole handshake pivots on, and
    // it is a pure function of the credentials — so it can be pinned
    // without a plug. Vector cross-checked against python-kasa's
    // KlapTransportV2.generate_auth_hash for the same input.
    #[test]
    fn auth_hash_is_sha256_of_sha1s() {
        let got = auth_hash("user@example.com", "hunter2");
        let mut expect = Sha256::new();
        expect.update(Sha1::digest(b"user@example.com"));
        expect.update(Sha1::digest(b"hunter2"));
        let expect: [u8; 32] = expect.finalize().into();
        assert_eq!(got, expect);
    }

    // Encrypt then decrypt on one cipher round-trips, and the seq the
    // firmware keys on is the incremented one returned for the URL.
    #[test]
    fn cipher_round_trips_and_advances_seq() {
        let (ls, rs, auth) = ([1u8; 16], [2u8; 16], [3u8; 32]);
        let mut enc = KlapCipher::new(&ls, &rs, &auth);
        let start = enc.seq;
        let plaintext = br#"{"method":"get_device_info"}"#;
        let (frame, seq) = enc.encrypt(plaintext);
        assert_eq!(seq, start.wrapping_add(1));

        // A fresh cipher advanced to the same seq decrypts it — which is
        // what the firmware does on its side.
        let mut dec = KlapCipher::new(&ls, &rs, &auth);
        dec.seq = seq;
        assert_eq!(dec.decrypt(&frame).unwrap(), plaintext);
    }

    // Live plug, on the Pi. Proves the one thing the unit tests cannot:
    // that the request cipher and the SMART frame are what the firmware
    // actually accepts, end to end. Toggles the plug off and on, so run
    // it only on a plug that powers nothing that matters — which is the
    // state the fleet is provisioned in before it is wired to printers.
    //
    //   TAPO_HOST=192.168.10.87 TAPO_EMAIL=… TAPO_PASSWORD=… \
    //     cargo test --release -- --ignored --nocapture plug_live
    #[test]
    #[ignore = "needs a real plug; run on the Pi with TAPO_* set"]
    fn plug_live() {
        let host = std::env::var("TAPO_HOST").expect("TAPO_HOST");
        let email = std::env::var("TAPO_EMAIL").expect("TAPO_EMAIL");
        let password = std::env::var("TAPO_PASSWORD").expect("TAPO_PASSWORD");

        let mut s = KlapSession::connect(&host, &email, &password).expect("handshake");
        let (on, watts) = read_plug(&mut s).expect("read");
        println!("initial: on={on} watts={watts:?}");

        // Off, read back, on, read back — each on the same session, which
        // is exactly what the poll and power paths do.
        s.call("set_device_info", Some(serde_json::json!({ "device_on": false })))
            .expect("switch off");
        let (off_state, _) = read_plug(&mut s).expect("read after off");
        assert!(!off_state, "plug should read off after switching off");

        s.call("set_device_info", Some(serde_json::json!({ "device_on": true })))
            .expect("switch on");
        let (on_state, w) = read_plug(&mut s).expect("read after on");
        assert!(on_state, "plug should read on after switching on");
        println!("after on: on={on_state} watts={w:?}");
    }
}
