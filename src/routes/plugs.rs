//! Smart-plug power control.
//!
//! Two endpoints, and the split is the same one the printer controls
//! draw: **reading is open, actuating is not.** Anyone signed in can see
//! whether a plug is on and what it is drawing — knowing the state of a
//! machine in a shared workshop is not a privilege — while switching
//! mains power is an administrator's act alone, the same line
//! `Who::Staff` draws in `routes/printers.rs`. This is deliberately not
//! granted by a booking: a reservation lets someone stop a bad print, it
//! does not let them cut power to the machine.
//!
//! What a booking carries instead is **attendance**, and since September
//! 2026 that is what moves the switch for everybody else: check-in
//! switches a machine on, and registering completion or cancelling
//! switches it off, in `routes/reservations.rs`. Those two reuse
//! [`power_off_block`] but read its answer differently. This endpoint is
//! an operator saying *switch it off now*, so a refusal is a refusal.
//! Leaving a machine is not an instant: the person has finished, the
//! hotend is at 210 °C because it was printing two minutes ago, and the
//! honest answer is "yes, when it is safe" — so a block there **queues**
//! the switch on `AppState::pending_power_off` and `drain_power_offs`
//! carries it out on the next sweep that finds the machine safe. Nothing
//! on that path can be acknowledged, `Unverifiable` included: it holds,
//! for as long as it takes or until the window runs out.
//!
//! ## The power-off interlock, and why it has no override
//!
//! [`power_off_block`] is the authority, and `powerOffBlock()` in
//! `shared.js` mirrors it — the same standing arrangement as
//! `may_control` / `mayControl()`. Four conditions refuse a power-off:
//! the machine is **printing**, a **file is crossing to its SD card**,
//! its **nozzle is still hot** (`SAFE_NOZZLE_C`, 50 °C), or it is **not
//! connected**, so none of those can be checked at all. The first three
//! each have a real cost. Cutting mains mid-print ruins the plate and
//! can leave the machine needing a person; cutting it mid-transfer
//! leaves a truncated file on the card under a name the ledger says is
//! complete; and cutting it on a hot hotend stops the heatbreak fan with
//! 200 °C of metal above it, so the filament in the throat cooks into a
//! plug that has to be drilled out. That last one is the whole reason a
//! printer runs its fans on after a job.
//!
//! ## Two of those refusals are final; one can be answered
//!
//! There is **no `force`**, and there never will be — a switch that says
//! "yes I know" is the switch that eventually gets pressed by habit, the
//! standing lesson of `admins = ["*"]`. `Printing`, `Transferring` and
//! `HotNozzle` are refused whatever the caller sends. The machine itself
//! is reporting those, and no acknowledgement makes cutting mains a good
//! idea when the nozzle is at 210 °C.
//!
//! `Unverifiable` is a different kind of thing and is treated
//! differently. It is not a hazard the machine is reporting; it is the
//! **absence of information**, and the absence is on our side. A person
//! standing in the workshop can see the plate, put a hand near the
//! hotend and read the machine's own screen — everything this server
//! cannot. So that one refusal takes an acknowledgement:
//! `acknowledge: "unverifiable"` on the request, which the browser sends
//! only after a tick-box saying *"I have looked at this machine myself:
//! it is not printing and its nozzle is cool."* It is scoped to that
//! block by name ([`PowerBlock::is_acknowledgeable`]), so it can never
//! wave through a hazard, and it lands in the audit row: the log records
//! that somebody took responsibility, and for what.
//!
//! ## It still fails **closed**
//!
//! The first version failed open: no telemetry frame, or a printer that
//! had stopped answering, was read as "not evidence of a running print"
//! and the switch went through silently. That is the wrong way round,
//! and it made the interlock decorative — the one machine whose state
//! nobody could check was the one machine the site would cut power to,
//! hot nozzle and all. The check is a **condition of the power-off**,
//! not a courtesy applied when the data happens to be there. What
//! changed is who may supply the missing information, not whether it is
//! required.
//!
//! Powering **on** is not gated here at all: the machine is the thing
//! that would decide and it cannot be asked while it has no power. The
//! browser puts its own tick-box in front of that one — a Bambu homes as
//! it starts, so the plate has to be clear, and only a person in the
//! room knows. See `tapo.rs` for the plug protocol.

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::Value;

use crate::audit::{self, action, Outcome};
use crate::auth::{AdminIdentity, Identity};
use crate::tapo::PlugView;
use crate::AppState;

/// How cool a nozzle has to be before mains power may be cut.
///
/// Below this the heatbreak has nothing left to cook: the filament in
/// the throat is solid and the fan has no work to do. Above it, pulling
/// power stops the fan while the block is still hot and the heat creeps
/// up into the cold zone. 50 °C is comfortably under every filament's
/// softening point and is reached a couple of minutes after a job.
/// `SAFE_NOZZLE_C` in `shared.js` is the same number.
pub const SAFE_NOZZLE_C: f64 = 50.0;

/// Why a power-off is refused. No variant is overridable; see the module
/// note.
#[derive(Debug, Clone, PartialEq)]
pub enum PowerBlock {
    /// A job is running, paused, preparing or slicing.
    Printing,
    /// A file is crossing to this machine's SD card right now.
    Transferring,
    /// The hotend is still above [`SAFE_NOZZLE_C`].
    HotNozzle(f64),
    /// The printer is not connected — or is connected and has not
    /// reported a nozzle temperature — so none of the conditions above
    /// can be checked. Refused rather than allowed: see the module note
    /// on failing closed.
    Unverifiable,
}

impl PowerBlock {
    /// May the caller take responsibility for this one in person?
    ///
    /// Only [`PowerBlock::Unverifiable`], and only because it is the
    /// absence of information rather than a hazard being reported. The
    /// other three are the machine telling us something specific, and an
    /// acknowledgement does not make any of them safe.
    pub fn is_acknowledgeable(&self) -> bool {
        matches!(self, PowerBlock::Unverifiable)
    }

    /// The short code the browser matches on, so the two sides cannot
    /// drift apart on wording alone. It is also what an acknowledgement
    /// names, so a caller cannot answer a question that was not asked.
    pub fn code(&self) -> &'static str {
        match self {
            PowerBlock::Printing => "printing",
            PowerBlock::Transferring => "transferring",
            PowerBlock::HotNozzle(_) => "hot",
            PowerBlock::Unverifiable => "unverifiable",
        }
    }

    /// The sentence a person reads. The browser has its own translated
    /// copy; this is what a caller that bypassed the page gets, and what
    /// lands in the operation log.
    pub fn sentence(&self, plug: &str, printer: &str) -> String {
        match self {
            PowerBlock::Printing => format!(
                "{plug} powers {printer}, which is printing now. Stop the print and let it cool \
                 before cutting mains power."
            ),
            PowerBlock::Transferring => format!(
                "A file is being sent to {printer} right now. Cutting power to {plug} would leave \
                 a half-written file on its card."
            ),
            PowerBlock::HotNozzle(temp) => format!(
                "{printer}'s nozzle is still at {temp:.0} °C. Cutting power to {plug} stops the \
                 hotend fan and cooks the filament in the heatbreak. Wait until it is under \
                 {SAFE_NOZZLE_C:.0} °C."
            ),
            PowerBlock::Unverifiable => format!(
                "{printer} is not connected, so there is no way to tell whether it is printing or \
                 still hot. Mains power is only cut from here on a machine that is answering. \
                 Use the button on {plug} itself."
            ),
        }
    }
}

/// May mains power to this machine be cut right now?
///
/// A pure function over one telemetry frame plus "is a file going onto
/// the card", so `cargo test` covers it without a database, a printer or
/// a plug — the same arrangement as `fault_in_frame` and
/// `cancel_stops_print`. `None` means go ahead.
///
/// Fails **closed**. Every path that cannot establish the machine is
/// idle and cool answers [`PowerBlock::Unverifiable`]: no telemetry
/// frame, a printer that is not `online`, or one that is online and has
/// reported no nozzle temperature. A reading from a machine that has
/// stopped answering is the last thing it said, possibly hours ago, and
/// a hotend at 240 °C when the link dropped is exactly the case where
/// cutting mains does the damage. See the module note for what this
/// costs and why it is worth it.
///
/// `busy` is tested before connectivity on purpose: it latches true on a
/// machine that lost its link mid-print, and "it is printing" is a
/// better answer to give than "it is not answering" when both are true.
pub fn power_off_block(frame: Option<&Value>, transferring: bool) -> Option<PowerBlock> {
    if transferring {
        return Some(PowerBlock::Transferring);
    }
    let Some(frame) = frame else {
        return Some(PowerBlock::Unverifiable);
    };

    if frame.get("busy").and_then(Value::as_bool) == Some(true) {
        return Some(PowerBlock::Printing);
    }

    // Only a machine that is answering has a temperature worth trusting.
    if frame.get("online").and_then(Value::as_bool) != Some(true) {
        return Some(PowerBlock::Unverifiable);
    }
    let Some(nozzle) = frame.get("nozzle_temp").and_then(Value::as_f64) else {
        return Some(PowerBlock::Unverifiable);
    };
    (nozzle >= SAFE_NOZZLE_C).then_some(PowerBlock::HotNozzle(nozzle))
}

/// The whole fleet of plugs, configured facts joined to live state. Open
/// to every authenticated caller, like the printer list and telemetry.
pub async fn list(State(state): State<Arc<AppState>>, _identity: Identity) -> Json<Vec<PlugView>> {
    Json(state.plugs.snapshot().await)
}

#[derive(Deserialize)]
pub struct PowerRequest {
    pub on: bool,
    /// The [`PowerBlock::code`] the caller states they have checked in
    /// person. Accepted for `"unverifiable"` alone; anything else is
    /// ignored and the refusal stands. Not a `force` flag: it cannot
    /// answer a question that was not asked, and it cannot answer the
    /// three that are hazards.
    #[serde(default)]
    pub acknowledge: Option<String>,
}

/// Turn a plug on or off. Administrator-only, audited, and interlocked
/// against cutting power to a machine that is printing, receiving a file
/// or still hot.
pub async fn power(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Path(id): Path<String>,
    Json(payload): Json<PowerRequest>,
) -> Response {
    let Some(cfg) = state.plugs.get(&id).await else {
        return (StatusCode::NOT_FOUND, "No such plug.").into_response();
    };

    let mut detail = serde_json::json!({
        "plug": id,
        "on": payload.on,
    });

    if !payload.on {
        if let Some(printer_id) = cfg.printer.as_deref() {
            let frame = state.telemetry_of(printer_id).await;
            let transferring = state.transfers.is_busy(printer_id).await;
            if let Some(block) = power_off_block(frame.as_ref(), transferring) {
                let answered = block.is_acknowledgeable()
                    && payload.acknowledge.as_deref() == Some(block.code());

                if !answered {
                    let sentence = block.sentence(&cfg.display_name(), printer_id);
                    detail["blocked"] = Value::from(block.code());
                    audit::record(
                        &state.db,
                        &identity,
                        action::PLUG_POWER,
                        Some(&id),
                        Some(detail),
                        Outcome::Denied,
                    )
                    .await;
                    return (StatusCode::CONFLICT, sentence).into_response();
                }

                // Went through on somebody's word rather than on a
                // reading. 7.1 wants operations attributable, and this
                // is the one here where *what was asserted* is as much
                // of the record as who pressed the button.
                detail["acknowledged"] = Value::from(block.code());
                tracing::info!(
                    plug = %id,
                    printer = %printer_id,
                    identity = %identity.name,
                    block = block.code(),
                    "mains cut on an unverifiable machine, acknowledged by the operator"
                );
            }
        }
    }

    // An operator working the switch by hand settles the question a
    // queued power-off was waiting to answer — whether they switched it
    // off themselves or deliberately put it back on.
    if let Some(printer_id) = cfg.printer.as_deref() {
        state
            .drop_power_off(printer_id, "an administrator worked the switch")
            .await;
    }

    match state.plugs.set_power(&id, payload.on).await {
        Ok(view) => {
            audit::record(
                &state.db,
                &identity,
                action::PLUG_POWER,
                Some(&id),
                Some(detail),
                Outcome::Ok,
            )
            .await;
            Json(view).into_response()
        }
        Err(e) => {
            audit::record(
                &state.db,
                &identity,
                action::PLUG_POWER,
                Some(&id),
                Some(detail),
                Outcome::Error,
            )
            .await;
            // The plug's own failure sentence, meant for a person — a
            // wrong password, an unreachable plug — shown as-is.
            (StatusCode::BAD_GATEWAY, e.to_string()).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn frame(online: bool, busy: bool, nozzle: f64) -> Value {
        json!({ "online": online, "busy": busy, "nozzle_temp": nozzle })
    }

    #[test]
    fn an_idle_cold_machine_may_be_switched_off() {
        assert_eq!(power_off_block(Some(&frame(true, false, 28.0)), false), None);
    }

    #[test]
    fn a_running_print_blocks_it() {
        assert_eq!(
            power_off_block(Some(&frame(true, true, 220.0)), false),
            Some(PowerBlock::Printing)
        );
    }

    #[test]
    fn a_hot_nozzle_blocks_it_even_when_the_job_is_over() {
        // The case the interlock exists for: the print finished, the
        // machine is idle, and the hotend is still at 200 °C with its
        // fan running it down.
        assert_eq!(
            power_off_block(Some(&frame(true, false, 200.0)), false),
            Some(PowerBlock::HotNozzle(200.0))
        );
    }

    #[test]
    fn the_threshold_itself_blocks() {
        assert_eq!(
            power_off_block(Some(&frame(true, false, SAFE_NOZZLE_C)), false),
            Some(PowerBlock::HotNozzle(SAFE_NOZZLE_C))
        );
        assert_eq!(
            power_off_block(Some(&frame(true, false, SAFE_NOZZLE_C - 0.1)), false),
            None
        );
    }

    #[test]
    fn a_transfer_blocks_it_whatever_the_machine_says() {
        assert_eq!(
            power_off_block(Some(&frame(true, false, 25.0)), true),
            Some(PowerBlock::Transferring)
        );
        // And with no frame at all it names the transfer rather than the
        // missing telemetry: the transfer is our own record, so it is
        // the more specific of the two true answers.
        assert_eq!(power_off_block(None, true), Some(PowerBlock::Transferring));
    }

    #[test]
    fn it_fails_closed_on_what_it_cannot_read() {
        // The whole point of the September revision: an unverifiable
        // machine is refused, not waved through. Before this, the one
        // printer whose state nobody could check was the one the site
        // would happily cut power to.

        // No telemetry at all — a printer this server has never heard
        // from.
        assert_eq!(power_off_block(None, false), Some(PowerBlock::Unverifiable));

        // Offline with a hot last reading. This is the case that makes
        // the rule: 240 °C is what it said before the link dropped, and
        // pulling mains on a hotend that may still be there is what
        // cooks the heatbreak.
        assert_eq!(
            power_off_block(Some(&frame(false, false, 240.0)), false),
            Some(PowerBlock::Unverifiable)
        );

        // Offline and stone cold, which reads no differently: the
        // reading is equally stale, and "it was cold when it stopped
        // talking" is not evidence about now.
        assert_eq!(
            power_off_block(Some(&frame(false, false, 22.0)), false),
            Some(PowerBlock::Unverifiable)
        );

        // Connected, but has not reported a temperature.
        assert_eq!(
            power_off_block(Some(&json!({ "online": true, "busy": false })), false),
            Some(PowerBlock::Unverifiable)
        );
    }

    #[test]
    fn only_a_connected_idle_cold_machine_is_allowed() {
        // The single shape that passes, spelled out, because everything
        // else in this module is a refusal.
        assert_eq!(power_off_block(Some(&frame(true, false, 30.0)), false), None);
    }

    #[test]
    fn only_the_unverifiable_block_can_be_acknowledged() {
        // The line the whole design turns on. Three of these are the
        // machine reporting a hazard and no assertion by a person makes
        // cutting mains sensible; the fourth is us not knowing, which a
        // person in the room can fix by looking.
        assert!(PowerBlock::Unverifiable.is_acknowledgeable());
        assert!(!PowerBlock::Printing.is_acknowledgeable());
        assert!(!PowerBlock::Transferring.is_acknowledgeable());
        assert!(!PowerBlock::HotNozzle(210.0).is_acknowledgeable());
    }

    #[test]
    fn every_block_has_its_own_code() {
        // An acknowledgement names the block it answers, so two blocks
        // sharing a code would let a caller answer the wrong question.
        let codes = [
            PowerBlock::Printing.code(),
            PowerBlock::Transferring.code(),
            PowerBlock::HotNozzle(210.0).code(),
            PowerBlock::Unverifiable.code(),
        ];
        let unique: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(unique.len(), codes.len(), "codes are not distinct: {codes:?}");
    }

    #[test]
    fn busy_wins_over_offline() {
        // `busy` latches true on a machine that lost its link mid-print,
        // exactly as the idle sweep reads it, and that is a print we
        // must not cut.
        assert_eq!(
            power_off_block(Some(&frame(false, true, 0.0)), false),
            Some(PowerBlock::Printing)
        );
    }
}
