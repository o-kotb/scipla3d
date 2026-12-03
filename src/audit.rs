//! Operation log.
//!
//! 導入方針 5.1 requires access and operation logs to be collected and
//! reviewed periodically; 7.1 requires every operation to be
//! attributable to a user. Read-only traffic goes to the request log
//! (journald); every *state-changing* call also lands in `audit_log`,
//! which is what the operations manager actually reviews.
//!
//! Recording is best-effort: a failure here is logged but never fails
//! the user's request.

use serde_json::Value;
use sqlx::PgPool;

use crate::auth::Identity;

/// Stable action names. Keep these greppable — the review script in
/// `deploy/audit-report.sh` groups by them.
pub mod action {
    pub const RESERVATION_CREATE: &str = "reservation.create";
    /// One administrator press that made many bookings at once — a class
    /// blocked out across several machines and several days.
    ///
    /// Written *in addition to* one `reservation.create` per row, not
    /// instead of it: 5.1's reviewer looking at one booking must find
    /// the row that made it, and somebody asking "why are all nine
    /// machines held on Thursday" must find the one press that did it.
    /// Both rows carry the same `batch` id, so either question leads to
    /// the other answer.
    pub const RESERVATION_BULK: &str = "reservation.bulk";
    pub const RESERVATION_STATUS: &str = "reservation.status";
    /// The system took an **unused** slot back — one nobody had checked
    /// into, either because `reservations.auto_release_unused` ran out
    /// mid-slot or because the whole window went by. Distinct from both
    /// `reservation.cancel` and a `voided` `reservation.status`, because
    /// neither the booker nor an administrator did anything — which is
    /// exactly what happened, and what the review should be able to see.
    pub const RESERVATION_RELEASE: &str = "reservation.release";
    /// The slot ran out **while a job was still running**. The sweep in
    /// `main.rs` closes the booking, stops whatever is on the plate and
    /// queues the mains off — nobody pressed anything, which is why it
    /// is neither `reservation.cancel` nor a `voided`
    /// `reservation.status`. This is the one row that records this
    /// system interrupting somebody's print, so it is its own word.
    pub const RESERVATION_OUT_OF_TIME: &str = "reservation.out_of_time";
    /// A slot somebody **had** checked into was closed by a sweep with
    /// the machine idle — its own clock ran out, or
    /// `reservations.auto_release_idle` did. The booking becomes
    /// `completed` because it was used, but **no report was filed**:
    /// `completed_at` stays null and the card keeps asking for one.
    ///
    /// Distinct from `reservation.complete`, which is a person filing
    /// that report, and from `reservation.release`, which is a slot
    /// nobody came to. Reading the ledger, this is the row that says
    /// "used, ended by the clock, paperwork outstanding".
    pub const RESERVATION_AUTO_COMPLETE: &str = "reservation.auto_complete";
    /// Somebody put the release countdown back to the top from the card.
    /// Recorded because the alternative reading of a slot that was never
    /// released is "the rule does not work" — this says it did, and that
    /// a person kept the machine on purpose.
    pub const RESERVATION_IDLE_RESET: &str = "reservation.idle_reset";
    /// The booker called their own slot off. Distinct from
    /// `reservation.status` with `voided`, which is an administrator
    /// taking a machine back — who ended it is the whole difference,
    /// and 5.1's reviewer should not have to infer it.
    pub const RESERVATION_CANCEL: &str = "reservation.cancel";
    /// An administrator moved a booking: a new start time, a new end
    /// time, or both. The detail carries the times it had as well as the
    /// ones it now has, because "when was this slot moved, and from
    /// what" is the question somebody asks after finding a machine held
    /// at a time they did not expect.
    pub const RESERVATION_TIMES: &str = "reservation.times";
    /// An administrator removed a booking from the ledger outright.
    ///
    /// The one operation here that destroys a row rather than closing
    /// it, so this audit line is the only remaining record that the
    /// booking ever existed — it therefore carries the whole of it
    /// (machine, owner, times, purpose, status), not a reference to a
    /// row a reviewer can no longer read.
    pub const RESERVATION_DELETE: &str = "reservation.delete";
    /// The booker asked for more time. `granted` in the detail says
    /// whether it was applied at once (automatic approval, or a slot
    /// still pending) or queued for an administrator.
    pub const RESERVATION_EXTEND: &str = "reservation.extend";
    /// An administrator ruled on a queued extension.
    pub const RESERVATION_EXTENSION: &str = "reservation.extension";
    /// Somebody was given the controls on another person's booking.
    /// Recorded on both sides — this is a grant of the ability to move
    /// a machine, which is what 5.1 asks to be attributable.
    pub const RESERVATION_MEMBER_ADD: &str = "reservation.member.add";
    pub const RESERVATION_MEMBER_REMOVE: &str = "reservation.member.remove";
    /// The booking's holder pressed "I am at the printer" and started
    /// their slot. This is the usage-start log
    /// KUAS_3D_Printer_Requirements §1.2 asks for; the timestamp is also
    /// kept on the reservation row, where the schedule can show it.
    pub const RESERVATION_CHECKIN: &str = "reservation.checkin";
    /// They closed the slot out afterwards, with how it went and what it
    /// used (§1.3).
    pub const RESERVATION_COMPLETE: &str = "reservation.complete";
    /// A print failure, a filament runout or a printer fault was
    /// reported (§1.4). Recorded here as well as in
    /// `reservation_incidents`, because that table is a queue an
    /// administrator empties and this one is the log nobody edits.
    pub const INCIDENT_REPORT: &str = "incident.report";
    /// An administrator closed a report, saying what was done about it.
    pub const INCIDENT_RESOLVE: &str = "incident.resolve";
    /// An administrator removed a report from the table entirely. For
    /// the rows this system's own drills leave behind; a report somebody
    /// made is closed, not deleted. The whole report travels in the
    /// detail, because there is nothing left to look up.
    pub const INCIDENT_DELETE: &str = "incident.delete";
    /// A machine was taken out of service, or put back (§1.4).
    pub const PRINTER_MAINTENANCE: &str = "printer.maintenance";
    pub const PRINTER_LIGHT: &str = "printer.light";
    pub const PRINTER_PAUSE: &str = "printer.pause";
    pub const PRINTER_RESUME: &str = "printer.resume";
    pub const PRINTER_STOP: &str = "printer.stop";
    pub const PRINTER_SPEED: &str = "printer.speed";
    pub const PRINTER_FAN: &str = "printer.fan";
    pub const PRINTER_TEMPERATURE: &str = "printer.temperature";
    pub const PRINTER_HOME: &str = "printer.home";
    pub const PRINTER_MOVE: &str = "printer.move";
    pub const PRINTER_EXTRUDE: &str = "printer.extrude";
    pub const PRINTER_FILAMENT: &str = "printer.filament";
    pub const PRINTER_CLEAR_ERROR: &str = "printer.clear_error";
    /// Pressing one of the buttons the printer is showing on its screen.
    pub const PRINTER_DIALOG: &str = "printer.dialog";
    pub const PRINTER_XCAM: &str = "printer.xcam";
    pub const PRINTER_RECORDING: &str = "printer.recording";
    pub const PRINTER_REFRESH: &str = "printer.refresh";
    /// Somebody opened a live view of a printer's chamber camera.
    /// Reading, not controlling — but a camera sees the room, so 5.1's
    /// log should be able to say who watched and when.
    pub const PRINTER_CAMERA: &str = "printer.camera";
    /// A print was started from an uploaded file.
    pub const PRINTER_PRINT: &str = "printer.print";
    /// A file put on a machine's card with nothing told to run it —
    /// what `POST /api/printers/{id}/print` does for everybody but an
    /// administrator since September 2026.
    pub const PRINTER_SEND_FILE: &str = "printer.send_file";
    /// A file was removed from a printer's SD card.
    pub const PRINTER_STORAGE_DELETE: &str = "printer.storage.delete";
    pub const PLUG_POWER: &str = "plug.power";
    pub const FILE_UPLOAD: &str = "file.upload";
    pub const FILE_DELETE: &str = "file.delete";
    /// An admin turned the upload-and-print feature on or off.
    pub const FILES_SETTINGS: &str = "files.settings";
    pub const NOTIFICATION_SETTINGS: &str = "notifications.settings";
    /// An admin changed the fleet definition through the layout editor.
    pub const PRINTERS_UPDATE: &str = "printers.update";
    /// An admin added or removed an administrator. The most
    /// consequential thing on the settings page: it changes who may do
    /// everything else on this list, so the details record the whole
    /// list before and after, not just the difference.
    pub const ADMINS_UPDATE: &str = "admins.update";
    /// An admin changed the booking rules — automatic approval, or
    /// whether a booker may set their own slot length.
    pub const RESERVATION_RULES: &str = "reservations.rules";
}

#[derive(Debug, Clone, Copy)]
pub enum Outcome {
    Ok,
    Denied,
    Error,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Denied => "denied",
            Outcome::Error => "error",
        }
    }
}

/// Write one operation-log row.
pub async fn record(
    db: &PgPool,
    identity: &Identity,
    action: &str,
    target: Option<&str>,
    detail: Option<Value>,
    outcome: Outcome,
) {
    let result = sqlx::query(
        "INSERT INTO audit_log
             (identity, identity_display, identity_email, is_admin, action,
              target, detail, remote_ip, outcome)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&identity.name)
    // Denormalised so the review (導入方針 5.1) reads a name, not the oid.
    .bind(identity.display_name.as_deref())
    .bind(identity.email.as_deref())
    .bind(identity.is_admin)
    .bind(action)
    .bind(target)
    .bind(detail)
    .bind(&identity.remote_ip)
    .bind(outcome.as_str())
    .execute(db)
    .await;

    // Mirror to the process log too, so the two sinks can be
    // cross-checked if the database is ever restored from a backup.
    match result {
        Ok(_) => tracing::info!(
            identity = %identity.name,
            admin = identity.is_admin,
            %action,
            target = target.unwrap_or("-"),
            outcome = outcome.as_str(),
            ip = %identity.remote_ip,
            "operation"
        ),
        Err(e) => tracing::error!(
            %action,
            error = %e,
            "failed to write audit_log row — operation log is incomplete"
        ),
    }
}
