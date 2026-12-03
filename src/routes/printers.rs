//! Printer control.
//!
//! 導入方針 1 states the point of the whole system: students should be
//! able to reserve a printer *and* switch it on and off from off-campus.
//! So control is not admin-only — it is granted by an approved
//! reservation that is happening right now. Admins may always control
//! any machine, which is what 7.1's "no unnecessary privileges" asks
//! for: rights follow the booking, not the login.
//!
//! Commands are published to the printers over local MQTT by `bambu.rs`.
//! Nothing in *this* module moves a file: sending a sliced 3MF to a
//! machine and starting it lives in `files.rs`, behind its own switch,
//! because 導入方針 7.1 allows that only as a named exception.
//!
//! ## Three gates, in order
//!
//! Every control endpoint goes through [`dispatch`], which refuses a
//! command unless all three hold:
//!
//! 1. **Permission** — an admin, or the holder of a reservation that is
//!    running right now.
//! 2. **Capability** — the machine physically has the thing. A work
//!    light command to a P1S would be swallowed by the firmware and look
//!    like a broken button, so it is refused with an explanation.
//! 3. **State** — anything that moves the toolhead, changes a
//!    temperature or touches filament is refused while a job is on the
//!    plate. Pausing, stopping, the lights, the fans and the speed dial
//!    are the deliberate exceptions: those are exactly what somebody
//!    watching a print from off campus needs.
//!
//! The state gate is not a safety interlock — the printer has its own —
//! but it stops the obvious accident of homing a machine mid-print from
//! a web page.

use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::audit::{self, action, Outcome};
use crate::auth::{AdminIdentity, Identity};
use crate::bambu::{Axis, CommandType, FanKind, Family, PrinterCommand};
use crate::camera::{CameraViewer, Format};
use crate::AppState;

#[derive(Serialize)]
pub struct PrinterInfo {
    pub id: String,
    pub model: Option<String>,
    /// Short name, shown wherever the fleet is listed.
    pub label: String,
    /// An administrator has taken this machine out of service
    /// (KUAS_3D_Printer_Requirements §1.4). It cannot be booked and only
    /// an administrator may drive it.
    pub out_of_service: bool,
    /// Why, in the administrator's words. Shown to everybody — a printer
    /// greyed out with no reason on it generates exactly the questions
    /// this is meant to answer.
    pub maintenance_note: Option<String>,
    /// Fault reports on this machine that nobody has closed yet. A count
    /// rather than the reports themselves: the fleet column wants a
    /// badge, and the text is free-form and belongs on the admin page.
    pub open_incidents: i64,
}

/// `GET /api/printers` — the configured fleet. The frontend draws the
/// week strip's machine column from this, so adding a printer to
/// `config.toml` is the only step needed to make it appear in the UI.
///
/// Deliberately excludes IP addresses, serials and access codes; the
/// browser has no use for them and they are credentials.
pub async fn list(State(state): State<Arc<AppState>>) -> Json<Vec<PrinterInfo>> {
    // Two whole-fleet queries rather than two per machine. Both are
    // empty on a healthy fleet, and a failure of either leaves the list
    // itself intact: a database hiccup must not blank the fleet column,
    // which is the page's whole navigation.
    let maintenance = super::incidents::all_maintenance(&state)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "could not read the maintenance table");
            Default::default()
        });
    let open: std::collections::HashMap<String, i64> = sqlx::query_as::<_, (String, i64)>(
        "SELECT printer_id, COUNT(*) FROM reservation_incidents
          WHERE resolved_at IS NULL GROUP BY printer_id",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_else(|e| {
        tracing::error!(error = %e, "could not count open fault reports");
        Vec::new()
    })
    .into_iter()
    .collect();

    Json(
        state
            .printers()
            .await
            .iter()
            .map(|p| PrinterInfo {
                id: p.id.clone(),
                model: p.model.clone(),
                label: p.label(),
                out_of_service: maintenance.contains_key(&p.id),
                maintenance_note: maintenance.get(&p.id).and_then(|m| m.note.clone()),
                open_incidents: open.get(&p.id).copied().unwrap_or(0),
            })
            .collect(),
    )
}

/// `GET /api/printers/{id}/telemetry` — the latest frame for one
/// printer, in the same shape the WebSocket pushes.
///
/// The socket is the normal path; this exists for the case where a
/// browser wants one machine's state without holding a socket open, and
/// for checking the server from a terminal.
pub async fn telemetry(
    State(state): State<Arc<AppState>>,
    _identity: Identity,
    Path(id): Path<String>,
) -> Response {
    if !state.has_printer(&id).await {
        return (StatusCode::NOT_FOUND, "Unknown printer.").into_response();
    }
    match state.telemetry_of(&id).await {
        Some(frame) => Json(frame).into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "No telemetry has been received from this printer yet.",
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------
// The chamber camera
// ---------------------------------------------------------------------

/// How long to give a camera to produce its first picture before
/// answering with an error the page can explain. A P1 sends about one
/// frame a second once connected; the rest of this is the TCP connect
/// and the TLS handshake.
const FIRST_FRAME_WAIT: std::time::Duration = std::time::Duration::from_secs(12);

/// The boundary marker of the multipart stream. Arbitrary, but it must
/// not occur in the JPEG data, and `--` plus a word never will.
const BOUNDARY: &str = "scipla3dframe";

/// `GET /api/printers/{id}/camera` — a live MJPEG stream of one
/// printer's chamber.
///
/// Answered as `multipart/x-mixed-replace`, which is what an `<img>`
/// element understands natively: no player and no JavaScript decoding.
/// It is the only thing a chamber-image printer can produce, and the
/// fallback for a browser with no Media Source Extensions — for an X1
/// it means re-encoding, so see [`camera_video`] for the path almost
/// everyone actually takes.
pub async fn camera(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
) -> Response {
    stream_camera(state, identity, id, Format::Mjpeg).await
}

/// `GET /api/printers/{id}/camera.mp4` — the same chamber as fragmented
/// MP4, for a `<video>` fed through Media Source Extensions.
///
/// Only the RTSP machines (X1, H2) offer this, and for them it is the
/// cheap path: the printer's own H.264 is repackaged rather than
/// decoded, which costs the control server 1.8% of a core instead of
/// 40%, crosses the tunnel with about 30% less traffic, and arrives at
/// 30 fps instead of 5.
///
/// The response carries `X-Camera-Codec`, which the browser needs to
/// open its SourceBuffer. It is read out of the stream itself rather
/// than assumed.
pub async fn camera_video(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
) -> Response {
    stream_camera(state, identity, id, Format::Fmp4).await
}

/// **This response *is* the reference count.** The body owns a
/// [`CameraViewer`]; while the response is open the printer's camera is
/// connected, and when the browser navigates away, deselects the
/// printer or closes the tab, the body is dropped, the viewer count
/// falls, and `camera.rs` drops the link to the machine. Nothing
/// streams while nobody is looking.
///
/// Viewing is not a control action: any authenticated user may watch,
/// exactly as any of them may read telemetry, and no reservation is
/// required. It is still recorded — a camera sees the room and not only
/// the plate, so 導入方針 5.1's operation log should be able to answer
/// who looked and when.
async fn stream_camera(
    state: Arc<AppState>,
    identity: Identity,
    id: String,
    format: Format,
) -> Response {
    let Some(printer) = state.printer(&id).await else {
        return (StatusCode::NOT_FOUND, "Unknown printer.").into_response();
    };
    let family = Family::detect(&printer.serial, printer.model.as_deref());

    let mut viewer = match state.camera.subscribe(&printer, family, format).await {
        Ok(viewer) => viewer,
        Err(e) => {
            audit::record(
                &state.db,
                &identity,
                action::PRINTER_CAMERA,
                Some(&id),
                Some(serde_json::json!({ "reason": e.message() })),
                Outcome::Denied,
            )
            .await;
            return (StatusCode::FORBIDDEN, e.message()).into_response();
        }
    };

    // Wait for a picture before committing to a streaming response. A
    // printer that is switched off would otherwise hand the browser a
    // 200 that never produces a byte, and the page would have nothing
    // to show and nothing to say.
    //
    // Video needs two things before it can start: the init segment
    // describing the stream, and one fragment to play. A viewer that
    // joined mid-stream gets the init segment immediately and waits only
    // for the next fragment.
    let mut prefix: Vec<axum::body::Bytes> = Vec::new();
    if format == Format::Fmp4 {
        let Some(init) = viewer.init_segment(FIRST_FRAME_WAIT).await else {
            return camera_unavailable(&identity, &id, &viewer).await;
        };
        prefix.push(init);
    }

    let Some(first) = viewer.first_frame(FIRST_FRAME_WAIT).await else {
        return camera_unavailable(&identity, &id, &viewer).await;
    };
    prefix.push(first);

    let codec = viewer.codec();

    audit::record(
        &state.db,
        &identity,
        action::PRINTER_CAMERA,
        Some(&id),
        Some(serde_json::json!({ "format": format.as_str() })),
        Outcome::Ok,
    )
    .await;

    tracing::info!(
        identity = %identity.name,
        printer = %id,
        format = format.as_str(),
        "camera viewer attached"
    );

    let content_type = match format {
        Format::Mjpeg => format!("multipart/x-mixed-replace; boundary={BOUNDARY}"),
        Format::Fmp4 => "video/mp4".to_owned(),
    };
    let body = Body::from_stream(frames(viewer, prefix, format));

    let mut response = Response::builder()
        .header(header::CONTENT_TYPE, content_type)
        // A frame is a picture of a moment; caching one is never right,
        // and an intermediary that tried would break the stream.
        .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")
        .header("X-Accel-Buffering", "no");

    // The browser cannot open a SourceBuffer without naming the codec,
    // and it must match what is actually in the stream.
    if let Some(codec) = codec {
        response = response.header("X-Camera-Codec", codec);
    }

    response
        .body(body)
        .expect("the response has only static headers")
}

/// The camera produced nothing in time. Say why, in a sentence the page
/// can show.
///
/// **Deliberately not audited.** It used to be, as `Outcome::Error`, and
/// that turned a switched-off printer into a flood of red rows in the
/// 導入方針 5.1 log: the page reconnects every few seconds for as long as
/// somebody leaves the tab open, and each attempt wrote a row. On this
/// fleet that came to 320 "errors" against 417 successes, and every one
/// of them was one of three things — "no route to host", ffmpeg exiting
/// on the same unreachable address, or simply "connecting…" because the
/// first frame had not arrived yet. Two machines being off at the wall
/// accounted for most of it.
///
/// This is the same judgement as `SPURIOUS_PRINT_ERRORS` in `bambu.rs`
/// and the `0300_400C` cancellation in the UI: a red mark on a healthy
/// system teaches whoever is on duty to ignore red marks, and the review
/// 5.1 asks for is the thing it costs. The log records **what people did
/// to the fleet**, and failing to reach a camera is not something anyone
/// did — a successful open still writes its row, so "who watched which
/// machine" is unchanged.
///
/// The reason is not lost. It goes to the page, which shows it to the
/// person waiting, and to journald with the printer on it — where
/// `camera.rs` has already logged ffmpeg's own account of the failure,
/// in far more detail than an audit row could hold.
async fn camera_unavailable(
    identity: &Identity,
    id: &str,
    viewer: &CameraViewer,
) -> Response {
    let why = viewer.health().describe();
    tracing::info!(
        identity = %identity.name,
        printer = %id,
        reason = %why,
        "camera view refused: the stream produced nothing in time"
    );
    (StatusCode::SERVICE_UNAVAILABLE, why).into_response()
}

/// The streaming body, forever, until the client goes away and the
/// viewer inside is dropped.
///
/// `prefix` is what the client needs before the live feed makes sense:
/// the first JPEG for MJPEG, the init segment plus the first fragment
/// for video.
fn frames(
    viewer: CameraViewer,
    prefix: Vec<axum::body::Bytes>,
    format: Format,
) -> impl futures::Stream<Item = Result<axum::body::Bytes, std::io::Error>> {
    // Reversed so the prefix can be popped off the back in order.
    let mut pending = prefix;
    pending.reverse();

    futures::stream::unfold(
        (viewer, pending),
        move |(mut viewer, mut pending)| async move {
            let chunk = match pending.pop() {
                Some(chunk) => Some(chunk),
                None => viewer.next_frame().await,
            }?;
            let framed = match format {
                // Fragments are already a valid MP4 byte stream; the
                // browser wants them concatenated and nothing else.
                Format::Fmp4 => chunk,
                Format::Mjpeg => part(&chunk),
            };
            Some((Ok(framed), (viewer, pending)))
        },
    )
}

fn part(frame: &[u8]) -> axum::body::Bytes {
    let mut out = Vec::with_capacity(frame.len() + 128);
    out.extend_from_slice(
        format!(
            "--{BOUNDARY}\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
            frame.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(frame);
    out.extend_from_slice(b"\r\n");
    axum::body::Bytes::from(out)
}

// ---------------------------------------------------------------------
// Job control
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LightRequest {
    /// `"on"` or `"off"`.
    pub state: String,
    /// `"chamber"` (default) or `"work"`. The work light exists on the
    /// X1 series only.
    #[serde(default)]
    pub node: Option<String>,
}

pub async fn light(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
    Json(payload): Json<LightRequest>,
) -> Response {
    let on = match payload.state.trim().to_lowercase().as_str() {
        "on" => true,
        "off" => false,
        _ => return bad_request("State must be \"on\" or \"off\".".into()),
    };

    let node = payload.node.as_deref().unwrap_or("chamber").trim().to_lowercase();
    let (command, needs) = match node.as_str() {
        "chamber" => (CommandType::ChamberLight(on), Capability::Always),
        "work" => (CommandType::WorkLight(on), Capability::WorkLight),
        _ => return bad_request("Light must be \"chamber\" or \"work\".".into()),
    };

    dispatch(
        Dispatch {
            state: &state,
            identity: &identity,
            printer_id: &id,
            command,
            audit_action: action::PRINTER_LIGHT,
            detail: Some(serde_json::json!({ "state": payload.state, "node": node })),
            needs,
            when: When::Always,
            who: Who::Holder,
        },
    )
    .await
}

pub async fn pause(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
) -> Response {
    simple(&state, &identity, &id, CommandType::Pause, action::PRINTER_PAUSE).await
}

pub async fn resume(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
) -> Response {
    simple(&state, &identity, &id, CommandType::Resume, action::PRINTER_RESUME).await
}

pub async fn stop(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
) -> Response {
    simple(&state, &identity, &id, CommandType::Stop, action::PRINTER_STOP).await
}

/// `POST /api/printers/{id}/refresh` — ask the printer for a full status
/// snapshot. Cheap, read-only, and the cure for a P1 that has been
/// sending nothing but deltas.
pub async fn refresh(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
) -> Response {
    simple(&state, &identity, &id, CommandType::PushAll, action::PRINTER_REFRESH).await
}

#[derive(Deserialize)]
pub struct SpeedRequest {
    /// 1 silent, 2 standard, 3 sport, 4 ludicrous.
    pub level: u8,
}

/// Safe mid-print, and genuinely useful: turning a noisy machine down to
/// silent is one of the few things worth doing to a running job.
pub async fn speed(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
    Json(payload): Json<SpeedRequest>,
) -> Response {
    if !(1..=4).contains(&payload.level) {
        return bad_request("Speed level must be 1 (silent) to 4 (ludicrous).".into());
    }
    dispatch(Dispatch {
        state: &state,
        identity: &identity,
        printer_id: &id,
        command: CommandType::SpeedLevel(payload.level),
        audit_action: action::PRINTER_SPEED,
        detail: Some(serde_json::json!({ "level": payload.level })),
        needs: Capability::Always,
        when: When::Always,
        who: Who::Staff,
    })
    .await
}

// ---------------------------------------------------------------------
// Climate
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct FanRequest {
    /// `"part"`, `"aux"` or `"chamber"`.
    pub fan: String,
    /// 0-100.
    pub percent: u8,
}

pub async fn fan(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
    Json(payload): Json<FanRequest>,
) -> Response {
    if payload.percent > 100 {
        return bad_request("Fan speed must be between 0 and 100 percent.".into());
    }

    let (kind, needs) = match payload.fan.trim().to_lowercase().as_str() {
        "part" => (FanKind::Part, Capability::Always),
        "aux" => (FanKind::Aux, Capability::AuxFan),
        "chamber" => (FanKind::Chamber, Capability::ChamberFan),
        _ => return bad_request("Fan must be \"part\", \"aux\" or \"chamber\".".into()),
    };

    dispatch(Dispatch {
        state: &state,
        identity: &identity,
        printer_id: &id,
        command: CommandType::Fan { fan: kind, percent: payload.percent },
        audit_action: action::PRINTER_FAN,
        detail: Some(serde_json::json!({ "fan": payload.fan, "percent": payload.percent })),
        needs,
        when: When::Always,
        who: Who::Staff,
    })
    .await
}

#[derive(Deserialize)]
pub struct TemperatureRequest {
    /// `"nozzle"` or `"bed"`.
    pub target: String,
    pub celsius: u16,
}

/// Idle only. Changing a setpoint under a running job ruins it, and the
/// slicer owns those numbers while a print is on the plate.
pub async fn temperature(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
    Json(payload): Json<TemperatureRequest>,
) -> Response {
    // Ceilings well inside what the hardware tolerates: this endpoint is
    // for warming a nozzle before a filament change, not for pushing a
    // machine past its rating from a web form.
    let command = match payload.target.trim().to_lowercase().as_str() {
        "nozzle" => {
            if payload.celsius > 300 {
                return bad_request("Nozzle temperature must be 300 °C or less.".into());
            }
            CommandType::NozzleTemp(payload.celsius)
        }
        "bed" => {
            if payload.celsius > 120 {
                return bad_request("Bed temperature must be 120 °C or less.".into());
            }
            CommandType::BedTemp(payload.celsius)
        }
        _ => return bad_request("Target must be \"nozzle\" or \"bed\".".into()),
    };

    dispatch(Dispatch {
        state: &state,
        identity: &identity,
        printer_id: &id,
        command,
        audit_action: action::PRINTER_TEMPERATURE,
        detail: Some(serde_json::json!({ "target": payload.target, "celsius": payload.celsius })),
        needs: Capability::Always,
        when: When::Idle,
        who: Who::Staff,
    })
    .await
}

// ---------------------------------------------------------------------
// Motion
// ---------------------------------------------------------------------

pub async fn home(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
) -> Response {
    dispatch(Dispatch {
        state: &state,
        identity: &identity,
        printer_id: &id,
        command: CommandType::Home,
        audit_action: action::PRINTER_HOME,
        detail: None,
        needs: Capability::Always,
        when: When::Idle,
        who: Who::Staff,
    })
    .await
}

#[derive(Deserialize)]
pub struct MoveRequest {
    /// `"x"`, `"y"` or `"z"`.
    pub axis: String,
    /// Millimetres, positive or negative.
    pub distance: f64,
}

pub async fn move_axis(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
    Json(payload): Json<MoveRequest>,
) -> Response {
    let axis = match payload.axis.trim().to_lowercase().as_str() {
        "x" => Axis::X,
        "y" => Axis::Y,
        "z" => Axis::Z,
        _ => return bad_request("Axis must be \"x\", \"y\" or \"z\".".into()),
    };

    // One jog is one jog. Anything longer than the build volume is a
    // typo, and NaN would reach the firmware as literal "NaN".
    if !payload.distance.is_finite() || payload.distance.abs() > 256.0 {
        return bad_request("Distance must be between -256 and 256 mm.".into());
    }

    // Z is geared far lower than X and Y; driving it at the XY feedrate
    // just stalls the motor.
    let feedrate = if matches!(axis, Axis::Z) { 900 } else { 3000 };

    dispatch(Dispatch {
        state: &state,
        identity: &identity,
        printer_id: &id,
        command: CommandType::Move { axis, delta: payload.distance, feedrate },
        audit_action: action::PRINTER_MOVE,
        detail: Some(serde_json::json!({ "axis": payload.axis, "distance": payload.distance })),
        needs: Capability::Always,
        when: When::Idle,
        who: Who::Staff,
    })
    .await
}

#[derive(Deserialize)]
pub struct ExtrudeRequest {
    /// Millimetres of filament. Negative retracts.
    pub millimetres: f64,
}

pub async fn extrude(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
    Json(payload): Json<ExtrudeRequest>,
) -> Response {
    if !payload.millimetres.is_finite() || payload.millimetres.abs() > 100.0 {
        return bad_request("Extrusion must be between -100 and 100 mm.".into());
    }

    dispatch(Dispatch {
        state: &state,
        identity: &identity,
        printer_id: &id,
        command: CommandType::Extrude { millimetres: payload.millimetres },
        audit_action: action::PRINTER_EXTRUDE,
        detail: Some(serde_json::json!({ "millimetres": payload.millimetres })),
        needs: Capability::Always,
        when: When::Idle,
        who: Who::Staff,
    })
    .await
}

// ---------------------------------------------------------------------
// Filament and maintenance
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct FilamentRequest {
    /// `"load"` or `"unload"`.
    pub operation: String,
    /// AMS tray index for a load. 254 is the external spool holder.
    #[serde(default)]
    pub tray: Option<u8>,
}

pub async fn filament(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
    Json(payload): Json<FilamentRequest>,
) -> Response {
    let command = match payload.operation.trim().to_lowercase().as_str() {
        "unload" => CommandType::UnloadFilament,
        "load" => CommandType::LoadFilament { tray: payload.tray.unwrap_or(254) },
        _ => return bad_request("Operation must be \"load\" or \"unload\".".into()),
    };

    dispatch(Dispatch {
        state: &state,
        identity: &identity,
        printer_id: &id,
        command,
        audit_action: action::PRINTER_FILAMENT,
        detail: Some(serde_json::json!({
            "operation": payload.operation, "tray": payload.tray
        })),
        needs: Capability::Always,
        when: When::Idle,
        who: Who::Staff,
    })
    .await
}

// ---------------------------------------------------------------------
// Answering the printer's own dialog
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct DialogRequest {
    /// One of the answers the machine is currently offering. The list
    /// is in `print_error_detail.actions` on the telemetry frame.
    pub action: String,
}

/// Press one of the buttons the printer is showing.
///
/// About half of Bambu's `print_error` codes are not faults but
/// questions: "push the filament in a little and press Retry", "the
/// filament is out — press Continue when you have pulled it". The
/// machine stops and waits for one of a specific set of answers, and
/// until it gets one the load or unload it is halfway through never
/// finishes. `errors.rs` knows which answers each code offers, from
/// Bambu's own table.
///
/// Three things are deliberate here.
///
/// *The answer is checked against the question.* Only an action the
/// current error actually offers is sent, so a stale page cannot press
/// "Done" at a machine that is asking something else entirely.
///
/// *It works while the printer is busy.* A filament change puts the
/// machine in a state `When::Idle` would refuse, and refusing to answer
/// the question mid-change is precisely the wrong moment to be strict.
///
/// *It still needs a live reservation*, like every other control:
/// `dispatch` checks that first and audits either way.
pub async fn dialog(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
    Json(payload): Json<DialogRequest>,
) -> Response {
    let action = payload.action.trim().to_lowercase();

    let frame = state.telemetry_of(&id).await;
    let detail = frame.as_ref().and_then(|f| f.get("print_error_detail"));

    let Some(detail) = detail.filter(|d| !d.is_null()) else {
        return bad_request(
            "That printer is not asking anything at the moment.".into(),
        );
    };

    let offered: Vec<&str> = detail
        .get("actions")
        .and_then(serde_json::Value::as_array)
        .map(|list| list.iter().filter_map(serde_json::Value::as_str).collect())
        .unwrap_or_default();

    if !offered.contains(&action.as_str()) {
        return bad_request(format!(
            "The printer is not offering that. It is waiting for: {}.",
            if offered.is_empty() { "nothing".to_owned() } else { offered.join(", ") }
        ));
    }

    // The code as a number, which is the form the reply carries.
    let error_code = detail
        .get("raw")
        .and_then(serde_json::Value::as_str)
        .and_then(|raw| i64::from_str_radix(raw, 16).ok())
        .unwrap_or(0);
    let string_field = |name: &str| {
        frame
            .as_ref()
            .and_then(|f| f.get(name))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };

    let command = match action.as_str() {
        // "Filament Extruded, Continue" — the load worked.
        "done" => CommandType::AmsControl { param: "done" },
        // "Not Extruded Yet, Retry" and "Finished, Continue" are the
        // same command to the machine: carry on with the step.
        "retry" | "continue" => CommandType::AmsControl { param: "resume" },
        "abort" => CommandType::AmsControl { param: "abort" },
        "resume_print" => CommandType::ErrorReply {
            command: "resume",
            error_code,
            job_id: string_field("job_id"),
        },
        "stop_print" => CommandType::ErrorReply {
            command: "stop",
            error_code,
            job_id: string_field("job_id"),
        },
        "ignore" => CommandType::ErrorReply {
            command: "ignore",
            error_code,
            job_id: string_field("job_id"),
        },
        "ok" => CommandType::ClearPrintErrorFor {
            error_code,
            subtask_id: string_field("subtask_id"),
        },
        _ => return bad_request("Unknown action.".into()),
    };

    dispatch(Dispatch {
        state: &state,
        identity: &identity,
        printer_id: &id,
        command,
        audit_action: action::PRINTER_DIALOG,
        detail: Some(serde_json::json!({
            "action": action,
            "answering": detail.get("code"),
        })),
        needs: Capability::Always,
        // The machine is mid-operation by definition; that is the point.
        when: When::Always,
        who: Who::Holder,
    })
    .await
}

/// Clear a latched print error so the machine will accept work again.
/// Idle only — clearing an error out from under a running job hides the
/// reason it stopped.
pub async fn clear_error(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
) -> Response {
    dispatch(Dispatch {
        state: &state,
        identity: &identity,
        printer_id: &id,
        command: CommandType::ClearPrintError,
        audit_action: action::PRINTER_CLEAR_ERROR,
        detail: None,
        needs: Capability::Always,
        when: When::Idle,
        who: Who::Staff,
    })
    .await
}

#[derive(Deserialize)]
pub struct XcamRequest {
    /// `spaghetti_detector`, `first_layer_inspector`,
    /// `buildplate_marker_detector` or `printing_monitor`.
    pub module: String,
    pub enabled: bool,
}

/// The X1's AI detectors. Safe mid-print — turning the spaghetti
/// detector off is sometimes exactly what a supervised print needs.
pub async fn xcam(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<String>,
    Json(payload): Json<XcamRequest>,
) -> Response {
    const MODULES: [&str; 4] = [
        "spaghetti_detector",
        "first_layer_inspector",
        "buildplate_marker_detector",
        "printing_monitor",
    ];

    let module = payload.module.trim().to_lowercase();
    if !MODULES.contains(&module.as_str()) {
        return bad_request(format!("Module must be one of: {}.", MODULES.join(", ")));
    }

    dispatch(Dispatch {
        state: &state,
        identity: &identity,
        printer_id: &id,
        command: CommandType::XcamSet { module: module.clone(), enabled: payload.enabled },
        audit_action: action::PRINTER_XCAM,
        detail: Some(serde_json::json!({ "module": module, "enabled": payload.enabled })),
        needs: Capability::Xcam,
        when: When::Always,
        who: Who::Staff,
    })
    .await
}

#[derive(Deserialize)]
pub struct RecordingRequest {
    pub enabled: bool,
}

/// Whether the machine records a video of every print to its own SD
/// card.
///
/// Admin-only, and there is no button for it: this fleet runs with
/// recording off and the endpoint exists to put it back that way after
/// a factory reset or a replacement machine, not as something to
/// toggle per job. The recordings are what filled every card here —
/// 10 to 23 GB apiece — and the firmware never prunes them: it fills
/// the card, stops recording, and leaves a standing error saying so.
/// Watching a chamber through this system does not record anything,
/// so nothing about the live view depends on it.
pub async fn recording(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Path(id): Path<String>,
    Json(payload): Json<RecordingRequest>,
) -> Response {
    dispatch(Dispatch {
        state: &state,
        identity: &identity,
        printer_id: &id,
        command: CommandType::RecordSet { enabled: payload.enabled },
        audit_action: action::PRINTER_RECORDING,
        detail: Some(serde_json::json!({ "enabled": payload.enabled })),
        // Every machine here has a camera; the ones that do not would
        // simply ignore it.
        needs: Capability::Always,
        when: When::Always,
        who: Who::Staff,
    })
    .await
}

// ---------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------

/// Hardware a command needs the machine to actually have.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Capability {
    Always,
    WorkLight,
    AuxFan,
    ChamberFan,
    Xcam,
}

impl Capability {
    fn satisfied_by(self, family: Family) -> bool {
        match self {
            Capability::Always => true,
            Capability::WorkLight => family.has_work_light(),
            Capability::AuxFan => family.has_aux_fan(),
            Capability::ChamberFan => family.has_chamber_fan(),
            Capability::Xcam => family.has_xcam(),
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Capability::Always => "this feature",
            Capability::WorkLight => "a separate work light",
            Capability::AuxFan => "an auxiliary fan",
            Capability::ChamberFan => "a chamber fan",
            Capability::Xcam => "the AI detection camera",
        }
    }
}

/// When a command may be issued relative to what the printer is doing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum When {
    /// Including mid-print.
    Always,
    /// Only with nothing on the plate.
    Idle,
}

/// Who may issue a command at all, before any question of bookings.
///
/// The faculty asked in September 2026 that the site stop being a way
/// to *move* a machine from off site. What they objected to is a
/// printer that starts a job, jogs an axis, heats a nozzle or feeds
/// filament while the room is empty — not the site, and not reading it.
/// So every command that puts the machine in motion is `Staff`, and a
/// reservation no longer reaches those: only `auth.admins`, who are the
/// people on the premises and who answer for what the fleet does.
///
/// What stays with the booker is deliberate and is the other half of
/// the same argument: pause, resume, **stop**, the chamber light, a
/// status refresh and answering the question the printer itself is
/// asking. Taking *stop* away from the person whose print is going
/// wrong would make the workshop less safe, not more — and 導入方針 1's
/// reason for remote access was always to end a bad job, never to start
/// a good one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Who {
    /// Whoever `may_control` allows: an administrator, or the booking
    /// that is running right now *and has been checked into*.
    Holder,
    /// Administrators only, whatever the booking says.
    Staff,
}

struct Dispatch<'a> {
    state: &'a Arc<AppState>,
    identity: &'a Identity,
    printer_id: &'a str,
    command: CommandType,
    audit_action: &'a str,
    detail: Option<serde_json::Value>,
    needs: Capability,
    when: When,
    who: Who,
}

async fn dispatch(request: Dispatch<'_>) -> Response {
    let Dispatch {
        state,
        identity,
        printer_id,
        command,
        audit_action,
        detail,
        needs,
        when,
        who,
    } = request;

    let Some(printer) = state.printer(printer_id).await else {
        return (StatusCode::NOT_FOUND, "Unknown printer.").into_response();
    };

    // Gate 0: is this something the site does at all any more?
    //
    // Physical actuation is staff-only since September 2026 (see
    // `Who`), and the check lives here rather than in each handler so
    // that a new control cannot be added without answering the
    // question. It refuses a booker holding a perfectly good
    // reservation, which is why the sentence says where the control
    // went instead of talking about permissions.
    if who == Who::Staff && !identity.is_admin {
        return refuse(
            state,
            identity,
            audit_action,
            printer_id,
            detail,
            StatusCode::FORBIDDEN,
            "That control is not available from the website. Speed, fans, temperature, \
             movement, filament and starting a print are done at the machine itself. \
             Pause, resume and stop still work from here."
                .to_owned(),
        )
        .await;
    }

    // Gate 1: may this caller drive this machine at all?
    if !may_control(state, identity, printer_id).await {
        return refuse(
            state,
            identity,
            audit_action,
            printer_id,
            detail,
            StatusCode::FORBIDDEN,
            "You need a reservation that is active right now, checked in at the machine, to control this printer."
                .to_owned(),
        )
        .await;
    }

    // Gate 2: does the hardware have the thing?
    let family = Family::detect(&printer.serial, printer.model.as_deref());
    if !needs.satisfied_by(family) {
        return refuse(
            state,
            identity,
            audit_action,
            printer_id,
            detail,
            StatusCode::CONFLICT,
            format!(
                "{} does not have {}.",
                printer.label(),
                needs.describe()
            ),
        )
        .await;
    }

    // Gate 3: is the machine in a state where this makes sense?
    //
    // Also the point where an unreachable printer is caught. Without
    // this the command is handed to a monitor task that is looping on a
    // connection error, and the caller is told "sent" for something that
    // will never arrive — which is exactly how printer #8 looked working
    // for months.
    let frame = state.telemetry_of(printer_id).await;
    let online = frame
        .as_ref()
        .and_then(|f| f.get("online").and_then(serde_json::Value::as_bool))
        .unwrap_or(false);

    if !online {
        return refuse(
            state,
            identity,
            audit_action,
            printer_id,
            detail,
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "{} is not connected, so the command was not sent.",
                printer.label()
            ),
        )
        .await;
    }

    if when == When::Idle {
        let busy = frame
            .as_ref()
            .and_then(|f| f.get("busy").and_then(serde_json::Value::as_bool))
            .unwrap_or(false);
        if busy {
            return refuse(
                state,
                identity,
                audit_action,
                printer_id,
                detail,
                StatusCode::CONFLICT,
                format!(
                    "{} has a job on the plate. Stop it first if you really mean to do this.",
                    printer.label()
                ),
            )
            .await;
        }
    }

    let sent = state.command_tx.send(PrinterCommand {
        printer_id: printer_id.to_owned(),
        command,
    });

    match sent {
        Ok(_) => {
            audit::record(
                &state.db,
                identity,
                audit_action,
                Some(printer_id),
                detail,
                Outcome::Ok,
            )
            .await;
            (StatusCode::ACCEPTED, "Command sent to the printer.").into_response()
        }
        Err(e) => {
            // The only way `send` fails is with no receivers, i.e. the
            // monitor task for this printer is not running.
            tracing::error!(printer = %printer_id, error = %e, "no monitor task to receive command");
            audit::record(
                &state.db,
                identity,
                audit_action,
                Some(printer_id),
                detail,
                Outcome::Error,
            )
            .await;
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "The printer is not currently being monitored.",
            )
                .into_response()
        }
    }
}

/// Record a refusal and answer with it. Every rejected control attempt
/// is logged (導入方針 5.1) — a denial is more interesting to whoever
/// reviews the log than a success.
async fn refuse(
    state: &Arc<AppState>,
    identity: &Identity,
    audit_action: &str,
    printer_id: &str,
    detail: Option<serde_json::Value>,
    status: StatusCode,
    message: String,
) -> Response {
    audit::record(
        &state.db,
        identity,
        audit_action,
        Some(printer_id),
        detail,
        Outcome::Denied,
    )
    .await;
    (status, message).into_response()
}

/// The common shape: no body, no capability requirement, allowed at any
/// time.
async fn simple(
    state: &Arc<AppState>,
    identity: &Identity,
    printer_id: &str,
    command: CommandType,
    audit_action: &str,
) -> Response {
    dispatch(Dispatch {
        state,
        identity,
        printer_id,
        command,
        audit_action,
        detail: None,
        needs: Capability::Always,
        when: When::Always,
        who: Who::Holder,
    })
    .await
}

/// Is this machine reporting a fault right now, and what does it say?
///
/// `None` on a healthy machine — and on an offline one, deliberately. A
/// printer nobody has switched on is not faulted, and booking one for
/// tomorrow morning is the ordinary case; refusing that would make the
/// schedule unusable every evening.
///
/// A machine is in error when it is online **and** carries a `fatal` or
/// `serious` HMS entry. That is the whole rule, and it is deliberately
/// *narrower* than `statusKind()` in `shared.js`, which also paints a
/// machine red for a `FAILED` job. `printerFault()` mirrors this one.
///
/// **A failed job is history, and history must not take a machine off
/// the schedule.** The first version of this refused a booking on
/// `FAILED` without a cancellation behind it, and printer-09 is what it
/// cost: `gcode_state = FAILED` at layer 0 of 1145, no HMS entry, no
/// `print_error`, nozzle at 28 °C and bed at 25 °C — a print that never
/// got going on a machine with nothing whatever wrong with it, and
/// unbookable because of it. Two things make that reading wrong rather
/// than merely unlucky:
///
///   * **`FAILED` is sticky.** It is the outcome of the last job and it
///     persists until a new one starts. Since this site no longer starts
///     prints for anybody but an administrator, nothing an ordinary user
///     can do clears it — so one bad print takes a machine off the
///     schedule indefinitely, which is the opposite of what a booking
///     system is for.
///   * **`cancelled` does not survive a restart.** `last_error` is
///     dropped on reconnect and the machine reads `FAILED` again — a
///     documented, deliberate choice made when the only cost was a
///     colour of a machine. It is not a safe direction when the cost is a
///     machine leaving the schedule, and a deploy is enough to trigger
///     it.
///
/// A machine that is genuinely broken says so with an HMS entry; that is
/// what HMS is for, and it clears when the condition does. The map still
/// colours a failed job red, because "the last print failed" is worth
/// seeing — it is just not a reason to refuse the next booking.
///
/// The sentence is Bambu's own, in English, because every other refusal
/// on the booking path is English and this one travels as the body of a
/// 409. The browser has the same frame in the reader's language and says
/// it first; this is the backstop.
pub(super) async fn fault_note(state: &Arc<AppState>, printer_id: &str) -> Option<String> {
    fault_in_frame(&state.telemetry_of(printer_id).await?)
}

/// The rule itself, over one telemetry frame. Split out from
/// `fault_note` so it can be tested without a database or a printer —
/// the frames below are the shapes this fleet actually sends.
fn fault_in_frame(frame: &serde_json::Value) -> Option<String> {
    if frame.get("online").and_then(serde_json::Value::as_bool) != Some(true) {
        return None;
    }

    // An HMS entry Bambu grades fatal or serious. The first one is the
    // one named: a machine with four is not helped by a longer sentence.
    if let Some(entries) = frame.get("hms").and_then(serde_json::Value::as_array) {
        for entry in entries {
            let severity = entry.get("severity").and_then(serde_json::Value::as_str);
            if !matches!(severity, Some("fatal") | Some("serious")) {
                continue;
            }
            let sentence = entry
                .get("text")
                .and_then(|t| t.get("en"))
                .and_then(serde_json::Value::as_str);
            let code = entry
                .get("code")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("an unpublished code");
            return Some(match sentence {
                Some(text) => format!("{text} ({code})"),
                None => format!("it is reporting {code}"),
            });
        }
    }

    // No `gcode_state` test here on purpose — see the note above.
    None
}

/// Admins always; everyone else only while they hold an approved
/// reservation that is **running right now**. Not a minute before, not a
/// minute after.
///
/// ## There is no grace any more
///
/// There used to be one, `reservations.control_grace_minutes` (two hours
/// by default): a slot is sized from the slicer's estimate, an estimate
/// is a guess, and a job ten minutes past its slot left the person who
/// started it unable to stop *their own print*. It was bounded by three
/// conditions — the machine actually printing, the slot ended less than
/// the grace ago, and nobody else's booking having started.
///
/// It is deleted, together with the setting, because the rule it was
/// softening no longer exists: the sweep in `main.rs` closes a booking
/// the minute its slot runs out, stops the print and queues the mains
/// off (`out_of_time`). A machine is therefore never running outside a
/// reservation, so there is no overrun for the grace to follow — and a
/// window in which the controls answered to a closed booking would have
/// been a second, quieter way for a printer to be driven outside its
/// slot.
///
/// What is left after the end of a slot is the paperwork: the completion
/// report (§1.3), which the card offers for as long as the row exists.
/// It reaches no machine — `holds_machine_now` is the slot itself now.
///
/// Reads are not affected. Telemetry and the cameras are open to every
/// authenticated caller whether or not they hold anything — knowing what
/// a machine in a shared workshop is doing is not a privilege.
pub(super) async fn may_control(state: &Arc<AppState>, identity: &Identity, printer_id: &str) -> bool {
    if identity.is_admin {
        return true;
    }

    // A machine an administrator has taken out of service is nobody
    // else's to drive, whatever they booked (§1.4). Checked before the
    // reservation, because "your booking is fine, the printer is not" is
    // the true answer and the order is what makes the refusal readable.
    //
    // Fails **closed**, unlike the same check on the booking path: the
    // cost of a wrong answer here is somebody moving a machine that is
    // mid-repair, and the cost there is a booking an operator has to
    // undo by hand.
    match super::incidents::maintenance_note(state, printer_id).await {
        Ok(Some(_)) => {
            tracing::debug!(
                printer = %printer_id,
                "control refused: the machine is out of service"
            );
            return false;
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!(error = %e, "maintenance check failed; denying printer control");
            return false;
        }
    }

    // The whole rule: a booking covering this moment — one you made, or
    // one somebody shared with you.
    match holds_now(state, identity, printer_id).await {
        Ok(true) => true,
        Ok(false) => false,
        // Fail closed: a database problem must not hand out control.
        Err(e) => {
            tracing::error!(error = %e, "reservation check failed; denying printer control");
            false
        }
    }
}

/// Does this caller hold an approved, **checked-in** booking on this
/// printer right now — as the person who made it, or as somebody it was
/// shared with?
///
/// `started_at IS NOT NULL` is part of the rule and not a refinement of
/// it. Check-in is what switches the machine's mains on (§1.2), so a
/// booking nobody has checked into is a booking in front of a dark
/// printer: the controls it would hand out reach nothing, and the one
/// press that matters — stop — has no print to stop. Check-in ("I am at
/// the printer") is also the only thing in this system that says
/// somebody is standing there, which is the whole reason remote control
/// is allowed at all. So the controls appear at check-in, not at
/// `start_time`.
///
/// **Both** halves match on the Entra `oid` or on an e-mail address, and
/// that is deliberate.
///
/// The owner half, because an administrator can book a machine for
/// somebody who has never signed in (`on_behalf_of` in
/// `routes/reservations.rs`): that booking is keyed by their address
/// until their first sign-in stamps the `oid` on it, and a student who
/// walks up to the machine before then must not be refused the controls
/// on their own slot.
///
/// The membership half, because:
/// an invitation is written as an address, and the `oid` behind it is
/// only stamped on that person's next sign-in (`link_by_address` in
/// `routes/reservations.rs`). Matching the address as well is what lets
/// somebody added five minutes ago drive the machine now, instead of
/// after a sign-out and back in; matching the `oid` is what keeps them
/// working after Entra changes their address. The same two-sided match
/// the administrator list uses.
async fn holds_now(
    state: &Arc<AppState>,
    identity: &Identity,
    printer_id: &str,
) -> Result<bool, sqlx::Error> {
    let email = identity.email.as_deref().map(str::to_ascii_lowercase);
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM reservations r
          WHERE r.printer_id = $1
            AND r.status     = 'approved'
            AND r.start_time <= NOW()
            AND r.end_time   >  NOW()
            AND r.started_at IS NOT NULL
            AND (r.user_name = $2
                 OR ($3::text IS NOT NULL AND lower(r.user_email) = $3)
                 OR EXISTS (
                     SELECT 1 FROM reservation_members m
                      WHERE m.reservation_id = r.id
                        AND (m.oid = $2 OR ($3::text IS NOT NULL AND m.email = $3))))",
    )
    .bind(printer_id)
    .bind(&identity.name)
    .bind(email.as_deref())
    .fetch_one(&state.db)
    .await?;
    Ok(count > 0)
}

// ---------------------------------------------------------------------
// Fleet administration
// ---------------------------------------------------------------------
//
// These back the fleet editor in the admin portal, so that adding a
// printer or correcting a serial is done in the browser rather than by
// hand-editing config.toml over SSH. 導入方針 §5.4
// asks for configuration changes to be deliberate and recorded, so every
// save is validated, written atomically and written to the operation
// log.
//
// Access codes are write-only. They are credentials, and an editor does
// not need to read one back to change it — so the API reports only
// whether a printer has one.

/// One printer as the editor sees it. Note the absence of `access_code`.
#[derive(Serialize)]
pub struct PrinterAdminInfo {
    pub id: String,
    pub model: Option<String>,
    pub label: Option<String>,
    pub ip: String,
    pub serial: String,
    /// The code itself is never sent to the browser.
    pub has_access_code: bool,
    /// The id of the smart plug that switches this machine's mains, if
    /// one is linked. Stored the other way round — a plug names its
    /// printer — but the editor reads it as a column of the fleet,
    /// because that is the direction an operator thinks in: *this*
    /// machine is on *that* plug.
    pub plug: Option<String>,
}

/// `GET /api/admin/printers` — the fleet, with the fields the editor
/// needs to show. Admin only: IP addresses and serials are not something
/// students need.
pub async fn admin_list(
    State(state): State<Arc<AppState>>,
    AdminIdentity(_): AdminIdentity,
) -> Json<Vec<PrinterAdminInfo>> {
    // The mapping, turned round. `validate_plug_links` refuses two plugs
    // claiming one printer, which is what makes "the plug" the right
    // article here.
    let plug_of: std::collections::HashMap<String, String> = state
        .plugs
        .configs()
        .await
        .into_iter()
        .filter_map(|plug| plug.printer.clone().map(|printer| (printer, plug.id)))
        .collect();

    Json(
        state
            .printers()
            .await
            .iter()
            .map(|p| PrinterAdminInfo {
                id: p.id.clone(),
                model: p.model.clone(),
                label: p.label.clone(),
                ip: p.ip.clone(),
                serial: p.serial.clone(),
                has_access_code: !p.access_code.trim().is_empty(),
                plug: plug_of.get(&p.id).cloned(),
            })
            .collect(),
    )
}

/// One entry in the model dropdown.
#[derive(Serialize)]
pub struct ModelOption {
    pub name: &'static str,
    /// What picking it implies — the editor shows it, so that "P2S is
    /// an RTSP machine" is visible where the choice is made.
    pub family: Family,
    pub capabilities: serde_json::Value,
}

/// `GET /api/admin/printer-models` — the models the editor may offer.
///
/// Served rather than written into the page, so the list the browser
/// shows cannot drift from the list the server validates against. Both
/// come from `bambu::MODELS`.
pub async fn admin_models(AdminIdentity(_): AdminIdentity) -> Json<Vec<ModelOption>> {
    Json(
        crate::bambu::MODELS
            .iter()
            .map(|(name, family)| ModelOption {
                name,
                family: *family,
                capabilities: serde_json::json!({
                    "work_light":     family.has_work_light(),
                    "chamber_sensor": family.has_chamber_sensor(),
                    "aux_fan":        family.has_aux_fan(),
                    "chamber_fan":    family.has_chamber_fan(),
                    "xcam":           family.has_xcam(),
                    "enclosed":       family.is_enclosed(),
                    "camera_format":  crate::camera::preferred_format(*family).as_str(),
                }),
            })
            .collect(),
    )
}

/// One printer as the editor submits it.
#[derive(Deserialize)]
pub struct PrinterInput {
    pub id: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    pub ip: String,
    pub serial: String,
    /// `null` or absent means "leave the stored code alone", which is
    /// how the editor can save a printer it was never allowed to read
    /// the code of. A new printer must supply one.
    #[serde(default)]
    pub access_code: Option<String>,
    /// The plug that switches this machine's mains, by plug id, or
    /// `null` for a machine on no plug.
    ///
    /// Unlike `access_code`, an **absent** field here is not "leave it
    /// alone" — it is "no plug". The editor holds the whole fleet and
    /// sends the whole of it, this column included, and the alternative
    /// is a mapping that can only ever be added to.
    #[serde(default)]
    pub plug: Option<String>,
}

/// `PUT /api/admin/printers` — replace the whole fleet, mains plugs and
/// all.
///
/// The editor holds the entire list and saves it in one go, so this is
/// a single atomic replacement rather than per-printer edits. That
/// keeps "delete printer 2 and move printer 3" from ever being half
/// applied, and means the config file is rewritten exactly once.
///
/// The plug column rides along for that reason and not merely for
/// tidiness. Swapping two machines between two plugs passes through a
/// state where both name the same plug, and an editor that saved each
/// dropdown as it was touched would refuse the first half of every swap.
/// Held as a draft and sent whole, the swap is one save that never
/// collides — and a save that *is* collided is refused entire, naming
/// the two printers, with neither the fleet nor the mapping touched.
pub async fn admin_replace(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Json(payload): Json<Vec<PrinterInput>>,
) -> Response {
    let existing = state.printers().await;

    let mut updated = Vec::with_capacity(payload.len());
    // plug id -> the printer that claims it, so a collision is caught
    // before anything is written.
    let mut plugged: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for input in payload {
        // Carry the stored access code forward when the editor did not
        // supply a new one.
        let access_code = match input.access_code {
            Some(code) if !code.trim().is_empty() => code.trim().to_owned(),
            _ => match existing.iter().find(|p| p.id == input.id) {
                Some(previous) => previous.access_code.clone(),
                None => {
                    return bad_request(format!(
                        "Printer \"{}\" is new, so it needs an access code.",
                        input.id
                    ))
                }
            },
        };

        let blank_to_none = |value: Option<String>| {
            value
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };

        let id = input.id.trim().to_owned();
        if let Some(plug) = blank_to_none(input.plug) {
            // Two rows on one plug is the mid-swap state, and the whole
            // reason this is refused rather than resolved: whichever of
            // the two we picked would be a mapping the operator did not
            // choose. Named in both directions, because the row they are
            // looking at is only half of it.
            if let Some(other) = plugged.insert(plug.clone(), id.clone()) {
                return bad_request(format!(
                    "\"{other}\" and \"{id}\" both name the plug \"{plug}\".                      A plug powers one machine."
                ));
            }
        }

        updated.push(crate::config::PrinterConfig {
            id,
            model: blank_to_none(input.model),
            label: blank_to_none(input.label),
            ip: input.ip.trim().to_owned(),
            serial: input.serial.trim().to_owned(),
            access_code,
        });
    }

    // Validate before touching anything, so a bad request leaves both
    // the file and the running fleet exactly as they were.
    if let Err(e) = crate::config::validate_printers(&updated) {
        return bad_request(format!("{e}"));
    }

    // The mapping, turned back round: the file stores it on the plug.
    // Every configured plug is named, so a machine losing its plug is
    // written as the key being removed rather than being left behind.
    let mut plugs = state.plugs.configs().await;
    let mut links: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    for plug in &mut plugs {
        let printer = plugged
            .iter()
            .find(|(plug_id, _)| *plug_id == &plug.id)
            .map(|(_, printer)| printer.clone());
        plug.printer = printer.clone();
        links.insert(plug.id.clone(), printer);
    }

    // A plug id nobody configured cannot be linked: the plugs are the
    // config file's, and the editor offers what the server served it.
    for plug_id in plugged.keys() {
        if !plugs.iter().any(|plug| &plug.id == plug_id) {
            return bad_request(format!("There is no plug called \"{plug_id}\"."));
        }
    }

    if let Err(e) = crate::config::validate_plug_links(&plugs, &updated) {
        return bad_request(format!("{e}"));
    }

    let summary = serde_json::json!({
        "count": updated.len(),
        "printers": updated.iter().map(|p| &p.id).collect::<Vec<_>>(),
        "plugs": links
            .iter()
            .map(|(plug, printer)| serde_json::json!({ "plug": plug, "printer": printer }))
            .collect::<Vec<_>>(),
    });

    match state.replace_printers(updated, plugs, &links).await {
        Ok(()) => {
            audit::record(
                &state.db,
                &identity,
                action::PRINTERS_UPDATE,
                None,
                Some(summary),
                Outcome::Ok,
            )
            .await;
            (StatusCode::OK, "Fleet updated.").into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to save the printer configuration");
            audit::record(
                &state.db,
                &identity,
                action::PRINTERS_UPDATE,
                None,
                Some(serde_json::json!({ "error": e.to_string() })),
                Outcome::Error,
            )
            .await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not save the configuration: {e}"),
            )
                .into_response()
        }
    }
}

fn bad_request(message: String) -> Response {
    (StatusCode::BAD_REQUEST, message).into_response()
}

#[cfg(test)]
mod tests {
    use super::fault_in_frame;
    use serde_json::json;

    /// A machine nobody has switched on is not faulted. Booking one for
    /// tomorrow morning is the ordinary case, and refusing it would make
    /// the schedule unusable every evening.
    #[test]
    fn offline_is_not_a_fault() {
        assert!(fault_in_frame(&json!({ "online": false, "gcode_state": "FAILED" })).is_none());
        // No frame at all is the same answer, reached by `fault_note`
        // returning early; this is the shape a printer that has never
        // reported still produces at startup.
        assert!(fault_in_frame(&json!({ "gcode_state": "FAILED" })).is_none());
    }

    #[test]
    fn a_healthy_machine_is_bookable() {
        assert!(fault_in_frame(&json!({
            "online": true, "gcode_state": "RUNNING", "cancelled": false, "hms": []
        }))
        .is_none());
        assert!(fault_in_frame(&json!({
            "online": true, "gcode_state": "IDLE", "cancelled": false, "hms": []
        }))
        .is_none());
    }

    /// The severity word is Bambu's, from the third nibble of the code.
    /// `common` and `info` are not faults — half of the `07FF` family is
    /// the machine asking a question, and a workshop where a filament
    /// prompt blocks the schedule is worse than one where it does not.
    #[test]
    fn only_fatal_and_serious_block() {
        for severity in ["common", "info"] {
            assert!(
                fault_in_frame(&json!({
                    "online": true, "gcode_state": "IDLE", "cancelled": false,
                    "hms": [{ "code": "0300_0100_0002_0001", "severity": severity }]
                }))
                .is_none(),
                "{severity} should not block a booking"
            );
        }

        for severity in ["fatal", "serious"] {
            assert!(fault_in_frame(&json!({
                "online": true, "gcode_state": "IDLE", "cancelled": false,
                "hms": [{ "code": "0300_0100_0002_0001", "severity": severity }]
            }))
            .is_some());
        }
    }

    /// The sentence is Bambu's own where their table has one, and the
    /// bare code where it does not — the same fallback the browser makes.
    #[test]
    fn the_reason_names_the_code() {
        let with_text = fault_in_frame(&json!({
            "online": true, "gcode_state": "IDLE", "cancelled": false,
            "hms": [{
                "code": "0300_0100_0002_0001",
                "severity": "serious",
                "text": { "en": "The heatbed temperature is abnormal", "ja": "..." }
            }]
        }))
        .expect("a serious entry is a fault");
        assert!(with_text.contains("heatbed temperature is abnormal"));
        assert!(with_text.contains("0300_0100_0002_0001"));

        let no_text = fault_in_frame(&json!({
            "online": true, "gcode_state": "IDLE", "cancelled": false,
            "hms": [{ "code": "0300_0100_0002_0001", "severity": "fatal" }]
        }))
        .expect("a fatal entry is a fault");
        assert!(no_text.contains("0300_0100_0002_0001"));
    }

    /// The first fatal or serious entry is the one named. A machine with
    /// four of them is not helped by a longer sentence, and the entries
    /// ahead of it that are only `common` must not be picked instead.
    #[test]
    fn the_first_serious_entry_is_the_one_named() {
        let note = fault_in_frame(&json!({
            "online": true, "gcode_state": "IDLE", "cancelled": false,
            "hms": [
                { "code": "07FF_2000_0002_0004", "severity": "common" },
                { "code": "0300_0100_0002_0001", "severity": "serious" },
                { "code": "0500_0200_0002_0002", "severity": "fatal" }
            ]
        }))
        .expect("a serious entry is a fault");
        assert!(note.contains("0300_0100_0002_0001"), "got {note}");
    }

    /// **No failed job blocks a booking**, however it ended. This is
    /// printer-09's frame of 8 September 2026, which the first version
    /// of this rule refused: a print that stopped at layer 0 of 1145 on
    /// a cold machine with no HMS entry and no `print_error`. `FAILED`
    /// is the outcome of the last job, it persists until a new one
    /// starts, and `cancelled` is lost on every reconnect — none of
    /// which says anything about whether the machine works now.
    #[test]
    fn a_failed_job_is_not_a_fault() {
        for cancelled in [true, false] {
            assert!(
                fault_in_frame(&json!({
                    "online": true, "gcode_state": "FAILED",
                    "cancelled": cancelled, "hms": []
                }))
                .is_none(),
                "a failed job must not block a booking (cancelled={cancelled})"
            );
        }

        // printer-09 as it actually reported, field for field.
        assert!(fault_in_frame(&json!({
            "online": true, "gcode_state": "FAILED", "print_error": 0,
            "layer": 0, "total_layers": 1145, "nozzle_temp": 28.0, "bed_temp": 25.0,
            "hms": []
        }))
        .is_none());
    }

    /// A machine that really is broken says so with an HMS entry, and
    /// that still blocks — including while the job it broke reads
    /// FAILED, which is the case the narrower rule must not lose.
    #[test]
    fn a_failed_job_with_a_live_fault_still_blocks() {
        assert!(fault_in_frame(&json!({
            "online": true, "gcode_state": "FAILED", "cancelled": false,
            "hms": [{ "code": "0300_0100_0002_0001", "severity": "fatal" }]
        }))
        .is_some());
    }
}
