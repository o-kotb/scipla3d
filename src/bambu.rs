//! Local MQTT link to the Bambu Lab printers.
//!
//! Each printer gets its own task holding one TLS MQTT session on port
//! 8883, straight to the machine on the private printer Wi-Fi — no
//! Bambu cloud round-trip, so telemetry is live and nothing about the
//! fleet leaves the campus network.
//!
//! Requires LAN-only mode on every printer (screen: Settings -> Network
//! -> LAN Only Mode); the access code shown there goes in `config.toml`.
//!
//! ## What the printers actually send
//!
//! Both families publish `push_status` objects on `device/<serial>/report`,
//! but they do it differently, and the difference matters:
//!
//! * **P1 series** (`01P…`, model `C12`) sends compact JSON and
//!   distinguishes a full snapshot (`msg: 0`) from a delta (`msg: 1`).
//!   Most reports are deltas carrying four or five keys, so state has to
//!   be accumulated and a snapshot has to be *asked* for.
//! * **X1 series** (`00M…`, model `BL-P001`) pretty-prints its JSON, has
//!   no `msg` field at all, and repeats the whole 68-key state every
//!   time.
//!
//! Accumulating works for both. Asking for a snapshot (`pushall`) on
//! every reconnect is what stops a P1 that is halfway through a print
//! from looking empty until it happens to mention something.

use rumqttc::{AsyncClient, Event, Incoming, MqttOptions, QoS, Transport};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::DigitallySignedStruct;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, RwLock};
use tokio::task::JoinHandle;

use crate::config::PrinterConfig;

const MQTT_PORT: u16 = 8883;
const MQTT_USER: &str = "bblp";
const RECONNECT_DELAY: Duration = Duration::from_secs(5);
/// Bambu status payloads are large; the default cap truncates them.
const MAX_PACKET: usize = 256 * 1024;
/// Floor between two telemetry frames for one printer. An X1 repeats its
/// entire state several times a second; browsers do not need that, and
/// the WebSocket fan-out is per-client.
const MIN_BROADCAST_INTERVAL: Duration = Duration::from_millis(500);
/// Flush accumulated state even if the printer has gone quiet, so the
/// last frame of a burst is never left sitting in the buffer.
const FLUSH_INTERVAL: Duration = Duration::from_secs(1);
/// Re-ask for a full snapshot periodically. A P1 only sends deltas, so
/// without this a field that changed while we were disconnected would
/// stay wrong until it happened to change again.
const RESYNC_INTERVAL: Duration = Duration::from_secs(300);
/// No report for this long means the link is dead even though TCP has
/// not noticed yet — the printer is answering MQTT keepalives while
/// telling us nothing. Comfortably longer than any real gap: the fleet's
/// quietest machine, an idle P1S, still reports every few seconds. A
/// false positive costs nothing anyway, because the next report marks
/// the printer online again.
const STALE_AFTER: Duration = Duration::from_secs(30);

/// `print_error` values the machines report that do not mean anything.
///
/// `0500_C011` is undocumented: it is not in Bambu's own error lookup
/// (`e.bambulab.com/query.php`), Bambu Studio does not surface it, and
/// it appears and clears by itself while a print runs normally with no
/// accompanying HMS entry. Home Assistant's Bambu integration filters
/// it for the same reason.
///
/// It matters because of what a false error costs here: the dashboard
/// would show a red fault on a machine that is printing correctly, and
/// whoever is on duty learns to ignore printer errors. Dropping it at
/// ingest also stops it from setting `significant_change` every time it
/// flickers, which would push a WebSocket frame to every open page for
/// nothing.
///
/// Filter, do not "fix": there is nothing wrong with the printer, and
/// `clean_print_error` would only clear it until the next flicker.
///
/// https://github.com/bambulab/BambuStudio/issues/4495
const SPURIOUS_PRINT_ERRORS: [i64; 1] = [0x0500_C011];

/// The `print_error` a machine reports when a job was cancelled — from
/// the button on the front, or by our own `stop`. Bambu's own text for
/// it is "The task was canceled."
///
/// It earns a constant because the firmware puts a cancelled job into
/// exactly the same `gcode_state` as one that failed on its own
/// (`FAILED`) and offers nothing else to tell the two apart. Left at
/// that, the fleet paints a red fault on a machine somebody deliberately
/// stopped, and stays red until the next job — which is how people
/// learn to ignore red.
///
/// The machine clears the code a second or two after sending it, so it
/// cannot be read live when the question is asked. See `last_error`.
const CANCELLED: i64 = 0x0300_400C;

/// Shared map of printer id -> latest telemetry frame, as JSON.
///
/// The WebSocket hands this to a browser the moment it connects, so a
/// page load does not stare at an empty panel until each printer next
/// says something.
pub type TelemetrySnapshot = Arc<RwLock<HashMap<String, String>>>;

// ---------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------

/// Which family a printer belongs to. Decides what the machine can
/// actually do, so the UI never offers a control the hardware lacks.
///
/// The serial prefix is the reliable signal — `model` in the config is a
/// human label and people mistype it — but the label is used as a
/// fallback for machines whose prefix we have not seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    /// X1 / X1C / X1E. Chamber and work lights, real chamber sensor,
    /// lidar, AI detection, RTSP camera.
    X1,
    /// P1P / P1S. Chamber light only, no lidar, no chamber sensor.
    P1,
    /// P2S and the rest of the 2-series.
    P2,
    /// A1 / A1 mini — bed slingers, no chamber at all.
    A1,
    /// H2D and later.
    H2,
    Unknown,
}

/// Every machine this fleet knows how to talk to, and the family each
/// one belongs to.
///
/// This list is the single source of truth for the `model` field.
/// `config.toml` is validated against it, the admin editor offers
/// exactly these names in a dropdown rather than a text box, and
/// [`Family::detect`] resolves against it. Adding a machine Bambu has
/// released since means adding one line here and nowhere else.
///
/// Names are what Bambu calls the machines, because they are also what
/// is drawn wherever the fleet is listed.
pub const MODELS: &[(&str, Family)] = &[
    ("X1C", Family::X1),
    ("X1E", Family::X1),
    ("P1P", Family::P1),
    ("P1S", Family::P1),
    ("P2S", Family::P2),
    ("A1", Family::A1),
    ("A1 mini", Family::A1),
    ("H2D", Family::H2),
];

impl Family {
    /// Serial prefixes are assigned per model by Bambu and are stable.
    pub fn detect(serial: &str, model: Option<&str>) -> Self {
        let serial = serial.trim().to_uppercase();
        let by_serial = match () {
            _ if serial.starts_with("00M") || serial.starts_with("00W") => Some(Family::X1),
            _ if serial.starts_with("01S") || serial.starts_with("01P") => Some(Family::P1),
            // Read off printer #8 (`22E8AJ000000001`), the fleet's only
            // 2-series machine. The first three characters are the
            // model code in every Bambu serial seen so far.
            _ if serial.starts_with("22E") => Some(Family::P2),
            _ if serial.starts_with("030") || serial.starts_with("039") => Some(Family::A1),
            _ if serial.starts_with("094") => Some(Family::H2),
            _ => None,
        };
        if let Some(family) = by_serial {
            return family;
        }

        // Fall back to the configured model. It is chosen from [`MODELS`]
        // rather than typed, and validated on the way into the config,
        // so an exact match is the normal case.
        let model = model.unwrap_or("").trim();
        if let Some(family) = Self::from_model(model) {
            return family;
        }

        // Last resort, for a config written before the model became a
        // closed list: match on the family prefix alone.
        let model = model.to_uppercase();
        match () {
            _ if model.starts_with("X1") => Family::X1,
            _ if model.starts_with("P1") => Family::P1,
            _ if model.starts_with("P2") => Family::P2,
            _ if model.starts_with("A1") => Family::A1,
            _ if model.starts_with("H2") => Family::H2,
            _ => Family::Unknown,
        }
    }

    /// The family a slicer's `printer_model_id` belongs to.
    ///
    /// Bambu Studio stamps this into `Metadata/slice_info.config`, and
    /// the printer refuses a job whose code it does not recognise as
    /// itself (`0500_4037`, "the preset device model in the sliced file
    /// is incompatible"). Three of these were read off this fleet's own
    /// files rather than taken from a list: `C12` from the P1S plates
    /// that print here every day, `BL-P001` from the X1C's current job,
    /// and `N7` off a file printer #8 sliced for itself, pulled back
    /// over FTPS. The rest match Bambu Studio's profile names but have
    /// no machine here to confirm them.
    ///
    /// `None` means "not a code we know", and that must stay
    /// permissive: refusing a job because this table is incomplete
    /// would be a worse failure than the one it prevents.
    pub fn of_model_id(model_id: &str) -> Option<Self> {
        match model_id.trim().to_uppercase().as_str() {
            "C11" | "C12" | "C13" => Some(Family::P1),      // P1P, P1S
            "N7" => Some(Family::P2),                       // P2S
            "BL-P001" | "BL-P002" | "C14" => Some(Family::X1), // X1C, X1, X1E
            "N1" | "N2S" | "N2" => Some(Family::A1),        // A1 mini, A1
            "O1D" | "O1E" => Some(Family::H2),              // H2D
            _ => None,
        }
    }

    /// The family of a name from [`MODELS`], compared without regard to
    /// case or surrounding space. `None` for anything not on the list.
    pub fn from_model(model: &str) -> Option<Self> {
        let model = model.trim();
        MODELS
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(model))
            .map(|(_, family)| *family)
    }

    /// How this family wants to be told where a file is on its card.
    ///
    /// Measured, and the two answers are mutually exclusive. Given a
    /// file in a subdirectory, a P1S starts the job from
    /// `file:///sdcard/<dir>/<name>` and rejects `ftp://<dir>/<name>`
    /// with `0500_4003` ("unable to parse the file"); a P2S is the
    /// exact reverse, starting from `ftp://` and rejecting
    /// `file:///sdcard/` with `0500_4002` ("unsupported file path").
    /// `file:///mnt/sdcard/` — which the config template used to
    /// suggest for the P1 — fails on both.
    ///
    /// This only began to matter when uploads moved into
    /// `files.printer_dir`: at the card root `ftp://<name>` has no
    /// slash in it and every family took it.
    ///
    /// The X1 was measured too: an X1C starts a job from
    /// `ftp://<dir>/<name>` exactly as the P2 does. The H2 is the only
    /// guess left here, and it is grouped with the machines it shares a
    /// generation with; an H2 refusing a print with `0500_4003` is the
    /// signal that it belongs with the P1 instead.
    pub fn print_url_prefix(self) -> &'static str {
        match self {
            Family::P1 | Family::A1 => "file:///sdcard/",
            Family::X1 | Family::P2 | Family::H2 | Family::Unknown => "ftp://",
        }
    }

    /// How to name this family in a sentence to a person.
    pub fn label(self) -> &'static str {
        match self {
            Family::X1 => "X1 series",
            Family::P1 => "P1 series",
            Family::P2 => "P2 series",
            Family::A1 => "A1 series",
            Family::H2 => "H2 series",
            Family::Unknown => "unknown model",
        }
    }

    /// A separate work light over the toolhead.
    ///
    /// Read off the machines rather than assumed: a P1S's
    /// `lights_report` carries one node, `chamber_light`, while a P2S
    /// carries `chamber_light` *and* `work_light`. The P1 and A series
    /// wire that LED to the chamber node; the X1, H2 and P2 have their
    /// own.
    pub fn has_work_light(self) -> bool {
        matches!(self, Family::X1 | Family::H2 | Family::P2)
    }

    /// A real chamber thermistor. A P1S reports `chamber_temper: 5`
    /// whatever the actual temperature is, so showing it would be worse
    /// than showing nothing.
    pub fn has_chamber_sensor(self) -> bool {
        matches!(self, Family::X1 | Family::P2 | Family::H2)
    }

    /// An auxiliary part-cooling fan and a chamber exhaust fan.
    pub fn has_aux_fan(self) -> bool {
        !matches!(self, Family::A1)
    }

    pub fn has_chamber_fan(self) -> bool {
        matches!(self, Family::X1 | Family::P1 | Family::P2 | Family::H2)
    }

    /// The AI detectors. Again read off the machines: a P2S reports a
    /// full `xcam` block and an `xcam_status`, a P1S reports neither
    /// key at all.
    pub fn has_xcam(self) -> bool {
        matches!(self, Family::X1 | Family::H2 | Family::P2)
    }

    /// An enclosure at all — decides whether a chamber reading or a
    /// chamber fan makes any sense to display.
    pub fn is_enclosed(self) -> bool {
        !matches!(self, Family::A1)
    }
}

// ---------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------

/// Which fan a fan command addresses. The numbers are the `P` argument
/// of `M106` in Bambu's firmware.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FanKind {
    /// Part cooling, over the print itself.
    Part,
    /// Auxiliary fan on the chamber door.
    Aux,
    /// Chamber exhaust / filtration fan.
    Chamber,
}

impl FanKind {
    fn gcode_index(self) -> u8 {
        match self {
            FanKind::Part => 1,
            FanKind::Aux => 2,
            FanKind::Chamber => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Axis {
    X,
    Y,
    Z,
}

impl Axis {
    fn letter(self) -> char {
        match self {
            Axis::X => 'X',
            Axis::Y => 'Y',
            Axis::Z => 'Z',
        }
    }
}

/// What a control endpoint asks a printer to do.
#[derive(Clone, Debug)]
pub enum CommandType {
    /// `on` drives the chamber light; the work light exists on X1 only.
    ChamberLight(bool),
    WorkLight(bool),

    Pause,
    Resume,
    Stop,

    /// Start a print from a file that is already on the printer's SD
    /// card. Putting it there is `ftps.rs`'s job; this only names it.
    Print(PrintJob),

    /// 1 silent, 2 standard, 3 sport, 4 ludicrous.
    SpeedLevel(u8),

    Fan {
        fan: FanKind,
        percent: u8,
    },
    NozzleTemp(u16),
    BedTemp(u16),

    Home,
    Move {
        axis: Axis,
        delta: f64,
        feedrate: u32,
    },
    Extrude {
        millimetres: f64,
    },

    UnloadFilament,
    /// AMS tray index, or 254 for the external spool.
    LoadFilament {
        tray: u8,
    },

    /// Clear a latched print error so the machine will accept work again.
    ClearPrintError,

    /// Answer the dialog the printer is showing on its own screen. The
    /// filament wizard is a conversation — "push it in a bit and press
    /// Retry" — and these are the replies. `param` is one of Bambu's
    /// own: `done`, `resume`, `pause`, `reset`, `abort`.
    AmsControl {
        param: &'static str,
    },
    /// Resume, stop or ignore a job *because of* a named error, which is
    /// what Studio sends when one of the resume-style buttons under an
    /// error is pressed. `command` is `resume`, `stop` or `ignore`.
    ErrorReply {
        command: &'static str,
        error_code: i64,
        job_id: Option<String>,
    },
    /// Acknowledge an error and take it off the machine's screen.
    ClearPrintErrorFor {
        error_code: i64,
        subtask_id: Option<String>,
    },

    /// Toggle one of the X1's AI detectors.
    XcamSet {
        module: String,
        enabled: bool,
    },

    /// Whether the machine records a video of each print to its own SD
    /// card. Off for this fleet: the recordings are nobody's job to
    /// prune, they had filled 10–23 GB on every card, and the firmware
    /// does not roll them over — it fills the card and then stops
    /// recording with a standing error.
    RecordSet {
        enabled: bool,
    },

    /// Ask for a full status snapshot. Issued automatically; also
    /// exposed so the UI can force a refresh.
    PushAll,

    /// Ask for the module version table. The firmware revision is not
    /// part of the status push, so it has to be requested separately —
    /// once per connection is plenty, since it only changes across an
    /// update, which reconnects anyway.
    GetVersion,
}

/// Everything the `project_file` command needs.
///
/// The fields are the firmware's, spelling included — `bed_leveling`
/// has one L on the wire.
#[derive(Clone, Debug)]
pub struct PrintJob {
    /// How the firmware is told to find the file, e.g.
    /// `ftp://a1b2c3-bracket.3mf`. Built from `files.print_url_prefix`.
    pub url: String,
    /// Which plate inside the 3MF: `Metadata/plate_1.gcode`.
    pub gcode_path: String,
    /// Shown on the printer's screen and echoed back as the job name.
    pub name: String,
    pub use_ams: bool,
    /// Slicer filament slot -> AMS tray, one entry per slot. `-1`
    /// leaves a slot unmapped.
    pub ams_mapping: Vec<i32>,
    pub bed_leveling: bool,
    pub flow_cali: bool,
    pub vibration_cali: bool,
    pub layer_inspect: bool,
    pub timelapse: bool,
}

#[derive(Clone, Debug)]
pub struct PrinterCommand {
    pub printer_id: String,
    pub command: CommandType,
}

/// Turn a command into the JSON the printer expects.
///
/// Anything the firmware has no structured command for goes through
/// `gcode_line`, which is how Bambu Studio drives fans, temperatures and
/// the motion controls too.
fn encode(command: &CommandType) -> Value {
    match command {
        CommandType::ChamberLight(on) => led("chamber_light", *on),
        CommandType::WorkLight(on) => led("work_light", *on),

        CommandType::Pause => print_command("pause"),
        CommandType::Resume => print_command("resume"),
        CommandType::Stop => print_command("stop"),

        // The ids are all "0" on purpose: they identify a job in Bambu's
        // cloud, and this is a LAN print with no cloud task behind it.
        CommandType::Print(job) => serde_json::json!({
            "print": {
                "sequence_id":    "0",
                "command":        "project_file",
                "param":          job.gcode_path,
                "url":            job.url,
                "subtask_name":   job.name,
                "project_id":     "0",
                "profile_id":     "0",
                "task_id":        "0",
                "subtask_id":     "0",
                "bed_type":       "auto",
                "use_ams":        job.use_ams,
                "ams_mapping":    job.ams_mapping,
                "bed_leveling":   job.bed_leveling,
                "flow_cali":      job.flow_cali,
                "vibration_cali": job.vibration_cali,
                "layer_inspect":  job.layer_inspect,
                "timelapse":      job.timelapse,
            }
        }),

        CommandType::SpeedLevel(level) => serde_json::json!({
            "print": {
                "sequence_id": "0",
                "command": "print_speed",
                "param": level.to_string(),
            }
        }),

        // M106 takes 0-255, the UI talks in percent.
        CommandType::Fan { fan, percent } => {
            let scaled = (u16::from(*percent).min(100) * 255 / 100) as u8;
            gcode(&format!("M106 P{} S{}\n", fan.gcode_index(), scaled))
        }
        CommandType::NozzleTemp(celsius) => gcode(&format!("M104 S{celsius}\n")),
        CommandType::BedTemp(celsius) => gcode(&format!("M140 S{celsius}\n")),

        CommandType::Home => gcode("G28\n"),
        // Relative move, then straight back to absolute: leaving the
        // firmware in G91 would make the next print start in the wrong
        // place.
        CommandType::Move {
            axis,
            delta,
            feedrate,
        } => gcode(&format!(
            "G91\nG1 {}{:.1} F{}\nG90\n",
            axis.letter(),
            delta,
            feedrate
        )),
        CommandType::Extrude { millimetres } => {
            gcode(&format!("M83\nG1 E{millimetres:.1} F180\n"))
        }

        CommandType::UnloadFilament => serde_json::json!({
            "print": { "sequence_id": "0", "command": "unload_filament" }
        }),
        CommandType::LoadFilament { tray } => serde_json::json!({
            "print": {
                "sequence_id":  "0",
                "command":      "ams_change_filament",
                "target":       tray,
                "curr_temp":    215,
                "tar_temp":     215,
            }
        }),

        CommandType::ClearPrintError => serde_json::json!({
            "print": { "sequence_id": "0", "command": "clean_print_error" }
        }),

        CommandType::AmsControl { param } => serde_json::json!({
            "print": { "sequence_id": "0", "command": "ams_control", "param": param }
        }),

        // `err` is the decimal form of the code, which is what Bambu's
        // own client sends — not the hex people read.
        CommandType::ErrorReply {
            command,
            error_code,
            job_id,
        } => serde_json::json!({
            "print": {
                "sequence_id": "0",
                "command":     command,
                "err":         error_code.to_string(),
                "param":       "reserve",
                "job_id":      job_id.clone().unwrap_or_else(|| "0".into()),
            }
        }),

        CommandType::ClearPrintErrorFor {
            error_code,
            subtask_id,
        } => serde_json::json!({
            "print": {
                "sequence_id": "0",
                "command":     "clean_print_error",
                "subtask_id":  subtask_id.clone().unwrap_or_else(|| "0".into()),
                "print_error": error_code,
            }
        }),

        // Its own top-level object, like `xcam`: this is a camera
        // setting, not a print command.
        CommandType::RecordSet { enabled } => serde_json::json!({
            "camera": {
                "sequence_id": "0",
                "command":     "ipcam_record_set",
                "control":     if *enabled { "enable" } else { "disable" },
            }
        }),

        CommandType::XcamSet { module, enabled } => serde_json::json!({
            "xcam": {
                "sequence_id": "0",
                "command":     "xcam_control_set",
                "module_name": module,
                "control":     enabled,
                "enable":      enabled,
                "print_halt":  true,
            }
        }),

        CommandType::PushAll => serde_json::json!({
            "pushing": { "sequence_id": "0", "command": "pushall" }
        }),

        CommandType::GetVersion => serde_json::json!({
            "info": { "sequence_id": "0", "command": "get_version" }
        }),
    }
}

fn led(node: &str, on: bool) -> Value {
    serde_json::json!({
        "system": {
            "sequence_id":   "0",
            "command":       "ledctrl",
            "led_node":      node,
            "led_mode":      if on { "on" } else { "off" },
            "led_on_time":   500,
            "led_off_time":  500,
            "loop_times":    0,
            "interval_time": 0
        }
    })
}

fn print_command(name: &str) -> Value {
    serde_json::json!({
        "print": { "sequence_id": "0", "command": name, "param": "" }
    })
}

fn gcode(line: &str) -> Value {
    serde_json::json!({
        "print": { "sequence_id": "0", "command": "gcode_line", "param": line }
    })
}

// ---------------------------------------------------------------------
// Supervisor
// ---------------------------------------------------------------------

/// Keeps one monitor task running per configured printer, and keeps
/// that set in step with the configuration as an admin edits it.
///
/// The important property is that reconciling is *minimal*: a printer
/// whose connection details have not changed keeps its existing MQTT
/// session. Renaming a printer must not interrupt a print in progress.
pub struct PrinterSupervisor {
    running: HashMap<String, RunningMonitor>,
    telemetry_tx: broadcast::Sender<String>,
    command_tx: broadcast::Sender<PrinterCommand>,
    snapshot: TelemetrySnapshot,
}

struct RunningMonitor {
    /// The settings this task was started with. Anything outside this
    /// set — the label, for instance — can change without a restart.
    fingerprint: String,
    handle: JoinHandle<()>,
}

/// Only the fields that define the connection itself.
fn fingerprint(printer: &PrinterConfig) -> String {
    format!(
        "{}|{}|{}|{}",
        printer.ip,
        printer.serial,
        printer.access_code,
        printer.model.as_deref().unwrap_or("")
    )
}

impl PrinterSupervisor {
    pub fn new(
        telemetry_tx: broadcast::Sender<String>,
        command_tx: broadcast::Sender<PrinterCommand>,
        snapshot: TelemetrySnapshot,
    ) -> Self {
        Self {
            running: HashMap::new(),
            telemetry_tx,
            command_tx,
            snapshot,
        }
    }

    /// Start, stop and restart monitors so that exactly `printers` are
    /// being watched. Safe to call repeatedly.
    pub fn reconcile(&mut self, printers: &[PrinterConfig]) {
        let desired: HashMap<&str, String> = printers
            .iter()
            .map(|p| (p.id.as_str(), fingerprint(p)))
            .collect();

        let mut removed: Vec<String> = Vec::new();

        // Stop monitors for printers that were removed, and for those
        // whose address or credentials changed — the session has to be
        // rebuilt for those.
        self.running.retain(|id, running| {
            match desired.get(id.as_str()) {
                Some(want) if *want == running.fingerprint => true,
                Some(_) => {
                    tracing::info!(printer = %id, "printer settings changed; reconnecting");
                    running.handle.abort();
                    false
                }
                None => {
                    tracing::info!(printer = %id, "printer removed; disconnecting");
                    running.handle.abort();
                    removed.push(id.clone());
                    false
                }
            }
        });

        // A printer that is gone must not leave a stale tile behind in
        // the snapshot every new browser would then be handed.
        if !removed.is_empty() {
            let snapshot = self.snapshot.clone();
            tokio::spawn(async move {
                let mut map = snapshot.write().await;
                for id in removed {
                    map.remove(&id);
                }
            });
        }

        for printer in printers {
            if self.running.contains_key(&printer.id) {
                continue;
            }

            let printer = printer.clone();
            let id = printer.id.clone();
            let fingerprint = fingerprint(&printer);
            let telemetry_tx = self.telemetry_tx.clone();
            let snapshot = self.snapshot.clone();
            // Subscribe before spawning: `send` fails while no receiver
            // exists, so the receiver must be registered before any
            // command can be issued for this printer.
            let command_rx = self.command_tx.subscribe();

            let handle = tokio::spawn(async move {
                monitor(printer, telemetry_tx, command_rx, snapshot).await
            });

            self.running
                .insert(id, RunningMonitor { fingerprint, handle });
        }

        tracing::info!(count = self.running.len(), "printer monitors running");
    }
}

// ---------------------------------------------------------------------
// One printer
// ---------------------------------------------------------------------

/// Connect, subscribe, and keep reconnecting forever.
async fn monitor(
    config: PrinterConfig,
    telemetry_tx: broadcast::Sender<String>,
    command_rx: broadcast::Receiver<PrinterCommand>,
    snapshot: TelemetrySnapshot,
) {
    let family = Family::detect(&config.serial, config.model.as_deref());
    tracing::info!(
        printer = %config.id, ip = %config.ip, ?family,
        "starting printer monitor"
    );

    let mut options = MqttOptions::new(format!("scipla3d-{}", config.id), &config.ip, MQTT_PORT);
    options.set_credentials(MQTT_USER, &config.access_code);
    options.set_keep_alive(Duration::from_secs(10));
    options.set_max_packet_size(MAX_PACKET, MAX_PACKET);

    // Printers present a self-signed certificate tied to no name we can
    // verify, so the chain check is disabled. This is safe only because
    // the link is a dedicated point-to-point Wi-Fi between the Pi and
    // the printers (補足資料 item 3) — never reuse this on a real network.
    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
        .with_no_client_auth();
    // Bambu's broker will not complete the handshake without this.
    tls.alpn_protocols = vec![b"mqtt".to_vec()];
    options.set_transport(Transport::Tls(tls.into()));

    let (client, mut eventloop) = AsyncClient::new(options, 32);

    tokio::spawn(command_pump(
        client.clone(),
        config.id.clone(),
        config.serial.clone(),
        family,
        command_rx,
    ));

    let report_topic = format!("device/{}/report", config.serial);
    let request_topic = format!("device/{}/request", config.serial);

    let mut state = Telemetry::new(&config, family);
    let mut publisher = Publisher::new(&config.id, telemetry_tx, snapshot);

    // Nothing has been heard yet, so say so rather than leaving the tile
    // blank: "offline" is information, an empty panel is not.
    publisher.publish(&state).await;

    let mut flush = tokio::time::interval(FLUSH_INTERVAL);
    flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut resync = tokio::time::interval(RESYNC_INTERVAL);
    resync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            event = eventloop.poll() => match event {
                // Every (re)connection needs its own subscribe, and its
                // own snapshot request: a P1 mid-print will otherwise
                // send nothing but four-key deltas for minutes.
                Ok(Event::Incoming(Incoming::ConnAck(_))) => {
                    match client.subscribe(&report_topic, QoS::AtMostOnce).await {
                        Ok(_) => {
                            tracing::info!(printer = %config.id, "connected and subscribed");
                            state.set_online(true);
                            publisher.publish(&state).await;
                            request_snapshot(&client, &request_topic, &config.id, true).await;
                        }
                        Err(e) => {
                            tracing::error!(printer = %config.id, error = %e, "subscribe failed");
                        }
                    }
                }

                Ok(Event::Incoming(Incoming::Publish(packet))) => {
                    let Ok(text) = std::str::from_utf8(&packet.payload) else { continue };
                    let Ok(json) = serde_json::from_str::<Value>(text) else { continue };

                    // A report is proof of life. Without this a printer
                    // that tripped the staleness check below could never
                    // come back: `online` was only ever set on ConnAck,
                    // so a machine that went quiet for thirty seconds
                    // stayed marked offline until the session dropped.
                    let was_offline = !state.online;
                    state.set_online(true);
                    if was_offline {
                        // Going offline drops the live sensor readings,
                        // and a P1 delta carrying four keys will not
                        // bring them back. Ask for the whole picture.
                        request_snapshot(&client, &request_topic, &config.id, false).await;
                    }

                    // `print` carries status, `info` answers get_version.
                    if let Some(print) = json.get("print") {
                        state.apply(print);
                    }
                    if let Some(info) = json.get("info") {
                        state.apply_version(info);
                    }
                    publisher.maybe_publish(&state).await;
                }

                Err(e) => {
                    if state.online {
                        tracing::warn!(
                            printer = %config.id,
                            error = %e,
                            "MQTT connection lost; retrying in {}s",
                            RECONNECT_DELAY.as_secs()
                        );
                    } else {
                        // Already known to be down. Log at debug so a
                        // permanently offline machine — printer #8 has
                        // been one — cannot bury the journal.
                        tracing::debug!(printer = %config.id, error = %e, "still unreachable");
                    }
                    state.set_online(false);
                    publisher.publish(&state).await;
                    tokio::time::sleep(RECONNECT_DELAY).await;
                }

                _ => {}
            },

            // Push whatever accumulated during a burst, and notice a
            // link that has gone quiet without TCP failing.
            _ = flush.tick() => {
                if state.online && state.since_last_report() > STALE_AFTER {
                    tracing::warn!(printer = %config.id, "no report for 30s; marking offline");
                    state.set_online(false);
                }
                publisher.flush(&state).await;
            }

            // Periodic resync. The version table does not change while
            // connected, so only the status is re-requested.
            _ = resync.tick() => {
                if state.online {
                    request_snapshot(&client, &request_topic, &config.id, false).await;
                }
            }
        }
    }
}

/// Ask a freshly connected printer to describe itself: the whole status,
/// and the module versions that the status push leaves out.
async fn request_snapshot(client: &AsyncClient, topic: &str, printer_id: &str, versions: bool) {
    let mut wanted = vec![CommandType::PushAll];
    if versions {
        wanted.push(CommandType::GetVersion);
    }

    for command in wanted {
        let payload = encode(&command).to_string();
        if let Err(e) = client.publish(topic, QoS::AtMostOnce, false, payload).await {
            tracing::warn!(
                printer = %printer_id, error = %e,
                "could not ask the printer for its state"
            );
        }
    }
}

/// Forwards commands addressed to this printer onto its request topic.
async fn command_pump(
    client: AsyncClient,
    printer_id: String,
    serial: String,
    family: Family,
    mut command_rx: broadcast::Receiver<PrinterCommand>,
) {
    let request_topic = format!("device/{serial}/request");

    loop {
        let command = match command_rx.recv().await {
            Ok(c) => c,
            Err(broadcast::error::RecvError::Lagged(n)) => {
                tracing::warn!(printer = %printer_id, dropped = n, "command channel lagged");
                continue;
            }
            Err(broadcast::error::RecvError::Closed) => break,
        };

        // Every monitor sees every command; ignore other printers'.
        if command.printer_id != printer_id {
            continue;
        }

        // Last line of defence. The route layer already refuses these,
        // but a work-light command reaching a P1S would be silently
        // swallowed by the firmware and look like a broken button.
        if matches!(command.command, CommandType::WorkLight(_)) && !family.has_work_light() {
            tracing::warn!(printer = %printer_id, ?family, "ignoring work-light command: no such light");
            continue;
        }

        let payload = encode(&command.command);
        if let Err(e) = client
            .publish(&request_topic, QoS::AtLeastOnce, false, payload.to_string())
            .await
        {
            tracing::error!(printer = %printer_id, error = %e, "failed to publish command");
        }
    }
}

// ---------------------------------------------------------------------
// Broadcasting
// ---------------------------------------------------------------------

/// Rate-limits telemetry and keeps the shared snapshot current.
///
/// An X1 republishes its whole state several times a second. Forwarding
/// every frame to every browser is pure waste, so frames are coalesced —
/// except when something a human would notice changed, which goes out
/// immediately.
struct Publisher {
    printer_id: String,
    telemetry_tx: broadcast::Sender<String>,
    snapshot: TelemetrySnapshot,
    last_sent: Option<tokio::time::Instant>,
    last_payload: Option<String>,
    pending: bool,
}

impl Publisher {
    fn new(printer_id: &str, telemetry_tx: broadcast::Sender<String>, snapshot: TelemetrySnapshot) -> Self {
        Self {
            printer_id: printer_id.to_owned(),
            telemetry_tx,
            snapshot,
            last_sent: None,
            last_payload: None,
            pending: false,
        }
    }

    /// Send now, whatever the rate limit says.
    async fn publish(&mut self, state: &Telemetry) {
        let payload = state.to_json();
        // Nothing changed: an idle printer repeating itself should not
        // wake up every browser on the campus.
        if self.last_payload.as_deref() == Some(payload.as_str()) {
            self.pending = false;
            return;
        }

        self.snapshot
            .write()
            .await
            .insert(self.printer_id.clone(), payload.clone());

        // `send` fails only when nobody is listening, which is the
        // normal state of an unattended dashboard.
        let _ = self.telemetry_tx.send(payload.clone());

        self.last_payload = Some(payload);
        self.last_sent = Some(tokio::time::Instant::now());
        self.pending = false;
    }

    /// Send if the rate limit allows, otherwise remember to.
    async fn maybe_publish(&mut self, state: &Telemetry) {
        let due = self
            .last_sent
            .is_none_or(|t| t.elapsed() >= MIN_BROADCAST_INTERVAL);

        if due || state.significant_change {
            self.publish(state).await;
        } else {
            self.pending = true;
        }
    }

    /// Called on a timer, so the tail of a burst is not stranded.
    async fn flush(&mut self, state: &Telemetry) {
        if self.pending {
            self.publish(state).await;
        }
    }
}

// ---------------------------------------------------------------------
// Telemetry
// ---------------------------------------------------------------------

/// Accumulated view of one printer.
///
/// A P1 sends deltas, so state has to be carried forward between
/// reports; an X1 sends everything every time, which the same code
/// handles without noticing. Every field is optional because a machine
/// that has never connected genuinely has no value for it — and
/// `Option` is what keeps a P1S from claiming its imaginary chamber
/// sensor reads 5 °C.
#[derive(Default)]
pub struct Telemetry {
    printer_id: String,
    model: String,
    family: Family,
    /// Kept because Bambu's button tables are keyed by the first three
    /// characters of it — the same way their own software picks them.
    serial: String,

    pub online: bool,
    last_report: Option<tokio::time::Instant>,
    /// Set when a field changed that a human would want to see at once,
    /// so the rate limiter can let that frame through.
    significant_change: bool,

    // --- job ---------------------------------------------------------
    gcode_state: Option<String>,
    stage: Option<i64>,
    progress: Option<u64>,
    remaining_minutes: Option<i64>,
    layer: Option<u64>,
    total_layers: Option<u64>,
    job_name: Option<String>,
    print_type: Option<String>,
    prepare_percent: Option<i64>,
    /// Identify the job an answer to an error dialog belongs to. Bambu's
    /// own client sends these back with a resume or a stop; the machines
    /// accept the command without them, but sending them matches what
    /// the firmware expects and costs nothing.
    job_id: Option<String>,
    subtask_id: Option<String>,

    // --- temperatures ------------------------------------------------
    nozzle_temp: Option<f64>,
    nozzle_target: Option<f64>,
    bed_temp: Option<f64>,
    bed_target: Option<f64>,
    chamber_temp: Option<f64>,

    // --- fans (reported as a 0-15 gear, shown as a percentage) -------
    part_fan: Option<u8>,
    aux_fan: Option<u8>,
    chamber_fan: Option<u8>,
    heatbreak_fan: Option<u8>,

    // --- speed -------------------------------------------------------
    speed_level: Option<i64>,
    speed_percent: Option<i64>,

    // --- hardware ----------------------------------------------------
    nozzle_diameter: Option<String>,
    nozzle_type: Option<String>,
    wifi_signal: Option<String>,
    sdcard: Option<bool>,

    // --- lights ------------------------------------------------------
    chamber_light: Option<String>,
    work_light: Option<String>,

    // --- errors ------------------------------------------------------
    print_error: Option<i64>,
    /// The last non-zero `print_error` of the current or just-ended job,
    /// kept after the machine has cleared it and dropped when the next
    /// job starts. *Why* a job ended has to outlive the one frame that
    /// said so: `print_error` is back to 0 long before anybody looks.
    last_error: Option<i64>,
    hms: Vec<HmsEntry>,

    // --- filament ----------------------------------------------------
    trays: Vec<Tray>,
    active_tray: Option<String>,

    // --- camera / AI -------------------------------------------------
    rtsp_url: Option<String>,
    xcam: Option<Value>,

    // --- firmware ----------------------------------------------------
    firmware: Option<String>,
}

/// One health-management message, decoded into the form the Bambu
/// knowledge base indexes by.
#[derive(Clone, Serialize)]
pub struct HmsEntry {
    /// `0800_C000_0002_0004` — the code as Bambu prints it.
    code: String,
    /// `fatal` | `serious` | `common` | `info`.
    severity: &'static str,
    /// Official lookup page for the code. Absent for a code Bambu has
    /// not published: their endpoint answers one with the wiki's front
    /// page rather than a 404, and a "what this means" link that lands
    /// on a table of contents reads as a broken link.
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    /// What it means, in both languages, from Bambu's own table. Absent
    /// for a code their database has never carried.
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<crate::errors::Text>,
}

/// One filament slot: an AMS tray, or the external spool holder.
#[derive(Clone, Serialize)]
pub struct Tray {
    id: String,
    /// `PLA`, `PETG`, … as the printer reports it.
    kind: Option<String>,
    /// `RRGGBBAA`.
    colour: Option<String>,
    /// Percentage left, when an AMS can tell. `-1` means unknown.
    remaining: Option<i64>,
    /// True for the spool holder rather than an AMS slot.
    external: bool,
}

impl Default for Family {
    fn default() -> Self {
        Family::Unknown
    }
}

impl Telemetry {
    fn new(config: &PrinterConfig, family: Family) -> Self {
        Self {
            printer_id: config.id.clone(),
            // With no model configured the serial still says what the
            // machine is, so name the family rather than showing
            // "Unknown" over a printer we have in fact identified.
            model: config.model.clone().unwrap_or_else(|| match family {
                Family::X1 => "X1".into(),
                Family::P1 => "P1".into(),
                Family::P2 => "P2".into(),
                Family::A1 => "A1".into(),
                Family::H2 => "H2".into(),
                Family::Unknown => "Unknown".into(),
            }),
            family,
            serial: config.serial.clone(),
            ..Default::default()
        }
    }

    fn set_online(&mut self, online: bool) {
        if self.online != online {
            self.significant_change = true;
        }
        self.online = online;
        if !online {
            // Keep the last known job on screen — an operator wants to
            // know what was running when the link dropped — but do not
            // keep pretending live sensors are live.
            self.nozzle_temp = None;
            self.bed_temp = None;
            self.chamber_temp = None;
            self.part_fan = None;
            self.aux_fan = None;
            self.chamber_fan = None;
            self.heatbreak_fan = None;
            self.last_report = None;
        }
    }

    fn since_last_report(&self) -> Duration {
        self.last_report
            .map_or(Duration::ZERO, |t| t.elapsed())
    }

    /// Merge one `print` object into the accumulated state.
    fn apply(&mut self, print: &Value) {
        self.last_report = Some(tokio::time::Instant::now());
        self.significant_change = false;

        let f = |key: &str| print.get(key).and_then(Value::as_f64);
        let u = |key: &str| print.get(key).and_then(Value::as_u64);
        let i = |key: &str| print.get(key).and_then(Value::as_i64);
        let s = |key: &str| {
            print
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
        };

        // Numbers arrive as numbers on an X1 and as quoted strings on a
        // P1, sometimes for the same field.
        let numeric = |key: &str| -> Option<i64> {
            match print.get(key) {
                Some(Value::Number(n)) => n.as_i64(),
                Some(Value::String(text)) => text.trim().parse().ok(),
                _ => None,
            }
        };

        // --- job ---
        if let Some(state) = s("gcode_state") {
            if self.gcode_state.as_deref() != Some(state.as_str()) {
                self.significant_change = true;
                // A new job starts with no history. Without this, one
                // cancelled print would go on explaining every later
                // failure on the same machine.
                if matches!(state.as_str(), "RUNNING" | "PREPARE" | "SLICING") {
                    self.last_error = None;
                }
            }
            self.gcode_state = Some(state);
        }
        if let Some(v) = i("stg_cur") {
            if self.stage != Some(v) {
                self.significant_change = true;
            }
            self.stage = Some(v);
        }
        if let Some(v) = u("mc_percent") {
            self.progress = Some(v.min(100));
        }
        if let Some(v) = i("mc_remaining_time") {
            self.remaining_minutes = Some(v);
        }
        if let Some(v) = u("layer_num") {
            self.layer = Some(v);
        }
        if let Some(v) = u("total_layer_num") {
            self.total_layers = Some(v);
        }
        // `subtask_name` is the human name; `gcode_file` is a path on an
        // X1 ("/data/Metadata/plate_1.gcode") and useless to show.
        if let Some(name) = s("subtask_name").filter(|n| !n.is_empty()) {
            self.job_name = Some(name);
        } else if self.job_name.is_none() {
            self.job_name = s("gcode_file").filter(|n| !n.is_empty());
        }
        if let Some(v) = s("print_type") {
            self.print_type = Some(v);
        }
        // Only used when answering an error dialog. A P1 sends `job_id`
        // as a number and an X1 as a string, so take it either way.
        if let Some(v) = s("job_id").or_else(|| i("job_id").map(|n| n.to_string())) {
            self.job_id = Some(v);
        }
        if let Some(v) = s("subtask_id") {
            self.subtask_id = Some(v);
        }
        if let Some(v) = numeric("gcode_file_prepare_percent") {
            self.prepare_percent = Some(v);
        }

        // --- temperatures ---
        if let Some(v) = f("nozzle_temper") {
            self.nozzle_temp = Some(v);
        }
        if let Some(v) = f("nozzle_target_temper") {
            self.nozzle_target = Some(v);
        }
        if let Some(v) = f("bed_temper") {
            self.bed_temp = Some(v);
        }
        if let Some(v) = f("bed_target_temper") {
            self.bed_target = Some(v);
        }
        // A P1S has no chamber thermistor and reports a fixed 5 whatever
        // the enclosure is doing. Reporting that as a measurement would
        // be worse than reporting nothing.
        if self.family.has_chamber_sensor() {
            // The P2 does not send `chamber_temper` at all. Its chamber
            // reading is `device.ctc.info.temp` — "ctc" for chamber
            // temperature control, alongside `device.bed.info.temp`
            // which agrees with `bed_temper` to the degree. Without
            // this the panel showed a chamber row that was always
            // blank on a machine that does have the sensor.
            let ctc = print
                .pointer("/device/ctc/info/temp")
                .and_then(Value::as_f64);
            if let Some(v) = f("chamber_temper").or(ctc) {
                self.chamber_temp = Some(v);
            }
        }

        // --- fans ---
        self.part_fan = fan_percent(print, "cooling_fan_speed").or(self.part_fan);
        self.aux_fan = fan_percent(print, "big_fan1_speed").or(self.aux_fan);
        self.chamber_fan = fan_percent(print, "big_fan2_speed").or(self.chamber_fan);
        self.heatbreak_fan = fan_percent(print, "heatbreak_fan_speed").or(self.heatbreak_fan);

        // --- speed ---
        if let Some(v) = numeric("spd_lvl") {
            self.speed_level = Some(v);
        }
        if let Some(v) = numeric("spd_mag") {
            self.speed_percent = Some(v);
        }

        // --- hardware ---
        if let Some(v) = s("nozzle_diameter") {
            self.nozzle_diameter = Some(v);
        }
        if let Some(v) = s("nozzle_type") {
            self.nozzle_type = Some(v);
        }
        if let Some(v) = s("wifi_signal") {
            self.wifi_signal = Some(v);
        }
        if let Some(v) = print.get("sdcard").and_then(Value::as_bool) {
            self.sdcard = Some(v);
        }

        // --- lights ---
        if let Some(lights) = print.get("lights_report").and_then(Value::as_array) {
            for light in lights {
                let node = light.get("node").and_then(Value::as_str).unwrap_or("");
                let mode = light.get("mode").and_then(Value::as_str).map(str::to_owned);
                match node {
                    "chamber_light" => {
                        if self.chamber_light != mode {
                            self.significant_change = true;
                        }
                        self.chamber_light = mode;
                    }
                    "work_light" => self.work_light = mode,
                    _ => {}
                }
            }
        }

        // --- errors ---
        if let Some(raw) = i("print_error") {
            // Normalise the known-meaningless codes to "no error" here
            // rather than when rendering, so they cannot mark the frame
            // significant and wake every connected browser.
            let v = if SPURIOUS_PRINT_ERRORS.contains(&raw) {
                tracing::debug!(
                    printer = %self.printer_id,
                    code = format!("{:04X}_{:04X}", (raw >> 16) & 0xFFFF, raw & 0xFFFF),
                    "ignoring a known-spurious print_error"
                );
                0
            } else {
                raw
            };

            if self.print_error != Some(v) {
                self.significant_change = true;
            }
            self.print_error = Some(v);
            // After the normalisation above, so a known-meaningless code
            // can never become the reason a job is said to have ended.
            if v != 0 {
                self.last_error = Some(v);
            }
        }
        if let Some(list) = print.get("hms").and_then(Value::as_array) {
            let decoded: Vec<HmsEntry> = list.iter().filter_map(HmsEntry::decode).collect();
            if decoded.len() != self.hms.len() {
                self.significant_change = true;
            }
            self.hms = decoded;
        }

        // --- filament ---
        if let Some(ams) = print.get("ams") {
            self.apply_ams(ams);
        }
        if let Some(tray) = print.get("vt_tray") {
            self.apply_external_tray(tray);
        }
        // The P2 has no `vt_tray`. Its spool holder is the first entry
        // of `vir_slot`, in the same shape, so the same reader takes
        // it. Without this a P2S showed no filament at all.
        if let Some(tray) = print
            .get("vir_slot")
            .and_then(Value::as_array)
            .and_then(|slots| slots.first())
        {
            self.apply_external_tray(tray);
        }

        // --- camera / AI ---
        if let Some(url) = print
            .get("ipcam")
            .and_then(|c| c.get("rtsp_url"))
            .and_then(Value::as_str)
            .filter(|u| !u.is_empty())
        {
            self.rtsp_url = Some(url.to_owned());
        }
        if let Some(xcam) = print.get("xcam") {
            self.xcam = Some(xcam.clone());
        }
    }

    fn apply_ams(&mut self, ams: &Value) {
        if let Some(now) = ams.get("tray_now").and_then(Value::as_str) {
            self.active_tray = Some(now.to_owned());
        }

        let Some(units) = ams.get("ams").and_then(Value::as_array) else {
            return;
        };

        // Rebuild rather than merge: an AMS reports its trays as a whole
        // and a slot that emptied has to disappear.
        let mut trays: Vec<Tray> = Vec::new();
        for unit in units {
            let unit_id = unit.get("id").and_then(Value::as_str).unwrap_or("0");
            let Some(slots) = unit.get("tray").and_then(Value::as_array) else {
                continue;
            };
            for slot in slots {
                let slot_id = slot.get("id").and_then(Value::as_str).unwrap_or("?");
                trays.push(Tray {
                    // The firmware numbers trays globally — unit * 4 +
                    // slot — and that is the number `tray_now` reports
                    // and the number `ams_change_filament` and
                    // `ams_mapping` take. Anything else here would have
                    // to be translated on the way out, in three places,
                    // and was not: a "0-1" reached the load command as
                    // NaN and loaded from the external spool instead.
                    id: global_tray_id(unit_id, slot_id),
                    kind: non_empty(slot.get("tray_type")),
                    colour: non_empty(slot.get("tray_color")),
                    remaining: slot.get("remain").and_then(Value::as_i64),
                    external: false,
                });
            }
        }

        // The external spool is tracked separately and appended by
        // `apply_external_tray`; keep it across an AMS refresh.
        if let Some(external) = self.trays.iter().find(|t| t.external).cloned() {
            trays.push(external);
        }
        self.trays = trays;
    }

    fn apply_external_tray(&mut self, tray: &Value) {
        let entry = Tray {
            id: "external".into(),
            kind: non_empty(tray.get("tray_type")),
            colour: non_empty(tray.get("tray_color")),
            remaining: tray.get("remain").and_then(Value::as_i64),
            external: true,
        };
        // An empty spool holder reports a blank type; showing a nameless
        // slot helps nobody.
        match self.trays.iter().position(|t| t.external) {
            Some(index) if entry.kind.is_some() => self.trays[index] = entry,
            Some(index) => {
                self.trays.remove(index);
            }
            None if entry.kind.is_some() => self.trays.push(entry),
            None => {}
        }
    }

    /// Answer to `get_version`, which is how the firmware revision is
    /// obtained — it is not part of the status push.
    fn apply_version(&mut self, info: &Value) {
        let Some(modules) = info.get("module").and_then(Value::as_array) else {
            return;
        };
        // "ota" is the version people mean when they say "firmware".
        for module in modules {
            if module.get("name").and_then(Value::as_str) == Some("ota") {
                self.firmware = module
                    .get("sw_ver")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
        }
    }

    /// The human-readable status, from the several fields that between
    /// them decide it.
    /// Was this job stopped by a person, rather than failing on its own?
    ///
    /// The firmware cannot say: both end in `FAILED`. The cancellation
    /// code it sent on the way there can, which is what `last_error`
    /// keeps hold of.
    fn was_cancelled(&self) -> bool {
        self.gcode_state.as_deref() == Some("FAILED") && self.last_error == Some(CANCELLED)
    }

    fn status(&self) -> String {
        if !self.online {
            return "Offline".into();
        }

        // Inside a job the stage is the more specific answer: "Paused —
        // filament ran out" tells whoever is on duty what to do, where
        // "Paused" does not.
        //
        // Outside one it is not to be trusted. `stg_cur` latches: a P1S
        // that finished a print an hour ago, cooled to 27 °C and is
        // sitting idle still reports stage 22, and calling that
        // "Unloading filament" would be plainly wrong.
        if self.is_busy() {
            if let Some(stage) = self.stage.filter(|s| *s > 0) {
                if let Some(name) = stage_name(stage) {
                    return name.to_owned();
                }
            }
        }

        match self.gcode_state.as_deref() {
            Some("RUNNING") => "Printing".into(),
            Some("PREPARE") => "Preparing".into(),
            Some("PAUSE") => "Paused".into(),
            Some("FINISH") => "Finished".into(),
            Some("FAILED") if self.was_cancelled() => "Stopped".into(),
            Some("FAILED") => "Failed".into(),
            Some("SLICING") => "Slicing".into(),
            Some("IDLE") => "Idle".into(),
            Some(other) => other.to_owned(),
            None => "Waiting for data".into(),
        }
    }

    /// Is a job actually on the plate right now? This is the question
    /// the route layer asks before allowing anything that moves the
    /// toolhead or changes a temperature.
    pub fn is_busy(&self) -> bool {
        matches!(
            self.gcode_state.as_deref(),
            Some("RUNNING") | Some("PREPARE") | Some("PAUSE") | Some("SLICING")
        )
    }

    /// The current `print_error`, explained — or `None` on a machine
    /// with nothing to say. See `errors.rs`: about half of these are
    /// prompts the printer is waiting for an answer to, not faults.
    /// Only ever the answers Bambu's own table lists for this code.
    ///
    /// Adding one is tempting and was tried. A prompt that asks for a
    /// physical action — "pull the filament out of the spool holder" —
    /// offers only "Continue", and somebody who is not in the room is
    /// then stuck. Every documented way out was fired at printer-02 on
    /// 2026-08-22 while it sat in that state, and all four were accepted
    /// by the machine and silently ignored:
    ///
    ///   * `ams_control abort`  — Studio's own cancel for this wizard
    ///   * `ams_control reset`
    ///   * `clean_print_error`
    ///   * `PUT .../temperature` and `PUT .../fan`
    ///
    /// A latched filament prompt locks the machine's heater and fans as
    /// well as itself, and only ends at the printer. So there is no
    /// remote escape to offer, and a button claiming otherwise would be
    /// worse than none. See docs/OPERATIONS.md.
    pub fn print_error_detail(&self) -> Option<crate::errors::PrintError> {
        self.print_error
            .filter(|e| *e != 0)
            .map(|e| crate::errors::print_error(e, &self.serial))
    }

    fn to_json(&self) -> String {
        let detail = self.print_error_detail();
        let error_code = detail.as_ref().map(|d| d.code.clone());

        serde_json::json!({
            "printer_id":   self.printer_id,
            "model":        self.model,
            "family":       self.family,
            "online":       self.online,
            "status":       self.status(),
            "busy":         self.is_busy(),

            "gcode_state":  self.gcode_state,
            // `gcode_state` is FAILED either way; this is the only thing
            // that separates "somebody stopped it" from "it broke", and
            // the UI colours the machine on it.
            "cancelled":    self.was_cancelled(),
            "stage":        self.stage,
            "stage_text":   self.stage.and_then(stage_name),
            "progress":     self.progress.unwrap_or(0),
            "remaining_minutes": self.remaining_minutes,
            "layer":        self.layer,
            "total_layers": self.total_layers,
            "job_name":     self.job_name,
            // Not shown anywhere. They travel with an answer to an error
            // dialog, the way Bambu's own client sends them.
            "job_id":       self.job_id,
            "subtask_id":   self.subtask_id,
            "print_type":   self.print_type,
            "prepare_percent": self.prepare_percent,

            "nozzle_temp":   self.nozzle_temp,
            "nozzle_target": self.nozzle_target,
            "bed_temp":      self.bed_temp,
            "bed_target":    self.bed_target,
            "chamber_temp":  self.chamber_temp,

            "part_fan":      self.part_fan,
            "aux_fan":       self.aux_fan,
            "chamber_fan":   self.chamber_fan,
            "heatbreak_fan": self.heatbreak_fan,

            "speed_level":   self.speed_level,
            "speed_percent": self.speed_percent,
            "speed_text":    self.speed_level.and_then(speed_name),

            "nozzle_diameter": self.nozzle_diameter,
            "nozzle_type":     self.nozzle_type,
            "wifi_signal":     self.wifi_signal,
            "sdcard":          self.sdcard,
            "firmware":        self.firmware,

            "chamber_light": self.chamber_light,
            "work_light":    self.work_light,

            "print_error":  error_code,
            // The sentence, the severity and the buttons. `print_error`
            // above is kept as the bare code because that is what people
            // quote at each other and search for.
            "print_error_detail": detail,
            "hms":          self.hms,

            "trays":        self.trays,
            "active_tray":  self.active_tray,

            // Only while cameras are on: the address is a way to watch
            // the chamber, so the master switch must cover it as well.
            // The UI shows it solely when this server cannot serve the
            // camera itself — see cameraFallbackNotice in shared.js.
            "rtsp_url":     crate::camera::cameras_enabled()
                                .then(|| self.rtsp_url.clone())
                                .flatten(),
            "xcam":         self.xcam,

            // What the UI may offer for this machine. Sending it with
            // the telemetry keeps the model table in exactly one place.
            "capabilities": {
                "work_light":     self.family.has_work_light(),
                "chamber_sensor": self.family.has_chamber_sensor(),
                "aux_fan":        self.family.has_aux_fan(),
                "chamber_fan":    self.family.has_chamber_fan(),
                "xcam":           self.family.has_xcam(),
                "enclosed":       self.family.is_enclosed(),
                // Not "does the machine have a camera" but "can this
                // server show it to you" — see camera::stream_supported.
                "camera":         crate::camera::stream_supported(self.family),
                // Which endpoint to open: "fmp4" for a <video> fed
                // through MSE, "mjpeg" for an <img>. The browser falls
                // back to mjpeg on its own if it cannot manage video.
                "camera_format":  crate::camera::preferred_format(self.family).as_str(),
            },
        })
        .to_string()
    }
}

/// The number the firmware uses for one AMS slot: four slots per unit,
/// counted from zero across every unit. It is what `tray_now` reports,
/// what `ams_change_filament` targets and what `ams_mapping` holds, so
/// it is what leaves here — the unit and slot are recoverable from it
/// by the same arithmetic, and the frontend labels them A1..D4.
///
/// Both parts arrive as strings and a firmware that ever sends
/// something unparseable keeps its own text rather than silently
/// colliding with slot 0.
fn global_tray_id(unit: &str, slot: &str) -> String {
    match (unit.parse::<u32>(), slot.parse::<u32>()) {
        (Ok(unit), Ok(slot)) => (unit * 4 + slot).to_string(),
        _ => format!("{unit}-{slot}"),
    }
}

fn non_empty(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// Fan speeds come back as a 0-15 "gear" in a string. Some firmware
/// reports a percentage directly, so anything above the gear range is
/// taken at face value.
fn fan_percent(print: &Value, key: &str) -> Option<u8> {
    let raw: i64 = match print.get(key) {
        Some(Value::String(text)) => text.trim().parse().ok()?,
        Some(Value::Number(n)) => n.as_i64()?,
        _ => return None,
    };
    if raw < 0 {
        return None;
    }
    if raw <= 15 {
        Some(((raw * 100 + 7) / 15).min(100) as u8)
    } else {
        Some(raw.min(100) as u8)
    }
}

impl HmsEntry {
    /// Bambu splits one code across two 32-bit fields. The string the
    /// knowledge base is indexed by is the four 16-bit halves in hex.
    fn decode(entry: &Value) -> Option<Self> {
        let attr = entry.get("attr").and_then(Value::as_i64)?;
        let code = entry.get("code").and_then(Value::as_i64)?;

        let text = format!(
            "{:04X}_{:04X}_{:04X}_{:04X}",
            (attr >> 16) & 0xFFFF,
            attr & 0xFFFF,
            (code >> 16) & 0xFFFF,
            code & 0xFFFF
        );

        let severity = match (code >> 16) & 0xFFFF {
            1 => "fatal",
            2 => "serious",
            3 => "common",
            _ => "info",
        };

        // The lookup wants the code with nothing between the halves;
        // handed the underscored form it answers "unknown code", which
        // is why every one of these links used to lead nowhere.
        let lookup = text.replace('_', "");

        Some(Self {
            url: crate::errors::hms_url(&lookup),
            text: crate::errors::hms_text(&lookup),
            code: text,
            severity,
        })
    }
}

/// `spd_lvl`, as the printer's own menu names it.
fn speed_name(level: i64) -> Option<&'static str> {
    match level {
        1 => Some("Silent"),
        2 => Some("Standard"),
        3 => Some("Sport"),
        4 => Some("Ludicrous"),
        _ => None,
    }
}

/// `stg_cur` — what the machine is doing inside a print. This is the
/// field that distinguishes "paused because the filament ran out" from
/// "paused because somebody pressed the button", which matters a great
/// deal to whoever is on duty.
fn stage_name(stage: i64) -> Option<&'static str> {
    Some(match stage {
        1 => "Auto bed levelling",
        2 => "Heating the bed",
        3 => "Sweeping XY",
        4 => "Changing filament",
        5 => "Paused (M400)",
        6 => "Paused (filament ran out)",
        7 => "Heating the nozzle",
        8 => "Calibrating extrusion",
        9 => "Scanning the bed surface",
        10 => "Inspecting the first layer",
        11 => "Identifying the build plate",
        12 => "Calibrating the lidar",
        13 => "Homing",
        14 => "Cleaning the nozzle",
        15 => "Checking the nozzle temperature",
        16 => "Paused by the user",
        17 => "Paused (front cover open)",
        18 => "Calibrating the lidar",
        19 => "Calibrating extrusion flow",
        20 => "Paused (nozzle temperature fault)",
        21 => "Paused (bed temperature fault)",
        22 => "Unloading filament",
        23 => "Paused (skipped step)",
        24 => "Loading filament",
        25 => "Calibrating motor noise",
        26 => "Paused (AMS lost)",
        27 => "Paused (heatbreak fan too slow)",
        28 => "Paused (chamber temperature fault)",
        29 => "Cooling the chamber",
        30 => "Paused by the G-code",
        31 => "Motor noise calibration",
        32 => "Paused (filament on the nozzle)",
        33 => "Paused (cutter error)",
        34 => "Paused (first layer error)",
        35 => "Paused (nozzle clog)",
        _ => return None,
    })
}

// ---------------------------------------------------------------------

/// Accepts any certificate. See the safety note in `monitor`.
///
/// Shared with `ftps.rs`, which talks to the same machines over the
/// same dedicated link and has the same problem with their self-signed
/// certificates.
#[derive(Debug)]
pub struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        use rustls::SignatureScheme::*;
        vec![
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ECDSA_NISTP521_SHA512,
            ED25519,
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
        ]
    }
}

// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_come_from_the_serial_prefix() {
        assert_eq!(Family::detect("00M00A000000001", Some("X1C")), Family::X1);
        assert_eq!(Family::detect("01P00A000000001", Some("P1S")), Family::P1);
        // A mistyped model must not override a serial we recognise.
        assert_eq!(Family::detect("01P00A000000001", Some("X1C")), Family::P1);
        // An unknown prefix falls back to the configured label.
        assert_eq!(Family::detect("22E8AJ000000001", Some("P2S")), Family::P2);
        // The P2S serial now carries the answer on its own, so a blank
        // or wrong model label cannot mis-identify printer #8.
        assert_eq!(Family::detect("22E8AJ000000001", None), Family::P2);
        assert_eq!(Family::detect("22E8AJ000000001", Some("P1S")), Family::P2);
        assert_eq!(Family::detect("", None), Family::Unknown);
    }

    /// The dropdown, the config validator and `detect` all read this
    /// one list, so an entry that does not resolve would break all
    /// three at once.
    #[test]
    fn every_offered_model_resolves_to_its_family() {
        for (name, family) in MODELS {
            assert_eq!(Family::from_model(name), Some(*family), "{name}");
            assert_eq!(
                Family::from_model(&name.to_lowercase()),
                Some(*family),
                "{name} in lower case"
            );
            assert_ne!(*family, Family::Unknown, "{name}");
        }
        assert_eq!(Family::from_model("P1S "), Some(Family::P1));
        assert_eq!(Family::from_model("P1000"), None);
        assert_eq!(Family::from_model(""), None);
    }

    /// The three fields a P2S puts somewhere else. Every one of these
    /// was silently missing from the panel until its report was read
    /// side by side with a P1S's.
    #[test]
    fn a_p2_reports_its_chamber_and_spool_elsewhere() {
        let config = PrinterConfig {
            id: "printer-08".into(),
            model: Some("P2S".into()),
            label: None,
            ip: "192.168.10.56".into(),
            serial: "22E8AJ000000001".into(),
            access_code: "x".into(),
        };
        let mut state = Telemetry::new(&config, Family::P2);

        state.apply(&serde_json::json!({
            "device": { "ctc": { "info": { "temp": 31.0 }, "state": 0 },
                        "bed": { "info": { "temp": 25 } } },
            "vir_slot": [{ "id": "255", "tray_type": "PLA",
                           "tray_color": "FFFFFFFF", "remain": 42 }],
            "msg": 0
        }));

        assert_eq!(state.chamber_temp, Some(31.0), "device.ctc.info.temp is the chamber");
        assert_eq!(state.trays.len(), 1, "vir_slot is the spool holder");
        assert_eq!(state.trays[0].kind.as_deref(), Some("PLA"));
        assert!(state.trays[0].external);

        // A P1S is untouched by any of it: no vir_slot, and its fixed
        // chamber_temper of 5 is still withheld.
        let mut p1 = Telemetry::new(&config, Family::P1);
        p1.apply(&serde_json::json!({ "chamber_temper": 5, "msg": 0 }));
        assert_eq!(p1.chamber_temp, None);
    }

    /// The three read off this fleet's own files, and the rule that an
    /// unrecognised code is never a reason to refuse a print.
    #[test]
    fn slicer_model_ids_map_to_families() {
        assert_eq!(Family::of_model_id("C12"), Some(Family::P1));
        assert_eq!(Family::of_model_id("BL-P001"), Some(Family::X1));
        assert_eq!(Family::of_model_id("N7"), Some(Family::P2));
        assert_eq!(Family::of_model_id("bl-p001"), Some(Family::X1), "case does not matter");
        assert_eq!(Family::of_model_id(" C12 "), Some(Family::P1), "nor does space");

        // A machine Bambu has released since must not become
        // unprintable because this table is out of date.
        assert_eq!(Family::of_model_id("Z9"), None);
        assert_eq!(Family::of_model_id(""), None);
    }

    #[test]
    fn capabilities_follow_the_family() {
        assert!(Family::X1.has_work_light());
        assert!(!Family::P1.has_work_light());
        // The P1S reports a chamber temperature it cannot measure.
        assert!(!Family::P1.has_chamber_sensor());
        assert!(Family::X1.has_chamber_sensor());
        assert!(!Family::A1.is_enclosed());
    }

    #[test]
    fn fan_gears_become_percentages() {
        let report = serde_json::json!({ "a": "15", "b": "0", "c": "8", "d": 40, "e": "x" });
        assert_eq!(fan_percent(&report, "a"), Some(100));
        assert_eq!(fan_percent(&report, "b"), Some(0));
        assert_eq!(fan_percent(&report, "c"), Some(53));
        // Already a percentage.
        assert_eq!(fan_percent(&report, "d"), Some(40));
        assert_eq!(fan_percent(&report, "e"), None);
        assert_eq!(fan_percent(&report, "missing"), None);
    }

    #[test]
    fn hms_codes_match_the_published_format() {
        // Read off printer #3 in the Science Plaza. attr is 0x07FF2000
        // and code is 0x00020004, which Bambu Studio prints as the four
        // 16-bit halves in order.
        let entry = serde_json::json!({ "attr": 134160384, "code": 131076 });
        let decoded = HmsEntry::decode(&entry).expect("decodes");
        assert_eq!(decoded.code, "07FF_2000_0002_0004");
        // The high half of `code` is the severity: 2 is "serious".
        assert_eq!(decoded.severity, "serious");
        // The lookup takes the code with nothing between the halves. It
        // answers "unknown code" for the underscored form, which is what
        // every one of these links used to send.
        let url = decoded.url.expect("a published code links to its article");
        assert!(url.contains("e=07FF200000020004"));
        assert!(!url.contains("07FF_2000"));
        // And the sentence behind it travels with the code, so a student
        // is not left holding a number.
        let text = decoded.text.expect("a code Bambu has published");
        assert!(text.en.unwrap().contains("filament"));
        assert!(text.ja.is_some());
    }

    /// Printer #8 reports this one on firmware newer than Bambu's own
    /// published table. It must survive with no sentence and, above
    /// all, with no link: the lookup redirects an unknown code to the
    /// wiki's front page, which reads as a broken link.
    #[test]
    fn an_unpublished_hms_code_carries_no_link() {
        // 0C00_0300_0003_001A, off the P2S.
        let entry = serde_json::json!({ "attr": 0x0C00_0300, "code": 0x0003_001A });
        let decoded = HmsEntry::decode(&entry).expect("decodes");
        assert_eq!(decoded.code, "0C00_0300_0003_001A");
        assert_eq!(decoded.severity, "common");
        assert!(decoded.text.is_none());
        assert!(decoded.url.is_none());
    }

    /// The two families disagree about almost everything except the
    /// field names, so both have to survive the same accumulator.
    #[test]
    fn p1_deltas_accumulate() {
        let config = PrinterConfig {
            id: "printer-01".into(),
            model: Some("P1S".into()),
            label: None,
            ip: "10.0.0.1".into(),
            serial: "01P00A000000001".into(),
            access_code: "x".into(),
        };
        let mut state = Telemetry::new(&config, Family::P1);
        state.set_online(true);

        state.apply(&serde_json::json!({
            "gcode_state": "RUNNING", "mc_percent": 29, "layer_num": 41,
            "total_layer_num": 164, "subtask_name": "NewCorner2.gcode.3mf",
            "chamber_temper": 5, "nozzle_temper": 219.9, "msg": 0
        }));
        // A delta mentioning only the percentage must not erase the rest.
        state.apply(&serde_json::json!({ "mc_percent": 30, "msg": 1 }));

        assert_eq!(state.progress, Some(30));
        assert_eq!(state.layer, Some(41));
        assert_eq!(state.job_name.as_deref(), Some("NewCorner2.gcode.3mf"));
        assert_eq!(state.status(), "Printing");
        assert!(state.is_busy());
        // The P1S has no chamber sensor, so its "5" is discarded.
        assert_eq!(state.chamber_temp, None);
    }

    /// Printers #1 and #4 both reported 0500_C011 while printing
    /// correctly with no HMS entry. It has to reach the dashboard as
    /// "no error", and it must not mark the frame significant.
    #[test]
    fn spurious_print_errors_are_dropped() {
        let config = PrinterConfig {
            id: "printer-01".into(),
            model: Some("P1S".into()),
            label: None,
            ip: "10.0.0.1".into(),
            serial: "01P00A000000001".into(),
            access_code: "x".into(),
        };
        let mut state = Telemetry::new(&config, Family::P1);
        state.set_online(true);

        state.apply(&serde_json::json!({ "gcode_state": "RUNNING", "print_error": 0 }));
        state.significant_change = false;

        // 0x0500C011, exactly as the machines send it.
        state.apply(&serde_json::json!({ "print_error": 83935249 }));
        assert_eq!(state.print_error, Some(0));
        assert!(
            !state.significant_change,
            "a phantom code must not wake every open page"
        );

        let json: serde_json::Value = serde_json::from_str(&state.to_json()).expect("valid json");
        assert!(json["print_error"].is_null());

        // A real error still gets through, and still counts as a change.
        state.apply(&serde_json::json!({ "print_error": 0x0300_8007 }));
        assert!(state.significant_change);
        let json: serde_json::Value = serde_json::from_str(&state.to_json()).expect("valid json");
        assert_eq!(json["print_error"], "0300_8007");
    }

    /// An online P1S with nothing having happened to it yet.
    fn idle_p1s() -> Telemetry {
        let config = PrinterConfig {
            id: "printer-01".into(),
            model: Some("P1S".into()),
            label: None,
            ip: "10.0.0.1".into(),
            serial: "01P00A000000001".into(),
            access_code: "x".into(),
        };
        let mut state = Telemetry::new(&config, Family::P1);
        state.set_online(true);
        state
    }

    /// The AMS reports a unit id and a slot id; the firmware's commands
    /// take neither, they take the global tray number. Publishing
    /// anything else meant the frontend sent `NaN` to the load command
    /// and `null` in an `ams_mapping`.
    #[test]
    fn ams_trays_carry_the_number_the_firmware_uses() {
        let mut state = idle_p1s();

        state.apply(&serde_json::json!({
            "ams": {
                "tray_now": "5",
                "ams": [
                    { "id": "0", "tray": [
                        { "id": "0", "tray_type": "PLA", "tray_color": "FFFFFFFF", "remain": 80 },
                        { "id": "1", "tray_type": "PETG", "tray_color": "D6001CFF", "remain": 71 },
                    ] },
                    { "id": "1", "tray": [
                        { "id": "1", "tray_type": "ABS", "tray_color": "161616FF", "remain": 12 },
                    ] },
                ]
            }
        }));

        let ids: Vec<&str> = state.trays.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["0", "1", "5"]);
        // `tray_now` is in the same numbering, so the active slot is
        // findable in the list — which is what the panel marks.
        assert_eq!(state.active_tray.as_deref(), Some("5"));
        assert!(state.trays.iter().any(|t| Some(t.id.as_str()) == state.active_tray.as_deref()));

        // The external spool survives an AMS refresh and keeps its own id.
        state.apply(&serde_json::json!({
            "vt_tray": { "tray_type": "PLA", "tray_color": "00FF00FF", "remain": 50 }
        }));
        state.apply(&serde_json::json!({ "ams": { "ams": [
            { "id": "0", "tray": [{ "id": "0", "tray_type": "PLA" }] },
        ] } }));
        assert_eq!(state.trays.len(), 2);
        assert!(state.trays.iter().any(|t| t.external));
    }

    #[test]
    fn a_stopped_job_is_not_a_failed_one() {
        let mut state = idle_p1s();

        // A print running normally.
        state.apply(&serde_json::json!({ "gcode_state": "RUNNING", "print_error": 0 }));
        assert_eq!(state.status(), "Printing");

        // Somebody presses stop. The machine reports the cancellation
        // and drops into FAILED — the same state a real fault produces.
        state.apply(&serde_json::json!({ "print_error": 0x0300_400C }));
        state.apply(&serde_json::json!({ "gcode_state": "FAILED" }));
        assert!(state.was_cancelled());
        assert_eq!(state.status(), "Stopped");

        // ...and a second or two later the machine clears the code. The
        // answer must not change with it: this is the whole reason the
        // reason is kept rather than read live.
        state.apply(&serde_json::json!({ "print_error": 0 }));
        assert_eq!(state.print_error, Some(0));
        assert!(state.was_cancelled());
        assert_eq!(state.status(), "Stopped");
    }

    #[test]
    fn a_real_fault_still_reads_as_failed() {
        let mut state = idle_p1s();

        state.apply(&serde_json::json!({ "gcode_state": "RUNNING", "print_error": 0 }));
        // Something that is not a cancellation.
        state.apply(&serde_json::json!({ "print_error": 0x0300_4004 }));
        state.apply(&serde_json::json!({ "gcode_state": "FAILED" }));
        assert!(!state.was_cancelled());
        assert_eq!(state.status(), "Failed");

        // FAILED with nothing remembered — a reconnect, or a machine
        // that said nothing — errs towards the noisier, truthful answer.
        let mut bare = idle_p1s();
        bare.apply(&serde_json::json!({ "gcode_state": "FAILED" }));
        assert_eq!(bare.status(), "Failed");
    }

    #[test]
    fn the_reason_does_not_outlive_its_job() {
        let mut state = idle_p1s();

        state.apply(&serde_json::json!({ "gcode_state": "RUNNING" }));
        state.apply(&serde_json::json!({ "print_error": 0x0300_400C }));
        state.apply(&serde_json::json!({ "gcode_state": "FAILED" }));
        assert_eq!(state.status(), "Stopped");

        // The next print fails on its own. One cancellation must not go
        // on explaining every later failure on the same machine.
        state.apply(&serde_json::json!({ "gcode_state": "RUNNING" }));
        assert_eq!(state.last_error, None);
        state.apply(&serde_json::json!({ "gcode_state": "FAILED" }));
        assert_eq!(state.status(), "Failed");
    }

    #[test]
    fn a_spurious_code_never_becomes_a_reason() {
        let mut state = idle_p1s();

        state.apply(&serde_json::json!({ "gcode_state": "RUNNING" }));
        // 0500_C011 is filtered at ingest; it must not be remembered as
        // why anything ended either.
        state.apply(&serde_json::json!({ "print_error": 0x0500_C011 }));
        assert_eq!(state.last_error, None);
        state.apply(&serde_json::json!({ "gcode_state": "FAILED" }));
        assert_eq!(state.status(), "Failed");
    }

    #[test]
    fn stage_beats_gcode_state() {
        let config = PrinterConfig {
            id: "printer-09".into(),
            model: Some("X1C".into()),
            label: None,
            ip: "10.0.0.2".into(),
            serial: "00M00A000000001".into(),
            access_code: "x".into(),
        };
        let mut state = Telemetry::new(&config, Family::X1);
        state.set_online(true);

        // "Paused" alone would not tell an operator that the spool is
        // empty, which is the whole point of the stage field.
        state.apply(&serde_json::json!({
            "gcode_state": "PAUSE", "stg_cur": 6, "subtask_name": "plate.gcode.3mf"
        }));
        assert_eq!(state.status(), "Paused (filament ran out)");

        // But `stg_cur` latches. Printer #3 sat at FINISH, cooled right
        // down, and still reported stage 22 from the print before —
        // calling that "Unloading filament" would be a plain lie.
        state.apply(&serde_json::json!({ "gcode_state": "FINISH", "stg_cur": 22 }));
        assert_eq!(state.status(), "Finished");

        state.apply(&serde_json::json!({ "chamber_temper": 39.0 }));
        assert_eq!(state.chamber_temp, Some(39.0));

        // Offline wipes live sensors but keeps the job on screen: an
        // operator still wants to know what was running when the link
        // dropped.
        state.set_online(false);
        assert_eq!(state.status(), "Offline");
        assert_eq!(state.chamber_temp, None);
        assert_eq!(state.job_name.as_deref(), Some("plate.gcode.3mf"));

        // And it comes back. `online` used to be set only on ConnAck, so
        // a printer flagged stale stayed dark until the session dropped.
        // Recovery asks for a fresh snapshot, which is why the stage
        // arrives with it rather than being left over from before.
        state.set_online(true);
        state.apply(&serde_json::json!({ "gcode_state": "RUNNING", "stg_cur": 0 }));
        assert_eq!(state.status(), "Printing");
        assert!(state.online);
    }

    #[test]
    fn commands_encode_the_way_the_firmware_expects() {
        let light = encode(&CommandType::ChamberLight(true));
        assert_eq!(light["system"]["command"], "ledctrl");
        assert_eq!(light["system"]["led_mode"], "on");

        // Percent in, 0-255 out.
        let fan = encode(&CommandType::Fan { fan: FanKind::Aux, percent: 100 });
        assert_eq!(fan["print"]["param"], "M106 P2 S255\n");

        // A relative move must restore absolute positioning.
        let move_z = encode(&CommandType::Move { axis: Axis::Z, delta: -10.0, feedrate: 900 });
        assert_eq!(move_z["print"]["param"], "G91\nG1 Z-10.0 F900\nG90\n");

        assert_eq!(encode(&CommandType::PushAll)["pushing"]["command"], "pushall");
    }

    #[test]
    fn a_print_names_the_file_and_the_plate() {
        let job = encode(&CommandType::Print(PrintJob {
            url: "ftp://a1b2c3d4-bracket.3mf".into(),
            gcode_path: "Metadata/plate_2.gcode".into(),
            name: "bracket.3mf".into(),
            use_ams: true,
            ams_mapping: vec![0, -1],
            bed_leveling: true,
            flow_cali: false,
            vibration_cali: true,
            layer_inspect: false,
            timelapse: false,
        }));

        assert_eq!(job["print"]["command"], "project_file");
        // `param` is the plate inside the 3MF, `url` is the file itself.
        assert_eq!(job["print"]["param"], "Metadata/plate_2.gcode");
        assert_eq!(job["print"]["url"], "ftp://a1b2c3d4-bracket.3mf");
        assert_eq!(job["print"]["subtask_name"], "bracket.3mf");
        assert_eq!(job["print"]["use_ams"], true);
        assert_eq!(job["print"]["ams_mapping"][1], -1);
        // One L: the firmware's spelling, not ours.
        assert_eq!(job["print"]["bed_leveling"], true);
        // A LAN print has no cloud task behind it.
        assert_eq!(job["print"]["task_id"], "0");
    }
}
