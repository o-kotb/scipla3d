//! On-demand chamber cameras.
//!
//! A printer's camera is only connected to while somebody is actually
//! looking at it. Selecting a printer in the browser opens an MJPEG
//! response; the response body holds a [`CameraViewer`], and when the
//! last viewer for a machine goes away the link to that machine is
//! dropped. Nothing streams into a void: nine idle cameras on a shared
//! 2.4 GHz radio would cost the fleet its telemetry for no benefit.
//!
//! ## The two protocols
//!
//! The families do not agree on how to hand over a picture, and neither
//! of them speaks anything a browser can open directly:
//!
//! * **P1 / P2 / A1 — the "chamber image" port.** TCP 6000, TLS, an
//!   80-byte login (`bblp` + the access code, each padded to 32 bytes),
//!   and then a stream of `[16-byte header][JPEG]` frames whose first
//!   four bytes are the payload length, little-endian. About one frame
//!   a second, 20-40 kB each. This is read natively here.
//! * **X1 / H2 — RTSP over TLS.** Port 322, H.264. `ffmpeg` is spawned
//!   to repackage it, and what it is asked to do matters enormously:
//!   `-c:v copy` into fragmented MP4 costs **1.8% of a core**, where
//!   transcoding the same stream to MJPEG costs **40%** — the Pi 5 has
//!   no hardware encoder, so that 40% is software decode plus software
//!   encode of 30 fps 1760x1080. Remuxing also crosses the tunnel with
//!   about 30% less traffic and arrives at 30 fps instead of 5. If
//!   `ffmpeg` is not installed the X1 reports no camera at all and the
//!   UI keeps offering its RTSP address for VLC, as before.
//!
//! So there are two wire formats, and [`Format`] picks between them:
//!
//! * `Mjpeg` — `multipart/x-mixed-replace`, played by a plain `<img>`.
//!   The only thing a chamber-image printer can produce, and the
//!   fallback for a browser with no Media Source Extensions.
//! * `Fmp4` — fragmented MP4, fed to a `<video>` through MSE. The
//!   preferred format for the RTSP machines, and the reason they cost
//!   almost nothing to watch.
//!
//! A stream is keyed by printer *and* format, so the rare fallback
//! viewer on an X1 opens a second, transcoding link rather than
//! degrading the picture for everyone else. Nobody pays the 40% unless
//! somebody's browser genuinely cannot do better.
//!
//! ## Why the reference counting is shaped the way it is
//!
//! The viewer count is a [`watch`] channel rather than an atomic, so
//! the pump task can *await* it: it selects the camera connection
//! against "nobody has been watching for `linger`" and drops the
//! connection the moment that wins. `linger` exists because a page
//! reload deselects and reselects within a second, and reconnecting to
//! a printer costs a TLS handshake it does not need to pay twice.
//!
//! Retiring a stream is decided under the hub's lock, and subscribing
//! increments the count under that same lock, so a viewer arriving in
//! the instant a task decides to quit cannot be left holding a dead
//! stream.

use anyhow::{anyhow, bail, Context, Result};
use axum::body::Bytes;
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, watch, Mutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::bambu::{Family, NoCertVerifier};
use crate::config::{CameraConfig, PrinterConfig};

/// The P-series chamber image port.
const CHAMBER_PORT: u16 = 6000;
/// The X-series RTSP-over-TLS port.
const RTSP_PORT: u16 = 322;
/// The same login the MQTT and FTPS paths use.
const CAMERA_USER: &str = "bblp";
/// Fixed-width header in front of every chamber-image frame.
const HEADER_LEN: usize = 16;
/// A frame larger than this is a desynchronised stream, not a picture.
const MAX_FRAME: usize = 4 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A camera that says nothing for this long has stopped, whatever TCP
/// thinks. A P1 sends about one frame a second.
const FRAME_TIMEOUT: Duration = Duration::from_secs(20);
/// Wait between reconnection attempts while somebody is still watching.
const RETRY_DELAY: Duration = Duration::from_secs(5);
/// Frames buffered per stream. Small on purpose: a viewer that falls
/// behind wants the newest picture, not a queue of stale ones.
const FRAME_BUFFER: usize = 4;

// ---------------------------------------------------------------------
// What each family can do, and whether this machine can serve it
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// The chamber-image port, read natively.
    Chamber,
    /// RTSP over TLS, repackaged by ffmpeg without re-encoding.
    Remux,
    /// RTSP over TLS, re-encoded to JPEG by ffmpeg. The expensive one,
    /// and only ever used for a browser that cannot play the cheap one.
    Transcode,
}

/// What a stream is delivered as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    /// `multipart/x-mixed-replace`, played by an `<img>`.
    Mjpeg,
    /// Fragmented MP4, played by a `<video>` through Media Source
    /// Extensions.
    Fmp4,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Mjpeg => "mjpeg",
            Format::Fmp4 => "fmp4",
        }
    }
}

fn source_for(family: Family, format: Format) -> Option<Source> {
    match (family, format) {
        // A chamber-image printer already sends JPEG. There is no H.264
        // to remux, and re-encoding JPEG into one would be work for
        // nothing.
        (Family::P1 | Family::A1, Format::Mjpeg) => Some(Source::Chamber),
        (Family::P1 | Family::A1, Format::Fmp4) => None,
        // The P2 is an RTSP machine despite the 2-series name: port
        // 6000 is open and accepts the login, then sends no frames at
        // all, while 322 serves the same 1920x1080/30 H.264 the X1
        // does. Verified on printer #8.
        (Family::X1 | Family::H2 | Family::P2, Format::Fmp4) => Some(Source::Remux),
        (Family::X1 | Family::H2 | Family::P2, Format::Mjpeg) => Some(Source::Transcode),
        // Not a guess worth making: connecting to port 6000 on a machine
        // we cannot identify would hang rather than fail.
        (Family::Unknown, _) => None,
    }
}

/// What the browser should ask for first. The fallback is always
/// `Mjpeg`, which every machine and every browser can manage.
pub fn preferred_format(family: Family) -> Format {
    match family {
        Family::X1 | Family::H2 | Family::P2 => Format::Fmp4,
        _ => Format::Mjpeg,
    }
}

/// Set once at startup by [`init`].
struct Support {
    enabled: bool,
    ffmpeg: bool,
}

static SUPPORT: OnceLock<Support> = OnceLock::new();

/// Whether cameras are switched on at all.
///
/// Used to decide whether a printer's own RTSP address may be published
/// in its telemetry. It is a way to watch the chamber, so
/// `camera.enabled = false` has to withhold it — otherwise the switch
/// turns off our viewer while still handing every browser the address
/// to bypass it.
pub fn cameras_enabled() -> bool {
    SUPPORT.get().map(|support| support.enabled).unwrap_or(false)
}

/// Whether this server can actually deliver a picture for this family.
///
/// `bambu.rs` calls this to fill in the `camera` capability, which is
/// what makes the panel appear in the browser. It lives here, and not
/// in the telemetry struct, because the answer depends on the server —
/// the `[camera]` switch and whether ffmpeg is installed — rather than
/// on anything the printer reports.
pub fn stream_supported(family: Family) -> bool {
    let Some(support) = SUPPORT.get() else {
        return false;
    };
    if !support.enabled {
        return false;
    }
    match source_for(family, preferred_format(family)) {
        Some(Source::Chamber) => true,
        Some(Source::Remux) | Some(Source::Transcode) => support.ffmpeg,
        None => false,
    }
}

/// Build the hub and record what this machine can serve.
///
/// Probes for ffmpeg once here rather than per connection, so a missing
/// binary is one line in the startup log instead of a surprise the
/// first time somebody selects the X1.
pub async fn init(config: &CameraConfig) -> Arc<CameraHub> {
    let ffmpeg = config.enabled && ffmpeg_present().await;

    if config.enabled {
        tracing::info!(
            ffmpeg,
            linger_seconds = config.linger_seconds,
            "cameras enabled"
        );
        if !ffmpeg {
            tracing::warn!(
                "ffmpeg is not installed — X1 and H2 cameras will not be offered \
                 (their RTSP address is still shown for VLC). Install it with: \
                 sudo apt install ffmpeg"
            );
        }
    } else {
        tracing::info!("cameras disabled by camera.enabled = false");
    }

    SUPPORT
        .set(Support {
            enabled: config.enabled,
            ffmpeg,
        })
        .ok();

    CameraHub::new(config)
}

async fn ffmpeg_present() -> bool {
    tokio::process::Command::new("ffmpeg")
        .arg("-version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|status| status.success())
        .unwrap_or(false)
}

// ---------------------------------------------------------------------
// Errors the caller has to turn into an HTTP status
// ---------------------------------------------------------------------

#[derive(Debug)]
pub enum CameraError {
    /// `camera.enabled = false`.
    Disabled,
    /// This model has no camera we know how to read.
    Unsupported,
    /// An X1 or H2 on a server with no ffmpeg.
    NeedsFfmpeg,
}

impl CameraError {
    pub fn message(&self) -> &'static str {
        match self {
            CameraError::Disabled => "Camera viewing is switched off on this server.",
            CameraError::Unsupported => "This printer has no camera this server can read.",
            CameraError::NeedsFfmpeg => {
                "This printer's camera needs ffmpeg on the control server, which is not installed."
            }
        }
    }
}

// ---------------------------------------------------------------------
// Stream health
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Health {
    Connecting,
    Live,
    /// Last connection attempt failed; the message is for the operator.
    Failed(String),
    /// The pump has retired. No more frames will arrive on this stream.
    Stopped,
}

impl Health {
    pub fn describe(&self) -> String {
        match self {
            Health::Connecting => "Connecting to the camera…".into(),
            Health::Live => "Live.".into(),
            Health::Failed(why) => format!("The camera is not answering: {why}"),
            Health::Stopped => "The camera stream stopped.".into(),
        }
    }
}

// ---------------------------------------------------------------------
// One printer's stream
// ---------------------------------------------------------------------

struct CameraStream {
    frames: broadcast::Sender<Bytes>,
    /// What a viewer needs before it can make sense of the broadcast.
    ///
    /// For `Mjpeg` that is simply the most recent frame, so re-selecting
    /// a printer paints immediately instead of showing a grey box for a
    /// second. For `Fmp4` it is the initialisation segment — the `ftyp`
    /// and `moov` boxes that describe the video — which every viewer
    /// must receive before any fragment, whenever it joins.
    ///
    /// A `watch` and not a plain slot because an `Fmp4` viewer may
    /// arrive before ffmpeg has produced it and has to wait.
    preamble: watch::Sender<Option<Bytes>>,
    /// The exact MSE codec string, read out of the init segment. The
    /// browser has to name it to open a SourceBuffer, and guessing it
    /// would break the day a printer ships a different profile.
    codec: StdMutex<Option<String>>,
    /// How many viewers are attached. A `watch` and not an atomic
    /// because the pump task waits on it.
    viewers: watch::Sender<usize>,
    health: watch::Sender<Health>,
}

impl CameraStream {
    fn new() -> Self {
        let (frames, _) = broadcast::channel(FRAME_BUFFER);
        Self {
            frames,
            preamble: watch::channel(None).0,
            codec: StdMutex::new(None),
            viewers: watch::channel(0).0,
            health: watch::channel(Health::Connecting).0,
        }
    }

    /// A complete JPEG. The newest one is also the preamble.
    fn publish_frame(&self, frame: Bytes) {
        self.preamble.send_replace(Some(frame.clone()));
        // An error here only means nobody is listening this instant.
        let _ = self.frames.send(frame);
        self.set_health(Health::Live);
    }

    /// One `moof` + `mdat` pair. Unlike a JPEG this is only meaningful
    /// after the init segment, so it never becomes the preamble.
    fn publish_fragment(&self, fragment: Bytes) {
        let _ = self.frames.send(fragment);
        self.set_health(Health::Live);
    }

    fn set_init(&self, init: Bytes, codec: Option<String>) {
        *self.codec.lock().unwrap() = codec;
        self.preamble.send_replace(Some(init));
    }

    fn set_health(&self, health: Health) {
        self.health.send_if_modified(|current| {
            if *current == health {
                false
            } else {
                *current = health;
                true
            }
        });
    }

    fn viewers(&self) -> usize {
        *self.viewers.borrow()
    }
}

/// One browser watching one camera. Dropping it releases the reference,
/// which is what eventually closes the link to the printer.
pub struct CameraViewer {
    stream: Arc<CameraStream>,
    frames: broadcast::Receiver<Bytes>,
    health: watch::Receiver<Health>,
    preamble: watch::Receiver<Option<Bytes>>,
    /// The frame that already existed when this viewer subscribed.
    /// `Mjpeg` only: an `Fmp4` viewer asks for its init segment
    /// explicitly with [`CameraViewer::init_segment`], because it may
    /// have to wait for one.
    primed: Option<Bytes>,
}

impl CameraViewer {
    /// The next frame, or `None` when the stream has ended.
    pub async fn next_frame(&mut self) -> Option<Bytes> {
        if let Some(frame) = self.primed.take() {
            return Some(frame);
        }
        loop {
            tokio::select! {
                received = self.frames.recv() => match received {
                    Ok(frame) => return Some(frame),
                    // Fell behind. The next frame supersedes whatever
                    // was missed, so there is nothing to recover.
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                },
                // The pump can only retire while this viewer exists if
                // the printer was reconfigured out from under it.
                changed = self.health.changed() => {
                    if changed.is_err()
                        || *self.health.borrow_and_update() == Health::Stopped {
                        return None;
                    }
                }
            }
        }
    }

    /// The first frame, giving the camera a moment to answer.
    ///
    /// The route uses this to decide between "here is a video stream"
    /// and an HTTP error the page can explain, rather than handing the
    /// browser a response that never produces a byte.
    pub async fn first_frame(&mut self, wait: Duration) -> Option<Bytes> {
        timeout(wait, self.next_frame()).await.ok().flatten()
    }

    pub fn health(&self) -> Health {
        self.health.borrow().clone()
    }

    /// The fragmented-MP4 initialisation segment, waiting for ffmpeg to
    /// produce one if this is the first viewer. Everything broadcast
    /// afterwards is meaningless without it.
    pub async fn init_segment(&mut self, wait: Duration) -> Option<Bytes> {
        {
            let current = self.preamble.borrow_and_update().clone();
            if let Some(init) = current {
                return Some(init);
            }
        }
        timeout(wait, async {
            loop {
                if self.preamble.changed().await.is_err() {
                    return None;
                }
                let current = self.preamble.borrow_and_update().clone();
                if current.is_some() {
                    return current;
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    /// The MSE codec string for this stream, e.g. `avc1.42E028`.
    pub fn codec(&self) -> Option<String> {
        self.stream.codec.lock().unwrap().clone()
    }
}

impl Drop for CameraViewer {
    fn drop(&mut self) {
        self.stream
            .viewers
            .send_modify(|count| *count = count.saturating_sub(1));
    }
}

// ---------------------------------------------------------------------
// The hub
// ---------------------------------------------------------------------

pub struct CameraHub {
    enabled: bool,
    linger: Duration,
    /// Keyed by printer *and* format: an X1 being watched by one
    /// browser on MSE and one on the MJPEG fallback is two links to
    /// that machine, which is the honest accounting — they are two
    /// different ffmpeg pipelines with very different costs.
    streams: Mutex<HashMap<(String, Format), LiveStream>>,
    /// A handle back to ourselves, so a pump task can remove its own
    /// entry when it retires without keeping the hub alive.
    me: Weak<CameraHub>,
}

struct LiveStream {
    /// The connection settings this pump was started with. If the admin
    /// moves a printer to another address, the old pump is retired
    /// rather than left talking to the previous machine.
    fingerprint: String,
    stream: Arc<CameraStream>,
    task: JoinHandle<()>,
}

fn fingerprint(printer: &PrinterConfig) -> String {
    format!(
        "{}|{}|{}",
        printer.ip,
        printer.access_code,
        printer.model.as_deref().unwrap_or("")
    )
}

impl CameraHub {
    fn new(config: &CameraConfig) -> Arc<Self> {
        let enabled = config.enabled;
        let linger = Duration::from_secs(config.linger_seconds);
        Arc::new_cyclic(|me| CameraHub {
            enabled,
            linger,
            streams: Mutex::new(HashMap::new()),
            me: me.clone(),
        })
    }

    /// Attach to a printer's camera, starting the link if this is the
    /// first viewer.
    pub async fn subscribe(
        &self,
        printer: &PrinterConfig,
        family: Family,
        format: Format,
    ) -> Result<CameraViewer, CameraError> {
        if !self.enabled {
            return Err(CameraError::Disabled);
        }
        let Some(source) = source_for(family, format) else {
            return Err(CameraError::Unsupported);
        };
        if source != Source::Chamber && !SUPPORT.get().map(|s| s.ffmpeg).unwrap_or(false) {
            return Err(CameraError::NeedsFfmpeg);
        }

        let wanted = fingerprint(printer);
        let key = (printer.id.clone(), format);
        let mut streams = self.streams.lock().await;

        let usable = streams
            .get(&key)
            .is_some_and(|live| live.fingerprint == wanted);

        if !usable {
            if let Some(stale) = streams.remove(&key) {
                tracing::info!(printer = %printer.id, "camera settings changed; reconnecting");
                stale.stream.set_health(Health::Stopped);
                stale.task.abort();
            }

            let stream = Arc::new(CameraStream::new());
            let task = tokio::spawn(pump(
                self.me.clone(),
                printer.clone(),
                source,
                format,
                stream.clone(),
                self.linger,
            ));
            streams.insert(
                key.clone(),
                LiveStream {
                    fingerprint: wanted,
                    stream,
                    task,
                },
            );
            tracing::info!(printer = %printer.id, ?source, format = format.as_str(), "camera stream started");
        }

        let live = streams.get(&key).expect("the stream was just inserted");

        // Subscribe before the count goes up so no frame published
        // between the two is missed; incrementing under the hub lock is
        // what stops a pump from retiring underneath this viewer.
        let frames = live.stream.frames.subscribe();
        let health = live.stream.health.subscribe();
        let preamble = live.stream.preamble.subscribe();
        live.stream.viewers.send_modify(|count| *count += 1);

        let stream = live.stream.clone();
        // Only MJPEG can be joined mid-stream from a single frame. An
        // Fmp4 viewer asks for its init segment separately.
        let primed = match format {
            Format::Mjpeg => stream.preamble.borrow().clone(),
            Format::Fmp4 => None,
        };

        Ok(CameraViewer {
            stream,
            frames,
            health,
            preamble,
            primed,
        })
    }

    /// Drop streams for printers that are gone or have been given new
    /// connection settings. Called from `replace_printers`, for the same
    /// reason the MQTT supervisor reconciles: the layout editor can
    /// change a fleet without a restart.
    pub async fn reconcile(&self, printers: &[PrinterConfig]) {
        let wanted: HashMap<&str, String> = printers
            .iter()
            .map(|p| (p.id.as_str(), fingerprint(p)))
            .collect();

        let mut streams = self.streams.lock().await;
        streams.retain(|(id, _format), live| {
            match wanted.get(id.as_str()) {
                Some(want) if *want == live.fingerprint => true,
                _ => {
                    tracing::info!(printer = %id, "camera stream dropped; printer changed or removed");
                    // Tell whoever is watching, rather than leaving
                    // their response hanging open forever.
                    live.stream.set_health(Health::Stopped);
                    live.task.abort();
                    false
                }
            }
        });
    }

    /// How many cameras are connected right now, for the log.
    pub async fn active(&self) -> usize {
        self.streams.lock().await.len()
    }
}

// ---------------------------------------------------------------------
// The pump: one task per connected camera
// ---------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn pump(
    hub: Weak<CameraHub>,
    printer: PrinterConfig,
    source: Source,
    format: Format,
    stream: Arc<CameraStream>,
    linger: Duration,
) {
    let mut viewers = stream.viewers.subscribe();

    loop {
        stream.set_health(Health::Connecting);

        // The connection and "everyone has left" race each other. When
        // the second wins, the first is dropped mid-read, which closes
        // the socket — exactly what is wanted.
        let ended = tokio::select! {
            biased;
            _ = idle_for(&mut viewers, linger) => None,
            result = session(&printer, source, &stream) => Some(result),
        };

        let Some(result) = ended else {
            if retire(&hub, &printer.id, format, &stream).await {
                break;
            }
            continue;
        };

        match result {
            // A clean end of stream is unusual but not an error; the
            // printer has simply closed the connection.
            Ok(()) => {
                tracing::debug!(printer = %printer.id, "camera closed the connection");
            }
            Err(e) => {
                tracing::warn!(printer = %printer.id, error = %format!("{e:#}"), "camera stream failed");
                stream.set_health(Health::Failed(format!("{e}")));
            }
        }

        // Back off before trying again, unless everybody left while we
        // were waiting.
        let gave_up = tokio::select! {
            _ = tokio::time::sleep(RETRY_DELAY) => false,
            _ = idle_for(&mut viewers, linger) => true,
        };
        if gave_up && retire(&hub, &printer.id, format, &stream).await {
            break;
        }
    }

    stream.set_health(Health::Stopped);
    tracing::info!(printer = %printer.id, "camera stream stopped");
}

/// Resolves once the viewer count has been zero for `linger`.
///
/// Cancel-safe: it re-derives everything from the current count, so
/// losing a race in `select!` costs nothing.
async fn idle_for(viewers: &mut watch::Receiver<usize>, linger: Duration) {
    loop {
        if *viewers.borrow_and_update() > 0 {
            if viewers.changed().await.is_err() {
                return; // the stream is gone; nothing left to serve
            }
            continue;
        }
        tokio::select! {
            _ = tokio::time::sleep(linger) => return,
            changed = viewers.changed() => {
                if changed.is_err() { return; }
            }
        }
    }
}

/// Take the stream out of the hub, unless a viewer arrived in the
/// meantime. Returns true when the pump should exit.
///
/// The check and the removal happen under the hub's lock, which
/// `subscribe` also holds while it increments the count — so a viewer
/// can never end up attached to a stream that is about to stop.
async fn retire(
    hub: &Weak<CameraHub>,
    id: &str,
    format: Format,
    stream: &Arc<CameraStream>,
) -> bool {
    let Some(hub) = hub.upgrade() else {
        return true;
    };
    let key = (id.to_owned(), format);
    let mut streams = hub.streams.lock().await;
    if stream.viewers() > 0 {
        return false;
    }
    // Only remove our own entry: a reconnect may already have replaced it.
    if streams
        .get(&key)
        .is_some_and(|live| Arc::ptr_eq(&live.stream, stream))
    {
        streams.remove(&key);
    }
    true
}

async fn session(printer: &PrinterConfig, source: Source, stream: &CameraStream) -> Result<()> {
    match source {
        Source::Chamber => chamber_session(printer, stream).await,
        Source::Remux => remux_session(printer, stream).await,
        Source::Transcode => transcode_session(printer, stream).await,
    }
}

// ---------------------------------------------------------------------
// P1 / P2 / A1: the chamber image port
// ---------------------------------------------------------------------

async fn chamber_session(printer: &PrinterConfig, stream: &CameraStream) -> Result<()> {
    let tcp = timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((printer.ip.as_str(), CHAMBER_PORT)),
    )
    .await
    .context("timed out connecting to the camera port")??;
    tcp.set_nodelay(true).ok();

    let name = rustls::pki_types::ServerName::try_from(printer.ip.clone())
        .map_err(|_| anyhow!("\"{}\" is not a usable TLS server name", printer.ip))?;
    let mut tls = timeout(
        CONNECT_TIMEOUT,
        TlsConnector::from(tls_config()).connect(name, tcp),
    )
    .await
    .context("timed out in the camera TLS handshake")??;

    // The printer says nothing about a bad access code — it just never
    // sends a frame — so a wrong code surfaces as the frame timeout
    // below rather than as a login error.
    tls.write_all(&auth_packet(&printer.access_code)).await?;
    tls.flush().await?;

    let mut header = [0u8; HEADER_LEN];
    loop {
        timeout(FRAME_TIMEOUT, tls.read_exact(&mut header))
            .await
            .context("no frame arrived (is the access code right?)")??;

        let size = u32::from_le_bytes(header[0..4].try_into().unwrap()) as usize;
        if size == 0 || size > MAX_FRAME {
            bail!("camera announced an implausible {size}-byte frame");
        }

        let mut payload = vec![0u8; size];
        timeout(FRAME_TIMEOUT, tls.read_exact(&mut payload))
            .await
            .context("the camera stopped part-way through a frame")??;

        stream.publish_frame(Bytes::from(payload));
    }
}

/// The 80-byte login: two length words, two reserved words, then the
/// user name and the access code in fixed 32-byte fields.
fn auth_packet(access_code: &str) -> Vec<u8> {
    let mut packet = Vec::with_capacity(80);
    packet.extend_from_slice(&0x40u32.to_le_bytes());
    packet.extend_from_slice(&0x3000u32.to_le_bytes());
    packet.extend_from_slice(&0u32.to_le_bytes());
    packet.extend_from_slice(&0u32.to_le_bytes());
    packet.extend_from_slice(&padded(CAMERA_USER));
    packet.extend_from_slice(&padded(access_code));
    packet
}

fn padded(value: &str) -> [u8; 32] {
    let mut field = [0u8; 32];
    let bytes = value.as_bytes();
    let take = bytes.len().min(field.len());
    field[..take].copy_from_slice(&bytes[..take]);
    field
}

// ---------------------------------------------------------------------
// X1 / H2: RTSP over TLS, through ffmpeg
// ---------------------------------------------------------------------

/// Repackage the printer's H.264 into fragmented MP4 without decoding
/// it. This is the cheap path and the default for these machines:
/// measured on the Pi at 1.8% of a core against 40% for
/// [`transcode_session`], with about 30% less traffic over the tunnel
/// and the printer's full 30 fps instead of 5.
///
/// The output is parsed back into MP4 boxes here rather than forwarded
/// blindly, because MSE needs the stream split in two: an
/// initialisation segment (`ftyp` + `moov`) that every viewer needs
/// before anything else, whenever it joins, and then a series of
/// `moof`+`mdat` fragments. `-movflags frag_keyframe` starts each
/// fragment at a keyframe — about every 1.2 s on an X1C — so any
/// fragment boundary is a valid place for a new viewer to join.
async fn remux_session(printer: &PrinterConfig, stream: &CameraStream) -> Result<()> {
    let mut child = ffmpeg(
        printer,
        &[
            "-an",
            "-c:v",
            "copy",
            "-f",
            "mp4",
            // empty_moov + default_base_moof are what make this a
            // fragmented MP4 that can be streamed rather than a file
            // that has to be finalised; frag_keyframe puts a keyframe at
            // the head of every fragment.
            "-movflags",
            "frag_keyframe+empty_moov+default_base_moof",
            "pipe:1",
        ],
    )?;

    let mut stdout = child.stdout.take().expect("stdout was piped");
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(log_ffmpeg(stderr, printer.id.clone()));
    }

    let mut buffer: Vec<u8> = Vec::with_capacity(256 * 1024);
    let mut chunk = [0u8; 64 * 1024];

    // Everything before the first `moof` is the init segment.
    let mut init: Vec<u8> = Vec::new();
    let mut init_sent = false;
    // A fragment is a `moof` and the `mdat` that follows it; a viewer
    // must never be handed half of one.
    let mut fragment: Vec<u8> = Vec::new();

    loop {
        let read = timeout(FRAME_TIMEOUT, stdout.read(&mut chunk))
            .await
            .context("ffmpeg produced no video")??;

        if read == 0 {
            let status = child.wait().await?;
            bail!("ffmpeg exited ({status})");
        }
        buffer.extend_from_slice(&chunk[..read]);

        let mut consumed = 0;
        while let Some((size, kind)) = mp4_box(&buffer[consumed..]) {
            if buffer.len() - consumed < size {
                break;
            }
            let body = &buffer[consumed..consumed + size];

            if !init_sent {
                if &kind == b"moof" {
                    // The init segment is complete the moment the first
                    // fragment starts.
                    let codec = mse_codec(&init);
                    tracing::info!(
                        printer = %printer.id,
                        codec = codec.as_deref().unwrap_or("unknown"),
                        bytes = init.len(),
                        "video init segment ready"
                    );
                    stream.set_init(Bytes::from(std::mem::take(&mut init)), codec);
                    init_sent = true;
                    fragment.extend_from_slice(body);
                } else {
                    init.extend_from_slice(body);
                    if init.len() > MAX_FRAME {
                        bail!("ffmpeg produced no fragment after {} bytes", init.len());
                    }
                }
            } else if &kind == b"moof" {
                // A new fragment starting means the previous one had no
                // mdat, which should not happen; keep the newest.
                fragment.clear();
                fragment.extend_from_slice(body);
            } else {
                fragment.extend_from_slice(body);
                if &kind == b"mdat" {
                    stream.publish_fragment(Bytes::from(std::mem::take(&mut fragment)));
                }
            }

            consumed += size;
        }

        buffer.drain(..consumed);

        if buffer.len() > MAX_FRAME {
            bail!("ffmpeg produced {} bytes with no complete box", buffer.len());
        }
    }
}

/// Size and type of the box at the front of `buffer`, once its header
/// has arrived.
fn mp4_box(buffer: &[u8]) -> Option<(usize, [u8; 4])> {
    if buffer.len() < 8 {
        return None;
    }
    let kind: [u8; 4] = buffer[4..8].try_into().unwrap();
    let size = u32::from_be_bytes(buffer[0..4].try_into().unwrap()) as usize;

    // A size of 1 means the real length is a 64-bit value after the
    // type; ffmpeg emits one for an mdat above 4 GB, which will not
    // happen here, but reading it wrong would desynchronise the parse.
    if size == 1 {
        if buffer.len() < 16 {
            return None;
        }
        let large = u64::from_be_bytes(buffer[8..16].try_into().unwrap());
        return usize::try_from(large).ok().map(|size| (size, kind));
    }
    // Size 0 means "to end of file", which has no meaning in a live
    // stream and would make us wait forever.
    if size < 8 {
        return None;
    }
    Some((size, kind))
}

/// The MSE codec string, read out of the `avcC` box in the init
/// segment: `avc1.` followed by profile, constraint flags and level.
///
/// The browser must name this exactly to open a SourceBuffer.
/// Hard-coding it would work until a printer shipped a different
/// profile, and then fail with nothing in the log to explain it.
fn mse_codec(init: &[u8]) -> Option<String> {
    let at = init.windows(4).position(|window| window == b"avcC")?;
    // size(4) type(4) configurationVersion(1) profile(1) compat(1) level(1)
    let fields = init.get(at + 4..at + 8)?;
    Some(format!(
        "avc1.{:02X}{:02X}{:02X}",
        fields[1], fields[2], fields[3]
    ))
}

/// Re-encode the printer's stream to JPEG frames.
///
/// The expensive path — 40% of a core on the Pi, because the Pi 5 has
/// no hardware encoder — and used only for a browser that cannot play
/// [`remux_session`]'s output. Nobody pays this cost unless they need to.
async fn transcode_session(printer: &PrinterConfig, stream: &CameraStream) -> Result<()> {
    let mut child = ffmpeg(
        printer,
        &[
            "-an",
            // 1080p at full rate is far more than a fallback view needs,
            // and every frame crosses the Pi's tunnel.
            "-vf",
            "scale=1280:-2",
            "-r",
            "5",
            "-q:v",
            "6",
            "-f",
            "mjpeg",
            "pipe:1",
        ],
    )?;

    let mut stdout = child.stdout.take().expect("stdout was piped");
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(log_ffmpeg(stderr, printer.id.clone()));
    }

    let mut buffer: Vec<u8> = Vec::with_capacity(128 * 1024);
    let mut chunk = [0u8; 32 * 1024];

    loop {
        let read = timeout(FRAME_TIMEOUT, stdout.read(&mut chunk))
            .await
            .context("ffmpeg produced no frame")??;

        if read == 0 {
            let status = child.wait().await?;
            bail!("ffmpeg exited ({status})");
        }
        buffer.extend_from_slice(&chunk[..read]);

        // ffmpeg's MJPEG muxer writes bare concatenated JPEGs, with no
        // container and no EXIF thumbnail, so the end-of-image marker
        // is unambiguous — inside entropy-coded data an 0xFF is always
        // byte-stuffed.
        while let Some(end) = end_of_image(&buffer) {
            let frame: Vec<u8> = buffer.drain(..end).collect();
            if frame.starts_with(&[0xFF, 0xD8]) {
                stream.publish_frame(Bytes::from(frame));
            }
        }

        if buffer.len() > MAX_FRAME {
            bail!("ffmpeg produced {} bytes with no frame boundary", buffer.len());
        }
    }
}

/// Spawn ffmpeg against one printer's RTSP stream, with `output` saying
/// what to do with it.
///
/// The access code appears in this argument vector, so it is visible in
/// `ps` to anyone with a shell on the control server. That is the same
/// audience that can read /etc/scipla3d/config.toml, and ffmpeg has no
/// way to take a URL off stdin.
///
/// No `-tls_verify` here, deliberately. The printers' certificates are
/// self-signed and carry no name that matches, and ffmpeg's rtsps
/// demuxer does not accept that option at all — 7.1 answers "Option
/// tls_verify not found" and exits 8 — but it does not verify by
/// default either. If a future build starts verifying, this fails
/// loudly in the log with ffmpeg's own message rather than silently
/// doing something unsafe.
fn ffmpeg(printer: &PrinterConfig, output: &[&str]) -> Result<tokio::process::Child> {
    let url = format!(
        "rtsps://{CAMERA_USER}:{}@{}:{RTSP_PORT}/streaming/live/1",
        printer.access_code, printer.ip
    );

    tokio::process::Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-nostdin",
            "-rtsp_transport",
            "tcp",
            "-i",
        ])
        .arg(&url)
        .args(output)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Dropping the session future — which is how a stream is stopped
        // when the last viewer leaves — must not leave an ffmpeg behind.
        .kill_on_drop(true)
        .spawn()
        .context("could not start ffmpeg")
}

/// Index just past the first end-of-image marker, if the buffer holds one.
fn end_of_image(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(2)
        .skip(2)
        .position(|pair| pair == [0xFF, 0xD9])
        .map(|at| at + 2 + 2)
}

async fn log_ffmpeg(stderr: tokio::process::ChildStderr, printer: String) {
    let mut reader = tokio::io::BufReader::new(stderr);
    let mut line = String::new();
    loop {
        line.clear();
        match tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => tracing::warn!(%printer, message = line.trim(), "ffmpeg"),
        }
    }
}

// ---------------------------------------------------------------------

/// One `ClientConfig` for every camera connection.
///
/// The printers present self-signed certificates for no name we can
/// check, exactly as they do on MQTT and FTPS. Safe only because this
/// is a dedicated point-to-point link to the printers (補足資料 item 3).
fn tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            Arc::new(
                rustls::ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
                    .with_no_client_auth(),
            )
        })
        .clone()
}

// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_login_packet_is_eighty_bytes() {
        let packet = auth_packet("12345678");
        assert_eq!(packet.len(), 80);
        assert_eq!(&packet[0..4], &0x40u32.to_le_bytes());
        assert_eq!(&packet[4..8], &0x3000u32.to_le_bytes());
        assert_eq!(&packet[16..20], b"bblp");
        assert_eq!(packet[20], 0, "the user name field is zero-padded");
        assert_eq!(&packet[48..56], b"12345678");
    }

    #[test]
    fn an_over_long_access_code_cannot_overflow_its_field() {
        let packet = auth_packet(&"x".repeat(100));
        assert_eq!(packet.len(), 80);
    }

    #[test]
    fn frames_are_split_on_the_end_of_image_marker() {
        let mut buffer = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x11, 0x22, 0xFF, 0xD9];
        buffer.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0]);

        let end = end_of_image(&buffer).expect("a complete frame is present");
        assert_eq!(end, 8);
        let rest = &buffer[end..];
        assert_eq!(rest, &[0xFF, 0xD8, 0xFF, 0xE0]);
        assert_eq!(end_of_image(rest), None, "a partial frame is not a frame");
    }

    #[test]
    fn families_map_to_the_right_protocol() {
        assert_eq!(source_for(Family::P1, Format::Mjpeg), Some(Source::Chamber));
        // The P2 is RTSP, not chamber-image, however its name reads.
        assert_eq!(source_for(Family::P2, Format::Fmp4), Some(Source::Remux));
        assert_eq!(source_for(Family::P2, Format::Mjpeg), Some(Source::Transcode));
        // A chamber-image printer already sends JPEG; there is no H.264
        // to remux, so asking for video is not a thing it can answer.
        assert_eq!(source_for(Family::P1, Format::Fmp4), None);
        assert_eq!(source_for(Family::X1, Format::Fmp4), Some(Source::Remux));
        assert_eq!(
            source_for(Family::X1, Format::Mjpeg),
            Some(Source::Transcode),
            "the fallback re-encodes, and only for a browser that needs it"
        );
        assert_eq!(source_for(Family::Unknown, Format::Mjpeg), None);
    }

    #[test]
    fn the_cheap_format_is_preferred_for_the_rtsp_machines() {
        assert_eq!(preferred_format(Family::X1), Format::Fmp4);
        assert_eq!(preferred_format(Family::H2), Format::Fmp4);
        assert_eq!(preferred_format(Family::P1), Format::Mjpeg);
    }

    #[test]
    fn mp4_boxes_are_read_by_size_and_type() {
        // size 16, type "moof", eight bytes of body
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&16u32.to_be_bytes());
        buffer.extend_from_slice(b"moof");
        buffer.extend_from_slice(&[0; 8]);
        assert_eq!(mp4_box(&buffer), Some((16, *b"moof")));

        // A header that has not fully arrived yet is not a box.
        assert_eq!(mp4_box(&buffer[..6]), None);

        // 64-bit size, as ffmpeg emits for a very large mdat.
        let mut large = Vec::new();
        large.extend_from_slice(&1u32.to_be_bytes());
        large.extend_from_slice(b"mdat");
        large.extend_from_slice(&40u64.to_be_bytes());
        assert_eq!(mp4_box(&large), Some((40, *b"mdat")));

        // A nonsense size must not be trusted into a desynchronised parse.
        let mut broken = Vec::new();
        broken.extend_from_slice(&3u32.to_be_bytes());
        broken.extend_from_slice(b"moof");
        assert_eq!(mp4_box(&broken), None);
    }

    #[test]
    fn the_codec_string_comes_out_of_the_avcc_box() {
        // ...avcC, configurationVersion 1, profile 0x42, compat 0xE0,
        // level 0x28 — the X1C's Constrained Baseline 4.0.
        let mut init = vec![0x00, 0x00, 0x00, 0x2C];
        init.extend_from_slice(b"avcC");
        init.extend_from_slice(&[0x01, 0x42, 0xE0, 0x28]);
        assert_eq!(mse_codec(&init).as_deref(), Some("avc1.42E028"));

        assert_eq!(mse_codec(b"no such box here"), None);
    }
}
