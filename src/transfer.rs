//! What is being sent to a printer's SD card, and how far it has got.
//!
//! ## Why this exists
//!
//! Putting a file on a printer takes as long as the printers' Wi-Fi
//! takes, which for a 20 MB plate is tens of seconds. That used to
//! happen *inside* `POST /api/printers/{id}/print`, and the request
//! therefore stayed open for the whole transfer. It reached the browser
//! through the Information Center's oauth2-proxy, whose upstream
//! timeout is 30 seconds — so a normal print of a normal file returned
//! the proxy's own **502 Bad Gateway** page while the Pi was still
//! uploading happily. Observed on 30 August 2026 on printers #5 and #9:
//! our nginx logged `499` (the proxy hung up before we answered), the
//! control server logged nothing wrong at all, and the print often
//! started anyway a minute later with nobody any the wiser.
//!
//! So the request now returns `202` as soon as the gates pass and the
//! transfer runs in a background task. This module is what makes that
//! honest: it holds one record per printer, publishes it on the same
//! broadcast channel telemetry uses, and hands it to a browser that
//! connects mid-transfer. Without it, "sending" would be a state the
//! server knew and nobody could see.
//!
//! ## What it also replaces
//!
//! The `TransferSlot` that used to serialise uploads per printer. An
//! entry in the map *is* the slot: a printer with a transfer in flight
//! refuses another, which is the same rule as before, now with the
//! reason attached.

use std::{
    collections::HashMap,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::{broadcast, RwLock};
use uuid::Uuid;

/// How long a finished transfer stays in the map.
///
/// Long enough that somebody who pressed the button, locked their
/// phone and came back sees what happened; short enough that the map
/// is a picture of now rather than a log. The audit table is the log.
const KEEP_FINISHED: Duration = Duration::from_secs(300);

/// How often progress is published while bytes are moving.
///
/// One frame a second per transfer. The alternative — publishing per
/// read — is thousands of frames for one file, fanned out to every
/// connected browser.
pub const PROGRESS_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Bytes are crossing the printers' Wi-Fi.
    Sending,
    /// The file is on the card; the print command has gone to the
    /// machine. Brief, but it is the moment the plate starts moving,
    /// so it is worth naming separately from "sending".
    Starting,
    /// The printer has been told to run it. Terminal.
    Started,
    /// The file is on the card and nothing was told to print it.
    /// Terminal, and the ordinary outcome for everybody but an
    /// administrator: since September 2026 a plate is started by
    /// pressing Print on the machine, in the room (see `Who` in
    /// routes/printers.rs).
    Delivered,
    /// Terminal, with a reason.
    Failed,
}

impl Stage {
    fn is_terminal(self) -> bool {
        matches!(self, Stage::Started | Stage::Delivered | Stage::Failed)
    }
}

/// One printer's current or most recent transfer.
#[derive(Debug, Clone, Serialize)]
pub struct Transfer {
    /// Distinguishes this from a telemetry frame on the same socket.
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub printer_id: String,
    pub file_id: Uuid,
    pub filename: String,
    pub plate: u32,
    pub stage: Stage,
    /// Bytes handed to the socket so far. Zero for a file that was
    /// already on the card — nothing was sent, which is the truth.
    pub sent: u64,
    pub total: u64,
    /// Why it failed, ready to show. `None` otherwise.
    pub message: Option<String>,
    /// Who started it, as a display name — so a second person watching
    /// the same printer knows whose file is going on.
    pub started_by: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

impl Transfer {
    fn to_frame(&self) -> Option<String> {
        serde_json::to_string(self).ok()
    }
}

/// Every printer's transfer state, and the channel it is announced on.
pub struct Transfers {
    inner: RwLock<HashMap<String, Transfer>>,
    telemetry_tx: broadcast::Sender<String>,
}

impl Transfers {
    pub fn new(telemetry_tx: broadcast::Sender<String>) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(HashMap::new()),
            telemetry_tx,
        })
    }

    /// Claim a printer for a transfer.
    ///
    /// `None` means one is already in flight — two browsers sending
    /// different files to one machine would otherwise interleave into a
    /// corrupt file on the card that prints as garbage.
    pub async fn begin(
        self: &Arc<Self>,
        printer_id: &str,
        file_id: Uuid,
        filename: &str,
        plate: u32,
        total: u64,
        started_by: Option<String>,
    ) -> Option<Handle> {
        let mut map = self.inner.write().await;
        sweep(&mut map);

        if map
            .get(printer_id)
            .is_some_and(|t| !t.stage.is_terminal())
        {
            return None;
        }

        let transfer = Transfer {
            kind: "transfer",
            printer_id: printer_id.to_owned(),
            file_id,
            filename: filename.to_owned(),
            plate,
            stage: Stage::Sending,
            sent: 0,
            total,
            message: None,
            started_by,
            started_at: Utc::now(),
            finished_at: None,
        };
        self.publish(&transfer);
        map.insert(printer_id.to_owned(), transfer);

        Some(Handle {
            transfers: self.clone(),
            printer_id: printer_id.to_owned(),
            sent: Arc::new(AtomicU64::new(0)),
            settled: false,
        })
    }

    /// Every transfer worth showing, for the WebSocket's opening burst.
    ///
    /// A browser that connects mid-transfer gets the same picture as
    /// one that watched it start — the reason this is a map on the
    /// server rather than a variable in the page that pressed print.
    pub async fn frames(&self) -> Vec<String> {
        let mut map = self.inner.write().await;
        sweep(&mut map);
        map.values().filter_map(Transfer::to_frame).collect()
    }

    /// Is a file going onto this printer right now?
    pub async fn is_busy(&self, printer_id: &str) -> bool {
        self.inner
            .read()
            .await
            .get(printer_id)
            .is_some_and(|t| !t.stage.is_terminal())
    }

    fn publish(&self, transfer: &Transfer) {
        if let Some(frame) = transfer.to_frame() {
            // No subscribers is the normal state of an unattended
            // workshop, not an error.
            let _ = self.telemetry_tx.send(frame);
        }
    }

    async fn update(&self, printer_id: &str, edit: impl FnOnce(&mut Transfer)) {
        let mut map = self.inner.write().await;
        let Some(transfer) = map.get_mut(printer_id) else {
            return;
        };
        edit(transfer);
        let copy = transfer.clone();
        drop(map);
        self.publish(&copy);
    }
}

/// Drops finished entries once nobody could reasonably still be looking.
fn sweep(map: &mut HashMap<String, Transfer>) {
    let cutoff = Utc::now() - chrono::Duration::from_std(KEEP_FINISHED).unwrap_or_default();
    map.retain(|_, t| match t.finished_at {
        Some(at) => at > cutoff,
        None => true,
    });
}

/// A claim on one printer, held for the length of a transfer.
///
/// Dropping it without calling [`Handle::started`] or
/// [`Handle::failed`] marks the transfer failed — a background task
/// that panics or is cancelled must not leave a printer permanently
/// "sending", which is exactly what the old `TransferSlot` could not
/// express.
pub struct Handle {
    transfers: Arc<Transfers>,
    printer_id: String,
    sent: Arc<AtomicU64>,
    settled: bool,
}

impl Handle {
    /// The counter a [`ProgressReader`] writes into.
    pub fn counter(&self) -> Arc<AtomicU64> {
        self.sent.clone()
    }

    /// Publish however many bytes have gone so far. Called on a timer
    /// by the transfer task, not by the read path.
    pub async fn publish_progress(&self) {
        let sent = self.sent.load(Ordering::Relaxed);
        self.transfers
            .update(&self.printer_id, |t| {
                if t.stage == Stage::Sending {
                    t.sent = sent;
                }
            })
            .await;
    }

    /// The bytes are on the card and the print command is going out.
    pub async fn starting(&self) {
        let sent = self.sent.load(Ordering::Relaxed);
        self.transfers
            .update(&self.printer_id, |t| {
                t.stage = Stage::Starting;
                t.sent = sent;
            })
            .await;
    }

    /// The printer has the job. Terminal.
    pub async fn started(mut self) {
        self.settled = true;
        let sent = self.sent.load(Ordering::Relaxed);
        self.transfers
            .update(&self.printer_id, |t| {
                t.stage = Stage::Started;
                t.sent = sent;
                t.finished_at = Some(Utc::now());
            })
            .await;
    }

    /// The bytes are on the card and that is the whole errand.
    /// Terminal.
    pub async fn delivered(mut self) {
        self.settled = true;
        let sent = self.sent.load(Ordering::Relaxed);
        self.transfers
            .update(&self.printer_id, |t| {
                t.stage = Stage::Delivered;
                t.sent = sent;
                t.finished_at = Some(Utc::now());
            })
            .await;
    }

    /// Terminal, with the sentence to show whoever pressed the button.
    pub async fn failed(mut self, message: String) {
        self.settled = true;
        let sent = self.sent.load(Ordering::Relaxed);
        self.transfers
            .update(&self.printer_id, |t| {
                t.stage = Stage::Failed;
                t.sent = sent;
                t.message = Some(message);
                t.finished_at = Some(Utc::now());
            })
            .await;
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        // The task went away without settling. Nothing here can await,
        // so hand the correction to a task that can — the printer must
        // not stay locked.
        tracing::error!(
            printer = %self.printer_id,
            "a file transfer task ended without reporting an outcome"
        );
        let transfers = self.transfers.clone();
        let printer_id = self.printer_id.clone();
        tokio::spawn(async move {
            transfers
                .update(&printer_id, |t| {
                    if !t.stage.is_terminal() {
                        t.stage = Stage::Failed;
                        t.message =
                            Some("The transfer stopped unexpectedly. Try again.".to_owned());
                        t.finished_at = Some(Utc::now());
                    }
                })
                .await;
        });
    }
}

/// Counts the bytes on their way past, and nothing else.
///
/// Wraps the spool file so `Ftps::store` keeps taking a plain
/// `AsyncRead` and knows nothing about progress reporting.
pub struct ProgressReader<R> {
    inner: R,
    counter: Arc<AtomicU64>,
}

impl<R> ProgressReader<R> {
    pub fn new(inner: R, counter: Arc<AtomicU64>) -> Self {
        Self { inner, counter }
    }
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ProgressReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let read = buf.filled().len().saturating_sub(before);
            if read > 0 {
                self.counter.fetch_add(read as u64, Ordering::Relaxed);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> Arc<Transfers> {
        let (tx, _rx) = broadcast::channel(16);
        Transfers::new(tx)
    }

    #[tokio::test]
    async fn one_transfer_per_printer() {
        let transfers = registry();
        let first = transfers
            .begin("printer-05", Uuid::nil(), "a.3mf", 1, 1024, None)
            .await;
        assert!(first.is_some(), "the first claim takes the printer");
        assert!(
            transfers
                .begin("printer-05", Uuid::nil(), "b.3mf", 1, 1024, None)
                .await
                .is_none(),
            "a second file must not interleave with the first"
        );
        assert!(
            transfers
                .begin("printer-08", Uuid::nil(), "b.3mf", 1, 1024, None)
                .await
                .is_some(),
            "the claim is per printer, not global"
        );
    }

    #[tokio::test]
    async fn a_finished_transfer_frees_the_printer() {
        let transfers = registry();
        let handle = transfers
            .begin("printer-05", Uuid::nil(), "a.3mf", 1, 1024, None)
            .await
            .expect("claimed");
        assert!(transfers.is_busy("printer-05").await);

        handle.started().await;
        assert!(!transfers.is_busy("printer-05").await);
        assert!(
            transfers
                .begin("printer-05", Uuid::nil(), "b.3mf", 1, 1024, None)
                .await
                .is_some(),
            "the next print is not blocked by the last one's record"
        );
    }

    /// A send that was never meant to start a print is finished when
    /// the bytes land, and must free the machine exactly as a started
    /// one does — otherwise the ordinary case (a booker sending their
    /// plate over to run it at the machine) would leave the printer
    /// claimed until the record aged out.
    #[tokio::test]
    async fn a_delivered_file_frees_the_printer() {
        let transfers = registry();
        let handle = transfers
            .begin("printer-05", Uuid::nil(), "a.3mf", 1, 1024, None)
            .await
            .expect("claimed");
        assert!(transfers.is_busy("printer-05").await);

        handle.delivered().await;
        assert!(!transfers.is_busy("printer-05").await);
    }

    /// The outcome outlives the transfer, which is the whole point: the
    /// person who pressed print may be looking at their phone a minute
    /// later, and a failure that vanished with the task would leave
    /// them with a machine that simply never started.
    #[tokio::test]
    async fn a_failure_keeps_its_reason() {
        let transfers = registry();
        let handle = transfers
            .begin("printer-05", Uuid::nil(), "a.3mf", 1, 1024, None)
            .await
            .expect("claimed");
        handle.failed("the card is full".to_owned()).await;

        let frames = transfers.frames().await;
        assert_eq!(frames.len(), 1);
        assert!(frames[0].contains("the card is full"));
        assert!(frames[0].contains("\"stage\":\"failed\""));
        assert!(frames[0].contains("\"type\":\"transfer\""));
    }

    /// Dropping a handle without settling it must not leave a printer
    /// locked for ever — a background task can panic.
    #[tokio::test]
    async fn an_abandoned_transfer_does_not_hold_the_printer() {
        let transfers = registry();
        let handle = transfers
            .begin("printer-05", Uuid::nil(), "a.3mf", 1, 1024, None)
            .await
            .expect("claimed");
        drop(handle);

        // The correction is spawned, because `Drop` cannot await.
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert!(!transfers.is_busy("printer-05").await);
    }

    #[tokio::test]
    async fn progress_counts_the_bytes_that_went_past() {
        use tokio::io::AsyncReadExt;

        let transfers = registry();
        let handle = transfers
            .begin("printer-05", Uuid::nil(), "a.3mf", 1, 4, None)
            .await
            .expect("claimed");

        let counter = handle.counter();
        let mut reader = ProgressReader::new(&b"abcd"[..], counter.clone());
        let mut sink = Vec::new();
        reader.read_to_end(&mut sink).await.expect("read");

        assert_eq!(counter.load(Ordering::Relaxed), 4);
        handle.publish_progress().await;
        assert!(transfers.frames().await[0].contains("\"sent\":4"));
    }
}
