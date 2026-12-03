//! Uploading a sliced file and starting a print from it.
//!
//! ## Why this exists at all
//!
//! 導入方針 7.1 forbade transferring design data through this system,
//! and for most of the project's life there was deliberately no upload
//! endpoint. The faculty approved an exception in August 2026: the
//! point of the system (導入方針 1) is that a student can run a print
//! without standing at the machine, and without this they still had to
//! walk over with an SD card. The approval carries one condition —
//! `files.enabled` in `config.toml`, switchable from the admin page,
//! which turns every route in this module off in one move.
//!
//! Read that switch as the compliance control it is. When it is off,
//! these endpoints answer 403 and the frontend stops offering them; the
//! rest of the system is untouched and behaves exactly as it did before
//! the exception was granted.
//!
//! ## The path a file takes
//!
//! ```text
//! browser --multipart--> spool on the Pi --FTPS--> printer's SD card
//!                            (files table)              |
//!                                                    MQTT project_file
//! ```
//!
//! The spool is what makes a second print of the same model instant and
//! what lets a phone upload once and start prints later. It is also the
//! part that stores design data, so it is quota'd per user, aged out on
//! `files.retention_days`, and every byte in it belongs to a named
//! person (7.1).
//!
//! ## Gates
//!
//! Uploading needs only a login — a file on the server drives nothing.
//! *Printing* goes through the same three gates as every other control
//! endpoint in `printers.rs` (permission, hardware, state), because
//! starting a job is the most consequential thing this system can do.

use axum::{
    extract::{Multipart, Path, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use std::sync::{atomic::AtomicU64, Arc};
use uuid::Uuid;

use crate::audit::{self, action, Outcome};
use crate::auth::{AdminIdentity, Identity};
use crate::bambu::{CommandType, PrintJob};
use crate::ftps::Ftps;
use crate::threemf;
use crate::transfer::{self, ProgressReader};
use crate::AppState;

/// The only extension a printer can start a job from. Plain `.gcode`
/// is deliberately not accepted: the firmware's `project_file` command
/// wants a plate inside a 3MF, and a bare toolpath carries none of the
/// checks — plate type, filament mapping, printer model — that stop a
/// file sliced for one machine being run on another.
const EXTENSION: &str = ".3mf";

/// What Bambu Studio itself calls a sliced plate, and what every file
/// already on the machines' SD cards is named. The suffix is preserved
/// rather than shortened to `.3mf`, because it is the firmware's own
/// convention for "this one has a toolpath in it" and there is no
/// reason to hand it something it has never seen.
const SLICED_EXTENSION: &str = ".gcode.3mf";

/// Longest name a file may be uploaded under. The name is now kept
/// exactly as its owner gave it, so an over-long one is refused rather
/// than cut: a truncated name is a name nobody chose. SD-card
/// filesystems and the printer's own UI both get unhappy well before
/// this.
const MAX_FILE_NAME: usize = 120;

/// How much of the name in front of the `@` is kept for the uploader's
/// directory. Long enough for a student number and a staff surname,
/// short enough to leave the path on the card short.
const MAX_OWNER_TAG: usize = 24;

/// How many `_2`, `_3`… names to try before giving up. A person with
/// fifty different files of the same name has a naming problem this
/// code cannot fix for them.
const MAX_NAME_ATTEMPTS: u32 = 50;

// ---------------------------------------------------------------------
// Shapes
// ---------------------------------------------------------------------

#[derive(Serialize, sqlx::FromRow)]
pub struct FileRow {
    pub id: Uuid,
    /// Stored uploader — the Entra `oid` under token validation. Never
    /// shown to a person; the two fields below are.
    pub owner: String,
    pub owner_display: Option<String>,
    pub owner_email: Option<String>,
    pub filename: String,
    pub stored_name: String,
    pub size_bytes: i64,
    pub sha256: String,
    /// `threemf::Plate` values, as inspected at upload time.
    pub plates: serde_json::Value,
    pub uploaded_at: DateTime<Utc>,
    pub last_used_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct FilesSettings {
    /// The compliance switch (see the module note).
    pub enabled: bool,
    pub max_size_mb: u64,
    pub per_user_quota_mb: u64,
    pub retention_days: i64,
    /// Bytes this caller is currently using. `null` for an admin
    /// listing, where it would be meaningless.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<i64>,
}

// ---------------------------------------------------------------------
// GET /api/files
// ---------------------------------------------------------------------

#[derive(Serialize)]
pub struct FileListing {
    pub settings: FilesSettings,
    pub files: Vec<FileRow>,
}

/// Which files a listing is being asked for.
///
/// An administrator is *able* to see every file — deleting somebody
/// else's upload is a compliance control (7.1) and the Settings tab
/// exists to do it. But that is a deliberate act of administration, not
/// the default view: an admin picking a file to print, or attaching one
/// to a booking, is acting as themselves and wants their own library,
/// not nine people's. So breadth is asked for explicitly with
/// `?scope=all` and is granted to admins only; everything else, and
/// everyone else, gets the caller's own files.
#[derive(Deserialize, Default)]
pub struct ListQuery {
    #[serde(default)]
    scope: Option<String>,
}

impl ListQuery {
    fn wants_everyone(&self) -> bool {
        self.scope.as_deref() == Some("all")
    }
}

/// A caller's own files; everyone's for an admin who asks with
/// `?scope=all`.
///
/// Answers even when the feature is switched off, so that an admin can
/// still see and delete what was uploaded while it was on.
pub async fn list(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Query(query): Query<ListQuery>,
) -> Result<Json<FileListing>, Response> {
    let rows = if identity.is_admin && query.wants_everyone() {
        sqlx::query_as::<_, FileRow>(const_format(SELECT_FILE, " ORDER BY uploaded_at DESC").as_str())
            .fetch_all(&state.db)
            .await
    } else {
        sqlx::query_as::<_, FileRow>(
            const_format(SELECT_FILE, " WHERE owner = $1 ORDER BY uploaded_at DESC").as_str(),
        )
        .bind(&identity.name)
        .fetch_all(&state.db)
        .await
    }
    .map_err(|e| {
        tracing::error!(error = %e, "failed to list files");
        internal("Could not read the file list.")
    })?;

    let used = used_bytes(&state, &identity.name).await.unwrap_or(0);

    Ok(Json(FileListing {
        settings: settings_for(&state, Some(used)).await,
        files: rows,
    }))
}

// ---------------------------------------------------------------------
// POST /api/files
// ---------------------------------------------------------------------

/// Accept one sliced 3MF.
///
/// Everything is checked before anything is written: the extension, the
/// size, that it really is a sliced 3MF with a toolpath in it, and the
/// caller's quota. A file that fails any of those leaves no trace on
/// disk.
pub async fn upload(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    mut multipart: Multipart,
) -> Response {
    if let Some(refusal) = disabled(&state).await {
        return refusal;
    }

    let limit = state.config.files.max_size_bytes();
    let spool = state.config.spool_dir();
    if let Err(e) = tokio::fs::create_dir_all(&spool).await {
        tracing::error!(error = %e, dir = %spool.display(), "cannot create the spool directory");
        return internal("The server has nowhere to put uploaded files.");
    }

    // Find the file field. Anything else in the form is ignored.
    let mut field = loop {
        match multipart.next_field().await {
            Ok(Some(f)) if f.name() == Some("file") => break f,
            Ok(Some(_)) => continue,
            Ok(None) => return bad_request("The request had no file in it."),
            Err(e) => {
                tracing::warn!(error = %e, "malformed upload");
                return bad_request(&format!(
                    "The upload did not arrive intact. Files must be under {} MB.",
                    state.config.files.max_size_mb
                ));
            }
        }
    };

    let filename = field.file_name().unwrap_or("model.3mf").to_owned();
    if !filename.to_ascii_lowercase().ends_with(EXTENSION) {
        return bad_request(
            "Only sliced .3mf files can be printed. Export one from Bambu Studio or \
             OrcaSlicer with \"Export plate sliced file\".",
        );
    }

    // The name is stored verbatim, which makes it a path component on
    // the spool and on every SD card — so it has to be a name and
    // nothing else. Refused rather than mangled: the person who named
    // the model is the one who should rename it.
    if !name_is_storable(&filename) {
        return bad_request(&format!(
            "\"{filename}\" cannot be stored under that name. Use a name of under \
             {MAX_FILE_NAME} characters, with no slashes or control characters, \
             not starting or ending with a space and not starting with a dot."
        ));
    }

    // Straight to disk, hashing on the way past. A phone sending 200 MB
    // must not become 200 MB of this process's memory — and several at
    // once must not become several times that.
    let id = Uuid::new_v4();
    let partial = spool.join(format!(".upload-{id}.part"));
    let mut sink = match tokio::fs::File::create(&partial).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!(error = %e, "cannot open a file to receive an upload");
            return internal("Could not save that file.");
        }
    };

    let mut hasher = Sha256::new();
    let mut size: u64 = 0;

    loop {
        let chunk = match field.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(e) => {
                tracing::warn!(error = %e, "upload stream failed");
                discard(&partial).await;
                return bad_request(&format!(
                    "The upload was cut short. Files must be under {} MB.",
                    state.config.files.max_size_mb
                ));
            }
        };

        size += chunk.len() as u64;
        if size > limit {
            discard(&partial).await;
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "That file is over the {} MB limit.",
                    state.config.files.max_size_mb
                ),
            )
                .into_response();
        }

        hasher.update(&chunk);
        if let Err(e) = sink.write_all(&chunk).await {
            tracing::error!(error = %e, "failed to write an uploaded file");
            discard(&partial).await;
            return internal("Could not save that file.");
        }
    }

    if let Err(e) = sink.sync_all().await {
        tracing::error!(error = %e, "failed to flush an uploaded file");
        discard(&partial).await;
        return internal("Could not save that file.");
    }
    drop(sink);

    if size == 0 {
        discard(&partial).await;
        return bad_request("That file is empty.");
    }

    // Refuse an unsliced export here rather than letting somebody walk
    // to the machine to find out. `zip` is blocking and a 3MF's central
    // directory can be large, so it does not run on the async runtime.
    let for_inspection = partial.clone();
    let inspection = match tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&for_inspection)?;
        threemf::inspect(file)
    })
    .await
    {
        Ok(Ok(inspection)) => inspection,
        Ok(Err(e)) => {
            discard(&partial).await;
            return bad_request(&format!("{e}"));
        }
        Err(e) => {
            tracing::error!(error = %e, "3MF inspection panicked");
            discard(&partial).await;
            return internal("Could not read that file.");
        }
    };

    let digest = format!("{:x}", hasher.finalize());

    // The same file, under the same name, uploaded again: the same
    // upload repeated. Give back the row that already exists — the
    // quota stays honest and the re-upload is instant.
    if let Ok(Some(existing)) = sqlx::query_as::<_, FileRow>(
        const_format(
            SELECT_FILE,
            " WHERE owner = $1 AND sha256 = $2 AND filename = $3",
        )
        .as_str(),
    )
    .bind(&identity.name)
    .bind(&digest)
    .bind(&filename)
    .fetch_optional(&state.db)
    .await
    {
        if spool.join(&existing.stored_name).is_file() {
            discard(&partial).await;
            return (StatusCode::OK, Json(existing)).into_response();
        }
    }

    // The same bytes under a *different* name — a renamed export, or
    // somebody else's copy of a model going round the workshop.
    //
    // This used to return the first row, whatever it was called, so a
    // file uploaded as "bracket-final.3mf" came back named
    // "test1.3mf" and looked to its owner like the upload had failed.
    // The name is not incidental: it is what the printer puts on its
    // screen and what a person recognises in their library. So the row
    // is theirs, with their name on it — and the bytes are shared by a
    // hard link rather than written twice.
    //
    // The link is what makes this safe without reference counting.
    // Each row owns one directory entry, `delete` unlinks exactly that
    // one, and the kernel frees the content when the last name for it
    // goes. Nothing in the delete path or the sweeper had to learn
    // about sharing.
    let twin: Option<String> = sqlx::query_scalar(
        "SELECT stored_name FROM files WHERE sha256 = $1 LIMIT 1",
    )
    .bind(&digest)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .filter(|name| spool.join(name).is_file());

    // Quota, counted after de-duplication so re-uploading a file you
    // already have never costs anything.
    let quota = state.config.files.quota_bytes();
    if quota > 0 {
        let used = used_bytes(&state, &identity.name).await.unwrap_or(0) as u64;
        if used + size > quota {
            discard(&partial).await;
            return (
                StatusCode::CONFLICT,
                format!(
                    "That would put you over your {} MB of storage. Delete something first.",
                    state.config.files.per_user_quota_mb
                ),
            )
                .into_response();
        }
    }

    // Each uploader has a directory of their own, made on their first
    // upload and shared by everything they store after it.
    let tag = owner_tag(&identity);
    if let Err(e) = tokio::fs::create_dir_all(spool.join(&tag)).await {
        tracing::error!(error = %e, owner = %tag, "cannot create an uploader's directory");
        discard(&partial).await;
        return internal("Could not save that file.");
    }

    let Some(stored_name) = unique_stored_name(&state, &spool, &tag, &filename).await
    else {
        discard(&partial).await;
        return (
            StatusCode::CONFLICT,
            "You already have that many files by that name. Rename it, or delete one of them."
                .to_owned(),
        )
            .into_response();
    };
    let destination = spool.join(&stored_name);

    let placed = match &twin {
        // Share the bytes already on disk. A filesystem that cannot
        // link — or a twin that vanished between the query and here —
        // falls back to keeping the copy that was just uploaded, which
        // costs disk but never costs correctness.
        Some(existing) => {
            let source = spool.join(existing);
            match tokio::fs::hard_link(&source, &destination).await {
                Ok(()) => {
                    discard(&partial).await;
                    tracing::info!(
                        file = %stored_name, shares = %existing,
                        "stored a second name for content already on disk"
                    );
                    Ok(())
                }
                Err(e) => {
                    tracing::warn!(error = %e, "could not hard-link a duplicate; keeping a copy");
                    tokio::fs::rename(&partial, &destination).await
                }
            }
        }
        None => tokio::fs::rename(&partial, &destination).await,
    };

    if let Err(e) = placed {
        tracing::error!(error = %e, "could not move an upload into place");
        discard(&partial).await;
        return internal("Could not save that file.");
    }

    let plates = serde_json::to_value(&inspection.plates).unwrap_or_else(|_| serde_json::json!([]));

    let row = sqlx::query_as::<_, FileRow>(
        "INSERT INTO files (id, owner, owner_display, owner_email, filename,
                            stored_name, size_bytes, sha256, plates)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id, owner, owner_display, owner_email, filename,
                   stored_name, size_bytes, sha256, plates,
                   uploaded_at, last_used_at",
    )
    .bind(id)
    .bind(&identity.name)
    .bind(identity.display_name.as_deref())
    .bind(identity.email.as_deref())
    .bind(&filename)
    .bind(&stored_name)
    .bind(size as i64)
    .bind(&digest)
    .bind(&plates)
    .fetch_one(&state.db)
    .await;

    match row {
        Ok(row) => {
            audit::record(
                &state.db,
                &identity,
                action::FILE_UPLOAD,
                Some(&row.id.to_string()),
                Some(serde_json::json!({
                    "filename": row.filename,
                    "bytes":    row.size_bytes,
                    "sha256":   row.sha256,
                    "plates":   inspection.plates.len(),
                })),
                Outcome::Ok,
            )
            .await;
            (StatusCode::CREATED, Json(row)).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to record an uploaded file");
            // The ledger is the record of who owns what (7.1). Without
            // a row the bytes are unattributable, so they go.
            discard(&spool.join(&stored_name)).await;
            internal("Could not record that file.")
        }
    }
}

/// Remove a part-written or rejected upload, complaining only if it is
/// there and will not go.
async fn discard(path: &std::path::Path) {
    if let Err(e) = tokio::fs::remove_file(path).await {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(error = %e, path = %path.display(), "could not remove a rejected upload");
        }
    }
}

// ---------------------------------------------------------------------
// DELETE /api/files/{id}
// ---------------------------------------------------------------------

pub async fn delete(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(id): Path<Uuid>,
) -> Response {
    let file = match owned_file(&state, &identity, id).await {
        Ok(f) => f,
        Err(response) => return response,
    };

    if let Err(e) = sqlx::query("DELETE FROM files WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await
    {
        tracing::error!(error = %e, "failed to delete a file row");
        return internal("Could not delete that file.");
    }

    // Ledger first, bytes second: a leftover file with no row is
    // cleaned up by the sweeper, whereas a row with no file would be an
    // entry nobody can act on.
    let path = state.config.spool_dir().join(&file.stored_name);
    if let Err(e) = tokio::fs::remove_file(&path).await {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(error = %e, path = %path.display(), "could not remove a spooled file");
        }
    }

    // And the copies on the machines, now rather than at the next
    // sweep. That used to be a tidiness question and is now a
    // correctness one: a stored name is `<uploader>/<file>` and is
    // reusable the moment its row goes, so the same person uploading
    // another `bracket.gcode.3mf` would otherwise meet their old copy
    // still sitting on a card under the name their new file has just
    // been given — and the card check is path plus length, which cannot
    // tell them apart. The sweeper remains the backstop for a machine
    // that is unreachable or printing right now.
    clear_from_cards(&state, file.stored_name.clone());

    audit::record(
        &state.db,
        &identity,
        action::FILE_DELETE,
        Some(&id.to_string()),
        Some(serde_json::json!({ "filename": file.filename, "owner": file.owner })),
        Outcome::Ok,
    )
    .await;

    (StatusCode::NO_CONTENT, ()).into_response()
}

/// Remove one stored name from every printer's managed directory, in
/// the background.
///
/// Best effort by design: the answer to the browser must not wait on
/// nine FTPS sessions over the printers' own radio, and a machine that
/// is switched off is not a reason to fail a delete. A printer that is
/// **printing** is skipped entirely, exactly as `sweep_printer_cards`
/// skips it — pulling a file out from under a running job is worse than
/// leaving it there — and the sweeper collects both cases later.
fn clear_from_cards(state: &Arc<AppState>, stored_name: String) {
    if state.config.files.printer_dir.trim_matches('/').is_empty() {
        // Uploads go to the card root, which this system does not own
        // and will not delete from.
        return;
    }

    let state = state.clone();
    tokio::spawn(async move {
        let path = state.config.files.printer_path(&stored_name);
        for printer in state.printers().await.iter() {
            let busy = state
                .telemetry_of(&printer.id)
                .await
                .and_then(|f| f.get("busy").and_then(serde_json::Value::as_bool))
                == Some(true);
            if busy {
                continue;
            }

            let outcome = async {
                let mut ftp = Ftps::connect(&printer.ip, &printer.access_code).await?;
                let result = ftp.delete(&path).await;
                ftp.quit().await;
                result
            }
            .await;

            match outcome {
                Ok(()) => tracing::info!(
                    printer = %printer.id, file = %stored_name,
                    "removed a deleted file from the card"
                ),
                // Not there, machine off, file locked as the current
                // task: all ordinary, all the sweeper's problem now.
                Err(e) => tracing::debug!(
                    printer = %printer.id, file = %stored_name, error = ?e,
                    "no copy removed from the card"
                ),
            }
        }
    });
}

// ---------------------------------------------------------------------
// GET /api/files/{id}/plates/{plate}/thumbnail
// ---------------------------------------------------------------------

/// The slicer's preview image for one plate, straight out of the 3MF.
///
/// Worth the round trip: on a phone, a picture of the plate is the
/// difference between "print the right file" and "print the file with
/// the right name".
pub async fn thumbnail(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path((id, plate)): Path<(Uuid, u32)>,
) -> Response {
    let file = match owned_file(&state, &identity, id).await {
        Ok(f) => f,
        Err(response) => return response,
    };

    let path = state.config.spool_dir().join(&file.stored_name);
    let png = tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&path).ok()?;
        threemf::thumbnail(file, plate)
    })
    .await
    .unwrap_or(None);

    match png {
        Some(png) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "image/png"),
                // Immutable: a file's contents never change under its id.
                (header::CACHE_CONTROL, "private, max-age=86400"),
            ],
            png,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "That plate has no preview image.").into_response(),
    }
}

// ---------------------------------------------------------------------
// POST /api/printers/{id}/print
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct PrintRequest {
    pub file_id: Uuid,
    /// Which plate in the 3MF. Defaults to the first sliced one.
    #[serde(default)]
    pub plate: Option<u32>,
    /// Feed from the AMS rather than the external spool.
    #[serde(default)]
    pub use_ams: bool,
    /// Slicer filament slot -> AMS tray, in slot order. Empty means
    /// "let the printer decide", which is what a single-filament plate
    /// wants.
    #[serde(default)]
    pub ams_mapping: Vec<i32>,
    #[serde(default = "yes")]
    pub bed_leveling: bool,
    #[serde(default)]
    pub flow_cali: bool,
    #[serde(default = "yes")]
    pub vibration_cali: bool,
    #[serde(default)]
    pub layer_inspect: bool,
    #[serde(default)]
    pub timelapse: bool,
}

fn yes() -> bool {
    true
}

/// Put the file on the printer's SD card, and — for an administrator —
/// tell the machine to print it.
///
/// Both halves matter and they fail differently: the upload can fail
/// because the printer's Wi-Fi is slow or its card is full, and the
/// command can fail because the machine is busy. The state checks
/// happen *before* the upload so that a doomed print does not spend a
/// minute transferring first.
///
/// The second half is staff-only since September 2026, for the reason
/// set out under `Who` in `routes/printers.rs`: a plate that starts
/// while the room is empty is exactly what the faculty asked to stop.
/// Cutting the endpoint in two would have taken the file library with
/// it — a design that cannot get a file onto a machine is a design
/// people work around with a microSD card — so the transfer stays and
/// only the `project_file` command is withheld. A booker sends their
/// plate over and presses Print on the machine, with the bed in view.
pub async fn print(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(printer_id): Path<String>,
    Json(request): Json<PrintRequest>,
) -> Response {
    if let Some(refusal) = disabled(&state).await {
        return refusal;
    }

    let Some(printer) = state.printer(&printer_id).await else {
        return (StatusCode::NOT_FOUND, "Unknown printer.").into_response();
    };

    let file = match owned_file(&state, &identity, request.file_id).await {
        Ok(f) => f,
        Err(response) => return response,
    };

    let detail = serde_json::json!({
        "file":     file.filename,
        "file_id":  file.id,
        "plate":    request.plate,
        "use_ams":  request.use_ams,
    });

    // Gate 1: the same rule as every other control endpoint — an admin,
    // or a reservation that is running right now and has been checked
    // into.
    if !super::printers::may_control(&state, &identity, &printer_id).await {
        return refuse(
            &state,
            &identity,
            &printer_id,
            detail,
            StatusCode::FORBIDDEN,
            "You need a reservation that is active right now, checked in at the machine, to send a file to this printer."
                .to_owned(),
        )
        .await;
    }

    // Does this end with the machine being told to run the plate?
    // Everybody may put a file on a card; only an administrator may
    // start it (see `Who` in routes/printers.rs).
    let start = identity.is_admin;

    // Gate 2: the machine's own state.
    let frame = state.telemetry_of(&printer_id).await;
    let flag = |name: &str| {
        frame
            .as_ref()
            .and_then(|f| f.get(name).and_then(serde_json::Value::as_bool))
    };

    if flag("online") != Some(true) {
        return refuse(
            &state,
            &identity,
            &printer_id,
            detail,
            StatusCode::SERVICE_UNAVAILABLE,
            format!("{} is not connected.", printer.label()),
        )
        .await;
    }
    if flag("busy") == Some(true) {
        return refuse(
            &state,
            &identity,
            &printer_id,
            detail,
            StatusCode::CONFLICT,
            format!("{} already has a job on the plate.", printer.label()),
        )
        .await;
    }
    // No card, no file, no print — and the firmware's error for this is
    // unhelpful enough to be worth pre-empting.
    if flag("sdcard") == Some(false) {
        return refuse(
            &state,
            &identity,
            &printer_id,
            detail,
            StatusCode::CONFLICT,
            format!(
                "{} has no SD card in it. The file has to live on the card for the printer \
                 to run it.",
                printer.label()
            ),
        )
        .await;
    }

    // Which plate. An explicit choice is checked against the file so a
    // stale page cannot ask for a plate that was never sliced.
    let plates: Vec<threemf::Plate> =
        serde_json::from_value(file.plates.clone()).unwrap_or_default();
    let plate = match request.plate {
        Some(wanted) => {
            if !plates.is_empty() && !plates.iter().any(|p| p.index == wanted) {
                return bad_request(&format!("That file has no sliced plate {wanted}."));
            }
            wanted
        }
        None => plates.first().map(|p| p.index).unwrap_or(1),
    };

    let local_path = state.config.spool_dir().join(&file.stored_name);
    if !local_path.is_file() {
        tracing::error!(file = %file.stored_name, "spooled file is missing");
        return internal("That file is no longer on the server. Upload it again.");
    }

    // Gate 3: the file was sliced for this machine.
    //
    // A printer refuses a plate sliced for a different model with
    // `0500_4037`, but only after the whole file has been sent to its
    // card — so without this the cost of the mistake is an upload, a
    // latched error on the machine, and a walk over to read it. The
    // code lives in the 3MF and the check is free.
    //
    // Deliberately one-sided: a model id we do not recognise is not a
    // reason to refuse anything, because the table of codes is smaller
    // than the set of machines Bambu sells.
    let sliced_for = {
        let path = local_path.clone();
        tokio::task::spawn_blocking(move || {
            std::fs::File::open(path).ok().and_then(threemf::sliced_model_id)
        })
        .await
        .ok()
        .flatten()
    };
    let family = crate::bambu::Family::detect(&printer.serial, printer.model.as_deref());
    if let Some(wanted) = sliced_for.as_deref().and_then(crate::bambu::Family::of_model_id) {
        if wanted != family {
            return refuse(
                &state,
                &identity,
                &printer_id,
                detail,
                StatusCode::BAD_REQUEST,
                format!(
                    "{} was sliced for the {}, and {} is a {}. Slice it for this machine \
                     and upload it again: the printer refuses a plate meant for another model.",
                    file.filename,
                    wanted.label(),
                    printer.label(),
                    printer.model.as_deref().unwrap_or(family.label()),
                ),
            )
            .await;
        }
    }

    let size = match tokio::fs::metadata(&local_path).await {
        Ok(meta) => meta.len(),
        Err(e) => {
            tracing::error!(file = %file.stored_name, error = ?e, "cannot measure the spooled file");
            return internal("That file is no longer readable on the server. Upload it again.");
        }
    };

    // One transfer per printer at a time. Two browsers sending
    // different files to one machine would otherwise interleave into a
    // corrupt SD card file that prints as garbage.
    let handle = match state
        .transfers
        .begin(
            &printer_id,
            file.id,
            &file.filename,
            plate,
            size,
            identity.display_name.clone().or_else(|| identity.email.clone()),
        )
        .await
    {
        Some(handle) => handle,
        None => {
            return (
                StatusCode::CONFLICT,
                format!("{} is already receiving a file. Try again in a moment.", printer.label()),
            )
                .into_response()
        }
    };

    let remote_path = state.config.files.printer_path(&file.stored_name);

    let job = PrintJob {
        // The scheme is the family's, not one global string: a P1 and a
        // P2 accept opposite forms once the file is in a subdirectory.
        url: format!(
            "{}{}",
            state.config.files.print_url_prefix_for(family),
            remote_path
        ),
        gcode_path: threemf::gcode_path(plate),
        // The printer shows this on its screen and reports it back as
        // the job name, so it is the human filename, not the stored one.
        name: file.filename.clone(),
        use_ams: request.use_ams,
        ams_mapping: request.ams_mapping.clone(),
        bed_leveling: request.bed_leveling,
        flow_cali: request.flow_cali,
        vibration_cali: request.vibration_cali,
        layer_inspect: request.layer_inspect,
        timelapse: request.timelapse,
    };

    // Everything above was a decision — database rows, a telemetry
    // frame, a zip header — and took milliseconds. What follows is the
    // file crossing the printers' Wi-Fi, which for a 20 MB plate is
    // tens of seconds and for a busy radio can be a minute.
    //
    // That used to happen inside this request, and the request is not
    // ours to hold open: it arrives through the Information Center's
    // oauth2-proxy, which gives up on an upstream after 30 seconds and
    // answers the browser with its own 502 page. The Pi kept uploading,
    // the print usually started, and the person who pressed the button
    // was told the gateway was bad. Measured on 30 August 2026 — our
    // nginx logged `499` for those requests, meaning the proxy hung up
    // before we answered, and the control server logged nothing wrong.
    //
    // So the answer goes now and the transfer runs behind it, reporting
    // itself through `transfer.rs` on the same socket telemetry uses.
    // The audit record is still written when the outcome is known, not
    // when the button was pressed.
    let filename = file.filename.clone();
    let label = printer.label().to_owned();
    let answer = if start {
        format!("Sending {filename} to {label}\u{2026}")
    } else {
        // Said before the transfer starts, because it is the part the
        // sender has to act on: the file will be on the card in a
        // minute and nothing will happen until somebody presses Print.
        format!(
            "Sending {filename} to {label}\u{2026} Start it from the printer's own screen \
             when it arrives."
        )
    };
    let file_id = file.id;
    let task_state = state.clone();
    let task_identity = identity.clone();
    let task_printer_id = printer_id.clone();

    tokio::spawn(async move {
        let counter = handle.counter();
        let send = send_to_printer(&printer, &remote_path, &local_path, counter);
        tokio::pin!(send);

        // Progress is published on a timer rather than per read: a
        // 20 MB file is thousands of reads, and every frame is fanned
        // out to every connected browser.
        let mut ticker = tokio::time::interval(transfer::PROGRESS_INTERVAL);
        ticker.tick().await; // the first tick completes immediately

        let sent = loop {
            tokio::select! {
                outcome = &mut send => break outcome,
                _ = ticker.tick() => handle.publish_progress().await,
            }
        };

        if let Err(e) = sent {
            // The chain, not the top line: "connection refused" on its
            // own has never helped anybody.
            let why = e.chain().map(|c| c.to_string()).collect::<Vec<_>>().join(": ");
            tracing::error!(printer = %task_printer_id, error = ?e, "failed to send a file to the printer");
            audit::record(
                &task_state.db,
                &task_identity,
                // The errand that failed, not the one somebody else's
                // press would have been: a booker's send never had a
                // print in it to fail.
                if start { action::PRINTER_PRINT } else { action::PRINTER_SEND_FILE },
                Some(&task_printer_id),
                Some(detail),
                Outcome::Error,
            )
            .await;
            handle
                .failed(format!("Could not put {filename} on {label}: {why}"))
                .await;
            return;
        }

        // Retention counts from the last time the file was used, and
        // putting it on a card is using it — otherwise the sweeper
        // could delete the row underneath a plate that is waiting on a
        // machine, and the card sweep would then clear the copy too.
        let _ = sqlx::query("UPDATE files SET last_used_at = NOW() WHERE id = $1")
            .bind(file_id)
            .execute(&task_state.db)
            .await;

        if !start {
            audit::record(
                &task_state.db,
                &task_identity,
                action::PRINTER_SEND_FILE,
                Some(&task_printer_id),
                Some(detail),
                Outcome::Ok,
            )
            .await;
            handle.delivered().await;
            return;
        }

        handle.starting().await;

        if task_state
            .command_tx
            .send(crate::bambu::PrinterCommand {
                printer_id: task_printer_id.clone(),
                command: CommandType::Print(job),
            })
            .is_err()
        {
            audit::record(
                &task_state.db,
                &task_identity,
                action::PRINTER_PRINT,
                Some(&task_printer_id),
                Some(detail),
                Outcome::Error,
            )
            .await;
            handle
                .failed(format!(
                    "{filename} is on {label}, but the printer is not being monitored, so the \
                     print was not started."
                ))
                .await;
            return;
        }

        audit::record(
            &task_state.db,
            &task_identity,
            action::PRINTER_PRINT,
            Some(&task_printer_id),
            Some(detail),
            Outcome::Ok,
        )
        .await;

        handle.started().await;
    });

    (StatusCode::ACCEPTED, answer).into_response()
}

/// Upload one file over FTPS, skipping the transfer when the identical
/// file is already on the card.
///
/// A name that matches with the same length is taken to be the same
/// bytes, which makes a repeat print of yesterday's model instant
/// instead of a minute of Wi-Fi. There is no cheaper test: the
/// firmware's vsftpd answers `500 Unknown command` to `HASH`, `XCRC`
/// and `XMD5`, so the only way to know what is on a card is to read it
/// back.
///
/// What makes that sound is that a stored name is never reused while a
/// copy of it can still exist. It used to be guaranteed by a random id
/// in the name; now the name is `<uploader>/<file>` and the guarantee
/// is kept by hand — `unique_stored_name` refuses a name any row or any
/// spooled file already has, and deleting a file clears its copies off
/// the cards then and there (`clear_from_cards`) rather than at the
/// next sweep.
async fn send_to_printer(
    printer: &crate::config::PrinterConfig,
    remote_path: &str,
    local_path: &std::path::Path,
    counter: Arc<AtomicU64>,
) -> anyhow::Result<()> {
    let began = std::time::Instant::now();
    let size = tokio::fs::metadata(local_path).await?.len();
    let mut ftp = Ftps::connect(&printer.ip, &printer.access_code).await?;

    // Everything this system puts on a card lives in one directory, so
    // the root stays what a person left there. The printer creates
    // nothing on our behalf, so the first upload to a fresh card has to
    // make it — and now the uploader's own directory inside it.
    ensure_parents(&mut ftp, remote_path).await?;

    if ftp.size(remote_path).await.ok().flatten() == Some(size) {
        tracing::info!(printer = %printer.id, path = remote_path, "file already on the card");
        ftp.quit().await;
        return Ok(());
    }

    tracing::info!(
        printer = %printer.id,
        path = remote_path,
        bytes = size,
        "sending a file to the card"
    );

    // The counter is what the browser's progress bar is drawn from, so
    // it wraps the *file*, not the socket: bytes read out of the spool
    // are bytes handed to the transfer.
    let mut source = ProgressReader::new(tokio::fs::File::open(local_path).await?, counter);
    let result = ftp.store(remote_path, &mut source).await;
    ftp.quit().await;

    // Timing every transfer, in the one place that knows how long it
    // took. Without this the only evidence a transfer was slow was a
    // proxy timeout at the far end of the tunnel, which named neither
    // the printer nor the file.
    let seconds = began.elapsed().as_secs_f64();
    match &result {
        Ok(()) => tracing::info!(
            printer = %printer.id,
            path = remote_path,
            bytes = size,
            seconds = format_args!("{seconds:.1}"),
            "file is on the card"
        ),
        Err(e) => tracing::warn!(
            printer = %printer.id,
            path = remote_path,
            bytes = size,
            seconds = format_args!("{seconds:.1}"),
            error = ?e,
            "the transfer failed"
        ),
    }
    result
}

/// Make every directory a remote path sits in, outermost first.
///
/// `MKD` is not recursive and an upload now lands two levels down —
/// `<managed>/<uploader>/<file>` — so the uploader's directory has to
/// be made as well as the managed one. `Ftps::ensure_dir` treats
/// "already there" as success, so this is a no-op after the first
/// upload of each person to each card.
async fn ensure_parents(ftp: &mut Ftps, remote_path: &str) -> anyhow::Result<()> {
    let mut parts: Vec<&str> = remote_path.split('/').collect();
    parts.pop(); // the file itself
    let mut path = String::new();
    for part in parts {
        if part.is_empty() {
            continue;
        }
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(part);
        ftp.ensure_dir(&path).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------
// GET / DELETE /api/printers/{id}/storage
// ---------------------------------------------------------------------

/// What is on a printer's SD card, inside `files.printer_dir`.
///
/// **No longer shown in the browser.** It used to back a "what is on
/// the card" panel, which stopped making sense once uploads moved into
/// their own directory: the panel then listed `scipla-system/` and
/// showed nothing, while the hand-placed files people actually
/// remembered putting on the card sat in the root it no longer read.
/// Rather than widen it back to the root — which would invite deleting
/// somebody's own file from a web page — the panel was removed and the
/// tracked file list is the one place files are managed from.
///
/// The endpoint stays because a card is a shared, finite resource that
/// nothing else reports on, and "the printer says the card is full" is
/// a support question worth being able to answer without an FTP
/// client. It is scoped to the managed directory like everything else.
pub async fn storage(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(printer_id): Path<String>,
) -> Response {
    let Some(printer) = state.printer(&printer_id).await else {
        return (StatusCode::NOT_FOUND, "Unknown printer.").into_response();
    };
    if !super::printers::may_control(&state, &identity, &printer_id).await {
        return (
            StatusCode::FORBIDDEN,
            "You need a reservation that is active right now, checked in at the machine, to look at this printer's card.",
        )
            .into_response();
    }

    let listing = async {
        let mut ftp = Ftps::connect(&printer.ip, &printer.access_code).await?;
        let entries = ftp.list(state.config.files.printer_dir.trim_matches('/')).await;
        ftp.quit().await;
        entries
    }
    .await;

    match listing {
        Ok(entries) => Json(entries).into_response(),
        Err(e) => {
            tracing::warn!(printer = %printer_id, error = ?e, "could not list the SD card");
            (
                StatusCode::BAD_GATEWAY,
                format!("Could not read {}'s SD card: {e}", printer.label()),
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct StorageDeleteRequest {
    /// A name from the listing. Not a path — see the check below.
    pub name: String,
}

pub async fn storage_delete(
    State(state): State<Arc<AppState>>,
    identity: Identity,
    Path(printer_id): Path<String>,
    Json(request): Json<StorageDeleteRequest>,
) -> Response {
    let Some(printer) = state.printer(&printer_id).await else {
        return (StatusCode::NOT_FOUND, "Unknown printer.").into_response();
    };
    if !super::printers::may_control(&state, &identity, &printer_id).await {
        return (
            StatusCode::FORBIDDEN,
            "You need a reservation that is active right now, checked in at the machine, to change this printer's card.",
        )
            .into_response();
    }

    // The name goes into an FTP command verbatim, so it may be a name
    // and nothing else: no directory components, no traversal, no CRLF
    // to smuggle a second command onto the control channel.
    let name = request.name.trim();
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.chars().any(char::is_control)
    {
        return bad_request("That is not a file name on the card.");
    }

    let target = state.config.files.printer_path(name);
    let outcome = async {
        let mut ftp = Ftps::connect(&printer.ip, &printer.access_code).await?;
        let result = ftp.delete(&target).await;
        ftp.quit().await;
        result
    }
    .await;

    match outcome {
        Ok(()) => {
            audit::record(
                &state.db,
                &identity,
                action::PRINTER_STORAGE_DELETE,
                Some(&printer_id),
                Some(serde_json::json!({ "name": name })),
                Outcome::Ok,
            )
            .await;
            (StatusCode::NO_CONTENT, ()).into_response()
        }
        Err(e) => {
            tracing::warn!(printer = %printer_id, error = ?e, "could not delete from the SD card");
            (
                StatusCode::BAD_GATEWAY,
                format!("Could not delete {name} from {}: {e}", printer.label()),
            )
                .into_response()
        }
    }
}

// ---------------------------------------------------------------------
// GET / PUT /api/admin/files
// ---------------------------------------------------------------------

pub async fn admin_settings(
    State(state): State<Arc<AppState>>,
    AdminIdentity(_): AdminIdentity,
) -> Json<FilesSettings> {
    Json(settings_for(&state, None).await)
}

#[derive(Deserialize)]
pub struct SettingsRequest {
    pub enabled: bool,
}

/// The compliance switch.
///
/// Persisted to `config.toml` before it takes effect, so a restart can
/// never disagree with what the admin was just shown — the same
/// contract as the fleet layout editor.
pub async fn admin_update_settings(
    State(state): State<Arc<AppState>>,
    AdminIdentity(identity): AdminIdentity,
    Json(request): Json<SettingsRequest>,
) -> Response {
    match state.set_files_enabled(request.enabled).await {
        Ok(()) => {
            audit::record(
                &state.db,
                &identity,
                action::FILES_SETTINGS,
                None,
                Some(serde_json::json!({ "enabled": request.enabled })),
                Outcome::Ok,
            )
            .await;
            Json(settings_for(&state, None).await).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "could not write the file-upload switch");
            audit::record(
                &state.db,
                &identity,
                action::FILES_SETTINGS,
                None,
                Some(serde_json::json!({ "enabled": request.enabled })),
                Outcome::Error,
            )
            .await;
            internal("Could not save that setting.")
        }
    }
}

// ---------------------------------------------------------------------
// Shared plumbing
// ---------------------------------------------------------------------

const SELECT_FILE: &str = "SELECT id, owner, owner_display, owner_email, filename, \
                           stored_name, size_bytes, sha256, plates, \
                           uploaded_at, last_used_at FROM files";

/// `SELECT_FILE` plus a clause. A function rather than `concat!`
/// because `SELECT_FILE` is used with several different tails.
fn const_format(head: &str, tail: &str) -> String {
    format!("{head}{tail}")
}

async fn settings_for(state: &Arc<AppState>, used_bytes: Option<i64>) -> FilesSettings {
    FilesSettings {
        enabled: state.files_enabled().await,
        max_size_mb: state.config.files.max_size_mb,
        per_user_quota_mb: state.config.files.per_user_quota_mb,
        retention_days: state.config.files.retention_days,
        used_bytes,
    }
}

/// 403 with an explanation while the feature is switched off, `None`
/// when it is on.
async fn disabled(state: &Arc<AppState>) -> Option<Response> {
    if state.files_enabled().await {
        return None;
    }
    Some(
        (
            StatusCode::FORBIDDEN,
            "Sending files to the printers is switched off. An administrator can turn it \
             back on from the admin page.",
        )
            .into_response(),
    )
}

/// A file the caller is allowed to touch: their own, or anything if
/// they are an admin.
///
/// Missing and not-yours answer the same 404 on purpose — a stranger
/// should not be able to learn that a file id exists.
async fn owned_file(
    state: &Arc<AppState>,
    identity: &Identity,
    id: Uuid,
) -> Result<FileRow, Response> {
    let row = sqlx::query_as::<_, FileRow>(
        const_format(SELECT_FILE, " WHERE id = $1").as_str(),
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "failed to read a file row");
        internal("Could not read that file's details.")
    })?;

    match row {
        Some(row) if identity.is_admin || row.owner == identity.name => Ok(row),
        _ => Err((StatusCode::NOT_FOUND, "No such file.").into_response()),
    }
}

async fn used_bytes(state: &Arc<AppState>, owner: &str) -> Option<i64> {
    sqlx::query_scalar::<_, Option<i64>>(
        "SELECT SUM(size_bytes)::BIGINT FROM files WHERE owner = $1",
    )
    .bind(owner)
    .fetch_one(&state.db)
    .await
    .ok()
    .flatten()
}

/// Who a stored file is named after: the part of their address before
/// the `@`.
///
/// `s0000001@kuas.ac.jp` becomes `s0000001`, which is the name of the
/// directory their uploads live in, on the spool and on every card, and
/// what a person recognises in a card listing. An identity
/// with no address — `auth.mode = "none"`, or a token that carried no
/// e-mail — falls back to the durable id, which in production is an
/// `oid` GUID: ugly, and never seen, because production identities all
/// carry an address.
fn owner_tag(identity: &Identity) -> String {
    let source = identity
        .email
        .as_deref()
        .map(|email| email.split('@').next().unwrap_or(email))
        .unwrap_or(identity.name.as_str());

    let mut tag: String = source
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();

    // Dots are kept because staff addresses are full of them
    // (`taro.yamada`), but never two in a row and never leading:
    // `..` is a path component wherever this name is later joined to a
    // directory, and a leading dot is a hidden file on the spool.
    while tag.contains("..") {
        tag = tag.replace("..", "_");
    }
    tag = tag.trim_start_matches('.').to_owned();

    if tag.is_empty() || tag.chars().all(|c| c == '_') {
        tag = "user".to_owned();
    }
    tag.truncate(MAX_OWNER_TAG);
    tag
}

/// Whether an upload may be stored under the name it arrived with.
///
/// The name is a path component now — the file's own name inside the
/// uploader's directory, on the spool and on every card — so it has to
/// be a name and nothing else: no directory components, no traversal,
/// no control character that could smuggle a second command onto an
/// FTP control channel, nothing hidden, and nothing a FAT card will
/// quietly rewrite. Everything else is kept exactly as it was typed,
/// Japanese and spaces included.
fn name_is_storable(filename: &str) -> bool {
    !filename.is_empty()
        && filename.len() <= MAX_FILE_NAME
        && !filename.starts_with('.')
        && !filename.contains('/')
        && !filename.contains('\\')
        && !filename.contains("..")
        && !filename.chars().any(char::is_control)
        && filename.trim() == filename
}

/// Where a file is stored, on the spool and on the SD card:
/// `s0000001/bracket.gcode.3mf`.
///
/// The uploader is a **directory** and the file keeps the name its
/// owner gave it. That name is what the person recognises in a
/// listing, what the printer shows on its screen, and what somebody
/// finding the file on a machine reads — so it is not rewritten, and
/// the two jobs the old `<uploader>_<file>` prefix did are done by the
/// directory instead: two people's `bracket.3mf` cannot collide on a
/// shared card, and a file on a machine still says who put it there.
///
/// `attempt` disambiguates one person's *second*, different file of the
/// same name (`..._2`, `..._3`). It is the one case where the name is
/// touched at all, and the alternative is worse: the bytes under a
/// stored name are relied upon never to change, by the card check
/// (path plus length) and by every row pointing at them. The caller
/// walks this until the name is free — see `unique_stored_name`, which
/// is the only place this should be called from.
fn stored_name(owner: &str, filename: &str, attempt: u32) -> String {
    if attempt == 0 {
        return format!("{owner}/{filename}");
    }

    // Keep Bambu's own two-part suffix when the file has it, so the
    // number lands in front of the whole extension rather than inside
    // it. The name has already been checked to end in one of the two.
    let lower = filename.to_ascii_lowercase();
    let extension = if lower.ends_with(SLICED_EXTENSION) {
        SLICED_EXTENSION
    } else {
        EXTENSION
    };
    let stem = &filename[..filename.len() - extension.len()];
    format!("{owner}/{stem}_{}{extension}", attempt + 1)
}

/// The first name of that shape nothing else is using.
///
/// A random id could never collide; a person's own name for their own
/// model collides the moment they upload a second, different
/// `bracket.3mf` — the directory keeps other people out of the way, not
/// their own earlier files. Overwriting would be the wrong answer — the
/// bytes under a stored name are relied upon never to change, by the
/// card check (path plus length) and by every row already pointing at
/// them — so the second file becomes `bracket_2.3mf` instead. It is the
/// only case in which a name is altered at all.
///
/// Checked against the ledger *and* the disk: a name with no row can
/// still be on the spool as a copy whose row was pruned a moment ago,
/// and reusing it would hand the new row the old file's bytes.
async fn unique_stored_name(
    state: &Arc<AppState>,
    spool: &std::path::Path,
    owner: &str,
    filename: &str,
) -> Option<String> {
    for attempt in 0..MAX_NAME_ATTEMPTS {
        let candidate = stored_name(owner, filename, attempt);
        if spool.join(&candidate).exists() {
            continue;
        }
        let taken: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM files WHERE stored_name = $1 LIMIT 1",
        )
        .bind(&candidate)
        .fetch_optional(&state.db)
        .await
        .ok()?;
        if taken.is_none() {
            return Some(candidate);
        }
    }
    None
}

async fn refuse(
    state: &Arc<AppState>,
    identity: &Identity,
    printer_id: &str,
    detail: serde_json::Value,
    status: StatusCode,
    message: String,
) -> Response {
    audit::record(
        &state.db,
        identity,
        action::PRINTER_PRINT,
        Some(printer_id),
        Some(detail),
        Outcome::Denied,
    )
    .await;
    (status, message).into_response()
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, message.to_owned()).into_response()
}

fn internal(message: &str) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, message.to_owned()).into_response()
}

// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(email: Option<&str>) -> Identity {
        Identity {
            name: "00000000-0000-0000-0000-000000000000".to_owned(),
            email: email.map(str::to_owned),
            display_name: None,
            is_admin: false,
            remote_ip: "127.0.0.1".to_owned(),
        }
    }

    #[test]
    fn a_stored_file_sits_in_its_uploader_s_directory() {
        let tag = owner_tag(&identity(Some("s0000001@kuas.ac.jp")));
        assert_eq!(tag, "s0000001");

        // The name is kept exactly as it arrived — spaces, case and
        // Japanese included. Only the directory is ours.
        assert_eq!(
            stored_name(&tag, "pulley X axis.gcode.3mf", 0),
            "s0000001/pulley X axis.gcode.3mf"
        );
        assert_eq!(
            stored_name(&tag, "ブラケット v2.3mf", 0),
            "s0000001/ブラケット v2.3mf"
        );

        // Two people's identically named files still do not collide,
        // which is what the directory is for.
        assert_ne!(
            stored_name(&owner_tag(&identity(Some("a.student@kuas.ac.jp"))), "bracket.3mf", 0),
            stored_name(&owner_tag(&identity(Some("b.student@kuas.ac.jp"))), "bracket.3mf", 0),
        );
    }

    #[test]
    fn one_person_can_have_two_files_of_the_same_name() {
        let tag = owner_tag(&identity(Some("s0000001@kuas.ac.jp")));
        let first = stored_name(&tag, "bracket.gcode.3mf", 0);
        let second = stored_name(&tag, "bracket.gcode.3mf", 1);
        assert_ne!(first, second);
        // Bambu's two-part suffix survives, and the number lands in
        // front of the whole of it.
        assert_eq!(second, "s0000001/bracket_2.gcode.3mf");
        assert_eq!(
            stored_name(&tag, "bracket.3mf", 2),
            "s0000001/bracket_3.3mf"
        );
    }

    #[test]
    fn a_name_that_is_not_a_name_is_refused() {
        assert!(name_is_storable("bracket.gcode.3mf"));
        assert!(name_is_storable("ブラケット v2.3mf"));

        // Path components, traversal and hidden files: the name is a
        // directory entry now, so none of these may be stored at all.
        assert!(!name_is_storable("../../etc/passwd.3mf"));
        assert!(!name_is_storable("sub/bracket.3mf"));
        assert!(!name_is_storable("sub\\bracket.3mf"));
        assert!(!name_is_storable(".hidden.3mf"));
        assert!(!name_is_storable("bracket\r\nDELE x.3mf"));
        assert!(!name_is_storable(" bracket.3mf"));
        assert!(!name_is_storable("bracket.3mf "));
        assert!(!name_is_storable(""));
        assert!(!name_is_storable(&format!("{}.3mf", "a".repeat(MAX_FILE_NAME))));
    }

    #[test]
    fn an_address_is_not_a_path() {
        let odd = owner_tag(&identity(Some("../root@kuas.ac.jp")));
        assert!(!odd.contains('/'));
        assert!(!odd.contains(".."));
        assert!(odd.len() <= MAX_OWNER_TAG);
    }

    #[test]
    fn an_identity_with_no_address_still_names_its_files() {
        // `auth.mode = "none"`, or a token that carried no e-mail. Not a
        // production shape, but it must not produce an empty prefix.
        let tag = owner_tag(&identity(None));
        assert!(!tag.is_empty());
        assert!(tag.len() <= MAX_OWNER_TAG);
        assert_eq!(stored_name(&tag, "bracket.3mf", 0), format!("{tag}/bracket.3mf"));
    }
}
