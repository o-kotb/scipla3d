//! HTTP surface.
//!
//! Everything is served on one port: static frontend, `/api/*` and
//! `/ws`. 補足資料 item 4 asks for a single port to be opened from the
//! Azure web server to this machine, and one process makes that easy to
//! state and easy to firewall.

pub mod admin;
pub mod files;
pub mod incidents;
pub mod me;
pub mod people;
pub mod plugs;
pub mod printers;
pub mod reservations;
pub mod ws;

use axum::{
    extract::DefaultBodyLimit,
    http::StatusCode,
    routing::{any, delete, get, post, put},
    Router,
};
use std::sync::Arc;
use tower_http::services::{ServeDir, ServeFile};

use crate::AppState;

pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    let static_dir = state.config.static_dir();
    tracing::info!(path = %static_dir.display(), "serving frontend");

    let frontend = ServeDir::new(&static_dir)
        .append_index_html_on_directories(true)
        .fallback(ServeFile::new(static_dir.join("index.html")));

    Router::new()
        // --- identity -------------------------------------------------
        .route("/api/me", get(me::whoami))
        // Who answers to an address? One address per call, exact match,
        // for the forms that name people by address — sharing a booking,
        // the admin list, booking a machine for somebody. See
        // routes/people.rs for why this is open to every caller.
        .route("/api/people", get(people::lookup))
        // The whole directory, admin-only: the suggestions behind
        // "Reservation under" in the booking dialog.
        .route("/api/admin/people", get(people::list))
        // --- reservations ---------------------------------------------
        .route(
            "/api/reservations",
            get(reservations::list).post(reservations::create),
        )
        // Static before dynamic: axum's router already prefers a literal
        // segment over a parameter, but keeping them adjacent makes the
        // pairing visible.
        .route("/api/reservations/settings", get(reservations::settings))
        // The caller's own bookings, a page at a time: the Reservations
        // tab on the student page. The same ledger `/api/admin/...`
        // serves, narrowed to whoever is asking — see `mine_page` for
        // why it is its own route rather than a parameter on that one.
        .route("/api/reservations/mine", get(reservations::mine_page))
        // PUT is the administrator's verdict on a booking; DELETE is the
        // booker giving their own slot back. Neither removes the row —
        // the ledger is the record of who had which machine.
        .route(
            "/api/reservations/{id}",
            put(reservations::update_status).delete(reservations::cancel),
        )
        // More time on a slot you already have. POST asks; PUT on
        // `/extension` is the administrator ruling on the ask, and only
        // exists while reservations.auto_approve is off.
        .route("/api/reservations/{id}/extend", post(reservations::extend))
        .route(
            "/api/reservations/{id}/extension",
            put(reservations::decide_extension),
        )
        // Sharing the printer controls — not the files — for the length
        // of the slot. DELETE carries the address in its body rather
        // than the path: an e-mail address in a URL segment has to be
        // escaped by every caller, and one that is not turns into a
        // routing puzzle instead of a 404.
        .route(
            "/api/reservations/{id}/members",
            post(reservations::add_member).delete(reservations::remove_member),
        )
        // The two ends of a slot: scanning the code on the machine to
        // start it, and saying afterwards how it went
        // (KUAS_3D_Printer_Requirements §1.2 and §1.3).
        .route(
            "/api/reservations/{id}/checkin",
            post(reservations::check_in),
        )
        .route(
            "/api/reservations/{id}/complete",
            post(reservations::complete).layer(DefaultBodyLimit::max(photo_limit(&state))),
        )
        .route("/api/reservations/{id}/photo", get(reservations::photo))
        // Put the idle-release countdown back to the top. The card shows
        // the countdown while one is running and this is the button
        // beside it — for the slot being used in ways the machine does
        // not report.
        .route(
            "/api/reservations/{id}/idle-reset",
            post(reservations::idle_reset),
        )
        // --- fault reports (§1.4) -------------------------------------
        // Anyone signed in may report; only an administrator may close a
        // report or take a machine out of service.
        .route(
            "/api/incidents",
            get(incidents::list).post(incidents::report),
        )
        // The caller's own reports, a page at a time: the Fault reports
        // tab on the student page. `list` above is the live view every
        // page polls; this is the history, and the split is the one the
        // reservations pair makes.
        .route("/api/incidents/mine", get(incidents::mine_page))
        .route("/api/incidents/{id}", put(incidents::resolve))
        // The whole history of what went wrong, paged and filtered in
        // PostgreSQL — the Fault reports tab. `/api/incidents` above is
        // the live view every page polls; this is the ledger, and the
        // split is the same one the reservations tab makes.
        .route("/api/admin/incidents", get(incidents::admin_page))
        // Really removing one, for the rows this system's own drills
        // leave behind. A report somebody made is closed, not deleted —
        // see `incidents::admin_delete`.
        .route("/api/admin/incidents/{id}", delete(incidents::admin_delete))
        // --- printers -------------------------------------------------
        .route("/api/printers", get(printers::list))
        // The whole ledger, a page at a time, filtered and counted in
        // PostgreSQL. Separate from the shared list above because the
        // two answer different questions: that one is "what is happening
        // now" and is bounded to a live window; this is "what has ever
        // happened" and is what the Reservations tab draws.
        .route("/api/admin/reservations", get(reservations::admin_page))
        // And removing one from it outright — the only operation here
        // that destroys a row rather than closing it. Admin-only, and
        // refused on a booking that is running: see `admin_delete`.
        .route(
            "/api/admin/reservations/{id}",
            delete(reservations::admin_delete),
        )
        // Moving a booking: the operator's correction, as against the
        // owner's extension request. Refused on a booking that already
        // has an actual end — see `admin_set_times`.
        .route(
            "/api/admin/reservations/{id}/times",
            put(reservations::admin_set_times),
        )
        // One press, many bookings: a grid of printers by days, for a
        // class or a maintenance morning. Admin-only, and it creates
        // approved slots whatever `auto_approve` says — the queue exists
        // so an administrator decides, and this is one deciding. See the
        // handler for why conflicts are skipped and reported rather than
        // fatal.
        .route(
            "/api/admin/reservations/bulk",
            post(reservations::bulk_create),
        )
        // --- fleet administration (the layout editor) -----------------
        .route(
            "/api/admin/printers",
            get(printers::admin_list).put(printers::admin_replace),
        )
        // The models the editor offers. Served so the dropdown and the
        // server's own validation cannot disagree.
        .route("/api/admin/printer-models", get(printers::admin_models))
        // --- the settings page ----------------------------------------
        // Who may administer the system. Sent and replaced whole, never
        // as a diff; see routes/admin.rs.
        .route(
            "/api/admin/administrators",
            get(admin::list_admins).put(admin::replace_admins),
        )
        // Automatic approval, and whether a booker may set their own
        // slot length.
        .route(
            "/api/admin/reservation-rules",
            get(admin::reservation_rules).put(admin::update_reservation_rules),
        )
        // Whether the system sends e-mail at all, and what the outbox
        // looks like. Same shape as the file-upload switch below.
        .route(
            "/api/admin/notifications",
            get(admin::notifications).put(admin::update_notifications),
        )
        // --- printer control ------------------------------------------
        // PUT for the idempotent settings (a light is on or off, a fan
        // is at a percentage); POST for the one-shot actions on the
        // machine's current state.
        .route("/api/printers/{id}/telemetry", get(printers::telemetry))
        // A live picture of the chamber. The response body holds the
        // camera open; closing it is what disconnects the printer.
        .route("/api/printers/{id}/camera", get(printers::camera))
        // The same camera as video, for the machines whose stream can be
        // repackaged instead of re-encoded. Far cheaper; see camera.rs.
        .route("/api/printers/{id}/camera.mp4", get(printers::camera_video))
        .route("/api/printers/{id}/light", put(printers::light))
        .route("/api/printers/{id}/pause", post(printers::pause))
        .route("/api/printers/{id}/resume", post(printers::resume))
        .route("/api/printers/{id}/stop", post(printers::stop))
        .route("/api/printers/{id}/refresh", post(printers::refresh))
        .route("/api/printers/{id}/speed", put(printers::speed))
        .route("/api/printers/{id}/fan", put(printers::fan))
        .route("/api/printers/{id}/temperature", put(printers::temperature))
        .route("/api/printers/{id}/home", post(printers::home))
        .route("/api/printers/{id}/move", post(printers::move_axis))
        .route("/api/printers/{id}/extrude", post(printers::extrude))
        .route("/api/printers/{id}/filament", post(printers::filament))
        .route("/api/printers/{id}/clear-error", post(printers::clear_error))
        // Pressing a button on the dialog the printer itself is showing.
        .route("/api/printers/{id}/dialog", post(printers::dialog))
        .route("/api/printers/{id}/xcam", put(printers::xcam))
        // Admin-only, deliberately without a button: see the handler.
        .route("/api/printers/{id}/recording", put(printers::recording))
        // Out of service, and back again (§1.4).
        .route(
            "/api/printers/{id}/maintenance",
            put(incidents::set_maintenance),
        )
        // The label that goes on the front of the machine (§1.2).
        // --- starting a print from an uploaded file -------------------
        // Off unless files.enabled; see routes/files.rs for why that
        // switch exists.
        .route("/api/printers/{id}/print", post(files::print))
        .route(
            "/api/printers/{id}/storage",
            get(files::storage).delete(files::storage_delete),
        )
        // --- the file spool -------------------------------------------
        .route(
            "/api/files",
            get(files::list).post(files::upload).layer(
                // Bodies this large are the whole point of the route and
                // a disaster on any other, so the limit is raised here
                // and nowhere else. A little headroom over the
                // configured maximum, so that an upload of exactly the
                // limit is refused by the handler — which can explain
                // itself — rather than by the body reader, which cannot.
                DefaultBodyLimit::max(upload_limit(&state)),
            ),
        )
        .route("/api/files/{id}", delete(files::delete))
        .route(
            "/api/files/{id}/plates/{plate}/thumbnail",
            get(files::thumbnail),
        )
        .route(
            "/api/admin/files",
            get(files::admin_settings).put(files::admin_update_settings),
        )
        // --- smart plugs ----------------------------------------------
        // Reading the fleet is open to every authenticated caller;
        // switching mains power is administrator-only, gated in the
        // handler. See routes/plugs.rs.
        .route("/api/plugs", get(plugs::list))
        .route("/api/plugs/{id}/power", post(plugs::power))
        // --- telemetry ------------------------------------------------
        .route("/ws", get(ws::handler))
        // A mistyped API path must not fall through to the frontend and
        // answer with 200 and a page of HTML — that turns a typo into a
        // confusing debugging session.
        .route(
            "/api/{*rest}",
            any(|| async { (StatusCode::NOT_FOUND, "No such API endpoint.") }),
        )
        // --- frontend -------------------------------------------------
        .fallback_service(frontend)
}

/// The body limit for a completion form: the photo limit plus room for
/// the envelope, the outcome, the weight and the notes.
///
/// Raised on that one route and nowhere else, exactly as the upload
/// limit is — a body this size is the point of these two and a denial of
/// service on any other.
fn photo_limit(state: &Arc<AppState>) -> usize {
    const ENVELOPE: u64 = 64 * 1024;
    state
        .config
        .reservations
        .photo_max_mb
        .saturating_mul(1024 * 1024)
        .saturating_add(ENVELOPE)
        .try_into()
        .unwrap_or(usize::MAX)
}

/// The multipart body limit: the configured maximum plus room for the
/// multipart envelope and a generous filename.
fn upload_limit(state: &Arc<AppState>) -> usize {
    const ENVELOPE: u64 = 64 * 1024;
    state
        .config
        .files
        .max_size_bytes()
        .saturating_add(ENVELOPE)
        .try_into()
        .unwrap_or(usize::MAX)
}
