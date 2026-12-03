//! `GET /api/me` — who the caller is, and what the UI should let them do.
//!
//! The frontend calls this on load instead of guarding itself with a
//! password in JavaScript. Under Entra ID (`auth.mode = "proxy"`) the
//! answer comes straight from the identity provider, so the student ID
//! field disappears from the booking form entirely.
//!
//! This is a convenience for rendering only. Every endpoint re-checks
//! permissions server-side; hiding a button is not a security control.

use axum::{extract::State, Json};
use serde::Serialize;
use std::sync::Arc;

use crate::auth::Identity;
use crate::config::AuthMode;
use crate::AppState;

#[derive(Serialize)]
pub struct Me {
    /// Identity recorded on reservations and in the operation log. The
    /// Entra `oid` when the token is validated — an opaque GUID, not for
    /// showing to people; use `display_name` or `email` for that.
    pub identity: String,
    pub email: Option<String>,
    /// Human name from the validated token, when there is one. The UI
    /// shows this in preference to `identity` and `email`.
    pub display_name: Option<String>,
    pub is_admin: bool,
    /// True when the identity provider vouches for `identity`, so the
    /// booking form should use it rather than asking for a student ID.
    /// False only in `none` mode — in `proxy` mode the value comes from
    /// a Microsoft-signed token, which is as authoritative as it gets.
    pub identity_is_authoritative: bool,
    /// False when `auth.mode = "none"`. The UI uses this to avoid
    /// showing a signed-in-as name that nobody actually signed in with.
    pub auth_required: bool,
}

pub async fn whoami(State(state): State<Arc<AppState>>, identity: Identity) -> Json<Me> {
    Json(Me {
        identity: identity.name,
        email: identity.email,
        display_name: identity.display_name,
        is_admin: identity.is_admin,
        identity_is_authoritative: state.config.auth.mode == AuthMode::Proxy,
        auth_required: state.config.auth.mode != AuthMode::None,
    })
}
