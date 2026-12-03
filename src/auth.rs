//! Authentication and authorisation.
//!
//! 導入方針 4.2 and 7.1 draw a hard line: the identity provider proves
//! *who* the caller is, and this application decides *what* they may do.
//! So identity resolution is swappable (`auth.mode`) while the
//! permission check — `Identity::is_admin` — is always ours.
//!
//! Modes:
//!   * `proxy` — behind the Entra ID authentication proxy. Identity is
//!               the **Microsoft-signed `id_token`** it forwards, and
//!               nothing else. Production, since 28 August 2026. Written
//!               `"header"` in an older `config.toml`; still accepted.
//!   * `none`  — no auth; everyone is `auth.dev_identity` and an admin.
//!               Local development only.
//!
//! ## The `X-Forwarded-*` identity headers are not read
//!
//! They used to be: `X-Forwarded-Email` was the identity, and the signed
//! token was layered on top of it as an improvement with the headers
//! kept as a cross-check and a fallback. That is finished. Three reasons,
//! in order of how much they cost:
//!
//! 1. **A header is a claim; a token is a proof.** The headers were only
//!    ever as trustworthy as the arrangement in front of them — the auth
//!    proxy overwriting them, the `geo` block and `ufw` keeping everyone
//!    else off 443, and nobody ever editing `proxy_set_header` wrongly.
//!    Anyone who reached the port could set `X-Forwarded-Email` and *be*
//!    that person. That was a documented, deliberately-accepted risk and
//!    the reason the allow-list was three lines rather than a subnet.
//!    It is now simply not a risk: a request without a valid signature
//!    names nobody.
//! 2. **The fallback made one person two people.** Under it,
//!    `Identity::name` was the e-mail address, while every normal
//!    request stored the Entra `oid` — so the same human appeared in the
//!    ledger, on reservations and in `admin_links` under two different
//!    keys depending on which path their request took. That is a
//!    correctness bug waiting for somebody to book a machine on the
//!    wrong one.
//! 3. **The cross-check was never a control.** A token/header
//!    disagreement was logged and the token won regardless, which is
//!    the right resolution and makes the comparison worth nothing.
//!
//! What it cost is worth writing down, because it is real: an operator
//! can no longer `curl` the API over the VPN by naming themselves in a
//! header. There is no way to hand this server an identity except by
//! signing in to Microsoft. Local development uses `mode = "none"`;
//! on the live machine, the answers are `psql` and `journalctl`.
//!
//! ## What replaces the fallback
//!
//! The fallback existed for one real failure: Microsoft's key server
//! being unreachable when we needed a key. [`crate::token`] now keeps
//! the key set on disk between runs, so a restart during an outage
//! starts with the keys it had rather than with none — which was the
//! only case where degrading to a header actually kept the site up. When
//! a key genuinely cannot be obtained the answer is **503**, not 401:
//! that is our fault, not the caller's, and telling a legitimate user
//! their credential is bad would send them round the login loop for it.
//!
//! No route, handler or query below cares which mode produced the
//! identity; they are all written against `Identity`.

use axum::{
    extract::{ConnectInfo, FromRequestParts, Request, State},
    http::{request::Parts, HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{net::SocketAddr, sync::Arc};

use crate::config::AuthMode;
use crate::AppState;

/// The authenticated caller, attached to every request by
/// [`middleware`] and pulled back out by the extractors below.
#[derive(Debug, Clone)]
pub struct Identity {
    /// Durable identifier, stored on reservations and in the audit log.
    /// The Entra `oid` when a token was validated — stable across a
    /// rename, which an e-mail address is not; the e-mail address when
    /// only headers were available; `auth.dev_identity` in `none` mode.
    pub name: String,
    pub email: Option<String>,
    /// Human display name, e.g. "YAMADA Taro". Only ever
    /// present from a validated token — the `X-Forwarded-*` headers do
    /// not carry it. `None` otherwise; the UI then shows the e-mail.
    pub display_name: Option<String>,
    pub is_admin: bool,
    /// Best-effort caller address, for the audit log.
    pub remote_ip: String,
}

/// Extractor for any authenticated caller.
impl<S: Send + Sync> FromRequestParts<S> for Identity {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Identity>().cloned().ok_or_else(|| {
            // Only reachable if a route is mounted outside the auth
            // middleware, which is a wiring bug, not a client error.
            tracing::error!("Identity extractor used on a route without the auth middleware");
            (StatusCode::INTERNAL_SERVER_ERROR, "auth not configured").into_response()
        })
    }
}

/// Extractor that additionally requires admin rights, returning 403
/// otherwise. Putting it in a handler's signature is what makes an
/// endpoint admin-only.
#[derive(Debug, Clone)]
pub struct AdminIdentity(pub Identity);

impl<S: Send + Sync> FromRequestParts<S> for AdminIdentity {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let identity = Identity::from_request_parts(parts, state).await?;
        if identity.is_admin {
            Ok(AdminIdentity(identity))
        } else {
            tracing::warn!(
                identity = %identity.name,
                path = %parts.uri.path(),
                "rejected non-admin request to an admin endpoint"
            );
            Err((
                StatusCode::FORBIDDEN,
                "This action requires administrator rights.",
            )
                .into_response())
        }
    }
}

/// Resolves the caller's identity and rejects the request if it cannot.
pub async fn middleware(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    let cfg = &state.config.auth;
    let headers = req.headers().clone();
    let remote_ip = client_ip(&headers, &peer);

    let identity = match cfg.mode {
        AuthMode::None => Identity {
            name: cfg.dev_identity.clone(),
            email: None,
            display_name: None,
            is_admin: true,
            remote_ip,
        },

        AuthMode::Proxy => {
            // The identity is a signature, but the request still has to
            // have come from the tunnel. This is a backstop, not the
            // control — see the note on `trusted_proxies` in
            // config.example.toml — and it is cheap.
            if !cfg.trusted_proxies.is_empty() {
                let peer_ip = peer.ip().to_string();
                if !cfg.trusted_proxies.iter().any(|p| p == &peer_ip) {
                    tracing::warn!(
                        peer = %peer_ip,
                        "rejected request from an untrusted peer in proxy auth mode"
                    );
                    return (StatusCode::FORBIDDEN, "Requests must arrive via the authentication proxy.")
                        .into_response();
                }
            }

            // Config refuses to start without the tenant and client, so
            // this is a wiring bug rather than a deployment state — but
            // it must not silently become "everybody is anonymous".
            let Some(validator) = state.token_validator.as_ref() else {
                tracing::error!("proxy auth mode with no token validator built");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Authentication is not configured on this server.",
                )
                    .into_response();
            };

            // TEMPORARY (Oct 2026) — guest view, see docs/TEMP-GUEST-VIEW.md.
            if let Some(guest) = guest_identity(&headers, &remote_ip) {
                if !matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD) {
                    tracing::info!(ip = %remote_ip, method = %req.method(), path = %req.uri().path(),
                        "refused a write from the guest view");
                    return (StatusCode::FORBIDDEN, "This is a view-only page. Nothing can be changed from here.")
                        .into_response();
                }
                req.extensions_mut().insert(guest);
                return next.run(req).await;
            }

            let Some(token) = bearer_token(&headers, &cfg.token_header) else {
                tracing::warn!(
                    ip = %remote_ip,
                    header = %cfg.token_header,
                    "no bearer token on a request in proxy auth mode (is nginx passing \
                     Authorization through?)"
                );
                return (
                    StatusCode::UNAUTHORIZED,
                    "No authenticated identity was supplied by the authentication server.",
                )
                    .into_response();
            };

            match validator.validate(&token).await {
                Ok(claims) => identity_from_token(claims, remote_ip),
                // Checked, and it failed. The caller's problem.
                Err(crate::token::TokenError::Forged(why)) => {
                    tracing::warn!(%why, ip = %remote_ip, "rejected a forged/invalid bearer token");
                    return (
                        StatusCode::UNAUTHORIZED,
                        "The authentication token was rejected.",
                    )
                        .into_response();
                }
                // Could not be checked at all. Ours. 401 here would tell
                // a legitimate user their credential was bad and bounce
                // them through the login for a fault at our end; 503
                // says what is true and invites them to come back.
                Err(crate::token::TokenError::Unverifiable(why)) => {
                    tracing::error!(
                        %why,
                        "cannot reach Microsoft's signing keys, and there is no cached set to \
                         fall back on; refusing rather than guessing who the caller is"
                    );
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        [(axum::http::header::RETRY_AFTER, "30")],
                        "Sign-in cannot be verified at the moment. Please try again shortly.",
                    )
                        .into_response();
                }
            }
        }
    };

    // Somebody signed in, so the directory now knows their address, their
    // object id and their name together (migration 0015). Recorded here
    // rather than on any particular feature's path because that is the
    // whole point: an address typed into the share box, the admin list or
    // the booking dialog resolves to a person if they have *ever* been on
    // the site, not if they have used the feature it was typed into.
    //
    // Behind a cache, so this is a hashmap read on every request but the
    // first one each person makes after a restart.
    state.note_person(&identity).await;

    // One place decides. `none` mode has already said "everyone", and
    // `resolve_admin` leaves that alone; every other identity is
    // measured against the operator's list and the `oid` behind it, and
    // an address on the list that has just proved which `oid` answers to
    // it is recorded on the way past.
    let identity = state.resolve_admin(identity).await;

    req.extensions_mut().insert(identity);
    next.run(req).await
}

// ---------------------------------------------------------------------
// TEMPORARY (Oct 2026) — guest view, see docs/TEMP-GUEST-VIEW.md.
//
// The guest vhost on Azure (a hostname of its own) sets
// `X-Scipla3d-Guest: <key>` and drops `Authorization`; every other vhost
// blanks that header. The key lives in /etc/scipla3d/guest.key, read on
// every request so deleting the file switches guests off with no
// restart. A guest is never an admin, never written to `people`, and
// may only GET/HEAD — enforced in `middleware` above as well as nginx.
// ---------------------------------------------------------------------

const GUEST_KEY_PATH: &str = "/etc/scipla3d/guest.key";

fn guest_identity(headers: &HeaderMap, remote_ip: &str) -> Option<Identity> {
    let sent = headers.get("x-scipla3d-guest")?.to_str().ok()?.trim();
    if sent.is_empty() {
        return None;
    }
    let key = std::fs::read_to_string(GUEST_KEY_PATH).ok()?;
    let key = key.trim();
    // Constant-time compare; both are short ASCII.
    if key.len() < 32 || key.len() != sent.len() {
        return None;
    }
    let diff = key.bytes().zip(sent.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b));
    (diff == 0).then(|| Identity {
        name: "guest".to_string(),
        email: None,
        display_name: Some("Guest (view only)".to_string()),
        is_admin: false,
        remote_ip: remote_ip.to_string(),
    })
}

// ---------------------------------------------------------------------
// mode = "proxy" — the signed id_token, and nothing else
// ---------------------------------------------------------------------

/// The bearer token out of the configured header, `Bearer ` stripped.
fn bearer_token(headers: &HeaderMap, header_name: &str) -> Option<String> {
    let raw = headers.get(header_name)?.to_str().ok()?.trim();
    // "Authorization: Bearer <jwt>", case-insensitive scheme. A bare
    // token with no scheme is accepted too, since a custom header might
    // carry it that way.
    let tok = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .unwrap_or(raw)
        .trim();
    (!tok.is_empty()).then(|| tok.to_owned())
}

/// Build an identity from validated token claims.
///
/// The `oid` is the stored identifier — it survives a rename, which an
/// e-mail address does not — and the token's `name` is the display name
/// no header ever carried.
fn identity_from_token(claims: crate::token::TokenClaims, remote_ip: String) -> Identity {
    let email = claims.email.clone().or_else(|| claims.preferred_username.clone());

    // Stable id, best available: oid, then sub, then the e-mail. oid is
    // the one that survives a rename, which is the whole reason this is
    // read from the token rather than from an address.
    let id = claims
        .oid
        .clone()
        .or_else(|| claims.sub.clone())
        .or_else(|| email.clone())
        .unwrap_or_else(|| "unknown".to_string());

    // Admin rights are settled in the middleware, against `AppState` —
    // the list in `auth.admins` is only half the answer, the other half
    // being the `oid` recorded in `admin_links`.
    Identity {
        name: id,
        email,
        display_name: claims.name,
        is_admin: false,
        remote_ip,
    }
}

// ---------------------------------------------------------------------

/// Caller address for logging: the left-most `X-Forwarded-For` entry if
/// a proxy set one, otherwise the socket peer.
fn client_ip(headers: &HeaderMap, peer: &SocketAddr) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| peer.ip().to_string())
}
