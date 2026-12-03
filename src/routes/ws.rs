//! `GET /ws` — live telemetry fan-out.
//!
//! Every printer monitor publishes JSON onto one broadcast channel; each
//! connected browser gets a subscription to it. The socket is
//! send-only: printer commands go through the REST endpoints, where the
//! permission check and the operation log live.
//!
//! Note for the Information Center: this endpoint needs a WebSocket
//! upgrade to pass through the Azure reverse proxy (導入方針 3, step 6).

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::Response,
};
use futures::{sink::SinkExt, stream::StreamExt};
use std::sync::Arc;

use crate::auth::Identity;
use crate::AppState;

pub async fn handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    identity: Identity,
) -> Response {
    ws.on_upgrade(move |socket| pump(socket, state, identity))
}

async fn pump(socket: WebSocket, state: Arc<AppState>, identity: Identity) {
    tracing::debug!(identity = %identity.name, "telemetry subscriber connected");

    let (mut sender, mut receiver) = socket.split();
    // Subscribe *before* reading the snapshot, so an update landing
    // between the two is delivered rather than dropped. The worst case
    // is a duplicate frame, which is idempotent for the client.
    let mut telemetry = state.telemetry_tx.subscribe();

    // Opening burst: everything currently known. Without this a page
    // load shows empty panels until each printer next says something —
    // which for an idle P1 can be a long wait, and for a printer that is
    // switched off is forever.
    for frame in state.telemetry_frames().await {
        if sender.send(Message::Text(frame.into())).await.is_err() {
            return;
        }
    }

    // And anything on its way to a printer's SD card right now. A file
    // takes tens of seconds to cross the printers' Wi-Fi, so a page
    // opened during a transfer — or reloaded after the proxy dropped
    // the socket — would otherwise show a printer sitting idle while
    // its plate is being loaded. See `transfer.rs`.
    for frame in state.transfers.frames().await {
        if sender.send(Message::Text(frame.into())).await.is_err() {
            return;
        }
    }

    // And the mains plugs. The power toggle sits in the printer's own
    // control panel, so without this it would draw blank until the next
    // plug poll — 15 seconds of a switch that looks broken. Reading a
    // plug's state is open to every authenticated caller, exactly as
    // telemetry is; switching one is not, and goes through
    // `POST /api/plugs/{id}/power`.
    for frame in state.plugs.frames().await {
        if sender.send(Message::Text(frame.into())).await.is_err() {
            return;
        }
    }

    loop {
        tokio::select! {
            // Telemetry to push out.
            message = telemetry.recv() => match message {
                Ok(json) => {
                    if sender.send(Message::Text(json.into())).await.is_err() {
                        break; // client went away
                    }
                }
                // A slow client fell behind the broadcast buffer. Its
                // next update supersedes whatever it missed, so keep going.
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    tracing::debug!(identity = %identity.name, skipped = n, "telemetry subscriber lagged");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },

            // Drain anything the client sends so close frames and pings
            // are handled instead of piling up in the socket buffer.
            incoming = receiver.next() => match incoming {
                Some(Ok(Message::Close(_))) | None => break,
                Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
        }
    }

    tracing::debug!(identity = %identity.name, "telemetry subscriber disconnected");
}
