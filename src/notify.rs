//! E-mail notifications: the outbox, the templates, and the SES client.
//!
//! # Dormant (27 Nov 2026)
//!
//! Sending through SES is **switched off in the build** by
//! [`SES_AVAILABLE`]: nothing is queued or sent whatever
//! `notifications.enabled` says, the Settings card is not drawn, and the
//! switch's endpoint refuses to turn it on. Everything below (outbox,
//! templates, signer, drain) is kept and still compiled and tested, so
//! bringing it back is that one constant (and the switch in Settings).
//! While it is off the site's Outlook flow carries the e-mail instead.
//!
//! # Why this is HTTPS and not SMTP
//!
//! The Information Center does not permit outbound SMTP from the campus
//! network, and will not lend the university's own mail server to this.
//! Building an internal relay was quoted at over a million yen and no
//! earlier than next term. None of that is needed: Amazon SES accepts a
//! **signed HTTPS request on port 443**, which is the same egress the Pi
//! already uses to fetch Microsoft's signing keys. So the requirement is
//! met with a credential in `config.toml` and no new hole in anybody's
//! firewall.
//!
//! # Why the request is signed by hand
//!
//! `aws-sdk-sesv2` would do this in less code and drag roughly a hundred
//! and fifty crates behind it, onto a machine where every deploy
//! compiles on the Pi itself. SigV4 is one signing function against a
//! frozen specification, and everything it needs is already in the tree:
//! `sha2` from the upload de-duplicator, `ureq` from the JWKS fetch. The
//! one new dependency is `hmac`. The same trade as `tapo.rs`, for the
//! same reason.
//!
//! # The shape
//!
//! Nothing on a request path talks to Amazon. A handler calls
//! [`queue`], which writes a row; [`spawn_drain`] picks it up, sends it,
//! and stamps `sent_at`. A booking must never fail because SES did, and
//! a notification must survive the Pi's uplink having a bad minute —
//! migration 0018 has the full argument. Delivery is deliberately
//! **at-least-once**: the process can die between the send and the
//! stamp, and one duplicate e-mail is a far better failure than one
//! lost.

/// Whether this build may send e-mail through Amazon SES at all. `false`
/// keeps the whole notification path dormant (see the module docs); set
/// it to `true` to bring back the Settings switch and the sending.
pub const SES_AVAILABLE: bool = false;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, FixedOffset, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

use crate::config::NotificationConfig;
use crate::AppState;

type HmacSha256 = Hmac<Sha256>;

/// Japan Standard Time, as a fixed offset.
///
/// Every time in every notification is rendered in it, because the
/// reader is standing in Kyoto and a UTC timestamp in a "your booking
/// starts at" line is a booking somebody misses by nine hours. A fixed
/// offset rather than a timezone database because Japan has no daylight
/// saving and has not had any since 1951, so the whole of `chrono-tz`
/// would buy exactly nothing.
fn jst() -> FixedOffset {
    FixedOffset::east_opt(9 * 3600).expect("9h is a valid UTC offset")
}

/// Render an instant the way a person in the workshop reads one.
fn at(t: DateTime<Utc>) -> String {
    t.with_timezone(&jst()).format("%Y-%m-%d %H:%M").to_string()
}

/// How long a single HTTPS call to SES may take.
///
/// Short on purpose. A hung send holds the drain task, and every row
/// behind it, against a service whose normal answer is well under a
/// second; the retry is cheap and the queue is not.
const SEND_TIMEOUT: Duration = Duration::from_secs(20);

/// How often the abandoned/sent rows are pruned, in drain ticks.
const PRUNE_EVERY_TICKS: u64 = 120;

// ---------------------------------------------------------------------
// The outbox
// ---------------------------------------------------------------------

/// One message on its way to one person.
///
/// Built by a handler at the moment the thing happened and rendered
/// there too, rather than at send time: what was queued is what goes
/// out, even if the booking it describes has been changed by the time
/// the network comes back.
#[derive(Debug, Clone)]
pub struct Mail {
    /// The event vocabulary, shared with the audit log so the two can be
    /// read side by side, e.g. `reservation.approved`.
    pub kind: String,
    pub to_email: String,
    pub to_oid: Option<String>,
    pub subject: String,
    pub body: String,
    pub reservation_id: Option<Uuid>,
    pub printer_id: Option<String>,
}

/// Write one message to the outbox.
///
/// Every failure here is swallowed with a log line, deliberately. This
/// is called from inside request handlers whose job is to book a
/// machine, and a notification that could not be *queued* must not turn
/// a successful booking into a 500. The row is the record; if it could
/// not be written, the log is.
pub async fn queue(db: &PgPool, mail: Mail) {
    let result = sqlx::query(
        "INSERT INTO notifications
             (id, kind, to_email, to_oid, subject, body_text, reservation_id, printer_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(Uuid::new_v4())
    .bind(&mail.kind)
    .bind(mail.to_email.trim().to_lowercase())
    .bind(mail.to_oid.as_deref())
    .bind(&mail.subject)
    .bind(&mail.body)
    .bind(mail.reservation_id)
    .bind(mail.printer_id.as_deref())
    .execute(db)
    .await;

    match result {
        Ok(_) => tracing::debug!(kind = %mail.kind, to = %mail.to_email, "notification queued"),
        Err(e) => tracing::error!(
            kind = %mail.kind,
            to = %mail.to_email,
            error = %e,
            "could not queue notification"
        ),
    }
}

/// Queue the same message for several people, skipping anybody with no
/// usable address.
///
/// An address is all this can deliver to, so a recipient without one is
/// dropped here rather than becoming a row that fails eight times. That
/// is the ordinary state for somebody the directory has never seen, not
/// an error.
pub async fn queue_many(db: &PgPool, recipients: &[(String, Option<String>)], make: impl Fn(&str) -> Mail) {
    for (email, oid) in recipients {
        let email = email.trim();
        if email.is_empty() || !email.contains('@') {
            continue;
        }
        let mut mail = make(email);
        mail.to_email = email.to_string();
        mail.to_oid = oid.clone();
        queue(db, mail).await;
    }
}

// ---------------------------------------------------------------------
// The drain
// ---------------------------------------------------------------------

/// Backoff before attempt `n`, capped so a long outage does not push the
/// next try past the point anybody still cares.
fn backoff(attempts: i32) -> ChronoDuration {
    let minutes = match attempts {
        0 => 1,
        1 => 2,
        2 => 5,
        3 => 15,
        4 => 30,
        5 => 60,
        _ => 180,
    };
    ChronoDuration::minutes(minutes)
}

/// The task that actually sends. One per process.
///
/// It re-reads `enabled` every tick rather than capturing it, so the
/// settings-page switch takes effect without a restart — the same
/// arrangement as `files_enabled`. While it is off the queue is not
/// drained *and* is not filled (see [`AppState::notify`]), so switching
/// it on does not deliver a term's worth of stale mail at once.
pub fn spawn_drain(state: Arc<AppState>) {
    tokio::spawn(async move {
        let interval = Duration::from_secs(
            state.config.notifications.send_interval_seconds.max(5),
        );
        let mut ticks: u64 = 0;

        loop {
            tokio::time::sleep(interval).await;
            ticks += 1;

            if !state.notifications_enabled().await {
                continue;
            }

            let cfg = &state.config.notifications;
            let client = match SesClient::new(cfg) {
                Ok(c) => c,
                Err(e) => {
                    // Only reachable if the credential was emptied in
                    // the file by hand after startup validation passed.
                    tracing::error!(error = %e, "notifications are on but the SES client cannot be built");
                    continue;
                }
            };

            if let Err(e) = drain_once(&state.db, &client, cfg.max_attempts).await {
                tracing::warn!(error = %e, "notification drain failed");
            }

            if ticks % PRUNE_EVERY_TICKS == 0 {
                prune(&state.db, cfg.retention_days).await;
            }
        }
    });
}

/// Send everything that is due, oldest first.
async fn drain_once(db: &PgPool, client: &SesClient, max_attempts: i32) -> Result<()> {
    // A modest batch. The queue is drained every tick, and holding the
    // task on a hundred sequential HTTPS calls would delay the switch
    // being read as much as it would deliver.
    const BATCH: i64 = 25;

    let rows = sqlx::query(
        "SELECT id, kind, to_email, subject, body_text, attempts
           FROM notifications
          WHERE sent_at IS NULL
            AND failed_at IS NULL
            AND next_attempt_at <= NOW()
          ORDER BY created_at
          LIMIT $1",
    )
    .bind(BATCH)
    .fetch_all(db)
    .await
    .context("selecting due notifications")?;

    for row in rows {
        let id: Uuid = row.get("id");
        let kind: String = row.get("kind");
        let to: String = row.get("to_email");
        let subject: String = row.get("subject");
        let body: String = row.get("body_text");
        let attempts: i32 = row.get("attempts");

        // `ureq` is blocking, like the JWKS fetch and the Tapo handshake
        // it shares this pattern with.
        let sending = {
            let client = client.clone();
            let to = to.clone();
            let subject = subject.clone();
            let body = body.clone();
            tokio::task::spawn_blocking(move || client.send(&to, &subject, &body)).await
        };

        let outcome = match sending {
            Ok(inner) => inner,
            Err(join) => Err(anyhow::anyhow!("send task panicked: {join}")),
        };

        match outcome {
            Ok(provider_id) => {
                let stamped = sqlx::query(
                    "UPDATE notifications
                        SET sent_at = NOW(), attempts = attempts + 1, provider_id = $2,
                            last_error = NULL
                      WHERE id = $1",
                )
                .bind(id)
                .bind(&provider_id)
                .execute(db)
                .await;
                if let Err(e) = stamped {
                    // The message is gone and we could not record it.
                    // Loud, because the retry will now send it again.
                    tracing::error!(
                        %id, error = %e,
                        "notification sent but could not be stamped; it will be re-sent"
                    );
                } else {
                    tracing::info!(%id, kind = %kind, to = %to, provider_id = %provider_id, "notification sent");
                }
            }
            Err(e) => {
                let next = attempts + 1;
                let give_up = next >= max_attempts;
                let error = format!("{e:#}");
                let update = if give_up {
                    sqlx::query(
                        "UPDATE notifications
                            SET attempts = $2, failed_at = NOW(), last_error = $3
                          WHERE id = $1",
                    )
                } else {
                    sqlx::query(
                        "UPDATE notifications
                            SET attempts = $2, last_error = $3,
                                next_attempt_at = NOW() + ($4 || ' minutes')::interval
                          WHERE id = $1",
                    )
                };
                let update = update.bind(id).bind(next).bind(&error);
                let update = if give_up {
                    update
                } else {
                    update.bind(backoff(next).num_minutes().to_string())
                };

                if let Err(db_err) = update.execute(db).await {
                    tracing::error!(%id, error = %db_err, "could not record notification failure");
                }

                if give_up {
                    tracing::error!(
                        %id, kind = %kind, to = %to, attempts = next, error = %error,
                        "notification abandoned after the last attempt"
                    );
                } else {
                    tracing::warn!(%id, kind = %kind, attempts = next, error = %error, "notification send failed, will retry");
                }
            }
        }
    }

    Ok(())
}

/// Delete notifications older than the retention period.
///
/// 導入方針 5.1 asks for a defined retention period on everything kept
/// here, and this is a record of what somebody was told rather than
/// correspondence. Unsent rows are exempt whatever their age: a message
/// still owed to a person is not litter.
async fn prune(db: &PgPool, retention_days: i64) {
    if retention_days <= 0 {
        return;
    }
    let result = sqlx::query(
        "DELETE FROM notifications
          WHERE created_at < NOW() - ($1 || ' days')::interval
            AND (sent_at IS NOT NULL OR failed_at IS NOT NULL)",
    )
    .bind(retention_days.to_string())
    .execute(db)
    .await;

    match result {
        Ok(r) if r.rows_affected() > 0 => {
            tracing::info!(rows = r.rows_affected(), "pruned old notifications")
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "pruning notifications failed"),
    }
}

// ---------------------------------------------------------------------
// Amazon SES, signed by hand
// ---------------------------------------------------------------------

/// A configured SES sender. Cheap to clone — it is a few strings.
#[derive(Clone)]
pub struct SesClient {
    region: String,
    access_key_id: String,
    secret_access_key: String,
    from_header: String,
    reply_to: String,
    configuration_set: String,
}

impl SesClient {
    pub fn new(cfg: &NotificationConfig) -> Result<Self> {
        if cfg.aws_access_key_id.trim().is_empty() || cfg.aws_secret_access_key.trim().is_empty() {
            bail!("the SES credential is empty");
        }
        if cfg.from_address.trim().is_empty() {
            bail!("notifications.from_address is empty");
        }
        Ok(Self {
            region: cfg.aws_region.trim().to_string(),
            access_key_id: cfg.aws_access_key_id.trim().to_string(),
            secret_access_key: cfg.aws_secret_access_key.trim().to_string(),
            from_header: cfg.from_header(),
            reply_to: cfg.reply_to.trim().to_string(),
            configuration_set: cfg.configuration_set.trim().to_string(),
        })
    }

    fn host(&self) -> String {
        format!("email.{}.amazonaws.com", self.region)
    }

    /// Send one message. Blocking; call it from `spawn_blocking`.
    ///
    /// Returns SES's `MessageId`, which is what a bounce notification on
    /// the SNS topic is keyed by — without storing it, an operator
    /// holding a bounce cannot tell which of our rows it belongs to.
    pub fn send(&self, to: &str, subject: &str, body: &str) -> Result<String> {
        let mut payload = serde_json::json!({
            "FromEmailAddress": self.from_header,
            "Destination": { "ToAddresses": [to] },
            "Content": {
                "Simple": {
                    "Subject": { "Data": subject, "Charset": "UTF-8" },
                    "Body": { "Text": { "Data": body, "Charset": "UTF-8" } }
                }
            }
        });
        if !self.reply_to.is_empty() {
            payload["ReplyToAddresses"] = serde_json::json!([self.reply_to]);
        }
        // Left out when empty on purpose: SES then applies the
        // identity's *default* configuration set, which is how the live
        // account is arranged. That is the better shape — bounce and
        // complaint tracking is then enforced by SES rather than by
        // whatever this client remembered to ask for, and a sender
        // cannot opt out of being measured.
        if !self.configuration_set.is_empty() {
            payload["ConfigurationSetName"] = serde_json::json!(self.configuration_set);
        }

        let body_bytes = serde_json::to_vec(&payload).context("encoding the SES request")?;
        let host = self.host();
        let url = format!("https://{host}/v2/email/outbound-emails");
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let payload_hash = hex(&Sha256::digest(&body_bytes));

        let authorization = self.authorization(
            &host,
            "/v2/email/outbound-emails",
            &amz_date,
            &date_stamp,
            &payload_hash,
        )?;

        let response = ureq::post(&url)
            .timeout(SEND_TIMEOUT)
            .set("Content-Type", "application/json")
            .set("X-Amz-Date", &amz_date)
            .set("X-Amz-Content-Sha256", &payload_hash)
            .set("Authorization", &authorization)
            .send_bytes(&body_bytes);

        match response {
            Ok(ok) => {
                let value: serde_json::Value =
                    ok.into_json().context("reading the SES response")?;
                Ok(value
                    .get("MessageId")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string())
            }
            // SES puts the reason in the body, and it is the whole
            // value of the error: `AccessDenied` here almost always
            // means the From address does not match the
            // `ses:FromAddress` condition on the credential.
            Err(ureq::Error::Status(code, response)) => {
                let detail = response
                    .into_string()
                    .unwrap_or_else(|_| "<unreadable body>".to_string());
                bail!("SES answered {code}: {}", detail.trim())
            }
            Err(e) => bail!("could not reach SES: {e}"),
        }
    }

    /// Build the `Authorization` header for one request.
    ///
    /// AWS Signature Version 4, the plain POST case: no query string, a
    /// fixed set of four signed headers, and a SHA-256 of the body. The
    /// canonical request's header block must be sorted by lower-cased
    /// name, which the literal order below already is — do not reorder
    /// it without re-sorting `signed_headers` to match, or every request
    /// is rejected with a signature mismatch.
    fn authorization(
        &self,
        host: &str,
        path: &str,
        amz_date: &str,
        date_stamp: &str,
        payload_hash: &str,
    ) -> Result<String> {
        const ALGORITHM: &str = "AWS4-HMAC-SHA256";
        const SERVICE: &str = "ses";

        let signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date";
        let canonical_headers = format!(
            "content-type:application/json\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
        );
        let canonical_request = format!(
            "POST\n{path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );

        let scope = format!("{date_stamp}/{}/{SERVICE}/aws4_request", self.region);
        let string_to_sign = format!(
            "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
            hex(&Sha256::digest(canonical_request.as_bytes()))
        );

        let k_date = hmac(format!("AWS4{}", self.secret_access_key).as_bytes(), date_stamp.as_bytes())?;
        let k_region = hmac(&k_date, self.region.as_bytes())?;
        let k_service = hmac(&k_region, SERVICE.as_bytes())?;
        let k_signing = hmac(&k_service, b"aws4_request")?;
        let signature = hex(&hmac(&k_signing, string_to_sign.as_bytes())?);

        Ok(format!(
            "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key_id
        ))
    }
}

fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|e| anyhow::anyhow!("bad HMAC key: {e}"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

// ---------------------------------------------------------------------
// The messages themselves
// ---------------------------------------------------------------------

/// Every notification is written in **both languages, Japanese first**.
///
/// The interface is bilingual and `i18n.js` picks a language from the
/// browser, but an e-mail has no browser to ask and nothing stores a
/// person's preference. The alternatives were both worse: guessing from
/// the address is guessing, and sending only English to a Japanese
/// university is not a defensible default. Two short blocks separated by
/// a rule is what university systems here actually do, and it costs the
/// reader one line of scrolling.
///
/// The same rule as `i18n.js` applies to every string below: **change
/// one language and change the other in the same edit.** There is no
/// fallback here — an English-only notification is simply an
/// English-only notification, and nothing warns about it.
pub mod templates {
    use super::*;

    /// Join the Japanese and English halves with a rule between them.
    fn bilingual(ja: &str, en: &str, site: &str) -> String {
        let mut body = String::new();
        body.push_str(ja.trim());
        body.push_str("\n\n----------------------------------------\n\n");
        body.push_str(en.trim());
        if !site.trim().is_empty() {
            body.push_str("\n\n");
            body.push_str(site.trim());
        }
        body.push_str(
            "\n\n----------------------------------------\n\
             このメールは自動送信です。返信しないでください。\n\
             This is an automated message. Please do not reply.\n",
        );
        body
    }

    fn site_line(public_url: &str) -> String {
        if public_url.trim().is_empty() {
            String::new()
        } else {
            format!("Scipla3D: {}", public_url.trim_end_matches('/'))
        }
    }

    /// A slot, rendered the same way in both halves so the reader can
    /// match them up without reading either.
    fn slot(printer: &str, start: DateTime<Utc>, end: DateTime<Utc>) -> String {
        format!("{}  {} - {}", printer, at(start), at(end))
    }

    /// A new booking is waiting for an administrator.
    pub fn reservation_requested(
        public_url: &str,
        printer: &str,
        booker: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> (String, String) {
        let s = slot(printer, start, end);
        (
            format!("[Scipla3D] 承認待ちの予約 / Booking awaiting approval ({printer})"),
            bilingual(
                &format!(
                    "承認待ちの予約が1件あります。\n\n\
                     予約者: {booker}\n\
                     枠: {s}\n\n\
                     管理ページの「予約」タブから承認または却下してください。"
                ),
                &format!(
                    "A booking is waiting for approval.\n\n\
                     Booked by: {booker}\n\
                     Slot: {s}\n\n\
                     Approve or refuse it from the Reservations tab of the admin page."
                ),
                &site_line(public_url),
            ),
        )
    }

    /// A booking was approved.
    pub fn reservation_approved(
        public_url: &str,
        printer: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> (String, String) {
        let s = slot(printer, start, end);
        (
            format!("[Scipla3D] 予約が承認されました / Booking approved ({printer})"),
            bilingual(
                &format!(
                    "予約が承認されました。\n\n\
                     枠: {s}\n\n\
                     開始時刻になったら、機体の前でサイトの予約カードの「プリンタの前にいます」を押してください。"
                ),
                &format!(
                    "Your booking has been approved.\n\n\
                     Slot: {s}\n\n\
                     When your slot starts, press \"I am at the printer\" on your booking on \
                     the site, at the machine."
                ),
                &site_line(public_url),
            ),
        )
    }

    /// A booking was refused, or an administrator voided it.
    pub fn reservation_refused(
        public_url: &str,
        printer: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        voided: bool,
    ) -> (String, String) {
        let s = slot(printer, start, end);
        let (ja_head, en_head) = if voided {
            ("予約が取り消されました。", "Your booking has been cancelled by an administrator.")
        } else {
            ("予約が却下されました。", "Your booking was not approved.")
        };
        (
            format!("[Scipla3D] 予約について / About your booking ({printer})"),
            bilingual(
                &format!("{ja_head}\n\n枠: {s}\n\n別の時間帯で予約を取り直すことができます。"),
                &format!("{en_head}\n\nSlot: {s}\n\nYou can book another slot at any time."),
                &site_line(public_url),
            ),
        )
    }

    /// The sentence about the mains, or nothing.
    ///
    /// Only on a machine this system switched on, which is a booking
    /// somebody checked into. The power-off is queued behind the hotend
    /// interlock, so it says "once it has cooled" rather than claiming
    /// the switch has already moved.
    fn power_tail(powering_off: bool) -> (&'static str, &'static str) {
        if powering_off {
            (
                "\n\n電源は冷却が終わりしだい自動で切れます。造形物や道具を片付けてください。",
                "\n\nThe power switches off on its own once the machine has cooled. Please clear \
                 the plate and tidy up.",
            )
        } else {
            ("", "")
        }
    }

    /// An unused booking was given back by the idle sweep.
    pub fn reservation_released(
        public_url: &str,
        printer: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        idle_minutes: i64,
        powering_off: bool,
    ) -> (String, String) {
        let s = slot(printer, start, end);
        let (ja_power, en_power) = power_tail(powering_off);
        (
            format!("[Scipla3D] 未使用の予約を解放しました / Unused booking released ({printer})"),
            bilingual(
                &format!(
                    "プリンタが{idle_minutes}分間使用されなかったため、予約を解放しました。\n\n\
                     枠: {s}\n\n\
                     この機体は再び予約可能です。引き続き使用する場合は予約を取り直してください。\
                     {ja_power}"
                ),
                &format!(
                    "The machine was not used for {idle_minutes} minutes, so the booking was released.\n\n\
                     Slot: {s}\n\n\
                     The machine is bookable again. Book it once more if you still need it.\
                     {en_power}"
                ),
                &site_line(public_url),
            ),
        )
    }

    /// A slot somebody checked into was closed with the machine idle —
    /// `reservations.auto_release_idle` ran out mid-slot. The booking is
    /// `completed`, because it was used; the **report is not**, which is
    /// the one thing this letter exists to say to somebody who has
    /// already walked away from the machine.
    pub fn reservation_idle_completed(
        public_url: &str,
        printer: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        idle_minutes: i64,
        powering_off: bool,
    ) -> (String, String) {
        let s = slot(printer, start, end);
        let (ja_power, en_power) = power_tail(powering_off);
        (
            format!("[Scipla3D] 予約を終了しました / Booking closed ({printer})"),
            bilingual(
                &format!(
                    "プリンタが{idle_minutes}分間使用されなかったため、予約を終了しました。\n\n\
                     枠: {s}\n\n\
                     この枠は使用済みとして記録しています。\
                     使用報告がまだ登録されていませんので、サイトから登録してください。\
                     報告を登録するまで受付は閉じません。{ja_power}"
                ),
                &format!(
                    "The machine was not used for {idle_minutes} minutes, so the booking was \
                     closed.\n\n\
                     Slot: {s}\n\n\
                     The slot is recorded as used, but no completion report has been filed yet. \
                     Please register one on the site. It stays open until you do.{en_power}"
                ),
                &site_line(public_url),
            ),
        )
    }

    /// The slot simply ran out on a machine somebody had checked into,
    /// with nothing printing. An ordinary session that ended; the only
    /// outstanding thing is §1.3's report.
    ///
    /// Its sibling is [`reservation_out_of_time`], which is the same
    /// moment on a machine that *was* printing and therefore had a job
    /// stopped under it.
    pub fn reservation_slot_completed(
        public_url: &str,
        printer: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        powering_off: bool,
    ) -> (String, String) {
        let s = slot(printer, start, end);
        let (ja_power, en_power) = power_tail(powering_off);
        (
            format!("[Scipla3D] 予約が終了しました / Your booking has ended ({printer})"),
            bilingual(
                &format!(
                    "予約していた時間が終了しました。印刷中ではなかったため、\
                     そのまま使用済みとして記録しています。\n\n\
                     枠: {s}\n\n\
                     使用報告がまだ登録されていませんので、サイトから登録してください。\
                     報告を登録するまで受付は閉じません。{ja_power}"
                ),
                &format!(
                    "Your booked time has ended. Nothing was printing, so the slot is simply \
                     recorded as used.\n\n\
                     Slot: {s}\n\n\
                     No completion report has been filed yet. Please register one on the site. \
                     It stays open until you do.{en_power}"
                ),
                &site_line(public_url),
            ),
        )
    }

    /// The slot ran out with nobody ever having checked in. Sibling of
    /// [`reservation_released`], which is the same sweep acting on an
    /// idle machine mid-slot; this one is the whole window gone by.
    pub fn reservation_unused(
        public_url: &str,
        printer: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> (String, String) {
        let s = slot(printer, start, end);
        (
            format!("[Scipla3D] 未使用のまま予約が終了しました / Booking went unused ({printer})"),
            bilingual(
                &format!(
                    "チェックインがないまま枠の時間が終了したため、予約を終了しました。\n\n                     枠: {s}\n\n                     機体の電源は入っていません。引き続き使用する場合は予約を取り直してください。"
                ),
                &format!(
                    "The slot ended with no check-in, so the booking was closed as unused.\n\n                     Slot: {s}\n\n                     The machine was never switched on. Book it again if you still need it."
                ),
                &site_line(public_url),
            ),
        )
    }

    /// The slot ran out on a machine somebody had checked into: the
    /// print is stopped and the mains go off once the hotend is cool.
    pub fn reservation_out_of_time(
        public_url: &str,
        printer: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        stopped_print: bool,
    ) -> (String, String) {
        let s = slot(printer, start, end);
        let (ja_tail, en_tail) = if stopped_print {
            (
                "印刷は停止しました。造形物をプレートから取り外し、機器まわりを片付けてください。\n                 電源は冷却後に自動で切れます。",
                "The print was stopped. Please take it off the plate and tidy up around the                  machine; the power switches off on its own once it has cooled.",
            )
        } else {
            (
                "機器は次の予約者のために解放されました。電源は冷却後に自動で切れます。",
                "The machine has been released for whoever has it next; the power switches off                  on its own once it has cooled.",
            )
        };
        (
            format!("[Scipla3D] 予約時間が終了しました / Your booking ran out of time ({printer})"),
            bilingual(
                &format!("予約していた時間が終了しました。\n\n枠: {s}\n\n{ja_tail}"),
                &format!("Your booked time has run out.\n\nSlot: {s}\n\n{en_tail}"),
                &site_line(public_url),
            ),
        )
    }

    /// Somebody asked for more time.
    pub fn extension_requested(
        public_url: &str,
        printer: &str,
        booker: &str,
        new_end: DateTime<Utc>,
    ) -> (String, String) {
        (
            format!("[Scipla3D] 延長申請 / Extension requested ({printer})"),
            bilingual(
                &format!(
                    "予約の延長申請が1件あります。\n\n\
                     予約者: {booker}\n\
                     機体: {printer}\n\
                     希望終了時刻: {}\n\n\
                     管理ページの承認待ち一覧から許可または却下してください。",
                    at(new_end)
                ),
                &format!(
                    "An extension has been requested.\n\n\
                     Booked by: {booker}\n\
                     Printer: {printer}\n\
                     Requested end: {}\n\n\
                     Grant or refuse it from the approval queue on the admin page.",
                    at(new_end)
                ),
                &site_line(public_url),
            ),
        )
    }

    /// An extension was granted or refused.
    pub fn extension_decided(
        public_url: &str,
        printer: &str,
        end: DateTime<Utc>,
        granted: bool,
    ) -> (String, String) {
        let (ja, en) = if granted {
            (
                format!(
                    "延長が許可されました。\n\n\
                     機体: {printer}\n\
                     新しい終了時刻: {}",
                    at(end)
                ),
                format!(
                    "Your extension was granted.\n\n\
                     Printer: {printer}\n\
                     New end time: {}",
                    at(end)
                ),
            )
        } else {
            (
                format!(
                    "延長は許可されませんでした。\n\n\
                     機体: {printer}\n\
                     終了時刻: {}\n\n\
                     時間内にプリントが終わらない場合は、機体の前で操作してください。",
                    at(end)
                ),
                format!(
                    "Your extension was not granted.\n\n\
                     Printer: {printer}\n\
                     Slot still ends: {}\n\n\
                     If the print will not finish in time, see to it at the machine.",
                    at(end)
                ),
            )
        };
        (
            format!("[Scipla3D] 延長申請の結果 / Extension decision ({printer})"),
            bilingual(&ja, &en, &site_line(public_url)),
        )
    }

    /// Somebody was added to a booking.
    pub fn member_added(
        public_url: &str,
        printer: &str,
        owner: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> (String, String) {
        let s = slot(printer, start, end);
        (
            format!("[Scipla3D] 予約が共有されました / A booking was shared with you ({printer})"),
            bilingual(
                &format!(
                    "{owner} さんがあなたと予約を共有しました。\n\n\
                     枠: {s}\n\n\
                     この枠の間、一時停止・再開・停止・ライト・プリンタからの問い合わせへの応答が可能です。"
                ),
                &format!(
                    "{owner} has shared a booking with you.\n\n\
                     Slot: {s}\n\n\
                     For the length of the slot you can pause, resume, stop, switch the lights, \
                     and answer questions the printer asks."
                ),
                &site_line(public_url),
            ),
        )
    }

    /// A fault was reported against a machine.
    pub fn incident_reported(
        public_url: &str,
        printer: &str,
        reporter: &str,
        kind: &str,
        note: &str,
    ) -> (String, String) {
        let note_ja = if note.trim().is_empty() { "(記載なし)" } else { note.trim() };
        let note_en = if note.trim().is_empty() { "(none given)" } else { note.trim() };
        (
            format!("[Scipla3D] 不具合報告 / Fault reported ({printer})"),
            bilingual(
                &format!(
                    "プリンタの不具合が報告されました。\n\n\
                     機体: {printer}\n\
                     報告者: {reporter}\n\
                     種別: {kind}\n\
                     内容: {note_ja}"
                ),
                &format!(
                    "A fault has been reported.\n\n\
                     Printer: {printer}\n\
                     Reported by: {reporter}\n\
                     Kind: {kind}\n\
                     Note: {note_en}"
                ),
                &site_line(public_url),
            ),
        )
    }

    /// A reported fault was closed.
    ///
    /// Names the administrator who closed it. "Somebody dealt with it"
    /// and "Yamada-sensei dealt with it" are different things to be
    /// told, and the person who bothered to file the report is the one
    /// being answered.
    pub fn incident_resolved(
        public_url: &str,
        printer: &str,
        resolution: &str,
        closed_by: &str,
    ) -> (String, String) {
        let text_ja = if resolution.trim().is_empty() { "(記載なし)" } else { resolution.trim() };
        let text_en = if resolution.trim().is_empty() { "(none given)" } else { resolution.trim() };
        let by_ja = if closed_by.trim().is_empty() {
            String::new()
        } else {
            format!("対応者: {}\n", closed_by.trim())
        };
        let by_en = if closed_by.trim().is_empty() {
            String::new()
        } else {
            format!("Closed by: {}\n", closed_by.trim())
        };
        (
            format!("[Scipla3D] 不具合が解決しました / Fault resolved ({printer})"),
            bilingual(
                &format!(
                    "報告いただいた不具合は解決済みとして処理されました。\n\n\
                     機体: {printer}\n\
                     {by_ja}\
                     対応内容: {text_ja}\n\n\
                     サイト上の「不具合の報告」でも「対応済み」と表示されます。"
                ),
                &format!(
                    "The fault you reported has been closed.\n\n\
                     Printer: {printer}\n\
                     {by_en}\
                     What was done: {text_en}\n\n\
                     It now shows as Closed under \"Your fault reports\" on the site."
                ),
                &site_line(public_url),
            ),
        )
    }

    /// One summary for a batch of bookings an administrator made for
    /// somebody else.
    ///
    /// One message for the whole batch rather than one per slot: a class
    /// booked across five machines and four days is twenty e-mails
    /// saying the same thing, and twenty is not more informative than
    /// one — it is less, because nobody reads the twentieth.
    pub fn reservations_booked_for(
        public_url: &str,
        booked_by: &str,
        slots: &[(String, DateTime<Utc>, DateTime<Utc>)],
    ) -> (String, String) {
        let listed: Vec<String> = slots
            .iter()
            .map(|(printer, start, end)| format!("  {}", slot(printer, *start, *end)))
            .collect();
        let listed = listed.join("\n");
        let count = slots.len();
        (
            format!("[Scipla3D] 予約が登録されました / Bookings made for you ({count})"),
            bilingual(
                &format!(
                    "管理者があなたの名前で{count}件の予約を登録しました。\n\n\
                     登録者: {booked_by}\n\n\
                     枠:\n{listed}\n\n\
                     いずれも承認済みです。開始時刻になったら、機体の前でサイトの予約カードの\
                     「プリンタの前にいます」を押してください。"
                ),
                &format!(
                    "An administrator has made {count} booking(s) in your name.\n\n\
                     Booked by: {booked_by}\n\n\
                     Slots:\n{listed}\n\n\
                     All of them are approved. When a slot starts, press \"I am at the \
                     printer\" on the booking on the site, at the machine."
                ),
                &site_line(public_url),
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    /// The published SigV4 test vector, which is the only way to know
    /// the signer is right without a live credential: AWS documents this
    /// exact key, date, region and service alongside the expected
    /// signing key. If this fails, every request is rejected with a
    /// signature mismatch and no amount of reading the SES response will
    /// say why.
    #[test]
    fn sigv4_signing_key_matches_the_published_vector() {
        let secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
        let k_date = hmac(format!("AWS4{secret}").as_bytes(), b"20150830").unwrap();
        let k_region = hmac(&k_date, b"us-east-1").unwrap();
        let k_service = hmac(&k_region, b"iam").unwrap();
        let k_signing = hmac(&k_service, b"aws4_request").unwrap();
        assert_eq!(
            hex(&k_signing),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
    }

    #[test]
    fn hex_is_lower_case_and_padded() {
        assert_eq!(hex(&[0x00, 0x0f, 0xff]), "000fff");
    }

    /// The backoff must never go backwards, or a failing message would
    /// be retried harder the longer it fails.
    #[test]
    fn backoff_is_monotonic_and_capped() {
        let mut last = ChronoDuration::zero();
        for n in 0..12 {
            let d = backoff(n);
            assert!(d >= last, "backoff went backwards at attempt {n}");
            assert!(d <= ChronoDuration::hours(3));
            last = d;
        }
    }

    /// Both halves must be present, in that order, whatever else the
    /// template does — the whole bilingual contract in one assertion.
    #[test]
    fn every_message_carries_both_languages() {
        let start = Utc.with_ymd_and_hms(2026, 9, 10, 1, 0, 0).unwrap();
        let end = Utc.with_ymd_and_hms(2026, 9, 10, 4, 0, 0).unwrap();
        let (subject, body) =
            templates::reservation_approved("https://example.org", "printer-01", start, end);

        assert!(subject.contains("予約") && subject.contains("Booking"));
        let ja = body.find("承認されました").expect("Japanese half missing");
        let en = body.find("has been approved").expect("English half missing");
        assert!(ja < en, "Japanese must come first");
        assert!(body.contains("自動送信") && body.contains("automated message"));
    }

    /// Times are rendered in JST, because the reader is in Kyoto. 01:00
    /// UTC is 10:00 the same morning there, and a slot line that says
    /// 01:00 is a booking somebody misses.
    #[test]
    fn times_are_rendered_in_jst() {
        let t = Utc.with_ymd_and_hms(2026, 9, 10, 1, 0, 0).unwrap();
        assert_eq!(at(t), "2026-09-10 10:00");
    }

    /// A recipient with no usable address is dropped rather than queued,
    /// since an address is the only thing this can deliver to.
    #[test]
    fn from_header_is_name_and_address_or_bare_address() {
        let mut cfg = NotificationConfig {
            from_address: "noreply@example.org".into(),
            from_name: "Scipla3D".into(),
            ..Default::default()
        };
        assert_eq!(cfg.from_header(), "Scipla3D <noreply@example.org>");
        cfg.from_name = "  ".into();
        assert_eq!(cfg.from_header(), "noreply@example.org");
    }
}
