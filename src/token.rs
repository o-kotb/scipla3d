//! Validating the Entra ID `id_token` the auth proxy forwards.
//!
//! In `auth.mode = "proxy"` this is **the** identity: the token is
//! signed by Microsoft, so who the caller is does not depend on the
//! proxy's header hygiene, on our firewall, or on anybody's discipline
//! about `proxy_set_header`. The `X-Forwarded-*` headers used to be a
//! second source and are no longer read at all — see `auth.rs` for why
//! that was worth giving up.
//!
//! Four design points, and the last two are what make it safe to have
//! no fallback:
//!
//! * **`exp` is not enforced.** The auth proxy is the session authority:
//!   it refreshes tokens and only forwards a request for a live session.
//!   A token that is cryptographically authentic but a little past its
//!   84-minute expiry must still name the user, not sign them out — real
//!   re-authentication is the proxy's job, not ours. We check the
//!   signature, audience and issuer strictly and log staleness.
//!
//! * **A key we cannot check is not a key we reject.** If the signing
//!   key for a token cannot be obtained at all,
//!   [`validate`](TokenValidator::validate) returns
//!   [`TokenError::Unverifiable`] and the caller answers 503 — "ask me
//!   again" — rather than 401, which would tell a legitimate user their
//!   credential was bad and send them round the login loop for a fault
//!   at our end. Only a token we *can* check and that *fails* is
//!   [`TokenError::Forged`].
//!
//! * **The key set is kept on disk** (`auth.jwks_cache_path`). Entra
//!   signing keys live for years and Microsoft publishes the next one
//!   long before it uses it, so a copy written last month is worth
//!   enormously more than an empty cache. This matters here specifically:
//!   the whole stack is built to come back from a power cut with nobody
//!   present, and without a cache a Pi that finished booting before its
//!   uplink was up would answer 503 to everything until Microsoft became
//!   reachable. Restored keys are usable but marked *not current*, so a
//!   token naming a key that is not among them still sends us to look.
//!
//! * **Microsoft is asked at most once a minute, by at most one task.**
//!   Two separate limits, because they fail differently. A [`Mutex`]
//!   makes refreshes single-file, so a burst of a hundred requests
//!   carrying an unknown `kid` produces one fetch and ninety-nine
//!   waiters, not a hundred sockets. And [`REFRESH_COOLDOWN`] is a floor
//!   between *attempts* — not between successes — so an outage cannot
//!   turn every incoming request into another call to an endpoint that
//!   is already failing. In the steady state the count is one fetch per
//!   process lifetime: a cached key set that contains the token's `kid`
//!   never touches the network at all.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

/// How long a key set fetched in this process counts as current. Within
/// it, a `kid` that is not in the set is a forged key id rather than a
/// rotation we have missed.
const KEYSET_TTL: Duration = Duration::from_secs(300);

/// The floor between two *attempts* to reach Microsoft, successful or
/// not. This is the rate limit that matters: without it, an outage plus
/// a stream of requests would mean one outbound call per request.
const REFRESH_COOLDOWN: Duration = Duration::from_secs(60);

/// Give up on a slow key server rather than holding a request open.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// The claims we read out of a validated token. Everything is optional
/// because a tenant can be configured to omit any of them; the caller
/// decides what to do when a field it wants is missing.
#[derive(Debug, Clone, Deserialize)]
pub struct TokenClaims {
    /// Stable object id, unique in the tenant and unchanging across a
    /// rename. This is the identifier worth storing.
    pub oid: Option<String>,
    pub email: Option<String>,
    pub preferred_username: Option<String>,
    /// Display name, e.g. "YAMADA Taro". The one thing
    /// the `X-Forwarded-*` headers never carried.
    pub name: Option<String>,
    /// Subject — stable per user per app. A fallback id if `oid` is absent.
    pub sub: Option<String>,
    #[serde(default)]
    pub exp: i64,
}

/// Why a token was not turned into an identity.
pub enum TokenError {
    /// Cryptographically rejected: wrong signature, audience or issuer,
    /// or malformed. A forged or misdirected token. Refuse the request.
    Forged(String),
    /// Could not be checked either way — no current key set could be
    /// obtained. Our fault, not the caller's: answer 503, not 401.
    Unverifiable(String),
}

/// One RSA signing key, in the shape Microsoft publishes it and the
/// shape we write to disk. Kept as the raw components rather than as a
/// [`DecodingKey`], because a `DecodingKey` cannot be taken apart again.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawJwk {
    kid: String,
    n: String,
    e: String,
    #[serde(default)]
    kty: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct JwkSet {
    keys: Vec<RawJwk>,
}

struct Jwks {
    keys: HashMap<String, DecodingKey>,
    /// When this set was fetched from Microsoft **in this process**.
    ///
    /// `None` means it was restored from disk: the keys work, and a hit
    /// on one is as good as any other hit, but we have not spoken to the
    /// key server, so a miss must not be called forged.
    fetched: Option<Instant>,
}

impl Jwks {
    fn is_current(&self) -> bool {
        self.fetched.is_some_and(|t| t.elapsed() <= KEYSET_TTL)
    }
}

/// The result of looking a `kid` up against the cached key set.
enum KeyLookup {
    Found(DecodingKey),
    /// Current key set held, `kid` not in it — a forged key id.
    Unknown,
    /// No current key set could be obtained — cannot judge the token.
    Unavailable,
}

pub struct TokenValidator {
    issuer: String,
    audience: String,
    jwks_url: String,
    leeway: u64,
    /// Where the key set is kept between runs. `None` disables it.
    cache_path: Option<PathBuf>,
    jwks: RwLock<Option<Jwks>>,
    /// Held across a fetch, so only one is ever in flight, and carrying
    /// when one was last *attempted*, so a failing key server is asked
    /// at most once per [`REFRESH_COOLDOWN`] however many requests
    /// arrive.
    refresh_gate: Mutex<Option<Instant>>,
}

impl TokenValidator {
    /// Build a validator for one tenant/app, restoring the key set from
    /// disk if one was left there by a previous run.
    ///
    /// The issuer and JWKS URL are the well-known v2.0 endpoints — the
    /// id_token this validates is a v2.0 token (the app authorises
    /// through `/oauth2/v2.0/authorize`), so its `iss` is
    /// `…/{tenant}/v2.0`, not the v1.0 `sts.windows.net` form the
    /// *access* token uses.
    pub fn new(tenant_id: &str, client_id: &str, leeway: u64, cache_path: Option<PathBuf>) -> Arc<Self> {
        let restored = cache_path.as_deref().and_then(Self::load_cache);

        Arc::new(Self {
            issuer: format!("https://login.microsoftonline.com/{tenant_id}/v2.0"),
            audience: client_id.to_string(),
            jwks_url: format!(
                "https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
            ),
            leeway,
            cache_path,
            // `fetched: None` — usable, but not evidence of what
            // Microsoft is publishing right now.
            jwks: RwLock::new(restored.map(|keys| Jwks { keys, fetched: None })),
            refresh_gate: Mutex::new(None),
        })
    }

    // -----------------------------------------------------------------
    // The on-disk copy
    // -----------------------------------------------------------------

    /// Read the key set left by a previous run. Every failure is a
    /// shrug: a missing, unreadable or corrupt cache just means we start
    /// the way we always used to, by asking Microsoft.
    fn load_cache(path: &Path) -> Option<HashMap<String, DecodingKey>> {
        let raw = std::fs::read(path).ok()?;
        let set: JwkSet = serde_json::from_slice(&raw).ok()?;
        let keys = decode_keys(&set.keys);
        if keys.is_empty() {
            tracing::warn!(path = %path.display(), "cached Entra key set held no usable keys");
            return None;
        }
        tracing::info!(
            path = %path.display(), keys = keys.len(),
            "restored Entra signing keys from disk (will be refreshed on the first key miss)"
        );
        Some(keys)
    }

    /// Write the key set for the next run.
    ///
    /// Temp file plus rename, so a crash or a full disk cannot leave a
    /// half-written file that the next start would read as corrupt and
    /// discard — which would silently give back the property this whole
    /// cache exists for.
    ///
    /// Best-effort throughout: failing to write the cache must never
    /// fail the request that triggered the fetch.
    fn save_cache(path: &Path, keys: &[RawJwk]) {
        let body = match serde_json::to_vec_pretty(&JwkSet { keys: keys.to_vec() }) {
            Ok(body) => body,
            Err(e) => {
                tracing::warn!(error = %e, "could not serialise the Entra key set");
                return;
            }
        };

        let tmp = path.with_extension("json.tmp");
        if let Err(e) = std::fs::write(&tmp, &body) {
            tracing::warn!(error = %e, path = %tmp.display(), "could not write the Entra key cache");
            return;
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            tracing::warn!(error = %e, path = %path.display(), "could not install the Entra key cache");
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        tracing::debug!(path = %path.display(), keys = keys.len(), "Entra key cache written");
    }

    // -----------------------------------------------------------------
    // Fetching
    // -----------------------------------------------------------------

    /// Blocking fetch + parse of the tenant's signing keys. Called only
    /// from a blocking context (see [`fetch_and_store`](Self::fetch_and_store)).
    fn fetch_keys(url: &str) -> anyhow::Result<Vec<RawJwk>> {
        let set: JwkSet = ureq::get(url).timeout(FETCH_TIMEOUT).call()?.into_json()?;
        if decode_keys(&set.keys).is_empty() {
            anyhow::bail!("JWKS response carried no usable RSA keys");
        }
        Ok(set.keys)
    }

    /// Fetch the current keys, replace the cache, and write them to disk.
    ///
    /// Assumes the caller holds `refresh_gate` — everything that reaches
    /// it does.
    async fn fetch_and_store(&self) -> anyhow::Result<()> {
        let url = self.jwks_url.clone();
        let raw = tokio::task::spawn_blocking(move || Self::fetch_keys(&url)).await??;

        let keys = decode_keys(&raw);
        let n = keys.len();
        *self.jwks.write().await = Some(Jwks {
            keys,
            fetched: Some(Instant::now()),
        });

        if let Some(path) = self.cache_path.as_deref() {
            let path = path.to_owned();
            // Off the async threads: this is a file write, and it is not
            // on the request's critical path either way.
            tokio::task::spawn_blocking(move || Self::save_cache(&path, &raw));
        }

        tracing::info!(keys = n, "loaded Entra signing keys");
        Ok(())
    }

    /// Warm the cache at startup.
    ///
    /// Worth doing even when a set was restored from disk: it turns the
    /// restored keys into current ones, so the first token naming a
    /// rotated `kid` is judged rather than deferred. It is spawned in
    /// the background, so a slow or unreachable key server delays
    /// nothing.
    pub async fn refresh(&self) -> anyhow::Result<()> {
        let mut gate = self.refresh_gate.lock().await;
        *gate = Some(Instant::now());
        self.fetch_and_store().await
    }

    // -----------------------------------------------------------------
    // Looking a key up
    // -----------------------------------------------------------------

    /// The decoding key for a `kid`.
    ///
    /// Microsoft rotates keys, so a `kid` we have not cached is a reason
    /// to go and look — but only if our view of the key set is not
    /// already current, and only if we have not just tried. The outcome
    /// distinguishes the two ways a lookup can come up empty, because
    /// they must be treated differently:
    ///
    /// * [`KeyLookup::Unknown`] — we hold a **current** key set and the
    ///   `kid` is not in it. The token names a key Microsoft is not
    ///   publishing: forged. Reject.
    /// * [`KeyLookup::Unavailable`] — we could not obtain a current key
    ///   set at all (never loaded, restored from disk and not yet
    ///   confirmed, or a refresh we needed failed or was rate-limited).
    ///   We cannot judge the token.
    async fn key_for(&self, kid: &str) -> KeyLookup {
        // Fast path, and the one taken by essentially every request:
        // cached hit, no lock, no network.
        {
            let held = self.jwks.read().await;
            if let Some(jwks) = held.as_ref() {
                if let Some(key) = jwks.keys.get(kid) {
                    return KeyLookup::Found(key.clone());
                }
                if jwks.is_current() {
                    // We fetched recently and the kid is not there, so
                    // our view of the key set is current: the kid is
                    // bogus. No point asking again.
                    return KeyLookup::Unknown;
                }
            }
        }

        // A miss against a set that is stale, restored from disk, or
        // absent. Queue up behind whoever may already be fetching.
        let mut gate = self.refresh_gate.lock().await;

        // Somebody else may have refreshed while we waited for the lock.
        // Re-ask before spending a request of our own.
        {
            let held = self.jwks.read().await;
            if let Some(jwks) = held.as_ref() {
                if let Some(key) = jwks.keys.get(kid) {
                    return KeyLookup::Found(key.clone());
                }
                if jwks.is_current() {
                    return KeyLookup::Unknown;
                }
            }
        }

        if let Some(last) = *gate {
            if last.elapsed() < REFRESH_COOLDOWN {
                // Asked too recently. Saying "unavailable" here is the
                // honest answer *and* the safe one: it degrades to a 503
                // rather than calling a token forged on the strength of
                // a key set we know is out of date.
                tracing::debug!(
                    kid,
                    since_last_attempt_s = last.elapsed().as_secs(),
                    "not refetching the Entra key set yet"
                );
                return KeyLookup::Unavailable;
            }
        }

        *gate = Some(Instant::now());
        match self.fetch_and_store().await {
            Ok(()) => {
                let held = self.jwks.read().await;
                match held.as_ref().and_then(|j| j.keys.get(kid).cloned()) {
                    // Fresh key set, still absent → genuinely unknown key.
                    Some(key) => KeyLookup::Found(key),
                    None => KeyLookup::Unknown,
                }
            }
            Err(e) => {
                // Could not refresh. Whether we hold an old key set or
                // none, the kid could be a rotation we simply could not
                // fetch, so it must not be called forged.
                tracing::warn!(error = %e, kid, "JWKS refresh failed on a key miss");
                KeyLookup::Unavailable
            }
        }
    }

    /// Validate a bearer token and return its claims, or say why not.
    pub async fn validate(&self, token: &str) -> Result<TokenClaims, TokenError> {
        let header =
            decode_header(token).map_err(|e| TokenError::Forged(format!("bad JWT header: {e}")))?;
        if header.alg != Algorithm::RS256 {
            return Err(TokenError::Forged(format!(
                "unexpected signing algorithm {:?}",
                header.alg
            )));
        }
        let Some(kid) = header.kid else {
            return Err(TokenError::Forged("token carries no key id".into()));
        };

        let key = match self.key_for(&kid).await {
            KeyLookup::Found(k) => k,
            // Current key set, kid absent → the token names a key that is
            // not Microsoft's. Forged.
            KeyLookup::Unknown => {
                return Err(TokenError::Forged(format!("unknown signing key id {kid}")));
            }
            // Could not obtain a current key set → cannot judge.
            KeyLookup::Unavailable => {
                return Err(TokenError::Unverifiable(format!(
                    "no signing key set available to check kid {kid}"
                )));
            }
        };

        let mut v = Validation::new(Algorithm::RS256);
        v.set_audience(&[&self.audience]);
        v.set_issuer(&[&self.issuer]);
        v.leeway = self.leeway;
        // See the module docs: the proxy owns session freshness.
        v.validate_exp = false;
        v.validate_nbf = true;

        match decode::<TokenClaims>(token, &key, &v) {
            Ok(data) => {
                // We have a key and the token verified against it, so any
                // remaining problem is the token's, not ours.
                let claims = data.claims;
                let now = chrono::Utc::now().timestamp();
                if claims.exp != 0 && claims.exp < now {
                    tracing::debug!(
                        expired_by_s = now - claims.exp,
                        "accepted an authentic but expired id_token (proxy is the session authority)"
                    );
                }
                Ok(claims)
            }
            // We had the key and it still failed: wrong signature,
            // audience, issuer or shape. That is a forged or misdirected
            // token, not a transient fault.
            Err(e) => Err(TokenError::Forged(e.to_string())),
        }
    }
}

/// Turn published JWKs into usable decoding keys, skipping anything that
/// is not an RSA key we can parse. A key set that yields none is treated
/// as no key set at all by both callers.
fn decode_keys(raw: &[RawJwk]) -> HashMap<String, DecodingKey> {
    let mut map = HashMap::new();
    for k in raw {
        if !k.kty.is_empty() && k.kty != "RSA" {
            continue;
        }
        if let Ok(dk) = DecodingKey::from_rsa_components(&k.n, &k.e) {
            map.insert(k.kid.clone(), dk);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    // A real Entra JWK, shape-wise: the fields we read, with a modulus
    // long enough for `from_rsa_components` to accept.
    fn sample() -> Vec<RawJwk> {
        vec![RawJwk {
            kid: "kid-one".into(),
            n: "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1Wl\
                UzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDpre\
                cbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_\
                7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBI\
                Y2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU\
                7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw".into(),
            e: "AQAB".into(),
            kty: "RSA".into(),
        }]
    }

    #[test]
    fn only_rsa_keys_we_can_parse_become_decoding_keys() {
        assert_eq!(decode_keys(&sample()).len(), 1);

        // An EC key in the set is skipped, not fatal: Microsoft is free
        // to publish key types we do not use.
        let mut mixed = sample();
        mixed.push(RawJwk { kid: "ec".into(), n: "x".into(), e: "y".into(), kty: "EC".into() });
        let keys = decode_keys(&mixed);
        assert_eq!(keys.len(), 1);
        assert!(keys.contains_key("kid-one"));
    }

    // The whole point of the disk cache: a process that starts with no
    // route to Microsoft still holds the keys the last one fetched.
    #[test]
    fn the_key_set_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("scipla3d-jwks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("jwks.json");

        TokenValidator::save_cache(&path, &sample());
        let restored = TokenValidator::load_cache(&path).expect("restored");
        assert!(restored.contains_key("kid-one"));

        // Rubbish on disk is a shrug, not a crash: we simply start the
        // way we always used to, by asking Microsoft.
        std::fs::write(&path, b"{ not json").unwrap();
        assert!(TokenValidator::load_cache(&path).is_none());

        // So is a valid file with nothing usable in it.
        std::fs::write(&path, br#"{"keys":[]}"#).unwrap();
        assert!(TokenValidator::load_cache(&path).is_none());

        assert!(TokenValidator::load_cache(&dir.join("absent.json")).is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    // Restored keys are usable, but they are not evidence of what
    // Microsoft is publishing right now — so a token naming a key they
    // do not hold must send us to look, not be called forged.
    #[test]
    fn restored_keys_are_usable_but_not_current() {
        let restored = Jwks { keys: decode_keys(&sample()), fetched: None };
        assert!(!restored.is_current());

        let fetched = Jwks { keys: decode_keys(&sample()), fetched: Some(Instant::now()) };
        assert!(fetched.is_current());
    }
}
