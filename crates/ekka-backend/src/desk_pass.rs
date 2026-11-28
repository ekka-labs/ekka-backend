//! The adapter's EKKA desk pass (`backend_gateway.signin` mode
//! `ekka_desk_pass.v1`).
//!
//! A pass is a short-lived token for the gateway that Govern issues for ONE
//! admitted operation, in exchange for that operation's own Gate Token and a
//! proof that the caller is this installation's adapter. It takes the place
//! of the sign-in service's client secret where there is none.
//!
//! The exchange (RFC 8693) is one POST of a form to `<issuer>/token`:
//! - `subject_token`: the operation's `SIGNED_GATE_TOKEN` envelope, the JSON
//!   the `X-EKKA-Gate-Token` header carried, base64-decoded and otherwise
//!   byte for byte (`token::GateToken`);
//! - `audience`: the gateway's registered id (`signin.gateway_id`);
//! - `client_assertion`: an RFC 7523 JWT signed ES256 with this
//!   installation's key. `iss` and `sub` are `adapter/<installation id>`,
//!   `aud` is `<issuer>/token`, `jti` is random for each assertion, `exp` is
//!   150 s ahead, `ekka_gateway_id` is the audience and `ekka_gate_token_id`
//!   is the Gate Token's `token_id`. Its header names the key by its RFC 7638
//!   thumbprint.
//!
//! What never happens:
//! - an exchange for a call that was not admitted: only the driver asks, for
//!   an admitted call, with that call's Gate Token;
//! - a fallback: this mode is the only sign-in the running adapter has, so a
//!   refused or failed exchange is the call's answer and nothing reaches the
//!   gateway;
//! - a retry of a refusal (400, 401, 403, 409): the same proof would be
//!   refused again. Only an issuer that answered nothing usable (503, another
//!   status, no answer) is asked again, twice, each time with a new
//!   assertion;
//! - a pass used for another Gate Token: a pass is kept in memory only, by
//!   the id of the Gate Token it was issued for, and used again only for that
//!   id, until [`PASS_EARLY`] before the earlier of its own expiry and the
//!   Gate Token's;
//! - a secret in a log line or an error: not the pass, the assertion, the
//!   envelope or the key. A refusal is logged by its HTTP status and Govern's
//!   `code` and `reason`, each only when it is one plain word.
//!
//! THE KEY FILE (`signin.key_path`), read once at start: an unencrypted
//! PKCS#8 PEM (`BEGIN PRIVATE KEY`) holding a P-256 key with its public key,
//! as OpenSSL's `genpkey` and rcgen write it. It is refused, and the adapter
//! does not start, unless it is a regular file (a symlink is refused, and it
//! is opened without following one), owned by this process's user, and
//! closed to group and others (mode 0600 or 0400).

use std::collections::HashMap;
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine as _;
use chrono::Utc;
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::signin::{capped, http_client, RETRY_BACKOFF};
use crate::token::GateToken;

pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const SUBJECT_TOKEN_TYPE: &str = "urn:ekka:params:oauth:token-type:gate-token";
pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// How long an assertion is good for: the middle of the 300 s Govern
/// accepts, so the adapter's clock and Govern's may each be 150 s off.
pub const ASSERTION_LIFETIME_SECONDS: i64 = 150;
/// How long before it ends a kept pass is no longer used.
pub const PASS_EARLY: Duration = Duration::from_secs(30);
/// The most passes kept at once, one per Gate Token.
const MAX_HELD: usize = 64;
/// A key file larger than this is refused unread.
const MAX_KEY_FILE: u64 = 4096;
/// How long one request to the token endpoint may take.
const TIMEOUT: Duration = Duration::from_secs(10);
/// The longest pass accepted, and so the longest header it becomes.
const MAX_PASS: usize = 16 * 1024;
const TRACE_TARGET: &str = "ekka.backend.desk_pass";

// Built from two parts so this source file never holds a whole PEM marker.
const PEM_BEGIN: &str = concat!("-----BEGIN ", "PRIVATE KEY-----");
const PEM_END: &str = concat!("-----END ", "PRIVATE KEY-----");

fn b64url(b: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// This installation's signing key: ES256 (P-256), and its public key's
/// RFC 7638 thumbprint, which Govern names it by. Debug never shows it.
pub struct AdapterKey {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
    x: String,
    y: String,
    kid: String,
}

impl std::fmt::Debug for AdapterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdapterKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// The flags the key file is opened with: never through a link, and never
/// waiting on a pipe.
fn open_flags() -> i32 {
    #[allow(clippy::cast_possible_wrap)]
    let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
    flags
}

/// The DER inside one unencrypted PKCS#8 PEM block.
fn pkcs8_der(text: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let t = text.trim();
    if t.contains("ENCRYPTED PRIVATE KEY") {
        return Err("an encrypted key is refused; write it unencrypted, mode 0600");
    }
    if t.contains("EC PRIVATE KEY") {
        return Err("a SEC1 key (EC PRIVATE KEY) is refused; write PKCS#8, as openssl pkcs8 -topk8 -nocrypt does");
    }
    let body = t
        .strip_prefix(PEM_BEGIN)
        .and_then(|r| r.strip_suffix(PEM_END))
        .ok_or("not one PKCS#8 PEM block (BEGIN PRIVATE KEY)")?;
    if body.contains("-----") {
        return Err("more than one PEM block");
    }
    let joined: Zeroizing<String> =
        Zeroizing::new(body.chars().filter(|c| !c.is_ascii_whitespace()).collect());
    base64::engine::general_purpose::STANDARD
        .decode(joined.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| "the PEM body is not base64")
}

impl AdapterKey {
    /// Read and check the key at `path`, as user `uid`.
    ///
    /// # Errors
    /// `KEY_UNREADABLE`, `KEY_UNSAFE` (a symlink, not a file, another owner,
    /// open to group or others) or `KEY_INVALID`: the adapter does not start.
    pub fn load(path: &Path, uid: u32) -> Result<Self, String> {
        let shown = path.display();
        let first =
            std::fs::symlink_metadata(path).map_err(|e| format!("KEY_UNREADABLE: {shown}: {e}"))?;
        if first.file_type().is_symlink() {
            return Err(format!("KEY_UNSAFE: {shown} is a symlink"));
        }
        // What is checked is the file opened, not the name looked at above.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(open_flags())
            .open(path)
            .map_err(|e| format!("KEY_UNREADABLE: {shown}: {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("KEY_UNREADABLE: {shown}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("KEY_UNSAFE: {shown} is not a regular file"));
        }
        if meta.uid() != uid {
            return Err(format!(
                "KEY_UNSAFE: {shown} belongs to uid {}, not this process's ({uid}); fix: chown {uid} {shown}",
                meta.uid()
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(format!(
                "KEY_UNSAFE: {shown} is open to group or others (mode {:o}); fix: chmod 600 {shown}",
                meta.mode() & 0o777
            ));
        }
        if meta.len() > MAX_KEY_FILE {
            return Err(format!(
                "KEY_INVALID: {shown} is larger than {MAX_KEY_FILE} bytes"
            ));
        }
        let mut pem = Zeroizing::new(String::new());
        file.take(MAX_KEY_FILE + 1)
            .read_to_string(&mut pem)
            .map_err(|_| format!("KEY_INVALID: {shown} is not PEM text"))?;
        let der = pkcs8_der(&pem).map_err(|why| format!("KEY_INVALID: {shown}: {why}"))?;
        Self::from_pkcs8_der(&der).map_err(|why| format!("KEY_INVALID: {shown}: {why}"))
    }

    /// The key in PKCS#8 DER.
    ///
    /// # Errors
    /// Not a P-256 key with its public key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, String> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der, &rng).map_err(
            |_| {
                "not a P-256 (ES256) key in unencrypted PKCS#8 that carries its public key"
                    .to_string()
            },
        )?;
        // The uncompressed point: 0x04, then x and y, 32 bytes each.
        let p = pair.public_key().as_ref();
        if p.len() != 65 || p[0] != 4 {
            return Err("the public key is not an uncompressed P-256 point".into());
        }
        let (x, y) = (b64url(&p[1..33]), b64url(&p[33..65]));
        // RFC 7638: the required members in lexicographic order, no spaces.
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let kid = b64url(Sha256::digest(canonical.as_bytes()));
        Ok(Self {
            pair,
            rng,
            x,
            y,
            kid,
        })
    }

    /// The RFC 7638 thumbprint Govern names this key by (`adapter_kid`).
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The public key as registration takes it (`adapter_public_jwk`).
    #[must_use]
    pub fn public_jwk(&self) -> Value {
        json!({ "kty": "EC", "crv": "P-256", "x": self.x, "y": self.y })
    }

    fn sign(&self, input: &[u8]) -> Result<Vec<u8>, PassError> {
        self.pair
            .sign(&self.rng, input)
            .map(|s| s.as_ref().to_vec())
            .map_err(|_| PassError::Unavailable("the proof could not be signed".into()))
    }

    fn random_uuid(&self) -> Result<String, PassError> {
        let mut bytes = [0u8; 16];
        self.rng
            .fill(&mut bytes)
            .map_err(|_| PassError::Unavailable("no randomness for the proof".into()))?;
        Ok(uuid::Builder::from_random_bytes(bytes)
            .into_uuid()
            .hyphenated()
            .to_string())
    }
}

/// Why no pass could be had. Its text starts with its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassError {
    /// `PASS_REFUSED`: Govern refused the exchange (400, 401, 403 or 409).
    /// Never retried: the same proof would be refused again.
    Refused {
        status: u16,
        code: Option<String>,
        reason: Option<String>,
    },
    /// `PASS_UNAVAILABLE`: the token endpoint answered nothing usable, after
    /// the retries.
    Unavailable(String),
}

impl PassError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Refused { .. } => "PASS_REFUSED",
            Self::Unavailable(_) => "PASS_UNAVAILABLE",
        }
    }
}

impl std::fmt::Display for PassError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused {
                status,
                code,
                reason,
            } => {
                let said: Vec<&str> = [code, reason]
                    .into_iter()
                    .flatten()
                    .map(String::as_str)
                    .collect();
                write!(f, "{}: Govern refused the pass, HTTP {status}", self.code())?;
                if said.is_empty() {
                    Ok(())
                } else {
                    write!(f, " ({})", said.join(", "))
                }
            }
            Self::Unavailable(why) => write!(f, "{}: {why}", self.code()),
        }
    }
}

/// A word Govern said, kept only when it is one plain word: a code or a
/// reason is a fixed word, and nothing else from an answer is repeated.
fn plain_word(s: Option<String>) -> Option<String> {
    s.filter(|w| {
        (1..=64).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

#[derive(Deserialize, Default)]
struct Refusal {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct Issued {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

/// Govern's token endpoint for this organization, and who this adapter is
/// there.
pub struct Issuer {
    issuer: String,
    token_endpoint: String,
    gateway_id: String,
    /// `adapter/<installation id>`: the assertion's `iss` and `sub`.
    client: String,
    key: AdapterKey,
    http: reqwest::Client,
}

impl Issuer {
    /// Over https only, trusting the public roots and `ca_pem`.
    ///
    /// # Errors
    /// An issuer that is not https, or a CA that is not PEM.
    pub fn new(
        issuer: &str,
        installation_id: &str,
        gateway_id: &str,
        key: AdapterKey,
        ca_pem: Option<&[u8]>,
    ) -> Result<Self, String> {
        if !issuer.starts_with("https://") {
            return Err(
                "the issuer must be https: a pass and its proof would otherwise travel in the clear"
                    .into(),
            );
        }
        Self::build(issuer, installation_id, gateway_id, key, ca_pem, true)
    }

    /// Plain http allowed: tests only.
    #[cfg(test)]
    #[allow(clippy::expect_used)]
    pub fn plaintext_for_tests(
        issuer: &str,
        installation_id: &str,
        gateway_id: &str,
        key: AdapterKey,
    ) -> Self {
        Self::build(issuer, installation_id, gateway_id, key, None, false).expect("a test issuer")
    }

    fn build(
        issuer: &str,
        installation_id: &str,
        gateway_id: &str,
        key: AdapterKey,
        ca_pem: Option<&[u8]>,
        https_only: bool,
    ) -> Result<Self, String> {
        Ok(Self {
            issuer: issuer.to_string(),
            token_endpoint: format!("{issuer}/token"),
            gateway_id: gateway_id.to_string(),
            client: format!("adapter/{installation_id}"),
            key,
            http: http_client(ca_pem, https_only, TIMEOUT)?,
        })
    }

    /// The issuer's scheme, host and port, for a log line: never its path.
    #[must_use]
    pub fn origin_text(&self) -> String {
        url::Url::parse(&self.issuer).map_or_else(
            |_| "the issuer".into(),
            |u| u.origin().ascii_serialization(),
        )
    }

    #[must_use]
    pub fn key(&self) -> &AdapterKey {
        &self.key
    }

    #[must_use]
    pub fn client(&self) -> &str {
        &self.client
    }

    #[must_use]
    pub fn gateway_id(&self) -> &str {
        &self.gateway_id
    }

    /// A new assertion for the Gate Token `gate_token_id`: its own `jti`.
    fn assertion(&self, gate_token_id: &str) -> Result<Zeroizing<String>, PassError> {
        let header = json!({ "alg": "ES256", "kid": self.key.kid });
        let iat = Utc::now().timestamp();
        let claims = json!({
            "iss": self.client,
            "sub": self.client,
            "aud": self.token_endpoint,
            "iat": iat,
            "exp": iat + ASSERTION_LIFETIME_SECONDS,
            "jti": self.key.random_uuid()?,
            "ekka_gateway_id": self.gateway_id,
            "ekka_gate_token_id": gate_token_id,
        });
        let input = format!(
            "{}.{}",
            b64url(header.to_string()),
            b64url(claims.to_string())
        );
        let sig = self.key.sign(input.as_bytes())?;
        Ok(Zeroizing::new(format!("{input}.{}", b64url(sig))))
    }

    /// One exchange: the Gate Token and a new assertion, for a pass and how
    /// long it lasts.
    async fn exchange(
        &self,
        gate: &GateToken,
    ) -> Result<(Zeroizing<String>, Option<u64>), PassError> {
        let assertion = self.assertion(&gate.token_id)?;
        let form = Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("grant_type", GRANT_TYPE)
                .append_pair("audience", &self.gateway_id)
                .append_pair("subject_token", gate.envelope())
                .append_pair("subject_token_type", SUBJECT_TOKEN_TYPE)
                .append_pair("client_assertion_type", ASSERTION_TYPE)
                .append_pair("client_assertion", &assertion)
                .finish(),
        );
        let unavailable = |why: &str| PassError::Unavailable(format!("the token endpoint {why}"));
        let response = self
            .http
            .post(&self.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(form.as_str().to_owned())
            .send()
            .await
            .map_err(|_| unavailable("did not answer"))?;
        let status = response.status().as_u16();
        let body = Zeroizing::new(capped(response).await.map_err(|why| unavailable(&why))?);
        if matches!(status, 400 | 401 | 403 | 409) {
            let r: Refusal = serde_json::from_slice(&body).unwrap_or_default();
            return Err(PassError::Refused {
                status,
                code: plain_word(r.code),
                reason: plain_word(r.reason),
            });
        }
        if !(200..300).contains(&status) {
            let said = serde_json::from_slice::<Refusal>(&body)
                .ok()
                .and_then(|r| plain_word(r.code))
                .map(|c| format!(" ({c})"))
                .unwrap_or_default();
            return Err(unavailable(&format!("answered HTTP {status}{said}")));
        }
        let a: Issued =
            serde_json::from_slice(&body).map_err(|_| unavailable("answered no access_token"))?;
        let pass = Zeroizing::new(a.access_token);
        if pass.is_empty()
            || pass.len() > MAX_PASS
            || !pass.bytes().all(|b| b.is_ascii_graphic())
            || !a
                .token_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("bearer"))
        {
            return Err(unavailable(
                "answered a pass that is not a usable bearer token",
            ));
        }
        Ok((pass, a.expires_in))
    }
}

struct Held {
    pass: Zeroizing<String>,
    replace_at: Instant,
}

/// The adapter's passes: each kept for the Gate Token it was issued for.
pub struct Passes {
    issuer: Issuer,
    backoff: Vec<Duration>,
    held: Mutex<HashMap<String, Held>>,
}

impl Passes {
    #[must_use]
    pub fn new(issuer: Issuer) -> Self {
        Self {
            issuer,
            backoff: RETRY_BACKOFF.to_vec(),
            held: Mutex::new(HashMap::new()),
        }
    }

    /// The same with other waits between attempts, for tests.
    #[cfg(test)]
    #[must_use]
    pub fn with_backoff(mut self, backoff: Vec<Duration>) -> Self {
        self.backoff = backoff;
        self
    }

    #[must_use]
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    fn current(&self, token_id: &str) -> Option<Zeroizing<String>> {
        let held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.get(token_id)
            .filter(|h| Instant::now() < h.replace_at)
            .map(|h| h.pass.clone())
    }

    /// Keep `pass` for `gate` until [`PASS_EARLY`] before the earlier of its
    /// stated lifetime and the Gate Token's end. A pass whose answer stated
    /// no lifetime, or with less than that left, is used once.
    fn keep(&self, gate: &GateToken, pass: &Zeroizing<String>, expires_in: Option<u64>) {
        let Some(stated) = expires_in.map(Duration::from_secs) else {
            return;
        };
        let gate_left = (gate.expires_at - Utc::now())
            .to_std()
            .unwrap_or(Duration::ZERO);
        let life = stated.min(gate_left);
        if life <= PASS_EARLY {
            return;
        }
        let now = Instant::now();
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.retain(|_, h| h.replace_at > now);
        if held.len() >= MAX_HELD {
            return;
        }
        held.insert(
            gate.token_id.clone(),
            Held {
                pass: pass.clone(),
                replace_at: now + life - PASS_EARLY,
            },
        );
    }

    /// A pass for the gateway, for the admitted call whose Gate Token is
    /// `gate`.
    ///
    /// # Errors
    /// Why none could be had.
    pub async fn pass(&self, gate: &GateToken) -> Result<Zeroizing<String>, PassError> {
        if let Some(p) = self.current(&gate.token_id) {
            return Ok(p);
        }
        let mut last = None;
        for wait in std::iter::once(None).chain(self.backoff.iter().copied().map(Some)) {
            if let Some(w) = wait {
                tokio::time::sleep(w).await;
            }
            match self.issuer.exchange(gate).await {
                Ok((pass, expires_in)) => {
                    tracing::info!(
                        target: TRACE_TARGET,
                        issuer = %self.issuer.origin_text(),
                        token_id = %gate.token_id,
                        lifetime_s = %expires_in.map_or_else(|| "none stated".to_string(), |s| s.to_string()),
                        "deskPassIssued"
                    );
                    self.keep(gate, &pass, expires_in);
                    return Ok(pass);
                }
                Err(e @ PassError::Refused { .. }) => {
                    last = Some(e);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let e = last
            .unwrap_or_else(|| PassError::Unavailable("the token endpoint was not asked".into()));
        tracing::warn!(
            target: TRACE_TARGET,
            issuer = %self.issuer.origin_text(),
            token_id = %gate.token_id,
            code = e.code(),
            reason = %e,
            "deskPassRefused"
        );
        Err(e)
    }

    /// The gateway refused a pass: drop every kept pass, so each next call
    /// is exchanged anew.
    pub fn rejected(&self) {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "desk_pass_tests.rs"]
mod tests;
