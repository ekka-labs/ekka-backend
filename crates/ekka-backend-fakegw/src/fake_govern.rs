//! A fake of Govern's desk-pass token endpoint for tests: `POST
//! <issuer>/token`, RFC 8693 token exchange, as an adapter calls it, over
//! plain HTTP or over TLS with a certificate from a throwaway CA.
//!
//! It checks what Govern checks of an adapter's exchange (the wire contract,
//! section 3c): the form's fields and nothing else; the grant and subject
//! token types; the audience is the registered gateway; the subject token is
//! a `SIGNED_GATE_TOKEN` envelope; the RFC 7523 assertion is ES256, signed by
//! the REGISTERED public key (and names it, when it names a key), from
//! `adapter/<installation>`, for this token endpoint, for this gateway
//! (`ekka_gateway_id`) and for this Gate Token (`ekka_gate_token_id`),
//! unexpired, at most 300 s ahead, and with a `jti` never seen before. It
//! does NOT verify the Gate Token's signature: the adapter's own verification
//! is what the suites test. It records every request, decoded, and lets a
//! test plant the next answers.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use serde_json::{json, Value};

pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const SUBJECT_TOKEN_TYPE: &str = "urn:ekka:params:oauth:token-type:gate-token";
pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// The scope Govern gives an adapter's pass.
pub const ADMIN_SCOPE: &str = "config:read config:write provider:read sandbox:read sandbox:write";
/// The fields Govern's token endpoint takes, and no others.
const FIELDS: [&str; 8] = [
    "grant_type",
    "audience",
    "subject_token",
    "subject_token_type",
    "requested_token_type",
    "client_assertion_type",
    "client_assertion",
    "client_id",
];

/// One exchange as the endpoint received it, decoded, and what it answered.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub content_type: Option<String>,
    pub authorization: Option<String>,
    /// The form's fields, decoded.
    pub form: BTreeMap<String, String>,
    /// A field was sent twice (Govern refuses a second audience).
    pub repeated: bool,
    /// The assertion's header and claims, when it has three parts.
    pub assertion_header: Value,
    pub assertion_claims: Value,
    /// The Gate Token's `token_id`, read from the envelope's signed bytes.
    pub gate_token_id: Option<String>,
    /// What was answered: the status and, for a refusal, Govern's `reason` or `code`.
    pub status: u16,
    pub why: String,
}

pub struct State {
    /// `<scheme>://127.0.0.1:<port>/oidc/orgs/<org>`, set once bound.
    pub issuer: String,
    pub org: String,
    /// The registered gateway: the only audience answered.
    pub gateway_id: String,
    pub installation_id: String,
    /// The registered public key: the uncompressed P-256 point (65 bytes).
    pub public_key: Vec<u8>,
    /// Its RFC 7638 thumbprint; an assertion naming another key is refused.
    pub kid: String,
    /// The pass answered, and the lifetime stated with it.
    pub pass: String,
    pub expires_in: Option<u64>,
    /// The next answers, each taken by one exchange that passed every check:
    /// `(status, body)`. Empty: the pass.
    pub planted: VecDeque<(u16, Value)>,
    pub seen: Vec<Seen>,
    /// Every `jti` accepted: a second use is refused `replayed`.
    pub jtis: HashSet<String>,
    /// Each pass answered is `<pass>-<n>`, n counting from 1.
    pub numbered: bool,
    /// How many passes were answered.
    pub issued: usize,
    /// Told each pass answered and its stated lifetime, as it is answered:
    /// a test hands it to the fake desk backend.
    #[allow(clippy::type_complexity)]
    pub on_issue: Option<Box<dyn Fn(&str, Option<u64>) + Send>>,
}

pub type Shared = Arc<Mutex<State>>;

impl State {
    /// How many exchanges arrived at the token endpoint.
    pub fn exchanges(&self) -> usize {
        self.seen.len()
    }

    /// The token endpoint, as an assertion's `aud` names it.
    pub fn token_endpoint(&self) -> String {
        format!("{}/token", self.issuer)
    }
}

fn answer(status: u16, body: &Value) -> http::Response<Full<Bytes>> {
    http::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

fn refusal(status: u16, error: &str, code: &str, reason: &str) -> (u16, Value, String) {
    let mut body =
        json!({ "error": error, "error_description": "refused by the fake", "code": code });
    if !reason.is_empty() {
        body["reason"] = json!(reason);
    }
    let why = if reason.is_empty() { code } else { reason };
    (status, body, why.to_string())
}

fn b64url(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .ok()
}

fn json_part(s: &str) -> Value {
    b64url(s)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null)
}

/// The `token_id` inside a `SIGNED_GATE_TOKEN` envelope's signed bytes.
fn gate_token_id(subject: &str) -> Option<String> {
    let e: Value = serde_json::from_str(subject).ok()?;
    if e["schema"] != "SIGNED_GATE_TOKEN" {
        return None;
    }
    let canonical = base64::engine::general_purpose::STANDARD
        .decode(e["token_canonical_b64"].as_str()?)
        .ok()?;
    let t: Value = serde_json::from_slice(&canonical).ok()?;
    t["token_id"].as_str().map(str::to_string)
}

/// Govern's decision on one exchange: `(status, body, why)`.
fn decide(s: &mut State, seen: &mut Seen) -> (u16, Value, String) {
    let form = &seen.form;
    if seen.method != "POST" || seen.path != format!("{}/token", path_of(&s.issuer)) {
        return (404, json!({}), "not the token endpoint".into());
    }
    if seen.content_type.as_deref() != Some("application/x-www-form-urlencoded") {
        return refusal(400, "invalid_request", "DESK_PASS_REQUEST_INVALID", "");
    }
    if seen.repeated || form.keys().any(|k| !FIELDS.contains(&k.as_str())) {
        return refusal(400, "invalid_request", "DESK_PASS_REQUEST_INVALID", "");
    }
    if form.get("grant_type").map(String::as_str) != Some(GRANT_TYPE) {
        return refusal(
            400,
            "unsupported_grant_type",
            "DESK_PASS_REQUEST_INVALID",
            "",
        );
    }
    if form.get("subject_token_type").map(String::as_str) != Some(SUBJECT_TOKEN_TYPE) {
        return refusal(400, "invalid_request", "DESK_PASS_REQUEST_INVALID", "");
    }
    let (Some(ASSERTION_TYPE), Some(assertion)) = (
        form.get("client_assertion_type").map(String::as_str),
        form.get("client_assertion"),
    ) else {
        return refusal(
            401,
            "invalid_client",
            "DESK_PASS_PROOF_INVALID",
            "no_assertion",
        );
    };
    let Some(token_id) = form.get("subject_token").and_then(|t| gate_token_id(t)) else {
        return refusal(
            401,
            "invalid_grant",
            "DESK_PASS_PROOF_INVALID",
            "gate_token_invalid",
        );
    };
    seen.gate_token_id = Some(token_id.clone());
    if form.get("audience") != Some(&s.gateway_id) {
        return refusal(403, "access_denied", "DESK_ACCESS_DENIED", "");
    }
    let parts: Vec<&str> = assertion.split('.').collect();
    if parts.len() != 3 {
        return refusal(
            401,
            "invalid_client",
            "DESK_PASS_PROOF_INVALID",
            "malformed_assertion",
        );
    }
    seen.assertion_header = json_part(parts[0]);
    seen.assertion_claims = json_part(parts[1]);
    let (h, c) = (&seen.assertion_header, &seen.assertion_claims);
    if h["alg"] != "ES256" {
        return refusal(
            401,
            "invalid_client",
            "DESK_PASS_PROOF_INVALID",
            "wrong_algorithm",
        );
    }
    if !h["kid"].is_null() && h["kid"] != s.kid.as_str() {
        return refusal(
            401,
            "invalid_client",
            "DESK_PASS_PROOF_INVALID",
            "wrong_key",
        );
    }
    let signed = format!("{}.{}", parts[0], parts[1]);
    let verified = b64url(parts[2]).is_some_and(|sig| {
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_FIXED,
            &s.public_key,
        )
        .verify(signed.as_bytes(), &sig)
        .is_ok()
    });
    if !verified {
        // Another installation's key, or none.
        return refusal(
            401,
            "invalid_client",
            "DESK_PASS_PROOF_INVALID",
            "wrong_key",
        );
    }
    let client = format!("adapter/{}", s.installation_id);
    if c["iss"] != client.as_str() || c["sub"] != client.as_str() {
        return refusal(
            401,
            "invalid_client",
            "DESK_PASS_PROOF_INVALID",
            "wrong_client",
        );
    }
    if c["aud"] != s.token_endpoint().as_str() {
        return refusal(
            401,
            "invalid_client",
            "DESK_PASS_PROOF_INVALID",
            "wrong_audience",
        );
    }
    if c["ekka_gateway_id"] != s.gateway_id.as_str() {
        return refusal(
            401,
            "invalid_client",
            "DESK_PASS_PROOF_INVALID",
            "assertion_not_for_this_gateway",
        );
    }
    let now = chrono_now();
    let Some(exp) = c["exp"].as_i64() else {
        return refusal(401, "invalid_client", "DESK_PASS_PROOF_INVALID", "expired");
    };
    if exp <= now {
        return refusal(401, "invalid_client", "DESK_PASS_PROOF_INVALID", "expired");
    }
    if exp - now > 300 {
        return refusal(
            401,
            "invalid_client",
            "DESK_PASS_PROOF_INVALID",
            "expiry_too_far",
        );
    }
    let Some(jti) = c["jti"]
        .as_str()
        .filter(|j| !j.is_empty() && j.len() <= 256)
    else {
        return refusal(401, "invalid_client", "DESK_PASS_PROOF_INVALID", "no_jti");
    };
    if c["ekka_gate_token_id"] != token_id.as_str() {
        return refusal(
            401,
            "invalid_client",
            "DESK_PASS_PROOF_INVALID",
            "assertion_not_for_this_operation",
        );
    }
    if !s.jtis.insert(jti.to_string()) {
        return refusal(401, "invalid_client", "DESK_PASS_PROOF_INVALID", "replayed");
    }
    if let Some((status, body)) = s.planted.pop_front() {
        let why = body["reason"]
            .as_str()
            .or(body["code"].as_str())
            .unwrap_or("planted")
            .to_string();
        return (status, body, why);
    }
    s.issued += 1;
    let pass = if s.numbered {
        format!("{}-{}", s.pass, s.issued)
    } else {
        s.pass.clone()
    };
    if let Some(tell) = &s.on_issue {
        tell(&pass, s.expires_in);
    }
    let mut body = json!({
        "access_token": pass,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "token_type": "Bearer",
        "scope": ADMIN_SCOPE,
    });
    if let Some(e) = s.expires_in {
        body["expires_in"] = json!(e);
    }
    (200, body, "issued".into())
}

fn chrono_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The path part of an `http(s)://host:port/path` URL.
fn path_of(url: &str) -> String {
    url.split_once("://")
        .and_then(|(_, r)| r.find('/').map(|i| r[i..].to_string()))
        .unwrap_or_default()
}

async fn handle(
    st: Shared,
    req: http::Request<Incoming>,
) -> Result<http::Response<Full<Bytes>>, Infallible> {
    let header = |n: &str| {
        req.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let mut seen = Seen {
        method: req.method().to_string(),
        path: req.uri().path().to_string(),
        content_type: header("content-type"),
        authorization: header("authorization"),
        form: BTreeMap::new(),
        repeated: false,
        assertion_header: Value::Null,
        assertion_claims: Value::Null,
        gate_token_id: None,
        status: 0,
        why: String::new(),
    };
    let body = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(&body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    seen.form = pairs.iter().cloned().collect();
    seen.repeated = seen.form.len() != pairs.len();
    let mut s = st.lock().unwrap();
    let (status, body, why) = decide(&mut s, &mut seen);
    seen.status = status;
    seen.why = why;
    s.seen.push(seen);
    Ok(answer(status, &body))
}

fn state(
    org: &str,
    gateway_id: &str,
    installation_id: &str,
    public_key: &[u8],
    kid: &str,
) -> Shared {
    Arc::new(Mutex::new(State {
        issuer: String::new(),
        org: org.into(),
        gateway_id: gateway_id.into(),
        installation_id: installation_id.into(),
        public_key: public_key.to_vec(),
        kid: kid.into(),
        pass: "desk-pass-1".into(),
        expires_in: Some(300),
        planted: VecDeque::new(),
        seen: Vec::new(),
        jtis: HashSet::new(),
        numbered: false,
        issued: 0,
        on_issue: None,
    }))
}

/// A token endpoint over plain HTTP for `org`, answering the adapter of
/// `installation_id` whose registered key is `public_key` (and `kid`) at
/// `gateway_id`.
pub async fn start(
    org: &str,
    gateway_id: &str,
    installation_id: &str,
    public_key: &[u8],
    kid: &str,
) -> Shared {
    let st = state(org, gateway_id, installation_id, public_key, kid);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    st.lock().unwrap().issuer = format!("http://{addr}/oidc/orgs/{org}");
    let shared = st.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let st = shared.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |r| handle(st.clone(), r));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    st
}

/// The same over TLS with `cert_der` and `key_der` (see
/// `fake_issuer::throwaway_ca`).
#[allow(clippy::too_many_arguments)]
pub async fn start_tls(
    org: &str,
    gateway_id: &str,
    installation_id: &str,
    public_key: &[u8],
    kid: &str,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) -> Shared {
    use tokio_rustls::rustls;
    let st = state(org, gateway_id, installation_id, public_key, kid);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert_der.into()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    st.lock().unwrap().issuer = format!("https://{addr}/oidc/orgs/{org}");
    let shared = st.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (st, acceptor) = (shared.clone(), acceptor.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = hyper::service::service_fn(move |r| handle(st.clone(), r));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    st
}

/// A new ES256 (P-256) key for an adapter, as the host writes it: its
/// unencrypted PKCS#8 PEM, its uncompressed public point, and that point's
/// RFC 7638 thumbprint.
pub fn adapter_key() -> (String, Vec<u8>, String) {
    use ring::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING};
    let rng = ring::rand::SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
    let public = pair.public_key().as_ref().to_vec();
    let b64 = base64::engine::general_purpose::STANDARD.encode(doc.as_ref());
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let pem = format!(
        "{}\n{}\n{}\n",
        concat!("-----BEGIN ", "PRIVATE KEY-----"),
        lines.join("\n"),
        concat!("-----END ", "PRIVATE KEY-----")
    );
    (pem, public.clone(), thumbprint(&public))
}

/// RFC 7638 thumbprint of an uncompressed P-256 point, as Govern computes it
/// (SHA-256 through ring, so the fakes need no other hash crate).
pub fn thumbprint(public: &[u8]) -> String {
    let e = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        e(&public[1..33]),
        e(&public[33..65])
    );
    e(ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes()).as_ref())
}
