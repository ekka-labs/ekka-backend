//! The desk pass: the installation's key file, the proof each exchange
//! carries, which answers are retried, and when a pass is used again.

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use base64::Engine as _;
use chrono::Utc;
use serde_json::{json, Value};

use ekka_backend_fakegw::fake_govern;

use super::{AdapterKey, Issuer, PassError, Passes, ASSERTION_LIFETIME_SECONDS};
use crate::token::GateToken;

const ORG: &str = "11111111-1111-4111-8111-111111111111";
const INSTALLATION: &str = "2f8e7d6c-5b4a-4392-8170-6e5d4c3b2a19";
const GATEWAY: &str = "urn:ekka:desk-gateway:development:0b6f4a52-1c3d-4e5f-8a9b-0c1d2e3f4a5b";

fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// A new folder, and its REAL path: the key is opened without following a
/// link at any step, and on macOS the temporary folder is under `/var`, a link.
fn real_dir() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let real = std::fs::canonicalize(dir.path()).unwrap();
    (dir, real)
}

/// `pem` in a file of its own, at `mode`, named by its real path.
fn key_file(pem: &str, mode: u32) -> (tempfile::TempDir, std::path::PathBuf) {
    let (dir, real) = real_dir();
    let path = real.join("adapter-key.pem");
    std::fs::write(&path, pem).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    (dir, path)
}

fn key_from(pem: &str) -> AdapterKey {
    let (_dir, path) = key_file(pem, 0o600);
    AdapterKey::load(&path, uid()).unwrap()
}

/// A Gate Token's envelope as Govern signs it (the signature is not checked
/// here), and the Gate Token the verifier would make of it.
fn gate(token_id: &str, lasts: chrono::Duration) -> GateToken {
    let token = json!({ "schema": "ekka.gate_token.v1", "token_id": token_id, "tenant_id": ORG });
    let canonical = serde_json::to_vec(&token).unwrap();
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let envelope = json!({
        "schema": "SIGNED_GATE_TOKEN", "signing_alg": "ed25519", "key_id": "govern-gate-token-v1",
        "token": token, "token_canonical_b64": b64(&canonical), "signature_b64": b64(&[0u8; 64]),
    });
    GateToken::for_tests(token_id, &envelope.to_string(), Utc::now() + lasts)
}

fn minutes(n: i64) -> chrono::Duration {
    chrono::Duration::minutes(n)
}

/// A fake Govern that registered `registered`'s public key, and passes for
/// an adapter holding `held`.
async fn world(registered: &str, held: &str) -> (fake_govern::Shared, Passes) {
    let key = key_from(registered);
    let (public, kid) = {
        let jwk = key.public_jwk();
        let d = |s: &Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s.as_str().unwrap())
                .unwrap()
        };
        let mut p = vec![4u8];
        p.extend(d(&jwk["x"]));
        p.extend(d(&jwk["y"]));
        (p, key.kid().to_string())
    };
    let govern = fake_govern::start(ORG, GATEWAY, INSTALLATION, &public, &kid).await;
    let issuer = govern.lock().unwrap().issuer.clone();
    let passes = Passes::new(Issuer::plaintext_for_tests(
        &issuer,
        INSTALLATION,
        GATEWAY,
        key_from(held),
    ))
    .with_backoff(vec![Duration::ZERO, Duration::ZERO]);
    (govern, passes)
}

// ---------------------------------------------------------------------------
// The key file.
// ---------------------------------------------------------------------------

/// THE KEY IS THE INSTALLATION'S ALONE: a key file group or others can read
/// (or write) is refused, and the adapter does not start; 0600 and 0400 load.
#[test]
fn a_key_file_open_to_group_or_others_is_refused() {
    let (pem, _, _) = fake_govern::adapter_key();
    for mode in [0o644, 0o640, 0o604, 0o660, 0o606, 0o610, 0o601] {
        let (_dir, path) = key_file(&pem, mode);
        let e = AdapterKey::load(&path, uid()).unwrap_err();
        assert!(e.starts_with("KEY_UNSAFE"), "{mode:o}: {e}");
        assert!(
            e.ends_with(&format!("fix: chmod 600 {}", path.display())),
            "{mode:o}: {e}"
        );
        assert!(!e.contains("PRIVATE"), "nothing of the key is shown: {e}");
    }
    for mode in [0o600, 0o400] {
        let (_dir, path) = key_file(&pem, mode);
        AdapterKey::load(&path, uid()).unwrap();
    }
}

/// A symlink, a folder, another user's file and a missing file are refused.
#[test]
fn a_symlinked_key_another_users_key_or_no_file_is_refused() {
    let (pem, _, _) = fake_govern::adapter_key();
    let (_dir, path) = key_file(&pem, 0o600);
    let dir = path.parent().unwrap().to_path_buf();
    let link = dir.join("link.pem");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let e = AdapterKey::load(&link, uid()).unwrap_err();
    assert!(e.starts_with("KEY_UNSAFE") && e.contains("symlink"), "{e}");

    // Owned by this test's user: refused when the adapter runs as another.
    let other = uid().wrapping_add(1).max(1);
    let e = AdapterKey::load(&path, other).unwrap_err();
    assert!(
        e.starts_with("KEY_UNSAFE") && e.contains("not this process's"),
        "{e}"
    );

    let e = AdapterKey::load(&dir, uid()).unwrap_err();
    assert!(
        e.starts_with("KEY_UNSAFE") && e.contains("not a regular file"),
        "{e}"
    );

    let e = AdapterKey::load(&dir.join("missing.pem"), uid()).unwrap_err();
    assert!(e.starts_with("KEY_UNREADABLE"), "{e}");
}

/// Only an unencrypted PKCS#8 P-256 key is read: a SEC1 key, an encrypted
/// one, an Ed25519 one, two blocks or no PEM at all is refused by name.
#[test]
fn a_key_that_is_not_unencrypted_pkcs8_p256_is_refused() {
    let (pem, _, _) = fake_govern::adapter_key();
    let ed = {
        let rng = ring::rand::SystemRandom::new();
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(doc.as_ref());
        format!("{}\n{b64}\n{}\n", super::PEM_BEGIN, super::PEM_END)
    };
    let cases = [
        (pem.replace("PRIVATE KEY", "EC PRIVATE KEY"), "SEC1"),
        (
            pem.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY"),
            "encrypted",
        ),
        (ed, "P-256"),
        (format!("{pem}{pem}"), "more than one"),
        ("not a key".to_string(), "PKCS#8 PEM block"),
        (
            format!("{}\n!!!!\n{}\n", super::PEM_BEGIN, super::PEM_END),
            "base64",
        ),
        ("x".repeat(5000), "larger than"),
    ];
    for (text, want) in cases {
        let (_dir, path) = key_file(&text, 0o600);
        let e = AdapterKey::load(&path, uid()).unwrap_err();
        assert!(
            e.starts_with("KEY_INVALID") && e.contains(want),
            "{want}: {e}"
        );
    }
}

/// The key id is the RFC 7638 thumbprint Govern computes from the registered
/// public key, and the public key is the one registration sends.
#[test]
fn the_key_id_is_the_thumbprint_govern_computes_and_debug_shows_only_it() {
    let (pem, public, kid) = fake_govern::adapter_key();
    let key = key_from(&pem);
    assert_eq!(key.kid(), kid);
    let jwk = key.public_jwk();
    let e = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    assert_eq!(
        jwk,
        json!({ "kty": "EC", "crv": "P-256", "x": e(&public[1..33]), "y": e(&public[33..65]) })
    );
    let shown = format!("{key:?}");
    assert!(shown.contains(&kid), "{shown}");
    assert!(!shown.contains(jwk["x"].as_str().unwrap()), "{shown}");
}

// ---------------------------------------------------------------------------
// The exchange.
// ---------------------------------------------------------------------------

/// Each exchange is exactly the contract's form, its subject token is the
/// envelope byte for byte, and its proof names this gateway, this Gate Token
/// and a jti never used before; no Authorization header is sent.
#[tokio::test]
async fn each_assertion_names_the_gateway_and_the_operation_with_a_fresh_jti() {
    let (pem, _, kid) = fake_govern::adapter_key();
    let (govern, passes) = world(&pem, &pem).await;
    let (a, b) = (
        gate("9a1e0f3c-1111-4b2a-8c3d-4e5f6a7b8c9d", minutes(25)),
        gate("9a1e0f3c-2222-4b2a-8c3d-4e5f6a7b8c9d", minutes(25)),
    );
    assert_eq!(passes.pass(&a).await.unwrap().as_str(), "desk-pass-1");
    assert_eq!(passes.pass(&b).await.unwrap().as_str(), "desk-pass-1");
    let s = govern.lock().unwrap();
    assert_eq!(s.exchanges(), 2, "one exchange per Gate Token");
    let endpoint = s.token_endpoint();
    let mut jtis = Vec::new();
    for (seen, g) in s.seen.iter().zip([&a, &b]) {
        assert_eq!(seen.status, 200, "{}", seen.why);
        assert_eq!(
            seen.content_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(
            seen.authorization, None,
            "the proof is in the form, never a header"
        );
        let fields: Vec<&str> = seen.form.keys().map(String::as_str).collect();
        assert_eq!(
            fields,
            [
                "audience",
                "client_assertion",
                "client_assertion_type",
                "grant_type",
                "subject_token",
                "subject_token_type"
            ]
        );
        assert_eq!(seen.form["audience"], GATEWAY);
        assert_eq!(seen.form["subject_token"], g.envelope(), "byte for byte");
        assert_eq!(seen.assertion_header, json!({ "alg": "ES256", "kid": kid }));
        let c = &seen.assertion_claims;
        let client = format!("adapter/{INSTALLATION}");
        assert_eq!(
            (c["iss"].as_str(), c["sub"].as_str()),
            (Some(client.as_str()), Some(client.as_str()))
        );
        assert_eq!(c["aud"], endpoint.as_str());
        assert_eq!(c["ekka_gateway_id"], GATEWAY);
        assert_eq!(c["ekka_gate_token_id"], g.token_id.as_str());
        assert_eq!(
            c["exp"].as_i64().unwrap() - c["iat"].as_i64().unwrap(),
            ASSERTION_LIFETIME_SECONDS
        );
        assert!(c["exp"].as_i64().unwrap() - Utc::now().timestamp() <= 300);
        jtis.push(c["jti"].as_str().unwrap().to_string());
    }
    assert_ne!(jtis[0], jtis[1], "a fresh jti for each assertion");
}

/// ANOTHER INSTALLATION'S PROOF: a key that is not the registered one is
/// refused, once, and no pass comes of it.
#[tokio::test]
async fn a_proof_signed_by_another_key_is_refused_once() {
    let (registered, _, _) = fake_govern::adapter_key();
    let (other, _, _) = fake_govern::adapter_key();
    let (govern, passes) = world(&registered, &other).await;
    let e = passes
        .pass(&gate("9a1e0f3c-3333-4b2a-8c3d-4e5f6a7b8c9d", minutes(25)))
        .await
        .unwrap_err();
    assert!(
        matches!(&e, PassError::Refused { status: 401, reason: Some(r), .. } if r == "wrong_key"),
        "{e:?}"
    );
    assert_eq!(
        govern.lock().unwrap().exchanges(),
        1,
        "a refusal is never retried"
    );
}

/// 400, 401, 403 and 409 are refusals: asked once. A 503 or no answer is
/// asked again (twice), each time with a new proof; a 503 then a pass gives
/// the pass.
#[tokio::test]
async fn a_refusal_is_asked_once_and_an_unavailable_issuer_three_times() {
    let (pem, _, _) = fake_govern::adapter_key();
    let (govern, passes) = world(&pem, &pem).await;
    let mut n = 0;
    let mut next_gate = || {
        n += 1;
        gate(
            &format!("9a1e0f3c-{n:04}-4b2a-8c3d-4e5f6a7b8c9d"),
            minutes(25),
        )
    };
    let body = |status: u16, error: &str, code: &str| json!({ "error": error, "code": code, "reason": format!("planted_{status}") });
    for (status, error, code) in [
        (400, "invalid_request", "DESK_PASS_REQUEST_INVALID"),
        (401, "invalid_grant", "DESK_PASS_PROOF_INVALID"),
        (403, "access_denied", "DESK_ACCESS_DENIED"),
        (409, "access_denied", "ENCLAVE_CLASS_DENIED"),
    ] {
        let before = govern.lock().unwrap().exchanges();
        govern
            .lock()
            .unwrap()
            .planted
            .extend(std::iter::repeat_n((status, body(status, error, code)), 3));
        let e = passes.pass(&next_gate()).await.unwrap_err();
        assert_eq!(
            e,
            PassError::Refused {
                status,
                code: Some(code.into()),
                reason: Some(format!("planted_{status}"))
            }
        );
        let mut s = govern.lock().unwrap();
        assert_eq!(s.exchanges() - before, 1, "{status} is asked once");
        s.planted.clear();
    }

    let before = govern.lock().unwrap().exchanges();
    govern.lock().unwrap().planted.extend([
        (
            503,
            json!({ "error": "temporarily_unavailable", "code": "DESK_POLICY_UNAVAILABLE" }),
        ),
        (
            503,
            json!({ "error": "temporarily_unavailable", "code": "DESK_POLICY_UNAVAILABLE" }),
        ),
        (
            503,
            json!({ "error": "temporarily_unavailable", "code": "DESK_POLICY_UNAVAILABLE" }),
        ),
    ]);
    let e = passes.pass(&next_gate()).await.unwrap_err();
    assert_eq!(
        e.to_string(),
        "PASS_UNAVAILABLE: the token endpoint answered HTTP 503 (DESK_POLICY_UNAVAILABLE)"
    );
    {
        let s = govern.lock().unwrap();
        assert_eq!(s.exchanges() - before, 3, "asked three times in all");
        let jtis: std::collections::HashSet<&str> = s.seen[before..]
            .iter()
            .map(|x| x.assertion_claims["jti"].as_str().unwrap())
            .collect();
        assert_eq!(jtis.len(), 3, "each attempt with a new proof");
    }

    govern.lock().unwrap().planted.push_back((
        503,
        json!({ "error": "temporarily_unavailable", "code": "DESK_POLICY_UNAVAILABLE" }),
    ));
    assert_eq!(
        passes.pass(&next_gate()).await.unwrap().as_str(),
        "desk-pass-1"
    );
}

/// What Govern says is repeated only when it is one plain word, and no
/// error or Debug ever carries the pass or the proof.
#[tokio::test]
async fn a_refusal_repeats_only_plain_words_and_never_the_pass_or_the_proof() {
    let (pem, _, _) = fake_govern::adapter_key();
    let (govern, passes) = world(&pem, &pem).await;
    govern.lock().unwrap().planted.push_back((
        401,
        json!({ "error": "invalid_grant", "code": "<b>x</b>", "reason": "a sentence with spaces" }),
    ));
    let e = passes
        .pass(&gate("9a1e0f3c-5555-4b2a-8c3d-4e5f6a7b8c9d", minutes(25)))
        .await
        .unwrap_err();
    assert_eq!(
        e.to_string(),
        "PASS_REFUSED: Govern refused the pass, HTTP 401"
    );
    let assertion = govern.lock().unwrap().seen[0].form["client_assertion"].clone();
    for shown in [e.to_string(), format!("{e:?}")] {
        assert!(
            !shown.contains(&assertion) && !shown.contains("desk-pass"),
            "{shown}"
        );
    }
}

/// A PASS IS USED AGAIN ONLY FOR ITS OWN GATE TOKEN, and only until 30 s
/// before it ends: the same Gate Token reuses it, another Gate Token never
/// does, a pass with 30 s or less left (its own life, or its Gate Token's)
/// is used once, and a refused pass is dropped.
#[tokio::test]
async fn a_pass_is_used_again_only_for_its_own_gate_token_and_before_it_ends() {
    let (pem, _, _) = fake_govern::adapter_key();
    let (govern, passes) = world(&pem, &pem).await;
    let exchanges = || govern.lock().unwrap().exchanges();
    let a = gate("9a1e0f3c-6666-4b2a-8c3d-4e5f6a7b8c9d", minutes(25));
    passes.pass(&a).await.unwrap();
    passes.pass(&a).await.unwrap();
    assert_eq!(exchanges(), 1, "the same Gate Token: kept");
    passes
        .pass(&gate("9a1e0f3c-7777-4b2a-8c3d-4e5f6a7b8c9d", minutes(25)))
        .await
        .unwrap();
    assert_eq!(exchanges(), 2, "another Gate Token: never the kept pass");

    // Its Gate Token ends in 20 s: no pass could be sent before its
    // deadline, so none is asked for.
    let short = gate(
        "9a1e0f3c-8888-4b2a-8c3d-4e5f6a7b8c9d",
        chrono::Duration::seconds(20),
    );
    let e = passes.pass(&short).await.unwrap_err();
    assert!(e.to_string().contains("Gate Token ends within 30 s"), "{e}");
    assert_eq!(exchanges(), 2);

    // A pass stated to last 31 s is kept for 1 s.
    govern.lock().unwrap().expires_in = Some(31);
    let brief = gate("9a1e0f3c-9999-4b2a-8c3d-4e5f6a7b8c9d", minutes(25));
    passes.pass(&brief).await.unwrap();
    passes.pass(&brief).await.unwrap();
    assert_eq!(exchanges(), 3);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    passes.pass(&brief).await.unwrap();
    assert_eq!(exchanges(), 4, "past its end less the margin: asked again");

    // No lifetime stated: it cannot be held to a deadline, so it is never
    // used (asked three times in all, as an answer with nothing usable is).
    govern.lock().unwrap().expires_in = None;
    let unstated = gate("9a1e0f3c-aaaa-4b2a-8c3d-4e5f6a7b8c9d", minutes(25));
    let e = passes.pass(&unstated).await.unwrap_err();
    assert!(e.to_string().contains("no expires_in"), "{e}");
    assert_eq!(exchanges(), 7);

    // The gateway refused a pass: nothing kept is used again.
    govern.lock().unwrap().expires_in = Some(300);
    passes.pass(&a).await.unwrap();
    assert_eq!(exchanges(), 7, "still kept");
    passes.rejected();
    passes.pass(&a).await.unwrap();
    assert_eq!(exchanges(), 8);
}

/// The issuer must be https, as the client-credentials issuer must.
#[test]
fn the_issuer_is_https_only() {
    let (pem, _, _) = fake_govern::adapter_key();
    let e = Issuer::new(
        "http://govern.example/oidc/orgs/x",
        INSTALLATION,
        GATEWAY,
        key_from(&pem),
        None,
    )
    .err()
    .unwrap();
    assert!(e.contains("https"), "{e}");
}

/// THE STATUS DECIDES: a 401 whose body cannot be read (here, larger than
/// any answer is read) is still a refusal, asked once, never taken for an
/// issuer that did not answer and asked again.
#[tokio::test]
async fn a_refusal_whose_body_cannot_be_read_is_still_a_refusal_asked_once() {
    let (pem, _, _) = fake_govern::adapter_key();
    let (govern, passes) = world(&pem, &pem).await;
    for status in [400, 401, 403, 409] {
        let before = govern.lock().unwrap().exchanges();
        govern.lock().unwrap().planted.extend(std::iter::repeat_n(
            (
                status,
                json!({ "error": "x", "padding": "p".repeat(70 * 1024) }),
            ),
            3,
        ));
        let e = passes
            .pass(&gate(
                &format!("9a1e0f3c-{status:04}-4b2a-8c3d-4e5f6a7b8c9d"),
                minutes(25),
            ))
            .await
            .unwrap_err();
        assert_eq!(
            e,
            PassError::Refused {
                status,
                code: None,
                reason: None
            },
            "HTTP {status}"
        );
        let mut s = govern.lock().unwrap();
        assert_eq!(s.exchanges() - before, 1, "HTTP {status} is asked once");
        s.planted.clear();
    }
}

/// A LINK ANYWHERE ON THE WAY: a key named through a folder that is a
/// symbolic link is refused, naming the link and where it leads, though the
/// file itself is not a link (`O_NOFOLLOW` on the whole path would miss it).
#[test]
fn a_key_named_through_a_symlinked_folder_is_refused_naming_its_real_path() {
    let (pem, _, _) = fake_govern::adapter_key();
    let (_dir, real) = real_dir();
    let keys = real.join("keys");
    std::fs::create_dir(&keys).unwrap();
    let path = keys.join("adapter-key.pem");
    std::fs::write(&path, &pem).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    AdapterKey::load(&path, uid()).unwrap();
    let link = real.join("via");
    std::os::unix::fs::symlink(&keys, &link).unwrap();
    let e = AdapterKey::load(&link.join("adapter-key.pem"), uid()).unwrap_err();
    assert!(e.starts_with("KEY_UNSAFE"), "{e}");
    assert!(
        e.contains(&format!(
            "{} is a symlink (to {})",
            link.display(),
            keys.display()
        )),
        "{e}"
    );
}

/// On macOS `/var` is a link into `/private/var`: a key named under `/var` is
/// refused, and the refusal names `/private/var`, the path to write instead.
#[cfg(target_os = "macos")]
#[test]
fn a_key_named_under_var_on_macos_is_refused_naming_private_var() {
    let (pem, _, _) = fake_govern::adapter_key();
    let (_dir, path) = key_file(&pem, 0o600);
    let via_var =
        std::path::PathBuf::from(path.to_str().unwrap().strip_prefix("/private").unwrap());
    assert!(via_var.starts_with("/var"), "{}", via_var.display());
    let e = AdapterKey::load(&via_var, uid()).unwrap_err();
    assert!(
        e.starts_with("KEY_UNSAFE") && e.contains("/var is a symlink (to /private/var)"),
        "{e}"
    );
}

/// A PASS PAST ITS DEADLINE IS NEVER SENT: the bearer renews it for the same
/// Gate Token, and when that Gate Token has 30 s or less left, it gives
/// nothing to send.
#[tokio::test]
async fn a_bearer_renews_a_pass_past_its_deadline_or_gives_nothing_to_send() {
    use crate::signin::Bearer;
    let (pem, _, _) = fake_govern::adapter_key();
    let (govern, passes) = world(&pem, &pem).await;
    let passes = std::sync::Arc::new(passes);
    govern.lock().unwrap().expires_in = Some(31);
    let g = std::sync::Arc::new(gate("9a1e0f3c-bbbb-4b2a-8c3d-4e5f6a7b8c9d", minutes(25)));
    let first = passes.issue(&g).await.unwrap();
    let left = first.until - tokio::time::Instant::now();
    assert!(
        left <= Duration::from_secs(1),
        "31 s less 30, from before the exchange: {left:?}"
    );
    let bearer = Bearer::pass(first, passes.clone(), g.clone());
    bearer.token().await.unwrap();
    assert_eq!(
        govern.lock().unwrap().exchanges(),
        1,
        "before its deadline: sent as it is"
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    bearer.token().await.unwrap();
    assert_eq!(govern.lock().unwrap().exchanges(), 2, "past it: renewed");
    let renewed_for = govern.lock().unwrap().seen[1].assertion_claims["ekka_gate_token_id"].clone();
    assert_eq!(renewed_for, g.token_id.as_str(), "for the same Gate Token");

    // A Gate Token that ends 31 s from now: a pass for it is good for under
    // 1 s; past that, no new one can be sent, so the bearer gives nothing.
    govern.lock().unwrap().expires_in = Some(300);
    let ending = std::sync::Arc::new(gate(
        "9a1e0f3c-cccc-4b2a-8c3d-4e5f6a7b8c9d",
        chrono::Duration::milliseconds(31_200),
    ));
    let p = passes.issue(&ending).await.unwrap();
    let bearer = Bearer::pass(p, passes.clone(), ending);
    bearer.token().await.unwrap();
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let before = govern.lock().unwrap().exchanges();
    assert_eq!(
        bearer.token().await.unwrap_err(),
        crate::gateway::GatewayError::NoPass
    );
    assert_eq!(
        govern.lock().unwrap().exchanges(),
        before,
        "nothing asked, nothing sent"
    );
}
