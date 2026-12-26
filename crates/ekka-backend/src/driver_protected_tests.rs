//! A protected desk against the fake gateway: made only when the hook covers
//! what its providers add, changed only as the grant lists, and never sent
//! again, or widened by its own proposals, past those checks.

use serde_json::{json, Value};

use openshell_proto::openshell::v1::ProviderProfile;

use super::tests::{code, create_body, grant, world, World};
use super::Noted;
use crate::answer::{Answer, Code, Outcome};
use crate::digest_cmd::policy_digest;
use crate::normalize::{message, PROVIDER_PROFILE};
use crate::routes::Operation;
use crate::token::{Admitted, Verified};

const ENFORCE: &str = "NETWORK_ENFORCEMENT_MODE_ENFORCE";
/// The host the test provider's profile adds.
const ADDED: &str = "uploads.github.com";

fn endpoint(host: &str) -> Value {
    json!({ "host": host, "port": 443, "protocol": "rest", "enforcement": ENFORCE })
}

/// A protected policy whose hook selects `include`, its own host first.
fn policy(include: &[&str]) -> Value {
    json!({
        "version": 1,
        "filesystem": { "readOnly": ["/usr", "/opt/ekka/step-launch"], "readWrite": ["/sandbox"] },
        "landlock": { "compatibility": "hard_requirement" },
        "process": { "runAsUser": "1000", "runAsGroup": "1000" },
        "networkPolicies": { "github": {
            "name": "github",
            "endpoints": [endpoint("api.github.com")],
            "binaries": [{ "path": "/usr/bin/git" }]
        } },
        "networkMiddlewares": { "ekka_step": {
            "name": "ekka-step", "middleware": "ekka-step", "onError": "fail_closed", "order": 10,
            "endpoints": { "include": include }
        } }
    })
}

fn covering() -> Value {
    policy(&["api.github.com", ADDED])
}

/// [`covering`], narrowed to reading.
fn narrowed() -> Value {
    let mut p = covering();
    p["networkPolicies"]["github"]["endpoints"][0]["access"] =
        json!("NETWORK_ACCESS_PRESET_READ_ONLY");
    p
}

fn set_profile(w: &World, endpoints: Value) -> String {
    let profile: ProviderProfile = message(
        PROVIDER_PROFILE,
        &json!({ "id": "github", "endpoints": endpoints }),
    )
    .unwrap();
    let mut g = w.gw.lock().unwrap();
    let digest = crate::providers::config_digest("github", &g.providers["github"], &profile);
    g.profiles
        .insert(("desks".into(), "github".into()), profile);
    digest.unwrap()
}

/// The `n`th operation, under a grant listing `policies` and the provider at `pin`.
fn under(policies: &[Value], pin: &str, n: u64) -> Admitted {
    let mut g = grant();
    g["policy_digests"] = json!(policies
        .iter()
        .map(|p| policy_digest(p).unwrap())
        .collect::<Vec<_>>());
    g["provider_config_digests"] = json!({ "github": pin });
    g["discovery"] = json!({
        "image_digests": g["image_digests"], "providers": ["github"], "name_prefix": "discover-",
        "expires_at": (chrono::Utc::now() + chrono::Duration::minutes(60))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    });
    Verified::for_tests_as(Some(g), &format!("00000000-0000-5000-8000-{n:012}"))
        .admit()
        .unwrap()
}

const DESK: &str = "discover-hooked";

async fn made(w: &World, p: &Value, a: &Admitted) -> Answer {
    let body = create_body(json!({ "name": DESK, "policy": p }));
    w.b.create(a, &body, &Noted).await
}

fn change(p: &Value, version: &str) -> Value {
    json!({ "policy": p, "expected_resource_version": version })
}

async fn set(w: &World, a: &Admitted, p: &Value, version: &str) -> Answer {
    let body = serde_json::from_value(change(p, version)).unwrap();
    w.b.policy_set(a, DESK, &body, &Noted).await
}

fn updates(w: &World) -> usize {
    let g = w.gw.lock().unwrap();
    g.calls
        .iter()
        .filter(|c| c.starts_with("UpdateConfig"))
        .count()
}

/// A protected desk whose provider adds one host, and the provider's pin.
async fn protected_world() -> (World, String) {
    let w = world().await;
    let pin = set_profile(&w, json!([endpoint(ADDED)]));
    let a = made(&w, &covering(), &under(&[covering()], &pin, 900)).await;
    assert_eq!(a.outcome, Outcome::Ready, "{a:?}");
    assert_eq!(a.desk.policy_digest, policy_digest(&covering()));
    (w, pin)
}

#[tokio::test]
async fn a_create_needs_the_hook_to_cover_exactly_what_its_providers_add() {
    let relayed = json!([{ "host": ADDED, "port": 443, "protocol": "tcp" }]);
    for (why, profile, p) in [
        (
            "a provider's host left out",
            json!([endpoint(ADDED)]),
            policy(&["api.github.com"]),
        ),
        ("a host nothing reaches", json!([]), covering()),
        ("a provider's host not inspected", relayed, covering()),
    ] {
        let w = world().await;
        let pin = set_profile(&w, profile);
        let a = made(&w, &p, &under(std::slice::from_ref(&p), &pin, 1)).await;
        assert_eq!(code(&a), Some(Code::ConstraintPolicyBaseline), "{why}");
        let g = w.gw.lock().unwrap();
        assert!(g.request_ids.is_empty(), "{why}: nothing sent");
        assert!(w.enc.lock().unwrap().calls().is_empty(), "{why}: no claim");
    }
    protected_world().await;
}

#[tokio::test]
async fn a_protected_desk_is_changed_only_to_a_listed_covering_policy() {
    let (w, pin) = protected_world().await;
    let mut bare = covering();
    bare.as_object_mut().unwrap().remove("networkMiddlewares");
    let mut open = covering();
    open["networkMiddlewares"]["ekka_step"]["onError"] = json!("fail_open");
    let fewer = policy(&["api.github.com"]);
    let ordinary = super::tests::policy();
    let all = [
        covering(),
        narrowed(),
        bare.clone(),
        open.clone(),
        fewer.clone(),
        ordinary.clone(),
    ];
    let listed = |n| under(&all, &pin, n);
    for (n, why, a, p, version, want) in [
        (
            1,
            "not listed",
            under(&[covering()], &pin, 1),
            narrowed(),
            "1",
            Code::ConstraintPolicyDigests,
        ),
        (
            2,
            "the hook removed",
            listed(2),
            bare,
            "1",
            Code::FieldNotAllowed,
        ),
        (
            3,
            "failing open",
            listed(3),
            open,
            "1",
            Code::FieldNotAllowed,
        ),
        (
            4,
            "a provider's host dropped",
            listed(4),
            fewer,
            "1",
            Code::ConstraintPolicyBaseline,
        ),
        (
            5,
            "an ordinary policy",
            listed(5),
            ordinary,
            "1",
            Code::ConstraintPolicyBaseline,
        ),
        (
            6,
            "another version",
            listed(6),
            narrowed(),
            "7",
            Code::VersionConflict,
        ),
        (
            7,
            "a provider not as pinned",
            under(&all, &format!("sha256:{}", "0".repeat(64)), 7),
            narrowed(),
            "1",
            Code::ConstraintProviderConfigDigests,
        ),
    ] {
        let answer = set(&w, &a, &p, version).await;
        assert_eq!(code(&answer), Some(want), "{n} {why}");
        assert_eq!(updates(&w), 0, "{why}: nothing sent");
        assert!(w.enc.lock().unwrap().held.is_empty(), "{why}: released");
    }
    let a = set(&w, &listed(8), &narrowed(), "1").await;
    assert_eq!(a.outcome, Outcome::Ready, "{a:?}");
    assert_eq!(a.desk.policy_digest, policy_digest(&narrowed()));
}

/// The provider moves while the change is in flight: loaded as asked, and
/// still not confirmed, because the hook no longer covers the desk.
#[tokio::test]
async fn a_provider_changed_during_a_change_leaves_it_unknown() {
    let (w, pin) = protected_world().await;
    let pause = std::time::Duration::from_millis(300);
    let faults = |w: &World| {
        let mut g = w.gw.lock().unwrap();
        g.faults.delay.insert("UpdateConfig".into(), pause);
    };
    faults(&w);
    let (a, next) = (under(&[narrowed()], &pin, 1), narrowed());
    let (a, ()) = tokio::join!(set(&w, &a, &next, "1"), async {
        tokio::time::sleep(pause / 3).await;
        set_profile(
            &w,
            json!([endpoint(ADDED), endpoint("codeload.github.com")]),
        );
    });
    assert_eq!(a.outcome, Outcome::Unknown, "{a:?}");
    assert!(w.enc.lock().unwrap().held.contains_key(DESK));
}

/// Recovery sends a protected change again only while every check its first
/// send passed still holds; otherwise nothing is sent and the desk is held.
#[tokio::test]
async fn a_protected_change_is_sent_again_only_while_it_still_passes() {
    let (w, pin) = protected_world().await;
    let resend = |a: Admitted, p: Value| {
        let body = serde_json::to_vec(&change(&p, "1")).unwrap();
        let b = &w.b;
        async move {
            b.reissue(&a, &Noted, Operation::PolicySet, DESK, None, &body, None)
                .await
        }
    };
    let mut bare = covering();
    bare.as_object_mut().unwrap().remove("networkMiddlewares");
    for (n, a, p) in [
        (1, under(&[covering()], &pin, 1), narrowed()),
        (
            2,
            under(&[super::tests::policy()], &pin, 2),
            super::tests::policy(),
        ),
        (3, under(&[bare.clone()], &pin, 3), bare),
        (4, under(&[narrowed()], "sha256:moved", 4), narrowed()),
    ] {
        assert_eq!(resend(a, p).await.outcome, Outcome::Running, "{n}");
        assert_eq!(updates(&w), 0, "{n}: nothing sent");
    }
    let a = resend(under(&[narrowed()], &pin, 5), narrowed()).await;
    assert_eq!(a.outcome, Outcome::Ready, "{a:?}");
}

/// `auto` would let the desk widen its own wall past the grant's list.
#[tokio::test]
async fn a_protected_desk_never_approves_its_own_proposals() {
    let (w, pin) = protected_world().await;
    let auto = serde_json::from_value(json!({ "mode": "auto" })).unwrap();
    let a =
        w.b.approval_mode(&under(&[covering()], &pin, 1), DESK, &auto, &Noted)
            .await;
    assert_eq!(code(&a), Some(Code::DeskNotDiscovery), "{a:?}");
    assert_eq!(updates(&w), 0);
}

/// The hook's registration is gone while a protected desk is stopped. The
/// start is refused before it is sent, so the desk is left stopped and free:
/// it can be deleted, and it starts as it was once the hook is back. An
/// ordinary desk on the same gateway starts as always.
#[tokio::test]
async fn a_protected_desk_is_not_started_while_the_hook_is_missing() {
    let w = world().await;
    let plain = create_body(json!({}));
    let made_plain = w.b.create(&super::tests::admitted(), &plain, &Noted).await;
    assert_eq!(made_plain.outcome, Outcome::Ready, "{made_plain:?}");
    let pin = set_profile(&w, json!([endpoint(ADDED)]));
    let hooked = made(&w, &covering(), &under(&[covering()], &pin, 900)).await;
    assert_eq!(hooked.outcome, Outcome::Ready, "{hooked:?}");
    let op = |n| under(&[covering()], &pin, n);
    let stopped = w.b.stop_or_start(&op(1), DESK, false, &Noted).await;
    assert_eq!(stopped.outcome, Outcome::Ready, "{stopped:?}");
    w.gw.lock().unwrap().no_step_hook = true;

    let starts = |w: &World| {
        let g = w.gw.lock().unwrap();
        let sent = g.calls.iter().filter(|c| c.starts_with("StartSandbox"));
        sent.count()
    };
    let refused = w.b.stop_or_start(&op(2), DESK, true, &Noted).await;
    assert_eq!(code(&refused), Some(Code::BackendRefused), "{refused:?}");
    assert_eq!(starts(&w), 0, "nothing was sent");
    assert!(w.enc.lock().unwrap().held.is_empty(), "the desk is free");
    // Sent before, and its end not known: held, never sent again.
    let again = w.b.stop_or_start(&op(3), DESK, true, &Reissued).await;
    assert_eq!(again.outcome, Outcome::Running, "{again:?}");
    assert_eq!(starts(&w), 0, "nothing was sent");
    w.enc.lock().unwrap().held.clear();

    for (n, start) in [(4, false), (5, true)] {
        let a = super::tests::then(n);
        let done = w.b.stop_or_start(&a, "code-desk", start, &Noted).await;
        assert_eq!(done.outcome, Outcome::Ready, "{done:?}");
    }

    w.gw.lock().unwrap().no_step_hook = false;
    let started = w.b.stop_or_start(&op(6), DESK, true, &Noted).await;
    assert_eq!(started.outcome, Outcome::Ready, "{started:?}");
    assert_eq!(started.desk.backend_id, stopped.desk.backend_id);
    let stopped = w.b.stop_or_start(&op(7), DESK, false, &Noted).await;
    assert_eq!(stopped.outcome, Outcome::Ready, "{stopped:?}");
    w.gw.lock().unwrap().no_step_hook = true;
    let deleted = w.b.delete(&op(8), DESK, &Noted).await;
    assert_eq!(deleted.outcome, Outcome::Ready, "{deleted:?}");
}

struct Reissued;

impl super::Notes for Reissued {
    fn backend_id(&self, _: &str) -> bool {
        true
    }
    fn sending(&self) -> bool {
        true
    }
    fn reissue(&self) -> bool {
        true
    }
}
