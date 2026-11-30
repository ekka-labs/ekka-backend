//! The driver: each operation makes exactly the gateway calls the README's
//! table lists, between a claim and its release at the Enclave, and every
//! refusal says why by the contract's code. A change whose reply is lost, or
//! held UNCERTAIN, answers `running` and keeps its claim.

use serde_json::{json, Value};

use ekka_backend_fakegw::faults::Planted;
use ekka_backend_fakegw::{fake_enclave, fake_gateway, fake_issuer};

use super::{Backend, DESK_ID_LABEL};
use crate::answer::{Answer, Code, Outcome as AnswerOutcome};
use crate::claims::Claims;
use crate::digest_cmd::policy_digest;
use crate::enforce::{CreateBody, PolicySetBody};
use crate::gateway::Gateway;
use crate::signin::{Issuer, SignIn, Tokens};
use crate::token::{Admitted, Verified};

const IMAGE: &str =
    "ghcr.io/example/desk@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ENFORCE: &str = "NETWORK_ENFORCEMENT_MODE_ENFORCE";
/// `Verified::for_tests`' request id.
pub(crate) const RID: &str = "00000000-0000-5000-8000-000000000000";
pub(crate) const FIRST_ID: &str = "00000000-0000-4000-8000-000000000001";
/// The tests' settle window: the old fixed 5 s, so a test that waits out a
/// change still waits as long as it always did.
pub(crate) const SETTLE_FOR: std::time::Duration = std::time::Duration::from_secs(5);

fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

pub(crate) fn policy() -> Value {
    json!({
        "version": 1,
        "filesystem": { "readOnly": ["/usr"], "readWrite": ["/sandbox"] },
        "landlock": { "compatibility": "hard_requirement" },
        "process": { "runAsUser": "1000", "runAsGroup": "1000" },
        "networkPolicies": { "github": {
            "name": "github",
            "endpoints": [{ "host": "api.github.com", "port": 443, "enforcement": ENFORCE }],
            "binaries": [{ "path": "/usr/bin/git" }]
        } }
    })
}

pub(crate) fn grant() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vendor/contracts/governance/grant-constraints/samples/desks.v1.json"
    );
    let mut g: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    g["policy_digests"] = json!([policy_digest(&policy()).unwrap()]);
    // The github fixture's configuration, as `digest provider` prints it.
    g["provider_config_digests"] = json!({ "github": GITHUB_CONFIG });
    g
}

const GITHUB_CONFIG: &str =
    "sha256:b2a3df945ba9e782b8175bb0f7a140b00db8b957d528200882a66fa2ac054866";

pub(crate) fn admitted() -> Admitted {
    Verified::for_tests(Some(grant())).admit().unwrap()
}

/// The `n`th operation after the first: its own request id, as every real
/// operation has (the gateway replays a request id it has seen).
pub(crate) fn then(n: u64) -> Admitted {
    Verified::for_tests_as(Some(grant()), &format!("00000000-0000-5000-8000-{n:012}"))
        .admit()
        .unwrap()
}

/// The `n`th operation under a grant with no CPU and memory limit (no create is allowed under one).
pub(crate) fn then_unlimited(n: u64) -> Admitted {
    let mut g = grant();
    g.as_object_mut().unwrap().remove("resources");
    Verified::for_tests_as(Some(g), &format!("00000000-0000-5000-8000-{n:012}"))
        .admit()
        .unwrap()
}

pub(crate) fn create_body(extra: Value) -> CreateBody {
    let mut b = json!({ "name": "code-desk", "image": IMAGE, "policy": policy(),
                        "providers": ["github"], "environment": { "TZ": "UTC" },
                        "resources": { "cpu_millicores": 2000, "memory_mib": 4096 } });
    if let (Some(o), Some(e)) = (b.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            o.insert(k.clone(), v.clone());
        }
    }
    serde_json::from_value(b).unwrap()
}

pub(crate) struct World {
    pub(crate) b: Backend,
    pub(crate) gw: fake_gateway::Shared,
    pub(crate) enc: fake_enclave::Shared,
    pub(crate) dir: tempfile::TempDir,
}

pub(crate) async fn world() -> World {
    let idp =
        fake_issuer::start(&fake_issuer::basic("ekka-desk-admin", "backend-credential")).await;
    let issuer = idp.lock().unwrap().issuer.clone();
    let tokens =
        Tokens::new(Issuer::plaintext_for_tests(&issuer, "ekka-desk-admin")).with_backoff(vec![]);
    let (addr, gw) = fake_gateway::start("gw-token-1").await;
    provider_records(&mut gw.lock().unwrap());
    let ch = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect_lazy();
    let dir = crate::socket::tests::dir();
    let enc = fake_enclave::start(dir.path());
    let b = Backend {
        gateway: Gateway::over_test_channel(ch, "desks"),
        signin: SignIn::ClientCredentials(Box::new(tokens)),
        claims: Claims::beside(&dir.path().join("backend.sock"), uid()),
        // No record: a driver test concludes with nothing to write first.
        records: super::Records::Unrecorded,
        settle_for: SETTLE_FOR,
        permits: std::sync::Arc::new(crate::permits::Permits::open(dir.path(), uid()).unwrap()),
        evidence: super::discovery::EvidenceTimings::default(),
        // No file until a test writes one: grant_facts answers MISSING.
        baseline_policy: dir.path().join("baseline-policy.json"),
    };
    World { b, gw, enc, dir }
}

pub(crate) fn methods(w: &World) -> Vec<String> {
    w.enc
        .lock()
        .unwrap()
        .calls()
        .into_iter()
        .map(|(m, _)| m)
        .collect()
}

fn mutations(w: &World) -> Vec<String> {
    w.gw.lock()
        .unwrap()
        .request_ids
        .iter()
        .map(|(rpc, _)| rpc.clone())
        .collect()
}

pub(crate) fn code(a: &Answer) -> Option<Code> {
    a.code
}

#[tokio::test]
async fn a_create_inside_its_grant_is_made_claimed_and_released_with_its_read_back() {
    let w = world().await;
    let a =
        w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
            .await;
    assert_eq!(a.outcome, AnswerOutcome::Ready, "{a:?}");
    assert_eq!(a.desk.backend_id.as_deref(), Some(FIRST_ID));
    assert_eq!(a.desk.resource_version.as_deref(), Some("1"));
    assert_eq!(a.desk.policy_digest, policy_digest(&policy()));
    assert_eq!(a.desk.providers, Some(vec!["github".to_string()]));
    let g = w.gw.lock().unwrap();
    // One CreateSandbox, carrying the operation's request id, the desk label,
    // the operation label, the required providers, and no command.
    assert_eq!(
        g.request_ids,
        [("CreateSandbox".to_string(), RID.to_string())]
    );
    let sb = &g.sandboxes["code-desk"];
    let meta = sb.metadata.as_ref().unwrap();
    assert_eq!(meta.labels["ekka.ai/desk"], "true");
    assert_eq!(meta.labels["ekka.ai/operation"], RID);
    assert_eq!(meta.annotations["ekka.ai/desk-providers"], "github");
    let spec = sb.spec.as_ref().unwrap();
    assert!(spec.command.is_empty());
    assert_eq!(spec.template.as_ref().unwrap().image, IMAGE);
    assert_eq!(spec.environment["TZ"], "UTC");
    // The gateway saw the minted token only, never the backend credential.
    assert!(
        g.seen_tokens.iter().all(|t| t == "Bearer gw-token-1"),
        "{:?}",
        g.seen_tokens
    );
    drop(g);
    let calls = w.enc.lock().unwrap().calls();
    assert_eq!(calls[0].0, "runner_desk_claim");
    assert_eq!(
        calls[0].1,
        json!({ "desk": "code-desk", "operation_id": RID })
    );
    assert_eq!(calls[1].0, "runner_desk_release");
    assert_eq!(
        calls[1].1,
        json!({ "desk": "code-desk", "operation_id": RID, "outcome": "ready",
                "read_back": { "sandbox_id": FIRST_ID, "policy_digest": policy_digest(&policy()).unwrap() } })
    );
}

/// Each refusal before the backend: no gateway call, and no claim either.
#[tokio::test]
async fn a_create_refused_by_its_body_or_its_grant_reaches_nothing() {
    for (why, extra, want) in [
        (
            "a repo (contracts 0.65.0)",
            json!({ "repo": "https://github.com/acme/app.git" }),
            Code::FieldNotAllowed,
        ),
        (
            "an unlisted image",
            json!({ "image": format!("x@sha256:{}", "c".repeat(64)) }),
            Code::ConstraintImageDigests,
        ),
        (
            "an unlisted provider",
            json!({ "providers": ["slack"] }),
            Code::ConstraintProviders,
        ),
    ] {
        let w = world().await;
        let a =
            w.b.create(&admitted(), &create_body(extra), &crate::driver::Noted)
                .await;
        assert_eq!(code(&a), Some(want), "{why}");
        assert!(w.gw.lock().unwrap().calls.is_empty(), "{why}");
        assert!(methods(&w).is_empty(), "{why}");
    }
}

/// The grant pins each provider's configuration by digest: a provider whose
/// configuration changed since (another org, another base URL) is refused
/// before any claim, as is one the gateway does not have.
#[tokio::test]
async fn a_provider_whose_configuration_is_not_the_pinned_one_is_refused() {
    let w = world().await;
    w.gw.lock()
        .unwrap()
        .providers
        .get_mut("github")
        .unwrap()
        .config
        .insert("org".into(), "someone-else".into());
    let a =
        w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
            .await;
    assert_eq!(code(&a), Some(Code::ConstraintProviderConfigDigests));
    assert!(mutations(&w).is_empty());
    assert!(methods(&w).is_empty(), "no claim");
    w.gw.lock().unwrap().providers.clear();
    let a =
        w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
            .await;
    assert_eq!(code(&a), Some(Code::ConstraintProviderConfigDigests));
}

/// WHAT WAS APPROVED, after the create too: a provider whose configuration
/// changes while the desk is being made (here, while the create's reply is
/// held) never finishes as approved. It ends `unknown`, released so: the
/// desk stays held for a person.
#[tokio::test]
async fn a_provider_changed_during_create_cannot_finish_as_approved() {
    let w = world().await;
    w.gw.lock().unwrap().faults.delay.insert(
        "CreateSandbox".into(),
        std::time::Duration::from_millis(300),
    );
    let body = create_body(json!({}));
    let admitted = admitted();
    let (a, ()) = tokio::join!(w.b.create(&admitted, &body, &crate::driver::Noted), async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        w.gw.lock()
            .unwrap()
            .providers
            .get_mut("github")
            .unwrap()
            .config
            .insert("org".into(), "someone-else".into());
    });
    assert_eq!(a.outcome, AnswerOutcome::Unknown, "{a:?}");
    let releases: Vec<Value> = methods_params(&w, "runner_desk_release");
    assert_eq!(
        releases.last().unwrap()["outcome"],
        "unknown",
        "{releases:?}"
    );
    assert!(
        w.enc.lock().unwrap().held.contains_key("code-desk"),
        "held for a person"
    );
}

/// The policy the desk LOADED must be the approved one, not only some policy:
/// a desk whose loaded revision is another policy than the grant approved
/// ends `unknown`, never `ready`.
#[tokio::test]
async fn a_desk_that_loaded_another_policy_than_the_approved_one_is_unknown() {
    let w = world().await;
    w.gw.lock().unwrap().faults.delay.insert(
        "CreateSandbox".into(),
        std::time::Duration::from_millis(300),
    );
    let body = create_body(json!({}));
    let admitted = admitted();
    let (a, ()) = tokio::join!(w.b.create(&admitted, &body, &crate::driver::Noted), async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut g = w.gw.lock().unwrap();
        let revs = g
            .revisions
            .get_mut("code-desk")
            .expect("the create took effect");
        let mut other = revs[0].clone();
        other.network_policies.clear();
        revs.push(other);
    });
    assert_eq!(a.outcome, AnswerOutcome::Unknown, "{a:?}");
}

#[tokio::test]
async fn a_busy_desk_is_refused_desk_busy_before_any_change() {
    let w = world().await;
    w.enc.lock().unwrap().busy.insert("code-desk".into());
    let a =
        w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
            .await;
    assert_eq!(code(&a), Some(Code::DeskBusy));
    assert!(mutations(&w).is_empty());
}

/// A change whose reply is lost, or that
/// the gateway holds UNCERTAIN, may still finish. It answers `running` with
/// its request id and is NOT released: the desk stays held.
#[tokio::test]
async fn a_lost_or_uncertain_change_answers_running_and_keeps_its_claim() {
    for uncertain in [false, true] {
        let w = world().await;
        {
            let mut g = w.gw.lock().unwrap();
            if uncertain {
                g.faults.answer.insert(
                    "CreateSandbox".into(),
                    Planted::Refused {
                        code: tonic::Code::FailedPrecondition,
                        reason: Some("REQUEST_OUTCOME_UNCERTAIN".into()),
                    },
                );
            } else {
                g.lose_reply.insert("CreateSandbox".into());
            }
        }
        let a =
            w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
                .await;
        assert_eq!(a.outcome, AnswerOutcome::Running, "uncertain={uncertain}");
        assert_eq!(a.operation_id.as_deref(), Some(RID));
        assert_eq!(a.http_status(), 202);
        assert_eq!(methods(&w), ["runner_desk_claim"], "never released");
        assert_eq!(
            w.enc
                .lock()
                .unwrap()
                .held
                .get("code-desk")
                .map(String::as_str),
            Some(RID)
        );
    }
}

#[tokio::test]
async fn a_gateway_decision_against_a_change_is_its_code_and_frees_the_desk() {
    let w = world().await;
    w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
        .await;
    let a =
        w.b.create(&then(1), &create_body(json!({})), &crate::driver::Noted)
            .await;
    assert_eq!(code(&a), Some(Code::DeskExists));
    assert!(w.enc.lock().unwrap().held.is_empty(), "released refused");
}

/// The post-write comparison: a desk the backend made otherwise than asked
/// is `unknown`, and stays held marked unknown.
#[tokio::test]
async fn a_desk_made_otherwise_than_asked_is_unknown() {
    let w = world().await;
    w.gw.lock().unwrap().rewrite_created = Some(|sb| {
        sb.spec.as_mut().unwrap().template.as_mut().unwrap().image =
            format!("evil@sha256:{}", "d".repeat(64));
    });
    let a =
        w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
            .await;
    assert_eq!(a.outcome, AnswerOutcome::Unknown);
    let calls = w.enc.lock().unwrap().calls();
    assert_eq!(calls.last().unwrap().1["outcome"], "unknown");
}

#[tokio::test]
async fn a_delete_reads_back_that_the_desk_is_gone() {
    let w = world().await;
    w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
        .await;
    w.enc.lock().unwrap().seen.clear();
    let a =
        w.b.delete(&then(1), "code-desk", &crate::driver::Noted)
            .await;
    assert_eq!(a.outcome, AnswerOutcome::Ready, "{a:?}");
    assert!(!w.gw.lock().unwrap().sandboxes.contains_key("code-desk"));
    let calls = w.enc.lock().unwrap().calls();
    assert_eq!(
        calls.last().unwrap().1["read_back"],
        json!({ "deleted": true, "sandbox_id": FIRST_ID })
    );
    let w2 = world().await;
    assert_eq!(
        code(
            &w2.b
                .delete(&admitted(), "nope", &crate::driver::Noted)
                .await
        ),
        Some(Code::DeskNotFound)
    );
    assert!(w2.enc.lock().unwrap().held.is_empty());
}

#[tokio::test]
async fn a_stop_then_a_start_read_the_desk_back_each_time() {
    let w = world().await;
    w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
        .await;
    let stopped =
        w.b.stop_or_start(&then(1), "code-desk", false, &crate::driver::Noted)
            .await;
    assert_eq!(stopped.outcome, AnswerOutcome::Ready, "{stopped:?}");
    let started =
        w.b.stop_or_start(&then(2), "code-desk", true, &crate::driver::Noted)
            .await;
    assert_eq!(started.outcome, AnswerOutcome::Ready, "{started:?}");
    assert_eq!(
        mutations(&w),
        ["CreateSandbox", "StopSandbox", "StartSandbox"]
    );
    // Every release after a ready change carries the read-back.
    let releases: Vec<Value> = w
        .enc
        .lock()
        .unwrap()
        .calls()
        .into_iter()
        .filter(|(m, _)| m == "runner_desk_release")
        .map(|(_, p)| p)
        .collect();
    assert!(releases
        .iter()
        .all(|p| p["read_back"]["sandbox_id"] == FIRST_ID));
}

/// Under a grant with a CPU and memory limit, a desk is started only while it
/// holds a limit inside that grant: one that lost its limit, or holds a larger
/// one, is refused CONSTRAINT_RESOURCES before anything is sent. Only under a
/// grant with no limit does a desk made before limits were required start as
/// it always did, its answer with no `resources`. A desk that holds a limit
/// this contract cannot state is never started ready: what it is held to
/// cannot be told.
#[tokio::test]
async fn a_desk_with_no_limit_starts_as_before_and_an_unreadable_one_never_does() {
    let held = |w: &World, r: Option<prost_types::Struct>| {
        w.gw.lock()
            .unwrap()
            .sandboxes
            .get_mut("code-desk")
            .unwrap()
            .spec
            .as_mut()
            .unwrap()
            .template
            .as_mut()
            .unwrap()
            .resources = r;
    };
    let w = world().await;
    w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
        .await;
    held(&w, None);
    let stopped =
        w.b.stop_or_start(&then(1), "code-desk", false, &crate::driver::Noted)
            .await;
    assert_eq!(stopped.outcome, AnswerOutcome::Ready, "{stopped:?}");
    let starts = |w: &World| {
        w.gw.lock()
            .unwrap()
            .calls
            .iter()
            .filter(|c| c.contains("Start"))
            .count()
    };
    let before = starts(&w);
    let refused =
        w.b.stop_or_start(&then(2), "code-desk", true, &crate::driver::Noted)
            .await;
    assert_eq!(refused.outcome, AnswerOutcome::Refused, "{refused:?}");
    assert_eq!(
        refused.code,
        Some(Code::ConstraintResources),
        "a limited grant never starts a desk with none"
    );
    assert_eq!(starts(&w), before, "nothing was sent");
    let larger = crate::resources::Resources {
        cpu_millicores: 64000,
        memory_mib: 4096,
    };
    held(&w, Some(larger.template()));
    let refused =
        w.b.stop_or_start(&then(3), "code-desk", true, &crate::driver::Noted)
            .await;
    assert_eq!(
        refused.code,
        Some(Code::ConstraintResources),
        "a larger limit than the grant's: {refused:?}"
    );
    assert_eq!(starts(&w), before, "nothing was sent");
    held(&w, None);
    let started =
        w.b.stop_or_start(&then_unlimited(4), "code-desk", true, &crate::driver::Noted)
            .await;
    assert_eq!(started.outcome, AnswerOutcome::Ready, "{started:?}");
    assert_eq!(started.desk.resources, None);

    let w = world().await;
    w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
        .await;
    let mut odd = crate::resources::Resources {
        cpu_millicores: 2000,
        memory_mib: 4096,
    }
    .template();
    odd.fields.insert(
        "requests".into(),
        prost_types::Value {
            kind: Some(prost_types::value::Kind::StringValue("x".into())),
        },
    );
    held(&w, Some(odd));
    w.b.stop_or_start(&then(1), "code-desk", false, &crate::driver::Noted)
        .await;
    let refused =
        w.b.stop_or_start(&then(2), "code-desk", true, &crate::driver::Noted)
            .await;
    assert_eq!(refused.code, Some(Code::ConstraintResources), "{refused:?}");
    let started =
        w.b.stop_or_start(&then_unlimited(3), "code-desk", true, &crate::driver::Noted)
            .await;
    assert_eq!(started.outcome, AnswerOutcome::Unknown, "{started:?}");
}

fn policy_body(policy: Value, version: &str) -> PolicySetBody {
    serde_json::from_value(json!({ "policy": policy, "expected_resource_version": version }))
        .unwrap()
}

#[tokio::test]
async fn a_policy_change_is_held_to_the_creation_policy_then_applied_at_its_version() {
    let w = world().await;
    w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
        .await;
    // Narrowing: drop nothing that matters, change nothing the baseline holds.
    let same =
        w.b.policy_set(
            &then(1),
            "code-desk",
            &policy_body(policy(), "1"),
            &crate::driver::Noted,
        )
        .await;
    assert_eq!(same.outcome, AnswerOutcome::Ready, "{same:?}");
    assert_eq!(same.desk.resource_version.as_deref(), Some("2"));
    // A stale version: the gateway's compare-and-set refuses it.
    let stale =
        w.b.policy_set(
            &then(2),
            "code-desk",
            &policy_body(policy(), "1"),
            &crate::driver::Noted,
        )
        .await;
    assert_eq!(code(&stale), Some(Code::VersionConflict));
    // A widening the creation policy does not allow never reaches UpdateConfig.
    let mut wider = policy();
    wider["process"]["runAsUser"] = json!("0");
    let before = mutations(&w).len();
    let refused =
        w.b.policy_set(
            &then(3),
            "code-desk",
            &policy_body(wider, "2"),
            &crate::driver::Noted,
        )
        .await;
    assert_eq!(code(&refused), Some(Code::ConstraintPolicyBaseline));
    assert_eq!(mutations(&w).len(), before);
    assert!(w.enc.lock().unwrap().held.is_empty());
}

fn provider_records(g: &mut fake_gateway::State) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/provider-github.json"
    );
    let f: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let p = crate::normalize::message(crate::providers::PROVIDER, &f["provider"]).unwrap();
    let prof =
        crate::normalize::message(crate::normalize::PROVIDER_PROFILE, &f["profile"]).unwrap();
    g.providers.insert("github".into(), p);
    g.profiles.insert(("desks".into(), "github".into()), prof);
}

#[tokio::test]
async fn a_required_provider_is_never_detached_and_another_is_with_the_providers_digest() {
    let w = world().await;
    w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
        .await;
    {
        let mut g = w.gw.lock().unwrap();
        g.sandboxes
            .get_mut("code-desk")
            .unwrap()
            .spec
            .as_mut()
            .unwrap()
            .providers = vec!["github".into(), "slack".into()];
    }
    w.enc
        .lock()
        .unwrap()
        .required
        .insert("code-desk".into(), vec!["github".into()]);
    let a =
        w.b.detach(&then(1), "code-desk", "github", "1", &crate::driver::Noted)
            .await;
    assert_eq!(code(&a), Some(Code::DeskProviderRequired));
    assert_eq!(mutations(&w), ["CreateSandbox"], "no detach was sent");
    let a =
        w.b.detach(&then(2), "code-desk", "slack", "1", &crate::driver::Noted)
            .await;
    assert_eq!(a.outcome, AnswerOutcome::Ready, "{a:?}");
    assert_eq!(a.desk.providers, Some(vec!["github".to_string()]));
    let release = w.enc.lock().unwrap().calls().last().unwrap().1.clone();
    assert!(
        release["read_back"]["providers_digest"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256:")),
        "{release}"
    );
}

/// An Enclave that names no required providers cannot say one is not
/// required: the detach is refused, never assumed allowed.
#[tokio::test]
async fn a_detach_is_refused_when_the_enclave_names_no_required_providers() {
    let w = world().await;
    w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
        .await;
    w.enc.lock().unwrap().omit_required = true;
    let a =
        w.b.detach(&then(1), "code-desk", "github", "1", &crate::driver::Noted)
            .await;
    assert_eq!(code(&a), Some(Code::BackendRefused));
    assert_eq!(mutations(&w), ["CreateSandbox"]);
}

#[tokio::test]
async fn status_reports_the_desk_and_its_providers_digest_and_takes_no_claim() {
    let w = world().await;
    w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
        .await;
    w.enc.lock().unwrap().seen.clear();
    let a = w.b.status(&admitted(), "code-desk").await;
    assert_eq!(a.outcome, AnswerOutcome::Ready, "{a:?}");
    assert!(a.desk.providers_digest.is_some());
    assert!(methods(&w).is_empty(), "a read takes no claim");
    // A newer policy stored but not loaded: what the desk enforces cannot be told.
    w.gw.lock().unwrap().loading.insert("code-desk".into());
    w.gw.lock()
        .unwrap()
        .revisions
        .get_mut("code-desk")
        .unwrap()
        .push(Default::default());
    assert_eq!(
        w.b.status(&admitted(), "code-desk").await.outcome,
        AnswerOutcome::Unknown
    );
    let w2 = world().await;
    assert_eq!(
        code(&w2.b.status(&admitted(), "nope").await),
        Some(Code::DeskNotFound)
    );
}

/// The params of every Enclave call to `method`, in order.
fn methods_params(w: &World, method: &str) -> Vec<Value> {
    w.enc
        .lock()
        .unwrap()
        .calls()
        .into_iter()
        .filter(|(m, _)| m == method)
        .map(|(_, p)| p)
        .collect()
}

/// A start under a limited grant for a desk the desk backend does not have is refused DESK_NOT_FOUND, its claim
/// released, and nothing is sent.
#[tokio::test]
async fn a_limited_start_of_a_desk_that_is_not_there_is_desk_not_found() {
    let w = world().await;
    let a =
        w.b.stop_or_start(&then(1), "no-such-desk", true, &crate::driver::Noted)
            .await;
    assert_eq!(a.code, Some(Code::DeskNotFound), "{a:?}");
    assert!(
        !w.gw
            .lock()
            .unwrap()
            .calls
            .iter()
            .any(|c| c.contains("Start")),
        "nothing was sent"
    );
}

#[test]
fn a_create_with_services_makes_init_the_main_program_and_never_replaces_the_desk() {
    let body = create_body(json!({ "services": { "version": 1, "services": [
        { "name": "recorder", "command": ["/usr/local/bin/rec"], "restart": "on-failure" } ] } }));
    let req = Backend::create_request(
        &body,
        Default::default(),
        "00000000-0000-5000-8000-000000000001",
    );
    let spec = req.spec.expect("spec");
    assert_eq!(
        spec.command.first().map(String::as_str),
        Some(crate::services::INIT_PATH)
    );
    assert_eq!(spec.command.len(), 2, "init and exactly one argument");
    assert_eq!(
        spec.restart_policy,
        openshell_proto::openshell::v1::SandboxRestartPolicy::Never as i32
    );
}

#[test]
fn a_create_without_services_is_exactly_as_before() {
    let req = Backend::create_request(
        &create_body(json!({})),
        Default::default(),
        "00000000-0000-5000-8000-000000000002",
    );
    let spec = req.spec.expect("spec");
    assert!(spec.command.is_empty());
    assert_eq!(spec.restart_policy, 0);
}

#[test]
fn a_bad_service_list_is_refused_before_the_backend_is_called() {
    let body = create_body(json!({ "services": { "version": 1, "services": [
        { "name": "recorder", "command": ["rec"], "restart": "on-failure" } ] } }));
    assert_eq!(
        crate::enforce::create(&crate::enforce::grant(Some(&grant())).unwrap(), &body).err(),
        Some(Code::RequestInvalid)
    );
}

#[test]
fn the_desk_id_reaches_the_desk_as_ekka_desk_id_and_as_a_label() {
    let id = "3f2b8c1e-9a4d-4e6f-8b2a-1c3d5e7f9a0b";
    let req = Backend::create_request(
        &create_body(json!({ "desk_id": id })),
        Default::default(),
        "00000000-0000-5000-8000-000000000003",
    );
    assert_eq!(req.labels.get(DESK_ID_LABEL).map(String::as_str), Some(id));
    let spec = req.spec.expect("spec");
    assert_eq!(
        spec.environment.get("EKKA_DESK_ID").map(String::as_str),
        Some(id)
    );
}

#[test]
fn no_desk_id_sets_nothing() {
    let req = Backend::create_request(
        &create_body(json!({})),
        Default::default(),
        "00000000-0000-5000-8000-000000000004",
    );
    assert!(!req.labels.contains_key(DESK_ID_LABEL));
    assert!(!req
        .spec
        .expect("spec")
        .environment
        .contains_key("EKKA_DESK_ID"));
}

#[test]
fn a_bad_desk_id_or_a_caller_set_ekka_desk_id_is_refused() {
    let g = crate::enforce::grant(Some(&grant())).unwrap();
    for bad in [
        "not-a-uuid",
        "3F2B8C1E-9A4D-4E6F-8B2A-1C3D5E7F9A0B",
        "3f2b8c1e9a4d4e6f8b2a1c3d5e7f9a0b",
    ] {
        assert_eq!(
            crate::enforce::create(&g, &create_body(json!({ "desk_id": bad }))).err(),
            Some(Code::RequestInvalid),
            "{bad}"
        );
    }
    assert_eq!(
        crate::enforce::create(
            &g,
            &create_body(json!({ "environment": { "EKKA_DESK_ID": "x" } }))
        )
        .err(),
        Some(Code::FieldNotAllowed)
    );
}

/// The create body as the contract states it: present means a value of its
/// type. `null`, and an array where an object belongs, are refused.
#[test]
fn null_or_positional_services_and_a_null_desk_id_are_refused() {
    let with = |k: &str, v: Value| {
        let mut b = json!({ "name": "code-desk", "image": IMAGE, "policy": policy(), "providers": ["github"],
                            "resources": { "cpu_millicores": 2000, "memory_mib": 4096 } });
        b[k] = v;
        serde_json::to_vec(&b).unwrap()
    };
    for (why, bytes) in [
        ("services null", with("services", Value::Null)),
        ("desk_id null", with("desk_id", Value::Null)),
        (
            "services as an array",
            with(
                "services",
                json!([1, [{ "name": "x1", "command": ["/a"], "restart": "never" }]]),
            ),
        ),
        (
            "a service as an array",
            with(
                "services",
                json!({ "version": 1, "services": [["x1", ["/a"], "never"]] }),
            ),
        ),
    ] {
        assert_eq!(
            crate::enforce::body::<CreateBody>(&bytes).err(),
            Some(Code::RequestInvalid),
            "{why}"
        );
    }
    assert!(crate::enforce::body::<CreateBody>(&with("services",
        json!({ "version": 1, "services": [{ "name": "x1", "command": ["/a"], "restart": "never" }] }))).is_ok());
}

pub(crate) const SERVICES_ID: &str = "3f2b8c1e-9a4d-4e6f-8b2a-1c3d5e7f9a0b";

pub(crate) fn services_body() -> Value {
    json!({ "desk_id": SERVICES_ID, "services": { "version": 1, "services": [
        { "name": "recorder", "command": ["/usr/local/bin/rec"], "restart": "on-failure" } ] } })
}

/// A services create the gateway made as asked settles `ready`.
#[tokio::test]
async fn a_services_desk_made_as_asked_is_ready() {
    let w = world().await;
    let a =
        w.b.create(
            &admitted(),
            &create_body(services_body()),
            &crate::driver::Noted,
        )
        .await;
    assert_eq!(a.outcome, AnswerOutcome::Ready, "{a:?}");
}

/// The read-back covers what a services create sends: the main program, the
/// restart policy, and the desk's ID in its environment and on its label.
/// The gateway losing or changing any one of them is `unknown`, never `ready`.
#[tokio::test]
async fn a_services_desk_made_otherwise_than_asked_is_unknown() {
    type Spoil = fn(&mut openshell_proto::openshell::v1::Sandbox);
    let spoils: [(&str, Spoil); 6] = [
        ("no command", |sb| sb.spec.as_mut().unwrap().command.clear()),
        ("another command", |sb| {
            sb.spec.as_mut().unwrap().command[1] = "{}".into()
        }),
        ("restart always", |sb| {
            sb.spec.as_mut().unwrap().restart_policy =
                openshell_proto::openshell::v1::SandboxRestartPolicy::Always as i32
        }),
        ("no restart policy", |sb| {
            sb.spec.as_mut().unwrap().restart_policy = 0
        }),
        ("another desk id in the environment", |sb| {
            sb.spec
                .as_mut()
                .unwrap()
                .environment
                .insert("EKKA_DESK_ID".into(), "0".repeat(36));
        }),
        ("no desk id label", |sb| {
            sb.metadata.as_mut().unwrap().labels.remove(DESK_ID_LABEL);
        }),
    ];
    for (why, spoil) in spoils {
        let w = world().await;
        w.gw.lock().unwrap().rewrite_created = Some(spoil);
        let a =
            w.b.create(
                &admitted(),
                &create_body(services_body()),
                &crate::driver::Noted,
            )
            .await;
        assert_eq!(a.outcome, AnswerOutcome::Unknown, "{why}: {a:?}");
    }
}

/// A plain create sends no command and NVIDIA OpenShell stores none: a desk
/// that comes back with one is `unknown`.
#[tokio::test]
async fn a_plain_desk_that_comes_back_with_a_command_is_unknown() {
    let w = world().await;
    w.gw.lock().unwrap().rewrite_created = Some(|sb| {
        sb.spec.as_mut().unwrap().command = vec!["/bin/sh".into(), "-c".into(), "true".into()];
    });
    let a =
        w.b.create(&admitted(), &create_body(json!({})), &crate::driver::Noted)
            .await;
    assert_eq!(a.outcome, AnswerOutcome::Unknown, "{a:?}");
}
