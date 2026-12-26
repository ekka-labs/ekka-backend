//! The protected policy: the one shape passes, and each planted departure is
//! refused, by the rule it breaks.

use serde_json::{json, Value};

use openshell_proto::openshell::v1::ProviderProfile;

use super::{change, covers, hooked, shape};
use crate::answer::Code;
use crate::digest_cmd::policy_digest;
use crate::normalize::{canonical, message, POLICY, PROVIDER_PROFILE};

const ENFORCE: &str = "NETWORK_ENFORCEMENT_MODE_ENFORCE";

fn endpoint(host: &str) -> Value {
    json!({ "host": host, "port": 443, "protocol": "rest", "enforcement": ENFORCE })
}

/// Two hosts, both behind the hook, and the launcher directory.
pub(crate) fn protected() -> Value {
    json!({
        "version": 1,
        "filesystem": { "readOnly": ["/usr", "/opt/ekka/step-launch"], "readWrite": ["/sandbox"] },
        "landlock": { "compatibility": "hard_requirement" },
        "process": { "runAsUser": "1000", "runAsGroup": "1000" },
        "networkPolicies": { "work": {
            "name": "work",
            "endpoints": [endpoint("api.github.com"), endpoint("github.com")],
            "binaries": [{ "path": "/usr/bin/git" }]
        } },
        "networkMiddlewares": { "ekka_step": {
            "name": "ekka-step", "middleware": "ekka-step", "onError": "fail_closed", "order": 10,
            "endpoints": { "include": ["api.github.com", "github.com"] }
        } }
    })
}

fn at<'v>(v: &'v mut Value, path: &str) -> &'v mut Value {
    path.split('/').fold(v, |v, k| match k.parse::<usize>() {
        Ok(i) => &mut v[i],
        Err(_) => &mut v[k],
    })
}

/// `None`: not a policy at all, which every caller refuses first.
fn verdict(p: &Value) -> Option<Result<(), Code>> {
    canonical(POLICY, p).map(|c| shape(&c))
}

const HOOK: &str = "networkMiddlewares/ekka_step";
const EP: &str = "networkPolicies/work/endpoints/0";

/// The desk kit's own protected policy, with the digest the `ekka` CLI computes
/// for it when a grant is made. A change of either side's normal form fails here.
#[test]
fn the_kits_protected_policy_passes_with_the_digest_a_grant_lists() {
    let p: Value =
        serde_json::from_str(include_str!("../tests/fixtures/policy.protected.json")).unwrap();
    assert_eq!(verdict(&p), Some(Ok(())));
    assert_eq!(
        policy_digest(&p).unwrap(),
        "sha256:527f9ed51b6277219e167f8caa2cacea0d5adab400770cbbc6d1eefb02f2b119"
    );
}

#[test]
fn the_one_shape_passes_in_either_spelling_with_one_digest() {
    let camel = protected();
    assert_eq!(verdict(&camel), Some(Ok(())));
    assert!(hooked(&canonical(POLICY, &camel).unwrap()));
    // The proto's own names decode to the same message, so to one digest.
    let mut snake = camel.clone();
    let mut hook = snake["networkMiddlewares"].take();
    snake.as_object_mut().unwrap().remove("networkMiddlewares");
    let e = hook["ekka_step"].as_object_mut().unwrap();
    let v = e.remove("onError").unwrap();
    e.insert("on_error".into(), v);
    snake["network_middlewares"] = hook;
    assert_eq!(verdict(&snake), Some(Ok(())));
    assert_eq!(policy_digest(&snake), policy_digest(&camel));
}

#[test]
fn every_other_hook_entry_is_refused() {
    let set = |path: &'static str, v: Value| {
        let mut p = protected();
        *at(&mut p, path) = v;
        p
    };
    let entry = protected()["networkMiddlewares"]["ekka_step"].clone();
    let mut planted = vec![
        set("networkMiddlewares/other", entry.clone()),
        set("networkMiddlewares", json!({ "ekka-step": entry })),
        set("networkMiddlewares", json!({ "ekka_step": {} })),
    ];
    for (field, values) in [
        ("name", vec![json!("other"), json!("")]),
        (
            "middleware",
            vec![json!("builtin"), json!("EKKA-STEP"), json!("")],
        ),
        (
            "onError",
            vec![json!("fail_open"), json!("FAIL_CLOSED"), json!("")],
        ),
        ("order", vec![json!(0), json!(9), json!(-10)]),
        (
            "config",
            vec![json!({}), json!({ "url": "http://10.0.0.1" })],
        ),
        (
            "endpoints",
            vec![
                json!({}),
                json!({ "include": [] }),
                json!({ "include": ["api.github.com", "github.com"], "exclude": ["github.com"] }),
                json!({ "include": ["api.github.com", "github.com", "github.com"] }),
                json!({ "include": ["*.github.com", "github.com"] }),
                json!({ "include": ["api.github.com", "GitHub.com"] }),
                json!({ "include": ["api.github.com", "github.com", "github.com:443"] }),
            ],
        ),
    ] {
        for v in values {
            let mut p = protected();
            p["networkMiddlewares"]["ekka_step"][field] = v;
            planted.push(p);
        }
    }
    for p in planted {
        assert_eq!(
            verdict(&p),
            Some(Err(Code::FieldNotAllowed)),
            "{}",
            p["networkMiddlewares"]
        );
    }
    // A service address has no field here: it never decodes.
    let mut p = protected();
    p["networkMiddlewares"]["ekka_step"]["address"] = json!("http://10.0.0.1");
    assert_eq!(verdict(&p), None);
}

#[test]
fn the_directory_and_the_hook_are_one_requirement() {
    let mut alone = protected();
    alone.as_object_mut().unwrap().remove("networkMiddlewares");
    assert_eq!(verdict(&alone), Some(Err(Code::FieldNotAllowed)));
    for (read, write) in [
        (json!(["/usr"]), json!(["/sandbox"])),
        (json!(["/usr", "/opt/ekka"]), json!(["/sandbox"])),
        (json!(["/"]), json!(["/sandbox"])),
        (json!(["/usr", "/opt/ekka/step-launch/"]), json!([])),
        (json!(["/usr", "/opt/ekka/step-launch/ab"]), json!([])),
        (json!(["/usr", "/opt/ekka/step-launch", "/opt"]), json!([])),
        (
            json!(["/usr", "/opt/ekka/step-launch", "/opt/ekka/step-launch"]),
            json!([]),
        ),
        (
            json!(["/usr", "/opt/ekka/step-launch", "/usr/../opt"]),
            json!([]),
        ),
        (json!(["/usr"]), json!(["/opt/ekka/step-launch"])),
        (
            json!(["/usr", "/opt/ekka/step-launch"]),
            json!(["/opt/ekka/step-launch"]),
        ),
        (
            json!(["/usr", "/opt/ekka/step-launch"]),
            json!(["/opt/ekka"]),
        ),
    ] {
        let mut p = protected();
        p["filesystem"] = json!({ "readOnly": read, "readWrite": write });
        assert_eq!(
            verdict(&p),
            Some(Err(Code::FieldNotAllowed)),
            "{}",
            p["filesystem"]
        );
    }
    // An ordinary policy without either is not this module's.
    let mut ordinary = alone;
    ordinary["filesystem"]["readOnly"] = json!(["/usr", "/opt/ekka/step-launcher"]);
    assert_eq!(verdict(&ordinary), Some(Ok(())));
}

#[test]
fn an_endpoint_the_hook_would_not_see_is_refused() {
    for (field, v) in [
        ("protocol", json!("tcp")),
        ("protocol", json!("")),
        ("protocol", json!("REST")),
        ("tls", json!("NETWORK_TLS_MODE_SKIP")),
        ("host", json!("")),
        ("host", json!("example.com")),
        ("host", json!("*.github.com")),
        ("host", json!("API.github.com")),
    ] {
        let mut p = protected();
        at(&mut p, EP)[field] = v.clone();
        assert_eq!(
            verdict(&p),
            Some(Err(Code::ConstraintPolicyBaseline)),
            "{field} {v}"
        );
    }
}

fn profile(endpoints: Value) -> ProviderProfile {
    message(
        PROVIDER_PROFILE,
        &json!({ "id": "ai", "endpoints": endpoints }),
    )
    .unwrap()
}

#[test]
fn include_is_exactly_what_the_policy_and_its_providers_reach() {
    let own = canonical(POLICY, &protected()).unwrap();
    covers(&own, &[]).unwrap();
    covers(&own, &[profile(json!([endpoint("github.com")]))]).unwrap();
    let mut p = protected();
    at(&mut p, HOOK)["endpoints"]["include"] =
        json!(["api.github.com", "github.com", "ai.example.com"]);
    let wide = canonical(POLICY, &p).unwrap();
    // The policy alone may name a provider's host; only its profile settles it.
    shape(&wide).unwrap();
    covers(&wide, &[profile(json!([endpoint("ai.example.com")]))]).unwrap();
    let relayed = json!({ "host": "ai.example.com", "port": 443, "protocol": "tcp" });
    for (policy, profiles) in [
        (&wide, vec![]),
        (&own, vec![profile(json!([endpoint("ai.example.com")]))]),
        (&wide, vec![profile(json!([relayed]))]),
        (
            &wide,
            vec![profile(json!([{ "port": 443, "protocol": "rest" }]))],
        ),
    ] {
        assert_eq!(
            covers(policy, &profiles),
            Err(Code::ConstraintPolicyBaseline)
        );
    }
}

#[test]
fn a_change_keeps_the_hook_and_needs_a_listed_digest() {
    let mut g = crate::enforce::grant(Some(&crate::testkit::grant())).unwrap();
    let base = canonical(POLICY, &protected()).unwrap();
    let mut p = protected();
    p["networkPolicies"]["work"]["endpoints"] = json!([endpoint("api.github.com")]);
    at(&mut p, HOOK)["endpoints"]["include"] = json!(["api.github.com"]);
    let next = canonical(POLICY, &p).unwrap();
    let digest = policy_digest(&p).unwrap();
    assert_eq!(
        change(&g, &base, &next, &digest),
        Err(Code::ConstraintPolicyDigests)
    );
    g.policy_digests.push(digest.clone());
    change(&g, &base, &next, &digest).unwrap();
    let mut bare = next.clone();
    bare.as_object_mut().unwrap().remove("networkMiddlewares");
    for (from, to) in [(&base, &bare), (&bare, &base)] {
        assert_eq!(
            change(&g, from, to, &digest),
            Err(Code::ConstraintPolicyBaseline)
        );
    }
    // An ordinary change needs no listed digest.
    change(&g, &bare, &bare, "sha256:unlisted").unwrap();
}

#[test]
fn a_repeated_field_is_refused_only_in_a_protected_policy() {
    use crate::enforce::{body, PolicySetBody};
    let read = |policy: &str| {
        let text = format!(r#"{{"policy":{policy},"expected_resource_version":"1"}}"#);
        body::<PolicySetBody>(text.as_bytes()).map(|b| b.policy)
    };
    for twice in [
        r#"{"networkMiddlewares":{"ekka_step":{"onError":"fail_open","onError":"fail_closed"}}}"#,
        r#"{"networkMiddlewares":{"m":{}},"networkMiddlewares":{}}"#,
        r#"{"networkMiddlewares":{"ekka_step":{"on_error":"fail_closed","onError":"fail_open"}}}"#,
        r#"{"networkMiddlewares":{"m":{}},"network_middlewares":{}}"#,
        r#"{"network_middlewares":{},"filesystem":{"readOnly":[],"readOnly":["/usr"]}}"#,
    ] {
        assert_eq!(read(twice).unwrap_err(), Code::RequestInvalid, "{twice}");
    }
    assert_eq!(
        read(r#"{"version":0,"version":1}"#).unwrap(),
        json!({ "version": 1 })
    );
    // Everything else reads as it always did.
    let text = protected().to_string();
    assert_eq!(read(&text).unwrap(), protected());
}
