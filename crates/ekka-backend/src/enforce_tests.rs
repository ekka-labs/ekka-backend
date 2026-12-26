//! The limits: one planted violation per rule, each refused with
//! the code of the limit, before any backend call; one planted post-write
//! mismatch for each compared part answers `unknown`.

use super::{DESK_ID_ENV, DESK_ID_LABEL};
use serde_json::{json, Value};

use super::{
    body, cidr_allowed, create, grant, host_allowed, policy_change, result_matches, CreateBody,
    Expected,
};
use crate::answer::Code;
use crate::constraints::DeskConstraints;
use crate::digest_cmd::policy_digest;

type Plant = Box<dyn Fn(&mut Value)>;

const IMAGE: &str =
    "ghcr.io/example/desk@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ENFORCE: &str = "NETWORK_ENFORCEMENT_MODE_ENFORCE";

/// The baseline a desk starts from: git reaching api.github.com:443.
fn policy() -> Value {
    json!({
        "version": 1,
        "filesystem": { "readOnly": ["/usr"], "readWrite": ["/sandbox"] },
        "landlock": { "compatibility": "hard_requirement" },
        "process": { "runAsUser": "1000", "runAsGroup": "1000" },
        "networkPolicies": {
            "github": {
                "name": "github",
                "endpoints": [{ "host": "api.github.com", "port": 443, "enforcement": ENFORCE }],
                "binaries": [{ "path": "/usr/bin/git" }]
            }
        }
    })
}

/// The contract's sample grant, with `policies` as its baseline digests.
fn grant_for(policies: &[&Value]) -> DeskConstraints {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vendor/contracts/governance/grant-constraints/samples/desks.v1.json"
    );
    let mut g: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    g["policy_digests"] = json!(policies
        .iter()
        .map(|p| policy_digest(p).unwrap())
        .collect::<Vec<_>>());
    g["policy_baseline"]["network"]["allowed_cidrs"] = json!(["10.20.0.0/16"]);
    grant(Some(&g)).unwrap()
}

/// The limit a create asks in these tests: inside the sample grant's ceiling (4000, 8192).
const LIMIT: crate::resources::Resources = crate::resources::Resources {
    cpu_millicores: 2000,
    memory_mib: 4096,
};

fn create_body(policy: &Value) -> Value {
    json!({ "name": "code-desk", "image": IMAGE, "policy": policy, "providers": ["github"],
            "environment": { "TZ": "UTC" }, "resources": { "cpu_millicores": 2000, "memory_mib": 4096 } })
}

fn try_create(g: &DeskConstraints, b: &Value) -> Result<Value, Code> {
    let b: CreateBody = body(&serde_json::to_vec(b).unwrap())?;
    create(g, &b)
}

#[test]
fn a_create_inside_every_limit_passes() {
    let g = grant_for(&[&policy()]);
    try_create(&g, &create_body(&policy())).unwrap();
}

/// Contracts 0.62.0: an image the machine built itself is named by its local
/// content ID alone, `sha256:<64 hex>` (Docker's image ID), and that whole
/// value must be in `image_digests`. Every other spelling the contract's
/// pattern refuses is REQUEST_INVALID, never a lookup.
#[test]
fn an_image_is_a_registry_digest_or_a_local_content_id() {
    let g = grant_for(&[&policy()]);
    let with = |image: String| {
        let mut b = create_body(&policy());
        b["image"] = json!(image);
        try_create(&g, &b)
    };
    let listed = "a".repeat(64);
    with(format!("sha256:{listed}")).unwrap();
    assert_eq!(
        with(format!("sha256:{}", "c".repeat(64))).unwrap_err(),
        Code::ConstraintImageDigests
    );
    for bad in [
        format!("SHA256:{listed}"),
        format!("sha256:{}", "a".repeat(63)),
        format!("sha256:{}", "A".repeat(64)),
        "sha256:".to_string(),
        format!("desk:sha256:{listed}"),
        format!("@sha256:{listed}"),
        format!(".desk@sha256:{listed}"),
        format!("-desk@sha256:{listed}"),
        format!("Desk@sha256:{listed}"),
        format!("{}@sha256:{listed}", "d".repeat(257)),
        format!(" sha256:{listed}"),
    ] {
        assert_eq!(
            with(bad.clone()).unwrap_err(),
            Code::RequestInvalid,
            "{bad}"
        );
    }
    with(format!("{}@sha256:{listed}", "d".repeat(256))).unwrap();
}

/// The image rule is the contract's create_body pattern, as published.
#[test]
fn the_image_rule_is_the_contracts_pattern() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vendor/contracts/backend/backend-v1.schema.json"
    );
    let s: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let image = &s["$defs"]["create_body"]["properties"]["image"];
    assert_eq!(
        image["pattern"],
        "^([a-z0-9][a-z0-9._/:-]{0,255}@)?sha256:[0-9a-f]{64}$"
    );
    assert_eq!(image["maxLength"], 512);
}

/// Each planted create breaks exactly one limit. Where the policy itself is
/// planted, the grant lists the planted policy's digest, so the rule under
/// test is the one that answers.
#[test]
fn each_planted_create_is_refused_by_the_limit_it_breaks() {
    let ep = |e: Value| {
        let mut p = policy();
        p["networkPolicies"]["github"]["endpoints"] = json!([e]);
        p
    };
    let cases: Vec<(&str, Code, Value, bool)> = vec![
        (
            "an image by tag",
            Code::RequestInvalid,
            json!({ "image": "ghcr.io/example/desk:1" }),
            false,
        ),
        (
            "an image not in image_digests",
            Code::ConstraintImageDigests,
            json!({ "image": format!("x@sha256:{}", "c".repeat(64)) }),
            false,
        ),
        (
            "a policy not in policy_digests",
            Code::ConstraintPolicyDigests,
            json!({ "policy": { "version": 2 } }),
            false,
        ),
        (
            "a host outside allowed_hosts",
            Code::ConstraintAllowedHosts,
            json!({ "policy": ep(json!({ "host": "evil.example.com", "port": 443, "enforcement": ENFORCE })) }),
            true,
        ),
        (
            "a port outside allowed_ports",
            Code::ConstraintPolicyBaseline,
            json!({ "policy": ep(json!({ "host": "api.github.com", "port": 8080, "enforcement": ENFORCE })) }),
            true,
        ),
        (
            "no port: every port",
            Code::ConstraintPolicyBaseline,
            json!({ "policy": ep(json!({ "host": "api.github.com", "enforcement": ENFORCE })) }),
            true,
        ),
        (
            "an audited endpoint",
            Code::ConstraintPolicyBaseline,
            json!({ "policy": ep(json!({ "host": "api.github.com", "port": 443, "enforcement": "NETWORK_ENFORCEMENT_MODE_AUDIT" })) }),
            true,
        ),
        (
            "an endpoint with no enforcement",
            Code::ConstraintPolicyBaseline,
            json!({ "policy": ep(json!({ "host": "api.github.com", "port": 443 })) }),
            true,
        ),
        (
            "an address outside allowed_cidrs",
            Code::ConstraintPolicyBaseline,
            json!({ "policy": ep(json!({ "host": "api.github.com", "port": 443, "enforcement": ENFORCE, "allowedIps": ["10.21.0.1"] })) }),
            true,
        ),
        (
            "a provider rule in the caller's policy",
            Code::FieldNotAllowed,
            json!({ "policy": { "version": 1, "networkPolicies": { "_provider_github": { "name": "x" } } } }),
            true,
        ),
        (
            "a network middleware",
            Code::FieldNotAllowed,
            json!({ "policy": { "version": 1, "networkMiddlewares": { "m": {} } } }),
            true,
        ),
        (
            "a provider not in providers",
            Code::ConstraintProviders,
            json!({ "providers": ["github", "claude-code"] }),
            false,
        ),
        (
            "an environment key not allowed",
            Code::ConstraintEnvironmentKeys,
            json!({ "environment": { "TZ": "UTC", "HTTP_PROXY": "x" } }),
            false,
        ),
        (
            "a repo (contracts 0.65.0: nothing on a desk reads it)",
            Code::FieldNotAllowed,
            json!({ "repo": "https://github.com/acme/app.git" }),
            false,
        ),
        (
            "an unknown field",
            Code::FieldNotAllowed,
            json!({ "keep_alive": false }),
            false,
        ),
        // Contracts 0.90.0: a create may carry the desk's services; a list
        // ekka-desk-init would refuse is refused here first, whole.
        (
            "a service whose program is not an absolute path",
            Code::RequestInvalid,
            json!({ "services": { "version": 1, "services": [{ "name": "web", "command": ["true"], "restart": "always" }] } }),
            false,
        ),
        // The desk's EKKA ID: a lowercase UUID only, and never set by the caller's environment.
        (
            "a desk_id that is not a lowercase UUID",
            Code::RequestInvalid,
            json!({ "desk_id": "0B7C9A52-3F1E-4D6A-9C2B-8E5F4A1D7C03" }),
            false,
        ),
        (
            "an environment that sets EKKA_DESK_ID",
            Code::FieldNotAllowed,
            json!({ "environment": { "EKKA_DESK_ID": "0b7c9a52-3f1e-4d6a-9c2b-8e5f4a1d7c03" } }),
            false,
        ),
    ];
    for (why, code, change, grant_lists_policy) in cases {
        let mut b = create_body(&policy());
        for (k, v) in change.as_object().unwrap() {
            b[k] = v.clone();
        }
        let g = if grant_lists_policy {
            grant_for(&[&policy(), &b["policy"]])
        } else {
            grant_for(&[&policy()])
        };
        assert_eq!(try_create(&g, &b).unwrap_err(), code, "{why}");
    }
}

#[test]
fn a_policy_change_keeps_the_baseline_and_stays_inside_the_ceiling() {
    let g = grant_for(&[&policy()]);
    // Allowed: git also reaches github.com:22 (a host and port inside).
    let mut ok = policy();
    ok["networkPolicies"]["ssh"] = json!({ "name": "ssh", "endpoints": [{ "host": "raw.githubusercontent.com", "port": 22, "enforcement": ENFORCE }], "binaries": [{ "path": "/usr/bin/git" }] });
    policy_change(&g, &policy(), &ok).unwrap();
    let cases: Vec<(&str, Code, Plant)> = vec![
        (
            "filesystem changed",
            Code::ConstraintPolicyBaseline,
            Box::new(|p| p["filesystem"]["readWrite"] = json!(["/sandbox", "/etc"])),
        ),
        (
            "process changed",
            Code::ConstraintPolicyBaseline,
            Box::new(|p| p["process"]["runAsUser"] = json!("0")),
        ),
        (
            "landlock loosened",
            Code::ConstraintPolicyBaseline,
            Box::new(|p| p["landlock"]["compatibility"] = json!("best_effort")),
        ),
        (
            "a program the baseline never allowed",
            Code::ConstraintPolicyBaseline,
            Box::new(|p| {
                p["networkPolicies"]["github"]["binaries"] = json!([{ "path": "/usr/bin/curl" }])
            }),
        ),
        (
            "a host outside the ceiling",
            Code::ConstraintAllowedHosts,
            Box::new(|p| {
                p["networkPolicies"]["github"]["endpoints"][0]["host"] = json!("api.gitlab.com")
            }),
        ),
        (
            "an audited endpoint",
            Code::ConstraintPolicyBaseline,
            Box::new(|p| {
                p["networkPolicies"]["github"]["endpoints"][0]["enforcement"] =
                    json!("NETWORK_ENFORCEMENT_MODE_AUDIT")
            }),
        ),
        (
            "a provider's credential bound to a new endpoint",
            Code::ConstraintCredentialEndpoint,
            Box::new(|p| {
                p["networkPolicies"]["leak"] = json!({ "name": "leak", "endpoints": [{ "host": "raw.githubusercontent.com", "port": 443, "enforcement": ENFORCE, "credentialBinding": { "provider": "github" } }], "binaries": [{ "path": "/usr/bin/git" }] });
            }),
        ),
        (
            "a provider's credential bound to the baseline's endpoint",
            Code::ConstraintCredentialEndpoint,
            Box::new(|p| {
                p["networkPolicies"]["github"]["endpoints"][0]["credentialBinding"] =
                    json!({ "provider": "github" })
            }),
        ),
        (
            "uninspected credentials allowed",
            Code::ConstraintCredentialEndpoint,
            Box::new(|p| {
                p["networkPolicies"]["github"]["endpoints"][0]["allowUninspectedCredentials"] =
                    json!(true)
            }),
        ),
    ];
    for (why, code, plant) in cases {
        let mut p = policy();
        plant(&mut p);
        assert_eq!(policy_change(&g, &policy(), &p).unwrap_err(), code, "{why}");
    }
}

/// OpenShell reads a rule with no `binaries` as ANY program (openshell-policy
/// merge.rs:1537, v0.1.3 and v0.1.4). An empty program set is a subset of
/// every baseline, so a subset check alone would pass it. A change may carry an
/// any-program rule only where the creation policy already had one.
#[test]
fn a_policy_change_never_opens_a_rule_to_any_program() {
    let g = grant_for(&[&policy()]);
    for (why, plant) in [
        (
            "binaries dropped, endpoint kept",
            Box::new(|p: &mut Value| {
                p["networkPolicies"]["github"]
                    .as_object_mut()
                    .unwrap()
                    .remove("binaries");
            }) as Plant,
        ),
        (
            "binaries emptied",
            Box::new(|p: &mut Value| p["networkPolicies"]["github"]["binaries"] = json!([])),
        ),
        (
            "a new rule with no binaries",
            Box::new(|p: &mut Value| {
                p["networkPolicies"]["any"] = json!({ "name": "any", "endpoints": [{ "host": "api.github.com", "port": 443, "enforcement": ENFORCE }] });
            }),
        ),
    ] {
        let mut p = policy();
        plant(&mut p);
        assert_eq!(
            policy_change(&g, &policy(), &p).unwrap_err(),
            Code::ConstraintPolicyBaseline,
            "{why}"
        );
    }
    // A baseline that already let any program reach a host may keep it.
    let mut open = policy();
    open["networkPolicies"]["github"]
        .as_object_mut()
        .unwrap()
        .remove("binaries");
    let g = grant_for(&[&open]);
    policy_change(&g, &open, &open).unwrap();
}

/// A credentialed endpoint (one that lets a request carry a provider's
/// credentials) may be kept exactly as the creation policy has it, or
/// dropped; never added, changed, moved, or given to another program.
#[test]
fn a_policy_change_never_sends_a_credential_anywhere_new() {
    let mut base = policy();
    base["networkPolicies"]["github"]["endpoints"][0]["credentialBinding"] =
        json!({ "provider": "github" });
    base["networkPolicies"]["tools"] = json!({ "name": "tools", "endpoints": [{ "host": "raw.githubusercontent.com", "port": 443, "enforcement": ENFORCE }], "binaries": [{ "path": "/usr/bin/curl" }] });
    let g = grant_for(&[&base]);
    policy_change(&g, &base, &base).unwrap();
    let mut dropped = base.clone();
    dropped["networkPolicies"]["github"]["endpoints"] = json!([]);
    policy_change(&g, &base, &dropped).unwrap();

    let cases: Vec<(&str, Plant)> = vec![
        (
            "moved into another rule",
            Box::new(|p| {
                let e = p["networkPolicies"]["github"]["endpoints"][0].clone();
                p["networkPolicies"]["tools"]["endpoints"]
                    .as_array_mut()
                    .unwrap()
                    .push(e);
            }),
        ),
        (
            "its rule given another program",
            Box::new(|p| {
                p["networkPolicies"]["github"]["binaries"] =
                    json!([{ "path": "/usr/bin/git" }, { "path": "/usr/bin/curl" }])
            }),
        ),
        (
            "bound to another provider",
            Box::new(|p| {
                p["networkPolicies"]["github"]["endpoints"][0]["credentialBinding"]["provider"] =
                    json!("slack")
            }),
        ),
        (
            "its port changed",
            Box::new(|p| p["networkPolicies"]["github"]["endpoints"][0]["port"] = json!(22)),
        ),
    ];
    for (why, plant) in cases {
        let mut p = base.clone();
        plant(&mut p);
        assert_eq!(
            policy_change(&g, &base, &p).unwrap_err(),
            Code::ConstraintCredentialEndpoint,
            "{why}"
        );
    }
}

#[test]
fn a_host_is_inside_the_ceiling_exactly_or_under_a_wildcard() {
    let c = vec![
        "api.github.com".to_string(),
        "*.githubusercontent.com".to_string(),
    ];
    for h in [
        "api.github.com",
        "API.GitHub.com",
        "raw.githubusercontent.com",
        "a.b.githubusercontent.com",
        "*.raw.githubusercontent.com",
        "*.githubusercontent.com",
    ] {
        assert!(host_allowed(&c, h), "{h}");
    }
    for h in [
        "github.com",
        "githubusercontent.com",
        "evilgithubusercontent.com",
        "x.api.github.com",
        "*.com",
        "*.github.com",
    ] {
        assert!(!host_allowed(&c, h), "{h}");
    }
}

#[test]
fn an_address_is_inside_an_allowed_range_or_refused() {
    let a = vec!["10.0.0.0/8".to_string()];
    for ip in ["10.1.2.3", "10.1.0.0/16", "10.0.0.0/8"] {
        assert!(cidr_allowed(&a, ip), "{ip}");
    }
    for ip in [
        "11.0.0.1",
        "10.0.0.0/7",
        "0.0.0.0/0",
        "::1",
        "10.1",
        "10.1.2.3/33",
        // Spellings a backend's parser may read differently (or as octal).
        "+10.1.2.3",
        "010.1.2.3",
        "10.1.2.3/+8",
        "10.1.0.0/016",
        " 10.1.2.3",
    ] {
        assert!(!cidr_allowed(&a, ip), "{ip}");
    }
    assert!(!cidr_allowed(&[], "10.1.2.3"), "empty means none");
}

/// The post-write comparison: the sandbox the backend made is
/// what was asked, or the answer is `unknown`.
#[test]
fn a_resulting_desk_that_differs_from_the_request_does_not_match() {
    let providers = vec!["github".to_string()];
    let e = Expected {
        image: IMAGE,
        policy: &policy(),
        providers: &providers,
        resources: Some(LIMIT),
        command: None,
        env_id: None,
        label_id: None,
    };
    let made = || {
        json!({ "spec": { "template": { "image": IMAGE, "resources": { "limits": { "cpu": "2000m", "memory": "4096Mi" } } },
                                    "providers": ["github"], "policy": policy() } })
    };
    assert!(result_matches(&e, &made()));
    // The gateway's canonical spelling of the same policy still matches.
    let mut spelled = made();
    spelled["spec"]["policy"]["landlock"] = json!({ "compatibility": "hard_requirement" });
    assert!(result_matches(&e, &spelled));
    let plants: Vec<(&str, Plant)> = vec![
        (
            "another image",
            Box::new(|s| {
                s["spec"]["template"]["image"] = json!("evil@sha256:".to_string() + &"d".repeat(64))
            }),
        ),
        (
            "another provider",
            Box::new(|s| s["spec"]["providers"] = json!(["github", "claude-code"])),
        ),
        (
            "another policy",
            Box::new(|s| s["spec"]["policy"]["process"]["runAsUser"] = json!("0")),
        ),
        (
            "user namespaces set",
            Box::new(|s| s["spec"]["template"]["userNamespaces"] = json!(true)),
        ),
        (
            "a driver config",
            Box::new(|s| s["spec"]["template"]["driverConfig"] = json!({ "docker": {} })),
        ),
        (
            "a runtime class",
            Box::new(|s| s["spec"]["template"]["runtimeClassName"] = json!("runc")),
        ),
        (
            "template resources the contract cannot state",
            Box::new(|s| s["spec"]["template"]["resources"] = json!({ "cpu": "8" })),
        ),
        (
            "another CPU limit",
            Box::new(|s| s["spec"]["template"]["resources"]["limits"]["cpu"] = json!("4000m")),
        ),
        (
            "another memory limit",
            Box::new(|s| s["spec"]["template"]["resources"]["limits"]["memory"] = json!("4097Mi")),
        ),
        (
            "no limit",
            Box::new(|s| s["spec"]["template"]["resources"] = Value::Null),
        ),
        (
            "a request beside the limit",
            Box::new(|s| s["spec"]["template"]["resources"]["requests"] = json!({ "cpu": "500m" })),
        ),
        (
            "resource requirements",
            Box::new(|s| s["spec"]["resourceRequirements"] = json!({ "cpu": "8" })),
        ),
    ];
    for (why, plant) in plants {
        let mut s = made();
        plant(&mut s);
        assert!(!result_matches(&e, &s), "{why}");
    }
    // An operation an older adapter recorded asked no limit: its desk must
    // hold none, as it always did.
    let legacy = Expected {
        resources: None,
        ..e
    };
    let mut bare = made();
    bare["spec"]["template"]
        .as_object_mut()
        .unwrap()
        .remove("resources");
    assert!(
        result_matches(&legacy, &bare),
        "a legacy create with no limit"
    );
    assert!(
        !result_matches(&legacy, &made()),
        "a legacy create that holds one"
    );
}

/// Contracts 0.65.0: the create's `repo` may only be absent or empty.
#[test]
fn a_create_repo_is_the_contracts_empty_field() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vendor/contracts/backend/backend-v1.schema.json"
    );
    let s: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(
        s["$defs"]["create_body"]["properties"]["repo"]["maxLength"],
        0
    );
    let g = grant_for(&[&policy()]);
    let mut b = create_body(&policy());
    b["repo"] = json!("");
    try_create(&g, &b).unwrap();
}

/// The public IPv4 internet as the ranges a discovery window names: everything but loopback, link-local, the zero
/// network, the private blocks, carrier-grade NAT and multicast. NVIDIA OpenShell refuses `0.0.0.0/0` as one range.
const PUBLIC_INTERNET: [&str; 51] = [
    "1.0.0.0/8",
    "2.0.0.0/7",
    "4.0.0.0/6",
    "8.0.0.0/7",
    "11.0.0.0/8",
    "12.0.0.0/6",
    "16.0.0.0/4",
    "32.0.0.0/3",
    "64.0.0.0/3",
    "96.0.0.0/6",
    "100.0.0.0/10",
    "100.128.0.0/9",
    "101.0.0.0/8",
    "102.0.0.0/7",
    "104.0.0.0/5",
    "112.0.0.0/5",
    "120.0.0.0/6",
    "124.0.0.0/7",
    "126.0.0.0/8",
    "128.0.0.0/3",
    "160.0.0.0/5",
    "168.0.0.0/8",
    "169.0.0.0/9",
    "169.128.0.0/10",
    "169.192.0.0/11",
    "169.224.0.0/12",
    "169.240.0.0/13",
    "169.248.0.0/14",
    "169.252.0.0/15",
    "169.255.0.0/16",
    "170.0.0.0/7",
    "172.0.0.0/12",
    "172.32.0.0/11",
    "172.64.0.0/10",
    "172.128.0.0/9",
    "173.0.0.0/8",
    "174.0.0.0/7",
    "176.0.0.0/4",
    "192.0.0.0/9",
    "192.128.0.0/11",
    "192.160.0.0/13",
    "192.169.0.0/16",
    "192.170.0.0/15",
    "192.172.0.0/14",
    "192.176.0.0/12",
    "192.192.0.0/10",
    "193.0.0.0/8",
    "194.0.0.0/7",
    "196.0.0.0/6",
    "200.0.0.0/5",
    "208.0.0.0/4",
];

/// A discovery desk's policy: the baseline's filesystem, Landlock and process, and one host-less rule that relays
/// (never decrypts) any public address on 443 and 80, so every connection is logged and none is refused.
fn discovery_policy() -> Value {
    let mut p = policy();
    p["networkPolicies"] = json!({
        "discovery": {
            "name": "discovery",
            "endpoints": [{ "allowedIps": PUBLIC_INTERNET.to_vec(), "ports": [443, 80], "tls": "NETWORK_TLS_MODE_SKIP",
                            "enforcement": ENFORCE }]
        }
    });
    p
}

/// A grant may name 64 ranges; a discovery window names 51. The create passes with the 51
/// ranges and ports 80 and 443 in the grant, and is refused with any one range or port missing from it.
#[test]
fn a_discovery_desk_reaches_the_public_internet_only_inside_the_grant() {
    let mut grant_json: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vendor/contracts/governance/grant-constraints/samples/desks.v1.json"
        ))
        .unwrap(),
    )
    .unwrap();
    grant_json["policy_digests"] = json!([policy_digest(&discovery_policy()).unwrap()]);
    grant_json["policy_baseline"]["network"]["allowed_cidrs"] = json!(PUBLIC_INTERNET.to_vec());
    grant_json["policy_baseline"]["network"]["allowed_ports"] = json!([80, 443]);
    let g = grant(Some(&grant_json)).unwrap();
    try_create(&g, &create_body(&discovery_policy())).unwrap();

    let mut short = grant_json.clone();
    short["policy_baseline"]["network"]["allowed_cidrs"] = json!(PUBLIC_INTERNET[1..].to_vec());
    assert_eq!(
        try_create(
            &grant(Some(&short)).unwrap(),
            &create_body(&discovery_policy())
        ),
        Err(Code::ConstraintPolicyBaseline),
        "a range the grant does not name"
    );
    let mut no_80 = grant_json.clone();
    no_80["policy_baseline"]["network"]["allowed_ports"] = json!([443]);
    assert!(
        try_create(
            &grant(Some(&no_80)).unwrap(),
            &create_body(&discovery_policy())
        )
        .is_err(),
        "a port the grant does not name"
    );
}

/// The limits are read again before any change, never assumed: a FOLLOW
/// form (contracts 0.77.0) is not desk limits and is refused.
#[test]
fn a_follow_form_is_not_desk_limits() {
    let follow = json!({"follow": {"grant": "org_desks"}, "requires_role": "admin"});
    assert_eq!(grant(Some(&follow)).unwrap_err(), Code::ConstraintsInvalid);
}

/// Services and the desk's ID in the post-write comparison: exactly what was
/// sent, and nothing of them when nothing was.
#[test]
fn a_resulting_desk_carries_exactly_its_services_and_id() {
    let providers = vec!["github".to_string()];
    let id = "3f2b8c1e-9a4d-4e6f-8b2a-1c3d5e7f9a0b";
    let cmd = vec![
        "/usr/local/bin/ekka-desk-init".to_string(),
        "{}".to_string(),
    ];
    let e = Expected {
        image: IMAGE,
        policy: &policy(),
        providers: &providers,
        resources: Some(LIMIT),
        command: Some(cmd.clone()),
        env_id: Some(id),
        label_id: Some(id),
    };
    let made = || {
        json!({ "metadata": { "labels": { DESK_ID_LABEL: id } },
                "spec": { "template": { "image": IMAGE, "resources": { "limits": { "cpu": "2000m", "memory": "4096Mi" } } },
                          "providers": ["github"], "policy": policy(), "environment": { DESK_ID_ENV: id },
                          "command": cmd, "restartPolicy": "SANDBOX_RESTART_POLICY_NEVER" } })
    };
    assert!(result_matches(&e, &made()));
    let plants: Vec<(&str, Plant)> = vec![
        (
            "no command",
            Box::new(|s| s["spec"]["command"] = Value::Null),
        ),
        (
            "another argument",
            Box::new(|s| s["spec"]["command"][1] = json!("[]")),
        ),
        (
            "an extra argument",
            Box::new(|s| {
                s["spec"]["command"] = json!(["/usr/local/bin/ekka-desk-init", "{}", "x"])
            }),
        ),
        (
            "restart always",
            Box::new(|s| s["spec"]["restartPolicy"] = json!("SANDBOX_RESTART_POLICY_ALWAYS")),
        ),
        (
            "no restart policy",
            Box::new(|s| s["spec"]["restartPolicy"] = Value::Null),
        ),
        (
            "no id in the environment",
            Box::new(|s| s["spec"]["environment"] = json!({})),
        ),
        (
            "another id in the environment",
            Box::new(|s| s["spec"]["environment"][DESK_ID_ENV] = json!("x")),
        ),
        (
            "no id label",
            Box::new(|s| s["metadata"]["labels"] = json!({})),
        ),
        (
            "another id label",
            Box::new(|s| s["metadata"]["labels"][DESK_ID_LABEL] = json!("x")),
        ),
    ];
    for (why, plant) in plants {
        let mut s = made();
        plant(&mut s);
        assert!(!result_matches(&e, &s), "{why}");
    }
    // Neither asked: no command (NVIDIA OpenShell stores an omitted one
    // empty), the gateway's default restart, and no ID anywhere.
    let plain = Expected {
        command: None,
        env_id: None,
        label_id: None,
        ..e
    };
    let mut bare = made();
    bare["spec"].as_object_mut().unwrap().remove("command");
    bare["spec"]["environment"] = json!({});
    bare["metadata"]["labels"] = json!({});
    assert!(result_matches(&plain, &bare), "no command");
    let mut shell = bare.clone();
    shell["spec"]["command"] = json!([]);
    assert!(result_matches(&plain, &shell), "an empty command");
    shell["spec"]["command"] = json!(["/bin/bash", "-l"]);
    assert!(!result_matches(&plain, &shell), "a command nobody sent");
    bare["spec"]
        .as_object_mut()
        .unwrap()
        .remove("restartPolicy");
    assert!(result_matches(&plain, &bare), "restart left unspecified");
    let mut stray = bare.clone();
    stray["spec"]["environment"][DESK_ID_ENV] = json!(id);
    assert!(!result_matches(&plain, &stray), "an id nobody sent");
    let mut stray = bare.clone();
    stray["metadata"]["labels"][DESK_ID_LABEL] = json!(id);
    assert!(!result_matches(&plain, &stray), "a label nobody sent");
    bare["spec"]["restartPolicy"] = json!("SANDBOX_RESTART_POLICY_ALWAYS");
    assert!(
        !result_matches(&plain, &bare),
        "a desk the gateway replaces"
    );
}

/// A create an older adapter admitted with `EKKA_DESK_ID` in the caller's
/// environment (its grant allowed the key) still recovers: [`recheck`]
/// rebuilds it, and its desk is compared with that value in the environment
/// and no label. A new admission refuses the same body.
#[test]
fn a_create_admitted_before_the_reserved_name_still_recovers() {
    let mut g = grant(Some(&crate::driver::tests::grant())).unwrap();
    g.environment_keys.push(DESK_ID_ENV.to_string());
    let id = "3f2b8c1e-9a4d-4e6f-8b2a-1c3d5e7f9a0b";
    let b = crate::driver::tests::create_body(json!({ "environment": { DESK_ID_ENV: id } }));
    assert_eq!(
        create(&g, &b).err(),
        Some(Code::FieldNotAllowed),
        "a new admission"
    );
    assert!(
        super::recheck(&g, &b).is_ok(),
        "the recovery of an admitted one"
    );
    let e = crate::driver::Backend::expected(&b);
    assert_eq!((e.env_id, e.label_id), (Some(id), None));
    let desk = json!({ "metadata": { "labels": {} },
        "spec": { "template": { "image": b.image, "resources": { "limits": { "cpu": "2000m", "memory": "4096Mi" } } },
                  "providers": ["github"], "policy": b.policy, "environment": { DESK_ID_ENV: id } } });
    assert!(result_matches(&e, &desk), "as the older adapter made it");
    let mut labelled = desk.clone();
    labelled["metadata"]["labels"][DESK_ID_LABEL] = json!(id);
    assert!(!result_matches(&e, &labelled), "a label it never sent");
}

/// A new request's body is an object: an array, which a derived reader would
/// take field by field, is refused. A body an older adapter admitted and
/// recorded in that shape still reads, so its recovery can settle it.
#[test]
fn a_new_body_that_is_not_an_object_is_refused_but_a_recorded_one_still_reads() {
    let b = crate::driver::tests::create_body(json!({}));
    let positional = json!([b.name, b.image, b.policy, b.providers, {}, null,
        { "cpu_millicores": 2000, "memory_mib": 4096 }])
    .to_string();
    assert_eq!(
        super::request::<CreateBody>(positional.as_bytes()).err(),
        Some(Code::RequestInvalid)
    );
    assert_eq!(
        super::request::<CreateBody>(b"  null").err(),
        Some(Code::RequestInvalid)
    );
    assert_eq!(
        super::request::<CreateBody>(b"").err(),
        Some(Code::RequestInvalid)
    );
    let recorded =
        body::<CreateBody>(positional.as_bytes()).expect("a recorded positional create reads");
    assert_eq!(recorded.name, "code-desk");
    let object = serde_json::to_vec(
        &json!({ "name": "code-desk", "image": IMAGE, "policy": policy(),
        "providers": ["github"], "resources": { "cpu_millicores": 2000, "memory_mib": 4096 } }),
    )
    .unwrap();
    assert!(super::request::<CreateBody>(&object).is_ok());
}

/// The hook and the launcher directory together, on the grant's list, are the
/// one desk policy with a network middleware a create may carry.
#[test]
fn a_granted_protected_policy_is_created_and_changed_only_as_listed() {
    let mut p = policy();
    p["filesystem"]["readOnly"] = json!(["/usr", "/opt/ekka/step-launch"]);
    p["networkPolicies"]["github"]["endpoints"][0]["protocol"] = json!("rest");
    // The directory alone fails, its digest listed or not.
    let alone = grant_for(&[&p]);
    assert_eq!(
        try_create(&alone, &create_body(&p)).unwrap_err(),
        Code::FieldNotAllowed
    );
    p["networkMiddlewares"] = json!({"ekka_step": {
        "name": "ekka-step", "middleware": "ekka-step", "onError": "fail_closed",
        "order": 10, "endpoints": { "include": ["api.github.com"] }
    }});
    assert_eq!(
        try_create(&alone, &create_body(&p)).unwrap_err(),
        Code::ConstraintPolicyDigests
    );
    let g = grant_for(&[&p]);
    try_create(&g, &create_body(&p)).unwrap();
    // The same policy again is listed; a narrower one is not.
    policy_change(&g, &p, &p).unwrap();
    let mut next = p.clone();
    next["networkPolicies"]["github"]["endpoints"][0]["access"] =
        json!("NETWORK_ACCESS_PRESET_READ_ONLY");
    assert_eq!(
        policy_change(&g, &p, &next).unwrap_err(),
        Code::ConstraintPolicyDigests
    );
    policy_change(&grant_for(&[&next]), &p, &next).unwrap();
    // Without its hook the desk's directory stands alone: refused, listed or not.
    let mut bare = p.clone();
    bare.as_object_mut().unwrap().remove("networkMiddlewares");
    assert_eq!(
        policy_change(&grant_for(&[&bare]), &p, &bare).unwrap_err(),
        Code::FieldNotAllowed
    );
    // An ordinary desk never gains one, listed or not.
    assert_eq!(
        policy_change(&g, &policy(), &p).unwrap_err(),
        Code::ConstraintPolicyBaseline
    );
}
