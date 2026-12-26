//! The constraint enforcer: what a
//! verified call may ask, against the limits Govern signed into its token
//! (`constraints.grant`, desks.v1). Every check here runs BEFORE the desk
//! backend is called; a refusal names the limit that refused it.
//!
//! The meaning of desks.v1's names in NVIDIA OpenShell's proto (pin 5a7728c,
//! v0.1.4) is the README's table:
//!
//! - `filesystem`, `process`: the policy's fields, byte-equal (canonical JSON)
//!   to the baseline: on a change, the desk's CREATION policy.
//! - `enforcement`: the policy's `landlock` equal to the baseline, AND every
//!   network endpoint ENFORCE (an AUDIT or unset endpoint is refused).
//! - `user_namespaces`, `driver`, `runtime`: template fields the adapter never
//!   sets and a policy change cannot reach; the post-write comparison answers
//!   `unknown` if a resulting sandbox carries any of them.
//! - `resources` (contracts 0.86.0): a create's CPU and memory limit is at
//!   most the grant's, and a grant without one allows no create. The
//!   resulting sandbox must hold exactly the limit asked (`resources.rs`).
//!
//! The policy is read in one canonical form (`normalize`), so a rule sees the
//! same JSON whatever spelling the caller used.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::answer::Code;
use crate::constraints::DeskConstraints;
use crate::digest_cmd::policy_digest;
use crate::normalize::{canonical, POLICY};
use crate::protected;

/// The gateway adds a rule under this prefix for each attached provider; a
/// caller's policy never carries one (OpenShell refuses them and adds them
/// back itself).
pub(crate) const PROVIDER_RULE: &str = "_provider_";
/// NVIDIA OpenShell's name for an enforced endpoint, in canonical JSON.
const ENFORCE: &str = "NETWORK_ENFORCEMENT_MODE_ENFORCE";

/// A create's body: the contract's `create_body`, strictly.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateBody {
    pub name: String,
    pub image: String,
    #[serde(deserialize_with = "crate::protected::policy")]
    pub policy: Value,
    pub providers: Vec<String>,
    #[serde(default)]
    pub environment: Map<String, Value>,
    #[serde(default)]
    pub repo: Option<String>,
    /// Required by the contract (0.86.0). `Option` only so an operation
    /// recorded by an older adapter still reads for recovery; [`create`]
    /// refuses a create without one.
    #[serde(default)]
    pub resources: Option<crate::resources::Resources>,
    /// Programs the desk starts with and keeps running. Absent: none; `null`
    /// is refused.
    #[serde(default, deserialize_with = "crate::services::present")]
    pub services: Option<crate::services::Services>,
    /// The desk's EKKA ID, minted by the Enclave at create: a lowercase UUID. The adapter puts it in the desk as
    /// `EKKA_DESK_ID` and on the `ekka.ai/desk-id` label; the caller's environment may never set it.
    /// Absent: none; `null` is refused.
    #[serde(default, deserialize_with = "some_string")]
    pub desk_id: Option<String>,
}

/// A field that, when present, is a string: `null` is refused, not read as absent.
fn some_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// The variable a desk reads its EKKA ID from. Set by the adapter from `desk_id`, never by a caller.
pub(crate) const DESK_ID_ENV: &str = "EKKA_DESK_ID";
/// The label a desk carries its EKKA ID on.
pub(crate) const DESK_ID_LABEL: &str = "ekka.ai/desk-id";

/// A desk ID: a lowercase UUID, 8-4-4-4-12 hex digits.
pub(crate) fn desk_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        })
}

/// A policy change's body: the contract's `policy_set_body`. Its fields are
/// read by the driver.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicySetBody {
    #[serde(deserialize_with = "crate::protected::policy")]
    pub policy: Value,
    pub expected_resource_version: String,
}

/// The grant's limits, from a verified token.
///
/// # Errors
/// `CONSTRAINTS_INVALID`: absent, or not desks.v1 (already checked at
/// verification; checked again, never assumed).
pub(crate) fn grant(v: Option<&Value>) -> Result<DeskConstraints, Code> {
    let v = v.ok_or(Code::ConstraintsInvalid)?;
    crate::constraints::check(v).map_err(|_| Code::ConstraintsInvalid)?;
    serde_json::from_value(v.clone()).map_err(|_| Code::ConstraintsInvalid)
}

/// A body of type `T`, or the contract's refusal: an unknown field is
/// `FIELD_NOT_ALLOWED`, anything else malformed is `REQUEST_INVALID`.
///
/// # Errors
/// As above.
pub(crate) fn body<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Code> {
    serde_json::from_slice(bytes).map_err(|e| {
        if e.to_string().contains("unknown field") {
            Code::FieldNotAllowed
        } else {
            Code::RequestInvalid
        }
    })
}

/// A NEW request's body: [`body`], and an object, as every body the contract
/// states is. A derived reader would also take an array field by field; a new
/// request is refused it. A recorded body is read with [`body`] alone, as the
/// adapter that admitted it read it.
///
/// # Errors
/// As [`body`]; not an object: `REQUEST_INVALID`.
pub(crate) fn request<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Code> {
    if bytes.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Code::RequestInvalid);
    }
    body(bytes)
}

/// A create, before the backend is called.
///
/// # Errors
/// The limit that refused it.
pub(crate) fn create(g: &DeskConstraints, b: &CreateBody) -> Result<Value, Code> {
    // Only EKKA names a desk. Checked at admission: a create an older adapter
    // admitted with the variable in its environment is re-checked by
    // [`recheck`] and finishes as it was asked.
    if b.environment.contains_key(DESK_ID_ENV) {
        return Err(Code::FieldNotAllowed);
    }
    recheck(g, b)
}

/// Every rule of [`create`] but the one on `EKKA_DESK_ID` in the caller's
/// environment: a recovered create, already admitted, is rebuilt with it.
///
/// # Errors
/// The limit that refused it.
pub(crate) fn recheck(g: &DeskConstraints, b: &CreateBody) -> Result<Value, Code> {
    if !crate::routes::plain_name(&b.name) {
        return Err(Code::RequestInvalid);
    }
    let digest = image_digest(&b.image).ok_or(Code::RequestInvalid)?;
    if !g.image_digests.contains(&digest) {
        return Err(Code::ConstraintImageDigests);
    }
    let policy = canonical(POLICY, &b.policy).ok_or(Code::RequestInvalid)?;
    let pd = policy_digest(&b.policy).ok_or(Code::RequestInvalid)?;
    if !g.policy_digests.contains(&pd) {
        return Err(Code::ConstraintPolicyDigests);
    }
    network(g, &policy)?;
    let mut seen = BTreeSet::new();
    for p in &b.providers {
        if !seen.insert(p) || !crate::routes::plain_name(p) {
            return Err(Code::RequestInvalid);
        }
        if !g.providers.contains(p) {
            return Err(Code::ConstraintProviders);
        }
    }
    if let Some(s) = &b.services {
        s.check().map_err(|_| Code::RequestInvalid)?;
    }
    if b.desk_id.as_deref().is_some_and(|d| !desk_id(d)) {
        return Err(Code::RequestInvalid);
    }
    for (k, v) in &b.environment {
        if !v.is_string() {
            return Err(Code::RequestInvalid);
        }
        if !g.environment_keys.contains(k) {
            return Err(Code::ConstraintEnvironmentKeys);
        }
    }
    // Contracts 0.65.0: nothing on a desk reads `repo` (repositories reach a
    // desk through a setup plan); one given is refused, never accepted and
    // dropped. The grant's `repo_hosts` is unused.
    if b.repo.as_deref().is_some_and(|r| !r.is_empty()) {
        return Err(Code::FieldNotAllowed);
    }
    // Every desk has a CPU and memory limit (contracts 0.86.0): none, or one
    // outside the contract's bounds, is not a create; one above the grant's,
    // or under a grant with none, is refused by that limit.
    let asked = b
        .resources
        .filter(crate::resources::Resources::in_bounds)
        .ok_or(Code::RequestInvalid)?;
    let ceiling = g.resources.ok_or(Code::ConstraintResources)?;
    if !asked.within(&ceiling) {
        return Err(Code::ConstraintResources);
    }
    Ok(policy)
}

/// A policy change, against the desk's creation policy `baseline`, before the
/// backend is called. Returns the new policy in canonical form. Called by the
/// driver, which reads the baseline. A protected desk stays protected, and its
/// new policy must be one the grant lists (`protected.rs`).
///
/// # Errors
/// The limit that refused it.
pub(crate) fn policy_change(
    g: &DeskConstraints,
    baseline: &Value,
    new: &Value,
) -> Result<Value, Code> {
    let base = canonical(POLICY, baseline).ok_or(Code::BackendRefused)?;
    let next = canonical(POLICY, new).ok_or(Code::RequestInvalid)?;
    for part in ["filesystem", "process", "landlock"] {
        if base.get(part) != next.get(part) {
            return Err(Code::ConstraintPolicyBaseline);
        }
    }
    network(g, &next)?;
    let digest = policy_digest(new).ok_or(Code::RequestInvalid)?;
    protected::change(g, &base, &next, &digest)?;
    let allowed = programs(&base);
    if !programs(&next).is_subset(&allowed) {
        return Err(Code::ConstraintPolicyBaseline);
    }
    // A rule with no programs is open to ANY program (OpenShell,
    // openshell-policy merge.rs:1537 at e1f3c82), and an empty set is a
    // subset of every baseline: so it is checked on its own.
    if any_program(&next) && !any_program(&base) {
        return Err(Code::ConstraintPolicyBaseline);
    }
    let kept = credentialed(&base);
    if !credentialed(&next).iter().all(|e| kept.contains(e)) {
        return Err(Code::ConstraintCredentialEndpoint);
    }
    Ok(next)
}

/// Endpoint fields that let a request carry a provider's credentials
/// (`NetworkEndpoint`, pin 5a7728c, v0.1.4), in canonical JSON. desks.v1 names none
/// of them, so a change may not reach them: see [`credentialed`].
const CREDENTIAL_FIELDS: [&str; 9] = [
    "credentialBinding",
    "allowUninspectedCredentials",
    "providerCredentialed",
    "credentialSigning",
    "signingService",
    "signingRegion",
    "tokenGrantOwner",
    "websocketCredentialRewrite",
    "requestBodyCredentialRewrite",
];

/// Every endpoint that carries a credential field, with the rule it sits in
/// and that rule's programs. A policy change keeps each one exactly as the
/// creation policy has it, or drops it: adding, changing or moving one, or
/// giving its rule another program, would send a provider's credentials
/// somewhere the creation policy (whose digest the grant lists) never did.
fn credentialed(policy: &Value) -> Vec<(&String, Option<&Value>, &Value)> {
    rules(policy)
        .flat_map(|(name, r)| {
            r.get("endpoints")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|e| {
                    CREDENTIAL_FIELDS
                        .iter()
                        .any(|f| e.get(f).is_some_and(|v| !v.is_null()))
                })
                .map(move |e| (name, r.get("binaries"), e))
        })
        .collect()
}

/// A caller's rule reaches an endpoint with no `binaries`, which OpenShell
/// reads as any program.
fn any_program(policy: &Value) -> bool {
    rules(policy).any(|(_, r)| {
        let reaches = r
            .get("endpoints")
            .and_then(Value::as_array)
            .is_some_and(|e| !e.is_empty());
        let named = r
            .get("binaries")
            .and_then(Value::as_array)
            .is_some_and(|b| !b.is_empty());
        reaches && !named
    })
}

/// Every program a policy's network rules name, the gateway's provider rules
/// left out.
fn programs(policy: &Value) -> BTreeSet<String> {
    rules(policy)
        .flat_map(|(_, r)| {
            r.get("binaries")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        })
        .filter_map(|b| b.get("path").and_then(Value::as_str).map(str::to_string))
        .collect()
}

/// The caller's own network rules: every rule but the gateway's provider
/// rules (which a caller's policy may not carry at all; see [`network`]).
fn rules(policy: &Value) -> impl Iterator<Item = (&String, &Value)> {
    policy
        .get("networkPolicies")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(k, _)| !k.starts_with(PROVIDER_RULE))
}

/// The network rules every policy must keep, at create and after a change.
fn network(g: &DeskConstraints, policy: &Value) -> Result<(), Code> {
    let all = policy.get("networkPolicies").and_then(Value::as_object);
    if all.is_some_and(|m| m.keys().any(|k| k.starts_with(PROVIDER_RULE))) {
        return Err(Code::FieldNotAllowed);
    }
    // The one network middleware a policy may carry, and only as a whole.
    protected::shape(policy)?;
    let net = &g.policy_baseline.network;
    for (_, rule) in rules(policy) {
        for e in rule
            .get("endpoints")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if e.get("enforcement").and_then(Value::as_str) != Some(ENFORCE) {
                return Err(Code::ConstraintPolicyBaseline);
            }
            let host = e.get("host").and_then(Value::as_str).unwrap_or_default();
            let ips: Vec<&str> = e
                .get("allowedIps")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if host.is_empty() && ips.is_empty() {
                return Err(Code::ConstraintAllowedHosts);
            }
            if !host.is_empty() && !host_allowed(&g.allowed_hosts, host) {
                return Err(Code::ConstraintAllowedHosts);
            }
            if !ips.iter().all(|ip| cidr_allowed(&net.allowed_cidrs, ip)) {
                return Err(Code::ConstraintPolicyBaseline);
            }
            let mut ports: Vec<u64> = e
                .get("ports")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_u64)
                .collect();
            if let Some(p) = e.get("port").and_then(Value::as_u64) {
                ports.push(p);
            }
            // No port at all reaches every port: refused.
            if ports.is_empty()
                || !ports
                    .iter()
                    .all(|p| net.allowed_ports.iter().any(|a| u64::from(*a) == *p))
            {
                return Err(Code::ConstraintPolicyBaseline);
            }
        }
    }
    Ok(())
}

/// `host` is inside the ceiling: equal to an entry, or under a `*.` entry. A
/// wildcard host is inside only a wildcard that covers it.
#[must_use]
pub(crate) fn host_allowed(ceiling: &[String], host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    ceiling.iter().any(|c| {
        if c == &host {
            return true;
        }
        let Some(domain) = c.strip_prefix("*.") else {
            return false;
        };
        let under = |h: &str| h.len() > domain.len() + 1 && h.ends_with(&format!(".{domain}"));
        match host.strip_prefix("*.") {
            Some(inner) => inner == domain || under(inner),
            None => under(&host),
        }
    })
}

/// An IPv4 address in the one spelling every parser reads alike: the
/// standard library's, which refuses a sign, a leading zero (octal to some
/// parsers) and whitespace.
fn parse_v4(s: &str) -> Option<u32> {
    s.parse::<std::net::Ipv4Addr>().ok().map(u32::from)
}

fn parse_cidr(s: &str) -> Option<(u32, u32)> {
    let (addr, bits) = s.split_once('/').unwrap_or((s, "32"));
    let plain = bits.bytes().all(|b| b.is_ascii_digit()) && (bits == "0" || !bits.starts_with('0'));
    let bits: u32 = Some(bits)
        .filter(|_| plain)
        .and_then(|b| b.parse().ok())
        .filter(|b| *b <= 32)?;
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    Some((parse_v4(addr)? & mask, mask))
}

/// `ip` (an address or a range) is inside one of `allowed`. Empty means none;
/// anything that is not IPv4 is refused.
#[must_use]
pub(crate) fn cidr_allowed(allowed: &[String], ip: &str) -> bool {
    let Some((net, mask)) = parse_cidr(ip) else {
        return false;
    };
    allowed
        .iter()
        .filter_map(|a| parse_cidr(a))
        .any(|(an, am)| {
            // The asked range is inside the allowed one: at least as narrow, and
            // its network falls in the allowed network.
            mask & am == am && net & am == an
        })
}

/// The image's digest, as the contract's `create_body.image` pattern reads
/// it (`^([a-z0-9][a-z0-9._/:-]{0,255}@)?sha256:[0-9a-f]{64}$`): after `@`
/// for `<name>@sha256:<64 hex>`, an image from a registry; or the whole
/// value for `sha256:<64 hex>` alone, an image the machine built itself, by
/// its local content ID (contracts 0.62.0). Anything else is `None`.
pub(crate) fn image_digest(image: &str) -> Option<String> {
    let (name, digest) = match image.rsplit_once('@') {
        Some((name, digest)) => (Some(name), digest),
        None => (None, image),
    };
    let name_ok = name.is_none_or(|n| {
        let b = n.as_bytes();
        (1..=256).contains(&b.len())
            && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._/:-".contains(c))
    });
    let hex = digest.strip_prefix("sha256:")?;
    let hex_ok = hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (name_ok && hex_ok).then(|| format!("sha256:{hex}"))
}

/// The discovery window a call's grant opens, checked against the grant
/// alone: the grant names one, it has not ended at `now`, and `desk` carries
/// its name prefix. Returns the window and when it ends.
///
/// # Errors
/// `DESK_NOT_DISCOVERY`: the grant names no window, or the desk's name lacks
/// its prefix. `DISCOVERY_WINDOW_CLOSED`: the window has ended (or its end
/// does not read).
pub(crate) fn discovery_window<'g>(
    g: &'g DeskConstraints,
    desk: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<
    (
        &'g crate::constraints::Discovery,
        chrono::DateTime<chrono::Utc>,
    ),
    Code,
> {
    let d = g.discovery.as_ref().ok_or(Code::DeskNotDiscovery)?;
    let ends = d.ends().ok_or(Code::DiscoveryWindowClosed)?;
    if now >= ends {
        return Err(Code::DiscoveryWindowClosed);
    }
    if d.name_prefix != crate::constraints::DISCOVERY_PREFIX || !desk.starts_with(&d.name_prefix) {
        return Err(Code::DeskNotDiscovery);
    }
    Ok((d, ends))
}

/// The desk as the backend holds it is one the window covers: an EKKA desk,
/// made from one of the window's images, every provider attached to it one
/// the window lists.
///
/// # Errors
/// `DESK_NOT_DISCOVERY`.
pub(crate) fn discovery_desk(
    d: &crate::constraints::Discovery,
    ekka_desk: bool,
    image: &str,
    providers: &[String],
) -> Result<(), Code> {
    let image_ok = image_digest(image).is_some_and(|i| d.image_digests.contains(&i));
    let providers_ok = providers.iter().all(|p| d.providers.contains(p));
    if ekka_desk && image_ok && providers_ok {
        Ok(())
    } else {
        Err(Code::DeskNotDiscovery)
    }
}

/// What a create asked for, to compare with the sandbox the backend made.
/// Used by the driver.
pub(crate) struct Expected<'a> {
    pub image: &'a str,
    pub policy: &'a Value,
    pub providers: &'a [String],
    /// The limit asked; `None` only for an operation an older adapter
    /// recorded, whose desk must then hold none.
    pub resources: Option<crate::resources::Resources>,
    /// The exact main program when the create declared services; `None`:
    /// none was sent, and the gateway's own default stands.
    pub command: Option<Vec<String>>,
    /// `EKKA_DESK_ID` in the desk's environment as sent: from `desk_id`, or
    /// from the caller's environment for a create an older adapter admitted.
    /// `None`: the desk has none.
    pub env_id: Option<&'a str>,
    /// The `ekka.ai/desk-id` label as sent: only from `desk_id`. `None`: the
    /// desk has none.
    pub label_id: Option<&'a str>,
}

/// The POST-WRITE comparison: the sandbox the backend reports
/// (NVIDIA OpenShell's `Sandbox`, proto JSON) is what was asked, and carries
/// none of the template fields the adapter never sets. `false` means the
/// change completed but the desk does not match: the answer is `unknown`.
#[must_use]
pub(crate) fn result_matches(e: &Expected<'_>, sandbox: &Value) -> bool {
    let spec = &sandbox["spec"];
    let template = &spec["template"];
    let image_ok = template["image"].as_str() == Some(e.image);
    let mut want: Vec<&String> = e.providers.iter().collect();
    want.sort();
    let mut got: Vec<&str> = spec["providers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    got.sort_unstable();
    let providers_ok = want.iter().map(|s| s.as_str()).eq(got.iter().copied());
    let policy_ok = match (policy_digest(e.policy), policy_digest(&spec["policy"])) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    let forbidden = ["userNamespaces", "driverConfig", "runtimeClassName"];
    let template_ok = forbidden
        .iter()
        .all(|f| template.get(f).is_none_or(Value::is_null))
        && spec.get("resourceRequirements").is_none_or(Value::is_null);
    // Exactly the limit asked, and nothing beside it: no request, no other key.
    let held = crate::resources::Held::read(template.get("resources"));
    let resources_ok = match e.resources {
        Some(r) => held == crate::resources::Held::Limit(r),
        // An operation an older adapter recorded asked no limit, so its desk
        // must hold none, as it always did.
        None => held == crate::resources::Held::None,
    };
    // Declared services: exactly the main program sent, and the gateway never
    // replaces the desk. None declared: no command was sent, and NVIDIA
    // OpenShell (v0.1.4) stores an omitted command empty, so the desk holds
    // none; its restart policy is the gateway's default, stored as never (or
    // unset, on a desk made before it was).
    let restart = &spec["restartPolicy"];
    let never = restart == "SANDBOX_RESTART_POLICY_NEVER" || restart == 1;
    let launch_ok = match &e.command {
        Some(want) => {
            let got: Option<Vec<&str>> = spec["command"]
                .as_array()
                .map(|a| a.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
                .and_then(|v| v);
            got.is_some_and(|g| g.iter().copied().eq(want.iter().map(String::as_str))) && never
        }
        None => {
            spec["command"].as_array().is_none_or(Vec::is_empty) && (never || restart.is_null())
        }
    };
    // The desk's EKKA ID, in its environment and on its label, exactly as sent,
    // and neither when none was.
    let env_id = spec["environment"][DESK_ID_ENV].as_str();
    let label_id = sandbox["metadata"]["labels"][DESK_ID_LABEL].as_str();
    let identity_ok = env_id == e.env_id && label_id == e.label_id;
    image_ok && providers_ok && policy_ok && template_ok && resources_ok && launch_ok && identity_ok
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "enforce_tests.rs"]
mod tests;
