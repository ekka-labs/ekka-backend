//! The one PROTECTED desk policy a create or a change may carry: the EKKA
//! step hook in front of every host the desk reaches, and the launcher
//! directory its programs are started from.
//!
//! - The hook and the directory are ONE requirement: either alone is refused.
//! - The hook entry has one shape ([`shape`]): any other network middleware,
//!   key, spelling or value is refused. Its service address is the host's
//!   registration, never the policy's.
//! - Every endpoint is one the hook sees: a plain host, inspected as HTTP,
//!   TLS never skipped, the host in `include`. `include` holds nothing else,
//!   except a host an attached provider adds ([`covers`] settles those, from
//!   the profiles the gateway holds).
//! - A change keeps the hook, and its whole policy must be one the grant
//!   lists by digest ([`change`]): a protected wall is never edited freely.
//!
//! A policy that names neither is an ordinary one and is not touched here.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use openshell_proto::openshell::v1::ProviderProfile;

use crate::answer::Code;
use crate::constraints::DeskConstraints;
use crate::normalize::{message_json, PROVIDER_PROFILE};

/// The policy's one middleware entry, by its key, and the registration name.
const HOOK_KEY: &str = "ekka_step";
const HOOK_NAME: &str = "ekka-step";
/// Where the hook stands among a desk's middlewares.
const HOOK_ORDER: i64 = 10;
/// The directory the desk's image holds its launchers in.
const LAUNCHERS: &str = "/opt/ekka/step-launch";
/// The endpoint protocols NVIDIA OpenShell inspects as HTTP: it calls a
/// middleware for each request only on these.
const INSPECTED: [&str; 5] = ["rest", "graphql", "json-rpc", "mcp", "websocket"];

/// Whether `policy` (canonical) carries any network middleware. What [`shape`]
/// refuses is still protected here, so a desk that holds one is never taken
/// for an ordinary one.
pub(crate) fn hooked(policy: &Value) -> bool {
    policy
        .get("networkMiddlewares")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty())
}

/// The policy's own rule for a protected desk, in canonical form. An ordinary
/// policy passes.
///
/// # Errors
/// `FIELD_NOT_ALLOWED`: a middleware, or a launcher directory, that is not
/// the protected shape. `CONSTRAINT_POLICY_BASELINE`: an endpoint the hook
/// would not see.
pub(crate) fn shape(policy: &Value) -> Result<(), Code> {
    let list = |k: &str| strings(&policy["filesystem"][k]);
    let (read, write) = (list("readOnly"), list("readWrite"));
    if !hooked(policy) {
        // The launcher directory means nothing without the hook.
        let named = read.iter().chain(&write).any(|p| within(p, LAUNCHERS));
        return if named {
            Err(Code::FieldNotAllowed)
        } else {
            Ok(())
        };
    }
    let include = hook(policy).ok_or(Code::FieldNotAllowed)?;
    let near: Vec<&str> = read
        .iter()
        .chain(&write)
        .copied()
        .filter(|p| within(p, LAUNCHERS) || within(LAUNCHERS, p))
        .collect();
    if near != [LAUNCHERS] || write.contains(&LAUNCHERS) {
        return Err(Code::FieldNotAllowed);
    }
    for e in endpoints(policy) {
        if !seen(e, &include) {
            return Err(Code::ConstraintPolicyBaseline);
        }
    }
    Ok(())
}

/// `include` of a protected policy is EXACTLY the hosts the desk can reach:
/// the policy's own and the ones its providers' `profiles` add, each of them
/// one the hook sees.
///
/// # Errors
/// `CONSTRAINT_POLICY_BASELINE`.
pub(crate) fn covers(policy: &Value, profiles: &[ProviderProfile]) -> Result<(), Code> {
    let include = hook(policy).ok_or(Code::FieldNotAllowed)?;
    let mut reached: BTreeSet<String> = endpoints(policy).filter_map(host).collect();
    for p in profiles {
        let p = message_json(PROVIDER_PROFILE, p).ok_or(Code::ConstraintPolicyBaseline)?;
        for e in p["endpoints"].as_array().into_iter().flatten() {
            if !seen(e, &include) {
                return Err(Code::ConstraintPolicyBaseline);
            }
            reached.extend(host(e));
        }
    }
    if reached == include {
        Ok(())
    } else {
        Err(Code::ConstraintPolicyBaseline)
    }
}

/// A change of a desk's policy from its creation policy `base` to `next`,
/// both canonical, `next` already of the one [`shape`].
///
/// # Errors
/// `CONSTRAINT_POLICY_BASELINE`: the hook is added
/// or removed. `CONSTRAINT_POLICY_DIGESTS`: a protected policy the grant does
/// not list.
pub(crate) fn change(
    g: &DeskConstraints,
    base: &Value,
    next: &Value,
    next_digest: &str,
) -> Result<(), Code> {
    let protected = hooked(next);
    if protected != hooked(base) {
        return Err(Code::ConstraintPolicyBaseline);
    }
    if protected && !g.policy_digests.iter().any(|d| d == next_digest) {
        return Err(Code::ConstraintPolicyDigests);
    }
    Ok(())
}

/// The hosts the one allowed hook entry selects; `None` when the policy's
/// middlewares are anything else.
fn hook(policy: &Value) -> Option<BTreeSet<String>> {
    let all = policy["networkMiddlewares"].as_object()?;
    let entry = all.get(HOOK_KEY).filter(|_| all.len() == 1)?.as_object()?;
    let keys: BTreeSet<&str> = entry.keys().map(String::as_str).collect();
    let selector = entry.get("endpoints")?.as_object()?;
    let ok = keys == BTreeSet::from(["name", "middleware", "onError", "order", "endpoints"])
        && entry["name"] == HOOK_NAME
        && entry["middleware"] == HOOK_NAME
        && entry["onError"] == "fail_closed"
        && entry["order"].as_i64() == Some(HOOK_ORDER)
        && selector.keys().eq(["include"]);
    let listed = strings(selector.get("include")?);
    let include: BTreeSet<String> = listed
        .iter()
        .filter(|h| plain_host(h))
        .map(|h| (*h).to_string())
        .collect();
    (ok && !listed.is_empty() && include.len() == listed.len()).then_some(include)
}

/// The hook sees every request to `e` (an endpoint in canonical JSON).
fn seen(e: &Value, include: &BTreeSet<String>) -> bool {
    host(e).is_some_and(|h| plain_host(&h) && include.contains(&h))
        && e.get("tls").is_none()
        && e["protocol"]
            .as_str()
            .is_some_and(|p| INSPECTED.contains(&p))
}

/// Every endpoint of every rule the policy names.
fn endpoints(policy: &Value) -> impl Iterator<Item = &Value> {
    policy["networkPolicies"]
        .as_object()
        .into_iter()
        .flat_map(Map::values)
        .flat_map(|r| r["endpoints"].as_array().into_iter().flatten())
}

fn host(e: &Value) -> Option<String> {
    e["host"].as_str().map(str::to_string)
}

/// One host name in the one spelling: lowercase labels, no wildcard, no
/// address with a port, no trailing dot.
fn plain_host(h: &str) -> bool {
    h.len() <= 253
        && h.split('.').count() > 1
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn strings(v: &Value) -> Vec<&str> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// `path` is `parent` or beneath it, by whole components. An empty, `.` or
/// `..` component is resolved first, so no spelling of a path hides it.
fn within(path: &str, parent: &str) -> bool {
    let parts = |p: &str| {
        let mut out: Vec<String> = Vec::new();
        for c in p.split('/') {
            match c {
                "" | "." => {}
                ".." => {
                    out.pop();
                }
                c => out.push(c.to_string()),
            }
        }
        out
    };
    parts(path).starts_with(&parts(parent))
}

/// A request's `policy`, read so a field written twice cannot hide. JSON
/// readers keep the last of two equal keys, and the proto's reader keeps one of
/// two spellings of a field (`on_error`, `onError`). An ordinary policy keeps
/// that reading; one that names a middleware anywhere is refused it.
///
/// # Errors
/// A repeated key in a policy that names a network middleware.
pub(crate) fn policy<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    let mut read = Read::default();
    let v = Reader(&mut read).deserialize(d)?;
    if read.repeated && read.hook {
        return Err(D::Error::custom(
            "a field of a protected policy is repeated",
        ));
    }
    Ok(v)
}

/// The proto JSON name of a field written in either spelling.
fn json_name(field: &str) -> String {
    let mut upper = false;
    let mut out = String::with_capacity(field.len());
    for c in field.chars() {
        if c == '_' {
            upper = true;
        } else if std::mem::take(&mut upper) {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// What reading a document saw, whichever value it kept.
#[derive(Default)]
struct Read {
    repeated: bool,
    hook: bool,
}

struct Reader<'r>(&'r mut Read);

impl<'de> DeserializeSeed<'de> for Reader<'_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Reader<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = a.next_element_seed(Reader(self.0))? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        let mut fields = BTreeSet::new();
        while let Some(k) = a.next_key::<String>()? {
            self.0.hook |= k == "networkMiddlewares" || k == "network_middlewares";
            let v = a.next_value_seed(Reader(self.0))?;
            self.0.repeated |= !fields.insert(json_name(&k));
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "protected_tests.rs"]
mod tests;
