//! Desk services: programs a desk starts with and keeps running.
//!
//! A create may declare services. The adapter checks them whole, then makes `ekka-desk-init` (in EKKA's desk base
//! image) the desk's one main program and passes it the service list as ONE argument: never the environment, never a
//! file in the desk. OpenShell's own restart is set to never, because it replaces the whole desk; init restarts only
//! the service that failed. A create with no services leaves the desk exactly as before.
//!
//! Who may choose them: whoever holds a token for the create. That is authority the CREATE grant gives: Govern signs
//! the token for the exact body, services included, so nobody can swap them afterwards, and the grant itself does not
//! list services. A service runs inside the approved image, under the approved policy, with the approved providers and
//! limits, the same bounds a job on that desk runs in; the adapter does not check that the caller may also run jobs.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Where EKKA's desk base image keeps the starter.
pub(crate) const INIT_PATH: &str = "/usr/local/bin/ekka-desk-init";
/// The service list's format version, the one `ekka-desk-init` reads.
pub(crate) const VERSION: u32 = 1;
/// The most services a desk may declare.
pub(crate) const MAX_SERVICES: usize = 8;
/// The largest service list, as the one argument init receives.
pub(crate) const MAX_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Restart {
    Always,
    OnFailure,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Service {
    pub name: String,
    pub command: Vec<String>,
    pub restart: Restart,
}

/// The create body's `services`: the list, exactly as init reads it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Services {
    pub version: u32,
    pub services: Vec<Service>,
}

/// The create body's `services` as the contract states it: an object whose
/// `services` are objects. Present means a list: `null` is not one, and an
/// array in place of an object (which a derived reader would take by
/// position) is refused.
///
/// # Errors
/// Anything but that shape.
pub(crate) fn present<'de, D>(d: D) -> Result<Option<Services>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;
    let v = serde_json::Value::deserialize(d)?;
    let objects = v.as_object().is_some_and(|o| {
        o.get("services")
            .and_then(serde_json::Value::as_array)
            .is_none_or(|items| items.iter().all(serde_json::Value::is_object))
    });
    if !objects {
        return Err(D::Error::custom(
            "services must be an object of service objects",
        ));
    }
    serde_json::from_value(v)
        .map(Some)
        .map_err(D::Error::custom)
}

impl Services {
    /// The whole list is valid, or nothing of it is used.
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        if self.version != VERSION {
            return Err("unknown service list version");
        }
        if self.services.is_empty() || self.services.len() > MAX_SERVICES {
            return Err("one to eight services");
        }
        let mut seen = BTreeSet::new();
        for s in &self.services {
            if !service_name(&s.name) || !seen.insert(s.name.as_str()) {
                return Err("a service name is not a plain name, or is declared twice");
            }
            match s.command.first() {
                Some(p) if p.starts_with('/') && p.len() >= 2 => {}
                _ => return Err("a service's program must be an absolute path"),
            }
            if s.command.iter().skip(1).any(String::is_empty) {
                return Err("a service's argument is empty");
            }
            if s.command.len() > 32 || s.command.iter().any(|a| a.len() > 1024 || a.contains('\0'))
            {
                return Err("a service has too many or too long arguments");
            }
        }
        if self.argument().len() > MAX_BYTES {
            return Err("the service list is too large");
        }
        Ok(())
    }

    /// The one argument init receives: canonical JSON, the same bytes for the same list.
    pub(crate) fn argument(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// The desk's main program: init, then the list.
    pub(crate) fn main_command(&self) -> Vec<String> {
        vec![INIT_PATH.to_string(), self.argument()]
    }
}

/// A service name: 1 to 40 characters, lowercase letters, digits and '-', starting with a letter. The SAME rule
/// ekka-desk-init applies, so the adapter never admits a list init would refuse.
pub(crate) fn service_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=40).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "services_tests.rs"]
mod tests;
