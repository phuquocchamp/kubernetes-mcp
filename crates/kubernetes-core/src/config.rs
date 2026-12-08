//! Configuration from environment variables, read once at start-up. Nothing
//! here reads the kubeconfig or contacts a cluster: contexts are resolved on first use.

use std::{path::PathBuf, time::Duration};

use crate::{
    CoreError,
    guard::{Sensitive, Tier},
};

pub const ENV_KUBECONFIG: &str = "KUBECONFIG";
pub const ENV_CONTEXT: &str = "KUBERNETES_CONTEXT";
pub const ENV_ALLOWED_CONTEXTS: &str = "KUBERNETES_ALLOWED_CONTEXTS";
pub const ENV_PROD_CONTEXTS: &str = "KUBERNETES_PROD_CONTEXTS";
pub const ENV_TIER: &str = "KUBERNETES_TIER";
pub const ENV_SENSITIVE: &str = "KUBERNETES_SENSITIVE";
pub const ENV_ALLOWED: &str = "KUBERNETES_ALLOWED";
pub const ENV_AUDIT_FILE: &str = "KUBERNETES_AUDIT_FILE";
pub const ENV_MAX_OUTPUT: &str = "KUBERNETES_MAX_OUTPUT";
pub const ENV_TIMEOUT: &str = "KUBERNETES_TIMEOUT_SECS";

pub const DEFAULT_MAX_OUTPUT: usize = 32_000;
/// Values above this are clamped, not rejected.
pub const HARD_MAX_OUTPUT: usize = 48_000;
const DEFAULT_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Clone)]
pub struct Config {
    /// Pinned default context; `None` means the kubeconfig's current-context, resolved on first use.
    pub context: Option<String>,
    /// Context globs. Empty means only the pinned default context.
    pub allowed_contexts: Vec<String>,
    pub prod_contexts: Vec<String>,
    pub tier: Tier,
    pub sensitive: Sensitive,
    /// Target globs over `context/namespace/group/kind/name`; `!` entries are in `deny`.
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub audit_file: Option<PathBuf>,
    pub max_output: usize,
    /// Connect and read timeout per request.
    pub timeout: Duration,
}

impl Config {
    pub fn from_env() -> Result<Self, CoreError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Reads the configuration through `lookup` (used by tests).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, CoreError> {
        let get = |k: &str| {
            lookup(k)
                .map(|v| v.trim().to_owned())
                // Claude Code passes `${VAR}` through literally when VAR is unset.
                .filter(|v| !v.is_empty() && !is_unexpanded(v))
        };
        // A placeholder the host did not expand would silently drop a safety setting: refuse to start.
        for key in [ENV_PROD_CONTEXTS, ENV_ALLOWED, ENV_ALLOWED_CONTEXTS] {
            if lookup(key).is_some_and(|v| v.contains("${")) {
                return Err(CoreError::config(format!(
                    "{key} still contains an unexpanded placeholder '${{'"
                ))
                .hint(format!(
                    "set {key} to a real value or to nothing; the plugin or launcher did not expand it"
                )));
            }
        }
        let tier = match get(ENV_TIER) {
            None => Tier::Read,
            Some(v) => v.parse().map_err(|_| {
                CoreError::config(format!(
                    "{ENV_TIER} must be read, write or danger, got '{v}'"
                ))
            })?,
        };
        let sensitive = match get(ENV_SENSITIVE) {
            None => Sensitive::Logs,
            Some(v) => v.parse().map_err(|_| {
                CoreError::config(format!(
                    "{ENV_SENSITIVE} must be none, logs or secrets, got '{v}'"
                ))
            })?,
        };
        let (mut allow, mut deny) = (Vec::new(), Vec::new());
        for g in list(get(ENV_ALLOWED)) {
            match g.strip_prefix('!') {
                Some(d) if !d.trim().is_empty() => deny.push(d.trim().to_owned()),
                Some(_) => {}
                None => allow.push(g),
            }
        }
        let max_output = parse_num(get(ENV_MAX_OUTPUT), ENV_MAX_OUTPUT, DEFAULT_MAX_OUTPUT)?
            .min(HARD_MAX_OUTPUT);
        Ok(Self {
            context: get(ENV_CONTEXT),
            allowed_contexts: list(get(ENV_ALLOWED_CONTEXTS)),
            prod_contexts: list(get(ENV_PROD_CONTEXTS)),
            tier,
            sensitive,
            allow,
            deny,
            audit_file: get(ENV_AUDIT_FILE).map(PathBuf::from),
            max_output,
            timeout: Duration::from_secs(parse_num(
                get(ENV_TIMEOUT),
                ENV_TIMEOUT,
                DEFAULT_TIMEOUT_SECS,
            )?),
        })
    }
}

impl Config {
    /// Problems in `KUBERNETES_ALLOWED` globs that make them match nothing (they are valid syntax).
    /// A glob is `context/namespace/group/kind/name`; kinds are case-sensitive and start uppercase,
    /// and the core group is the empty segment, not `core`.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = vec![];
        for g in self.allow.iter().chain(&self.deny) {
            let seg: Vec<&str> = g.split('/').collect();
            if seg.get(2) == Some(&"core") {
                out.push(format!(
                    "{ENV_ALLOWED} glob '{g}': the core group is the empty segment, 'core' never matches (write ns//Pod/name)"
                ));
            }
            if seg
                .get(3)
                .is_some_and(|k| k.chars().next().is_some_and(|c| c.is_ascii_lowercase()))
            {
                out.push(format!(
                    "{ENV_ALLOWED} glob '{g}': the kind segment is case-sensitive and starts uppercase (Pod, not pod); this glob never matches"
                ));
            }
        }
        out
    }
}

fn is_unexpanded(v: &str) -> bool {
    v.starts_with("${") && v.ends_with('}')
}

fn list(raw: Option<String>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_num<T: std::str::FromStr + PartialOrd + From<u8>>(
    raw: Option<String>,
    key: &str,
    default: T,
) -> Result<T, CoreError> {
    match raw {
        None => Ok(default),
        Some(v) => match v.parse::<T>() {
            Ok(n) if n > T::from(0) => Ok(n),
            _ => Err(CoreError::config(format!(
                "{key} must be a positive integer, got '{v}'"
            ))),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn cfg(pairs: &[(&str, &str)]) -> Result<Config, CoreError> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_lookup(|k| m.get(k).cloned())
    }

    #[test]
    fn unexpanded_placeholders_in_safety_settings_are_config_errors() {
        for key in [
            "KUBERNETES_PROD_CONTEXTS",
            "KUBERNETES_ALLOWED",
            "KUBERNETES_ALLOWED_CONTEXTS",
        ] {
            let e = cfg(&[(key, "${KUBERNETES_PROD_CONTEXTS:-}")]).unwrap_err();
            assert!(e.is(crate::Code::Config), "{key}");
            assert!(e.message.contains(key), "{}", e.message);
            let e = cfg(&[(key, "a,${X}")]).unwrap_err();
            assert!(e.is(crate::Code::Config), "{key} embedded");
        }
        // other settings keep the old behaviour: an unexpanded value is unset
        assert!(
            cfg(&[("KUBERNETES_AUDIT_FILE", "${X}")])
                .unwrap()
                .audit_file
                .is_none()
        );
    }

    #[test]
    fn globs_that_never_match_are_warned_about() {
        let c = cfg(&[(
            "KUBERNETES_ALLOWED",
            "*/shop/core/Pod/*,*/shop//pod/*,!*/prod//secret/*,*/shop//Pod/*",
        )])
        .unwrap();
        let w = c.warnings();
        assert_eq!(w.len(), 3, "{w:?}");
        assert!(w[0].contains("core"), "{w:?}");
        assert!(
            w.iter()
                .any(|m| m.contains("uppercase") && m.contains("*/shop//pod/*"))
        );
        assert!(w.iter().any(|m| m.contains("secret")));
        assert!(
            cfg(&[("KUBERNETES_ALLOWED", "*/shop/**")])
                .unwrap()
                .warnings()
                .is_empty()
        );
    }

    #[test]
    fn defaults() {
        let c = cfg(&[]).unwrap();
        assert_eq!(c.tier, Tier::Read);
        assert_eq!(c.sensitive, Sensitive::Logs);
        assert!(c.context.is_none() && c.allowed_contexts.is_empty() && c.allow.is_empty());
        assert_eq!(c.max_output, 32_000);
        assert_eq!(c.timeout, Duration::from_secs(30));
    }

    #[test]
    fn parses_everything() {
        let c = cfg(&[
            (ENV_CONTEXT, "stg-eks"),
            (ENV_ALLOWED_CONTEXTS, "kind-*, stg-*"),
            (ENV_PROD_CONTEXTS, "*prod*"),
            (ENV_TIER, "Write"),
            (ENV_SENSITIVE, "secrets"),
            (ENV_ALLOWED, " */shop/** , !*/kube-system/** ,, "),
            (ENV_AUDIT_FILE, "/tmp/a.jsonl"),
            (ENV_MAX_OUTPUT, "999999"),
            (ENV_TIMEOUT, "5"),
        ])
        .unwrap();
        assert_eq!(c.context.as_deref(), Some("stg-eks"));
        assert_eq!(c.allowed_contexts, ["kind-*", "stg-*"]);
        assert_eq!(c.prod_contexts, ["*prod*"]);
        assert_eq!(c.tier, Tier::Write);
        assert_eq!(c.sensitive, Sensitive::Secrets);
        assert_eq!(c.allow, ["*/shop/**"]);
        assert_eq!(c.deny, ["*/kube-system/**"]);
        assert_eq!(c.max_output, HARD_MAX_OUTPUT);
        assert_eq!(c.timeout, Duration::from_secs(5));
    }

    #[test]
    fn rejects_bad_values_and_ignores_unexpanded() {
        assert!(cfg(&[(ENV_TIER, "admin")]).is_err());
        assert!(cfg(&[(ENV_SENSITIVE, "all")]).is_err());
        assert!(cfg(&[(ENV_MAX_OUTPUT, "0")]).is_err());
        assert!(cfg(&[(ENV_TIMEOUT, "x")]).is_err());
        let c = cfg(&[(ENV_CONTEXT, "${KUBERNETES_CONTEXT}")]).unwrap();
        assert!(c.context.is_none());
    }
}
