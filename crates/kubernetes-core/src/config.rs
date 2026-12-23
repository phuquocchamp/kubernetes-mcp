//! Configuration from environment variables, read once at start-up. Nothing
//! here reads the kubeconfig or contacts a cluster: contexts are resolved on first use.

use std::{path::PathBuf, time::Duration};

use crate::{
    CoreError,
    guard::{Sensitive, Tier, wildcard},
};

pub const ENV_KUBECONFIG: &str = "KUBECONFIG";
pub const ENV_CONTEXTS: &str = "KUBERNETES_CONTEXTS";
pub const ENV_SENSITIVE: &str = "KUBERNETES_SENSITIVE";
pub const ENV_ALLOWED: &str = "KUBERNETES_ALLOWED";
pub const ENV_AUDIT_FILE: &str = "KUBERNETES_AUDIT_FILE";
pub const ENV_MAX_OUTPUT: &str = "KUBERNETES_MAX_OUTPUT";
pub const ENV_TIMEOUT: &str = "KUBERNETES_TIMEOUT_SECS";

pub const DEFAULT_MAX_OUTPUT: usize = 32_000;
/// Values above this are clamped, not rejected.
pub const HARD_MAX_OUTPUT: usize = 48_000;
const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// One `KUBERNETES_CONTEXTS` entry: `context:tier` or `context:tier:prod`. The first entry that
/// matches a context decides its tier and prod flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextRule {
    /// A context name or a wildcard (`*` also crosses `/`, `?` is one character).
    pub pattern: String,
    pub tier: Tier,
    pub prod: bool,
}

impl ContextRule {
    pub fn is_glob(&self) -> bool {
        self.pattern.contains(['*', '?'])
    }

    pub fn matches(&self, context: &str) -> bool {
        wildcard(&self.pattern, context)
    }
}

impl std::fmt::Display for ContextRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.pattern, self.tier)?;
        if self.prod {
            f.write_str(":prod")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Allowed contexts in order. Empty means only the kubeconfig's current-context, tier read, not prod.
    pub contexts: Vec<ContextRule>,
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
        reject_removed_variables(&lookup)?;
        // A placeholder the host did not expand would silently drop a safety setting: refuse to start.
        for key in [ENV_CONTEXTS, ENV_ALLOWED] {
            if lookup(key).is_some_and(|v| v.contains("${")) {
                return Err(CoreError::config(format!(
                    "{key} still contains an unexpanded placeholder '${{'"
                ))
                .hint(format!(
                    "set {key} to a real value or to nothing; the plugin or launcher did not expand it"
                )));
            }
        }
        let contexts = parse_contexts(get(ENV_CONTEXTS).as_deref().unwrap_or_default())?;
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
            contexts,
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
    /// The context used when a call names none. `current` is the kubeconfig's current-context.
    /// The first entry that is not a glob wins; with only globs the current-context must match one.
    pub fn default_context(&self, current: Option<&str>) -> Result<String, CoreError> {
        let current = current.filter(|c| !c.is_empty());
        if self.contexts.is_empty() {
            return current.map(str::to_owned).ok_or_else(|| {
                CoreError::config("no context selected: the kubeconfig has no current-context")
                    .hint(format!(
                        "set {ENV_CONTEXTS}=<context>:read in the MCP server config"
                    ))
            });
        }
        if let Some(r) = self.contexts.iter().find(|r| !r.is_glob()) {
            return Ok(r.pattern.clone());
        }
        match current {
            Some(c) if self.contexts.iter().any(|r| r.matches(c)) => Ok(c.to_owned()),
            _ => Err(CoreError::config(format!(
                "every {ENV_CONTEXTS} entry is a glob and the kubeconfig current-context ({}) matches none, so there is no default context",
                current.unwrap_or("none")
            ))
            .hint(format!(
                "list a concrete context first, for example {ENV_CONTEXTS}=minikube:write,{}",
                self.contexts[0]
            ))),
        }
    }

    /// Entries that name one context (no glob) which the kubeconfig does not define.
    pub fn unknown_contexts<'a>(&'a self, defined: &[&str]) -> Vec<&'a ContextRule> {
        self.contexts
            .iter()
            .filter(|r| !r.is_glob() && !defined.contains(&r.pattern.as_str()))
            .collect()
    }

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

/// `context:tier[:prod]`, parsed from the right because a context name may contain `:` (EKS ARNs).
fn parse_contexts(raw: &str) -> Result<Vec<ContextRule>, CoreError> {
    raw.split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(|entry| {
            parse_entry(entry).map_err(|why| {
                CoreError::config(format!("{ENV_CONTEXTS} entry '{entry}': {why}")).hint(format!(
                    "write entries as context:tier or context:tier:prod, tier being read, write or danger, e.g. {ENV_CONTEXTS}=minikube:write,prod-*:read:prod"
                ))
            })
        })
        .collect()
}

fn parse_entry(entry: &str) -> Result<ContextRule, String> {
    let (rest, last) = entry.rsplit_once(':').ok_or("it has no tier")?;
    let (pattern, tier, prod) = if let Ok(tier) = last.parse::<Tier>() {
        (rest, tier, false)
    } else if let Some((pattern, tier)) = rest.rsplit_once(':')
        && let Ok(tier) = tier.parse::<Tier>()
    {
        if last != "prod" {
            return Err(format!("unknown flag '{last}', only prod exists"));
        }
        (pattern, tier, true)
    } else {
        return Err(format!("unknown tier '{last}'"));
    };
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return Err("the context is empty".to_owned());
    }
    Ok(ContextRule {
        pattern: pattern.to_owned(),
        tier,
        prod,
    })
}

/// The four variables `KUBERNETES_CONTEXTS` replaced. No compatibility layer: refuse, and show what to set.
fn reject_removed_variables(lookup: &impl Fn(&str) -> Option<String>) -> Result<(), CoreError> {
    const OLD: [&str; 4] = [
        "KUBERNETES_CONTEXT",
        "KUBERNETES_ALLOWED_CONTEXTS",
        "KUBERNETES_PROD_CONTEXTS",
        "KUBERNETES_TIER",
    ];
    let raw = |k: &str| {
        lookup(k)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let set: Vec<&str> = OLD.into_iter().filter(|k| raw(k).is_some()).collect();
    if set.is_empty() {
        return Ok(());
    }
    let usable = |k: &str| raw(k).filter(|v| !v.contains("${"));
    let tier = match usable("KUBERNETES_TIER") {
        None => Some("read".to_owned()),
        Some(t) => t.parse::<Tier>().ok().map(|t| t.to_string()),
    };
    let mut names: Vec<String> = usable("KUBERNETES_CONTEXT").into_iter().collect();
    for g in list(usable("KUBERNETES_ALLOWED_CONTEXTS")) {
        if !names.contains(&g) {
            names.push(g);
        }
    }
    let prod = list(usable("KUBERNETES_PROD_CONTEXTS"));
    for g in &prod {
        if !names.iter().any(|n| wildcard(g, n)) {
            names.push(g.clone());
        }
    }
    if names.is_empty() {
        names.push("<context>".to_owned());
    }
    let example = tier
        .map(|tier| {
            let entries: Vec<String> = names
                .iter()
                .map(|n| {
                    let p = prod.iter().any(|g| wildcard(g, n));
                    format!("{n}:{tier}{}", if p { ":prod" } else { "" })
                })
                .collect();
            format!(", for example {ENV_CONTEXTS}='{}'", entries.join(", "))
        })
        .unwrap_or_default();
    Err(CoreError::config(format!(
        "{} no longer exist{}; {ENV_CONTEXTS} replaces {}",
        set.join(", "),
        if set.len() == 1 { "s" } else { "" },
        if set.len() == 1 { "it" } else { "them" }
    ))
    .hint(format!(
        "unset them and set {ENV_CONTEXTS} to comma-separated context:tier[:prod] entries{example}"
    )))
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
        for key in ["KUBERNETES_CONTEXTS", "KUBERNETES_ALLOWED"] {
            let e = cfg(&[(key, "${KUBERNETES_CONTEXTS:-}")]).unwrap_err();
            assert!(e.is(crate::Code::Config), "{key}");
            assert!(e.message.contains(key), "{}", e.message);
            let e = cfg(&[(key, "a:read,${X}")]).unwrap_err();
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

    fn rules(v: &str) -> Vec<(String, Tier, bool)> {
        cfg(&[(ENV_CONTEXTS, v)])
            .unwrap()
            .contexts
            .into_iter()
            .map(|r| (r.pattern, r.tier, r.prod))
            .collect()
    }

    fn rejected(v: &str) -> String {
        let e = cfg(&[(ENV_CONTEXTS, v)]).unwrap_err();
        assert!(e.is(crate::Code::Config), "{v}");
        e.message
    }

    #[test]
    fn contexts_parse_tier_flag_globs_and_whitespace() {
        assert_eq!(
            rules(
                "  minikube:write ,tpi*:read:prod,, arn:aws:eks:us-east-1:1:cluster/x:danger:prod ,kind-?:Write"
            ),
            [
                ("minikube".to_owned(), Tier::Write, false),
                ("tpi*".to_owned(), Tier::Read, true),
                (
                    "arn:aws:eks:us-east-1:1:cluster/x".to_owned(),
                    Tier::Danger,
                    true
                ),
                ("kind-?".to_owned(), Tier::Write, false),
            ]
        );
        assert!(rules("  ,, ").is_empty(), "only empty entries means unset");
        assert!(cfg(&[]).unwrap().contexts.is_empty());
    }

    #[test]
    fn malformed_contexts_name_the_entry() {
        for (value, entry, why) in [
            ("a:write,b:admin", "b:admin", "unknown tier 'admin'"),
            (
                "a:write:staging",
                "a:write:staging",
                "unknown flag 'staging'",
            ),
            ("minikube", "minikube", "no tier"),
            ("a:prod", "a:prod", "unknown tier 'prod'"),
            (":write", ":write", "context is empty"),
            ("a:read:prod:x", "a:read:prod:x", "unknown tier 'x'"),
        ] {
            let m = rejected(value);
            assert!(
                m.contains(&format!("'{entry}'")) && m.contains(why),
                "{value}: {m}"
            );
        }
    }

    #[test]
    fn removed_variables_are_refused_with_the_replacement() {
        for key in [
            "KUBERNETES_CONTEXT",
            "KUBERNETES_ALLOWED_CONTEXTS",
            "KUBERNETES_PROD_CONTEXTS",
            "KUBERNETES_TIER",
        ] {
            let e = cfg(&[(key, "x")]).unwrap_err();
            assert!(e.is(crate::Code::Config), "{key}");
            assert!(
                e.message.contains(key) && e.message.contains(ENV_CONTEXTS),
                "{}",
                e.message
            );
        }
        let e = cfg(&[
            ("KUBERNETES_CONTEXT", "stg-eks"),
            ("KUBERNETES_ALLOWED_CONTEXTS", "stg-eks, kind-*, prod-*"),
            ("KUBERNETES_PROD_CONTEXTS", "prod-*"),
            ("KUBERNETES_TIER", "write"),
        ])
        .unwrap_err();
        let hint = e.hint.unwrap();
        assert!(
            hint.contains("KUBERNETES_CONTEXTS='stg-eks:write, kind-*:write, prod-*:write:prod'"),
            "{hint}"
        );
        // an empty or whitespace value counts as unset
        assert!(cfg(&[("KUBERNETES_TIER", "  ")]).is_ok());
        // no example when the old values cannot be translated, and a placeholder never appears in one
        let e = cfg(&[("KUBERNETES_TIER", "admin")]).unwrap_err();
        assert!(!e.hint.unwrap().contains("for example"));
        let e = cfg(&[("KUBERNETES_CONTEXT", "${A}")]).unwrap_err();
        assert!(!e.hint.unwrap().contains("${"));
    }

    #[test]
    fn default_context_rules() {
        let d = |v: &str, current: Option<&str>| {
            cfg(&[(ENV_CONTEXTS, v)]).unwrap().default_context(current)
        };
        assert_eq!(
            d("tpi*:read, minikube:write, kind:read", Some("x")).unwrap(),
            "minikube"
        );
        assert_eq!(
            d("tpi*:read, kind-*:write", Some("kind-a")).unwrap(),
            "kind-a"
        );
        for current in [Some("other"), Some(""), None] {
            let e = d("tpi*:read, kind-*:write", current).unwrap_err();
            assert!(e.is(crate::Code::Config));
            assert!(e.hint.unwrap().contains("list a concrete context first"));
        }
        assert_eq!(
            cfg(&[]).unwrap().default_context(Some("cur")).unwrap(),
            "cur"
        );
        assert!(cfg(&[]).unwrap().default_context(None).is_err());
    }

    #[test]
    fn unknown_contexts_are_concrete_entries_missing_from_the_kubeconfig() {
        let c = cfg(&[(ENV_CONTEXTS, "a:write, gone:read, nomatch-*:read")]).unwrap();
        let unknown: Vec<&str> = c
            .unknown_contexts(&["a", "b"])
            .iter()
            .map(|r| r.pattern.as_str())
            .collect();
        assert_eq!(unknown, ["gone"]);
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
        assert_eq!(c.sensitive, Sensitive::Logs);
        assert!(c.contexts.is_empty() && c.allow.is_empty());
        assert_eq!(c.max_output, 32_000);
        assert_eq!(c.timeout, Duration::from_secs(30));
    }

    #[test]
    fn parses_everything() {
        let c = cfg(&[
            (ENV_CONTEXTS, "stg-eks:write, prod-*:read:prod"),
            (ENV_SENSITIVE, "secrets"),
            (ENV_ALLOWED, " */shop/** , !*/kube-system/** ,, "),
            (ENV_AUDIT_FILE, "/tmp/a.jsonl"),
            (ENV_MAX_OUTPUT, "999999"),
            (ENV_TIMEOUT, "5"),
        ])
        .unwrap();
        assert_eq!(c.contexts.len(), 2);
        assert_eq!(c.contexts[1].to_string(), "prod-*:read:prod");
        assert_eq!(c.sensitive, Sensitive::Secrets);
        assert_eq!(c.allow, ["*/shop/**"]);
        assert_eq!(c.deny, ["*/kube-system/**"]);
        assert_eq!(c.max_output, HARD_MAX_OUTPUT);
        assert_eq!(c.timeout, Duration::from_secs(5));
    }

    #[test]
    fn rejects_bad_values_and_ignores_unexpanded() {
        assert!(cfg(&[(ENV_SENSITIVE, "all")]).is_err());
        assert!(cfg(&[(ENV_MAX_OUTPUT, "0")]).is_err());
        assert!(cfg(&[(ENV_TIMEOUT, "x")]).is_err());
    }
}
