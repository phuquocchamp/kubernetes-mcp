//! Tier, context, target and sensitive checks, applied before any request leaves the process.
//!
//! Target string: `context/namespace/group/kind/name`. The core API group is the
//! empty segment (`ctx/shop//Pod/api`), a cluster-scoped object has an empty
//! namespace (`ctx//rbac.authorization.k8s.io/ClusterRole/x`), a list has an empty
//! name, and an all-namespaces call uses `*` as namespace. A `/` inside a context
//! name (EKS ARNs) is written `_` in the target string, so patterns use `_` there.
//! Matching is case-sensitive.

use std::{fmt, str::FromStr};

use crate::{
    CoreError,
    config::{Config, ContextRule},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    Read = 1,
    Write = 2,
    Danger = 3,
}

impl FromStr for Tier {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s.to_ascii_lowercase().as_str() {
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            "danger" => Ok(Self::Danger),
            _ => Err(()),
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Danger => "danger",
        })
    }
}

/// How much sensitive data the server may return. `Secrets` implies `Logs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sensitive {
    None = 0,
    Logs = 1,
    Secrets = 2,
}

impl FromStr for Sensitive {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s.to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "logs" => Ok(Self::Logs),
            "secrets" => Ok(Self::Secrets),
            _ => Err(()),
        }
    }
}

impl fmt::Display for Sensitive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Logs => "logs",
            Self::Secrets => "secrets",
        })
    }
}

/// Always denied for write and danger operations, whatever the allow list says.
const BUILTIN_DENY_MUTATION: &[&str] = &["*/kube-system/**"];

#[derive(Debug, Clone)]
pub struct Guard {
    contexts: Vec<ContextRule>,
    sensitive: Sensitive,
    allow: Vec<String>,
    deny: Vec<String>,
}

impl Guard {
    pub fn new(cfg: &Config) -> Self {
        Self {
            contexts: cfg.contexts.clone(),
            sensitive: cfg.sensitive,
            allow: cfg.allow.clone(),
            deny: cfg.deny.clone(),
        }
    }

    /// The highest tier of any entry; read when none are configured.
    pub fn max_tier(&self) -> Tier {
        self.contexts
            .iter()
            .map(|r| r.tier)
            .max()
            .unwrap_or(Tier::Read)
    }

    pub fn sensitive(&self) -> Sensitive {
        self.sensitive
    }

    /// The entries in order; empty when only the kubeconfig's current-context is allowed.
    pub fn contexts(&self) -> &[ContextRule] {
        &self.contexts
    }

    /// The first entry that matches `ctx`. It alone decides tier and prod.
    pub fn rule_for(&self, ctx: &str) -> Option<&ContextRule> {
        self.contexts.iter().find(|r| r.matches(ctx))
    }

    /// Tier of `ctx`. Read when no entry matches: unset config, where only the current-context passes
    /// `check_context`; a context no entry matches never gets that far.
    pub fn tier_of(&self, ctx: &str) -> Tier {
        self.rule_for(ctx).map_or(Tier::Read, |r| r.tier)
    }

    /// Server-wide gate: fails when no context allows `need`. Enforcement per call is `check_tier`.
    pub fn check_any_tier(&self, need: Tier) -> Result<(), CoreError> {
        if need > self.max_tier() {
            return Err(CoreError::denied(format!(
                "operation requires tier {need}, no context in {} allows it",
                crate::config::ENV_CONTEXTS
            ))
            .hint(format!(
                "a human must raise a tier in {} in the MCP server config",
                crate::config::ENV_CONTEXTS
            )));
        }
        Ok(())
    }

    /// The tier `ctx` has (the first matching entry) must cover `need`.
    pub fn check_tier(&self, ctx: &str, need: Tier) -> Result<(), CoreError> {
        let have = self.tier_of(ctx);
        if need <= have {
            return Ok(());
        }
        let env = crate::config::ENV_CONTEXTS;
        let hint = match self.rule_for(ctx) {
            Some(r) => format!(
                "a human must raise it in the {env} entry '{r}', for example '{}'",
                ContextRule {
                    tier: need,
                    ..r.clone()
                }
            ),
            None => format!("a human must set {env}={ctx}:{need} in the MCP server config"),
        };
        Err(CoreError::denied(format!(
            "operation requires tier {need}, context '{ctx}' has tier {have}"
        ))
        .hint(hint))
    }

    /// The context must match an entry; with none configured, only the default context passes.
    pub fn check_context(&self, ctx: &str, pinned: &str) -> Result<(), CoreError> {
        if self.context_allowed(ctx, pinned) {
            Ok(())
        } else {
            Err(
                CoreError::denied(format!("context '{ctx}' is not allowed")).hint(format!(
                    "{} has no entry for it; ask the user to add one in the server config",
                    crate::config::ENV_CONTEXTS
                )),
            )
        }
    }

    pub fn context_allowed(&self, ctx: &str, pinned: &str) -> bool {
        if self.contexts.is_empty() {
            ctx == pinned
        } else {
            self.rule_for(ctx).is_some()
        }
    }

    pub fn is_prod(&self, ctx: &str) -> bool {
        self.rule_for(ctx).is_some_and(|r| r.prod)
    }

    /// Deny wins; an empty allow list allows everything. For `op_tier` write and
    /// above, the built-in kube-system deny applies too. `ns` is empty for
    /// cluster-scoped kinds, `group` empty for the core group, `name` empty for lists.
    pub fn check_target(
        &self,
        ctx: &str,
        ns: &str,
        group: &str,
        kind: &str,
        name: &str,
        op_tier: Tier,
    ) -> Result<(), CoreError> {
        let c = ctx.replace('/', "_");
        let mut targets = vec![format!("{c}/{ns}/{group}/{kind}/{name}")];
        // A Namespace is also a namespace: policy for namespace `x` covers the Namespace object `x`.
        if ns.is_empty() && group.is_empty() && kind == "Namespace" && !name.is_empty() {
            targets.push(format!("{c}/{name}//Namespace/{name}"));
        }
        let any = |g: &String| targets.iter().any(|t| glob(g, t));
        let denied = |why: &str| {
            let shown = if name.is_empty() { kind } else { name };
            let place = if ns.is_empty() {
                String::new()
            } else {
                format!(" in namespace '{ns}'")
            };
            Err(CoreError::denied(format!(
                "{kind} '{shown}'{place} of context '{ctx}' is not allowed: {why}"
            ))
            .hint("KUBERNETES_ALLOWED excludes it; ask the user to change the server config"))
        };
        if op_tier >= Tier::Write
            && BUILTIN_DENY_MUTATION
                .iter()
                .any(|g| targets.iter().any(|t| glob(g, t)))
        {
            return denied("kube-system cannot be changed through this server");
        }
        if self.deny.iter().any(any) {
            return denied("a deny glob matches");
        }
        if self.allow.is_empty() || self.allow.iter().any(any) {
            Ok(())
        } else {
            denied("no allow glob matches")
        }
    }

    /// `need` is the level the tool requires (`Logs` or `Secrets`).
    pub fn check_sensitive(&self, need: Sensitive) -> Result<(), CoreError> {
        if need > self.sensitive {
            let env = format!("KUBERNETES_SENSITIVE={need}");
            return Err(CoreError::denied(format!(
                "this needs sensitive access level '{need}', the server runs with '{}'",
                self.sensitive
            ))
            .hint(format!("a human must set {env} in the MCP server config")));
        }
        Ok(())
    }
}

/// Path glob: `*` and `?` within one segment, `**` for any number of segments
/// (also none). An empty segment is matched by `*`.
pub(crate) fn glob(pattern: &str, path: &str) -> bool {
    let p: Vec<&str> = pattern.split('/').collect();
    let t: Vec<&str> = path.split('/').collect();
    segs(&p, &t)
}

fn segs(p: &[&str], t: &[&str]) -> bool {
    match p.first() {
        None => t.is_empty(),
        Some(&"**") => (0..=t.len()).any(|i| segs(&p[1..], &t[i..])),
        Some(seg) => !t.is_empty() && wildcard(seg, t[0]) && segs(&p[1..], &t[1..]),
    }
}

/// `*` (any run, including `/`) and `?` over one string; for context names.
pub(crate) fn wildcard(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti, mut star, mut mark) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(allow: &[&str], deny: &[&str]) -> Guard {
        with_contexts("*prod*:write:prod, *:write", allow, deny)
    }

    fn with_contexts(contexts: &str, allow: &[&str], deny: &[&str]) -> Guard {
        let mut g = Guard::new(
            &Config::from_lookup(|k| (k == "KUBERNETES_CONTEXTS").then(|| contexts.into()))
                .unwrap(),
        );
        g.allow = allow.iter().map(|s| s.to_string()).collect();
        g.deny = deny.iter().map(|s| s.to_string()).collect();
        g
    }

    fn t(g: &Guard, ctx: &str, ns: &str, group: &str, kind: &str, name: &str, tier: Tier) -> bool {
        g.check_target(ctx, ns, group, kind, name, tier).is_ok()
    }

    #[test]
    fn globs() {
        assert!(glob("c/shop/**", "c/shop/apps/Deployment/api"));
        assert!(glob("c/shop/**", "c/shop"));
        assert!(
            glob("*/*/*/*/*", "c//apps/Deployment/x"),
            "* matches an empty segment"
        );
        assert!(glob("*/*/*/Pod/*", "c/ns//Pod/x"));
        assert!(!glob("*/*/*/Pod/*", "c/ns/apps/Pod/x/y"));
        assert!(!glob("pod", "Pod"), "case-sensitive");
        assert!(wildcard(
            "arn:aws:eks:*:cluster/*",
            "arn:aws:eks:us-east-1:1:cluster/prod"
        ));
    }

    #[test]
    fn allow_deny() {
        let g = guard(&["*/shop/**"], &["*/shop/*/Secret/*"]);
        let r = Tier::Read;
        assert!(t(&g, "c", "shop", "apps", "Deployment", "api", r));
        assert!(!t(&g, "c", "billing", "apps", "Deployment", "api", r));
        assert!(!t(&g, "c", "shop", "", "Secret", "db", r), "deny wins");
        assert!(
            t(&g, "c", "shop", "", "Pod", "", r),
            "a list has an empty name"
        );
        assert!(
            !t(&g, "c", "*", "", "Pod", "", r),
            "all-namespaces is denied by a namespace allow list"
        );
        assert!(t(&guard(&[], &[]), "c", "x", "", "Pod", "p", r));
    }

    #[test]
    fn deny_alone_and_cluster_scope() {
        let g = guard(&[], &["*/*/rbac.authorization.k8s.io/**"]);
        assert!(!t(
            &g,
            "c",
            "",
            "rbac.authorization.k8s.io",
            "ClusterRole",
            "x",
            Tier::Read
        ));
        assert!(t(&g, "c", "", "", "Node", "n1", Tier::Read));
    }

    #[test]
    fn kube_system_is_denied_for_mutation_only() {
        let g = guard(&[], &[]);
        assert!(t(&g, "c", "kube-system", "", "Pod", "x", Tier::Read));
        assert!(!t(&g, "c", "kube-system", "", "Pod", "x", Tier::Write));
        assert!(!t(
            &g,
            "c",
            "kube-system",
            "apps",
            "Deployment",
            "",
            Tier::Danger
        ));
        // an allow glob cannot lift the built-in deny
        let g = guard(&["**"], &[]);
        assert!(!t(&g, "c", "kube-system", "", "Pod", "x", Tier::Write));
        assert!(t(&g, "c", "kube-public", "", "Pod", "x", Tier::Write));
    }

    #[test]
    fn namespace_objects_follow_namespace_policy() {
        let w = Tier::Write;
        let g = guard(&[], &["*/prod/**"]);
        assert!(!t(&g, "c", "", "", "Namespace", "prod", w), "deny on prod");
        assert!(t(&g, "c", "", "", "Namespace", "dev", w));
        assert!(!t(&g, "c", "", "", "Namespace", "kube-system", w));
        assert!(t(&g, "c", "", "", "Namespace", "kube-system", Tier::Read));
        let g = guard(&["*/dev/**"], &[]);
        assert!(t(&g, "c", "", "", "Namespace", "dev", Tier::Read));
        assert!(!t(&g, "c", "", "", "Namespace", "prod", Tier::Read));
    }

    #[test]
    fn slash_in_context_name() {
        let g = guard(&["arn:aws:eks:*:cluster_prod/**"], &[]);
        assert!(t(
            &g,
            "arn:aws:eks:us:1:cluster/prod",
            "ns",
            "",
            "Pod",
            "p",
            Tier::Read
        ));
    }

    #[test]
    fn contexts() {
        let g = with_contexts("", &[], &[]);
        assert!(g.check_context("a", "a").is_ok());
        assert!(
            g.check_context("b", "a").is_err(),
            "unset: the default context only"
        );
        assert_eq!(g.tier_of("a"), Tier::Read);
        assert!(!g.is_prod("a"));
        let g = with_contexts("kind-*:read, stg-*:write, prod-*:read:prod", &[], &[]);
        assert!(g.check_context("stg-eks", "kind-x").is_ok());
        assert!(g.check_context("other", "kind-x").is_err());
        assert!(g.is_prod("prod-eks") && !g.is_prod("stg-eks"));
    }

    #[test]
    fn first_matching_entry_decides_tier_and_prod() {
        let g = with_contexts("minikube:write, *:read:prod, minikube*:danger", &[], &[]);
        assert_eq!(g.tier_of("minikube"), Tier::Write);
        assert!(
            !g.is_prod("minikube"),
            "the later glob does not make it prod"
        );
        assert_eq!(
            g.tier_of("minikube2"),
            Tier::Read,
            "the earlier catch-all wins"
        );
        assert!(g.is_prod("minikube2"));
        assert_eq!(g.max_tier(), Tier::Danger);
        let g = with_contexts("*:read, minikube:danger", &[], &[]);
        assert_eq!(g.tier_of("minikube"), Tier::Read);
    }

    #[test]
    fn tier_is_checked_per_context_and_the_hint_names_the_entry() {
        let g = with_contexts("local:write, tpi*:read:prod", &[], &[]);
        assert!(g.check_tier("local", Tier::Write).is_ok());
        assert!(g.check_tier("tpi-a", Tier::Read).is_ok());
        let e = g.check_tier("tpi-a", Tier::Write).unwrap_err();
        assert!(e.is(crate::Code::PolicyDenied));
        let hint = e.hint.unwrap();
        assert!(
            hint.contains("KUBERNETES_CONTEXTS") && hint.contains("'tpi*:read:prod'"),
            "{hint}"
        );
        assert!(
            hint.contains("'tpi*:write:prod'"),
            "the example keeps the prod flag: {hint}"
        );
        assert!(g.check_tier("local", Tier::Danger).is_err());
        assert!(g.check_any_tier(Tier::Write).is_ok());
        assert!(g.check_any_tier(Tier::Danger).is_err());
        let e = with_contexts("", &[], &[])
            .check_tier("c", Tier::Write)
            .unwrap_err();
        assert!(e.hint.unwrap().contains("KUBERNETES_CONTEXTS=c:write"));
    }

    #[test]
    fn sensitive_levels() {
        let g = guard(&[], &[]);
        assert!(g.check_sensitive(Sensitive::Logs).is_ok());
        assert!(g.check_sensitive(Sensitive::Secrets).is_err());
        assert!(Sensitive::Secrets > Sensitive::Logs);
    }
}
