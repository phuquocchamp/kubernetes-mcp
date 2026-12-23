//! Plans and the `Confirmed<Plan>` typestate. A write or danger operation is
//! planned first (what exactly, on which cluster, against which object version),
//! then runs only as a `Confirmed<Plan>`, which cannot be built without the prod check.

use std::fmt::Write as _;

use serde::Serialize;
use serde_json::{Value, json};

use crate::{Code, CoreError, guard::Guard, text::sanitize};

const MAX_PARAMS_CHARS: usize = 8000;
const DIFF_HEAD: usize = 30;
const DIFF_TAIL: usize = 10;

/// How the human approved a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfirmPath {
    /// The client showed an elicitation dialog and the human accepted.
    Dialog,
    /// The client cannot show a dialog; the agent passed confirm=true. Never accepted on prod contexts.
    Flag,
    /// A retyped name at a terminal (kx). An agent can fake a terminal, so never accepted on prod contexts.
    Terminal,
}

/// What a plan is about. `uid` and `resource_version` are taken from a fresh read
/// and used as preconditions at execute time.
#[derive(Debug, Clone)]
pub struct PlanTarget {
    pub context: String,
    pub server: String,
    pub group: String,
    pub version: String,
    pub kind: String,
    pub namespace: Option<String>,
    pub name: String,
    pub uid: Option<String>,
    pub resource_version: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub context: String,
    /// API server URL pinned on first use of the context; compare at execute time.
    pub server: String,
    pub group: String,
    pub version: String,
    pub kind: String,
    pub namespace: Option<String>,
    pub name: String,
    pub uid: Option<String>,
    pub resource_version: Option<String>,
    /// Short verb: "delete", "drain", "exec", "apply_force", ...
    pub action: String,
    /// Dry-run diff summary shown to the human.
    pub diff: Option<String>,
    /// Blast radius report (lane C `blast`), shown to the human.
    pub blast_radius: Option<Value>,
    /// Action parameters that are part of the plan (argv for exec, grace period, ...).
    pub params: Value,
    pub warnings: Vec<String>,
    /// The context's KUBERNETES_CONTEXTS entry had the prod flag when the plan was made.
    pub prod: bool,
}

impl Plan {
    pub fn new(guard: &Guard, t: PlanTarget, action: &str) -> Self {
        Self {
            prod: guard.is_prod(&t.context),
            context: t.context,
            server: t.server,
            group: t.group,
            version: t.version,
            kind: t.kind,
            namespace: t.namespace,
            name: t.name,
            uid: t.uid,
            resource_version: t.resource_version,
            action: action.to_owned(),
            diff: None,
            blast_radius: None,
            params: Value::Null,
            warnings: vec![],
        }
    }
    pub fn with_diff(mut self, d: impl Into<String>) -> Self {
        self.diff = Some(d.into());
        self
    }
    pub fn with_blast_radius(mut self, b: Value) -> Self {
        self.blast_radius = Some(b);
        self
    }
    pub fn with_params(mut self, p: Value) -> Self {
        self.params = p;
        self
    }
    pub fn with_warning(mut self, w: impl Into<String>) -> Self {
        self.warnings.push(w.into());
        self
    }

    /// Stable 16 hex digit hash (FNV-1a) of what the plan binds: target, versions, action, params.
    /// It identifies the plan in prompts and audit lines; it is not a secret.
    pub fn hash(&self) -> String {
        let bound = json!([
            self.context,
            self.server,
            self.group,
            self.version,
            self.kind,
            self.namespace,
            self.name,
            self.uid,
            self.resource_version,
            self.action,
            self.params
        ])
        .to_string();
        let mut h: u64 = 0xcbf29ce484222325;
        for b in bound.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        format!("{h:016x}")
    }

    /// The object name: what the human retypes in the dialog.
    pub fn confirm_token(&self) -> &str {
        &self.name
    }

    /// `Kind ns/name` for messages.
    pub fn target_label(&self) -> String {
        match &self.namespace {
            Some(ns) => format!("{} {ns}/{}", self.kind, self.name),
            None => format!("{} {}", self.kind, self.name),
        }
    }

    /// What will run, for a human: the argv of an exec, a compact JSON of the params otherwise.
    /// Everything is sanitized, so hidden characters cannot disguise it. `None` when the plan has no params.
    pub fn params_text(&self) -> Option<String> {
        if self.params.is_null() {
            return None;
        }
        if self.action == "exec"
            && let Some(argv) = self.params["argv"].as_array()
        {
            let quoted: Vec<String> = argv
                .iter()
                .map(|a| {
                    let raw = a.as_str().unwrap_or_default();
                    let clean = sanitize(raw);
                    let mut q = json!(clean).to_string();
                    if clean != raw {
                        q.push_str(" (invisible characters removed)");
                    }
                    q
                })
                .collect();
            let mut s = format!("argv [{}]", quoted.join(", "));
            if let Some(c) = self.params["container"].as_str() {
                let _ = write!(s, "\ncontainer {}", json!(sanitize(c)));
            }
            if let Some(t) = self.params["timeout_seconds"].as_u64() {
                let _ = write!(s, "\ntimeout {t}s");
            }
            return Some(s);
        }
        let full = sanitize(&self.params.to_string());
        let n = full.chars().count();
        Some(if n > MAX_PARAMS_CHARS {
            let head: String = full.chars().take(MAX_PARAMS_CHARS).collect();
            format!("{head} ... ({} more chars not shown)", n - MAX_PARAMS_CHARS)
        } else {
            full
        })
    }

    /// The diff as lines for a human: sanitized, with the number of changes. A long diff shows its
    /// first and last lines and says how many are not shown.
    pub fn diff_text(&self) -> Option<String> {
        let d = sanitize(self.diff.as_deref()?);
        let lines: Vec<&str> = d.lines().collect();
        let n = lines.len();
        let mut out = format!("{n} line(s)");
        if n <= DIFF_HEAD + DIFF_TAIL {
            for l in &lines {
                let _ = write!(out, "\n{l}");
            }
        } else {
            for l in &lines[..DIFF_HEAD] {
                let _ = write!(out, "\n{l}");
            }
            let _ = write!(
                out,
                "\n... {} line(s) not shown ...",
                n - DIFF_HEAD - DIFF_TAIL
            );
            for l in &lines[n - DIFF_TAIL..] {
                let _ = write!(out, "\n{l}");
            }
        }
        Some(out)
    }

    /// The dialog text: cluster, context, object, what runs, diff, blast radius, warnings.
    pub fn prompt(&self) -> String {
        let mut s = format!(
            "{} {}?\n\ncontext {}{}\ncluster {}\nplan {}",
            self.action,
            self.target_label(),
            self.context,
            if self.prod { "  (PROD)" } else { "" },
            self.server,
            self.hash(),
        );
        if let Some(p) = self.params_text() {
            let _ = write!(s, "\n\nruns:\n{p}");
        }
        if let Some(d) = self.diff_text() {
            let _ = write!(s, "\n\nchange:\n{d}");
        }
        if let Some(b) = &self.blast_radius {
            let _ = write!(s, "\n\nblast radius:\n{b}");
        }
        for w in &self.warnings {
            let _ = write!(s, "\nwarning: {w}");
        }
        let _ = write!(
            s,
            "\n\nType the object name \"{}\" to approve.",
            self.confirm_token()
        );
        s
    }
}

/// Proof that a human approved the plan. The adapter builds it after an accepted
/// dialog, or after `confirm=true` when no dialog is possible and the context is not
/// prod; the core runs nothing dangerous without one.
#[derive(Debug)]
pub struct Confirmed<T> {
    plan: T,
    path: ConfirmPath,
}

impl Confirmed<Plan> {
    /// The human accepted the elicitation dialog (and retyped the name). Allowed on prod.
    pub fn by_dialog(plan: Plan) -> Self {
        Self {
            plan,
            path: ConfirmPath::Dialog,
        }
    }

    /// The agent passed confirm=true after the user approved the plan in chat, together with the
    /// `plan_hash` of that plan: a flag for another plan (or none) is NEEDS_CONFIRMATION with the
    /// current plan and its hash. POLICY_DENIED when the context has the prod flag.
    pub fn by_flag(plan: Plan, guard: &Guard, plan_hash: Option<&str>) -> Result<Self, CoreError> {
        if plan.prod || guard.is_prod(&plan.context) {
            return Err(CoreError::denied(format!(
                "context '{}' is a prod context: confirm=true is not accepted there",
                plan.context
            ))
            .hint("the user must approve in a confirmation dialog; use a client that supports elicitation, or ask the user to run the change themselves"));
        }
        if plan_hash != Some(plan.hash().as_str()) {
            return Err(needs_confirmation(
                &plan,
                "plan_hash is missing or is not the hash of this plan",
            ));
        }
        Ok(Self {
            plan,
            path: ConfirmPath::Flag,
        })
    }

    /// The human retyped the object name at a terminal prompt (kx). An agent with a shell can
    /// fake a terminal, so this is POLICY_DENIED on prod contexts, like the flag.
    pub fn by_terminal(plan: Plan, guard: &Guard) -> Result<Self, CoreError> {
        if plan.prod || guard.is_prod(&plan.context) {
            return Err(CoreError::denied(format!(
                "context '{}' is a prod context: a terminal confirmation is not accepted there",
                plan.context
            ))
            .hint("prod changes need the MCP confirmation dialog; ask the user to approve there or run the change themselves"));
        }
        Ok(Self {
            plan,
            path: ConfirmPath::Terminal,
        })
    }

    pub fn plan(&self) -> &Plan {
        &self.plan
    }
    pub fn path(&self) -> ConfirmPath {
        self.path
    }
}

/// NEEDS_CONFIRMATION carrying the plan; fail closed.
pub fn needs_confirmation(plan: &Plan, why: &str) -> CoreError {
    let hint = if plan.prod {
        "prod context: confirm=true is not accepted. The user must approve in a dialog, which this client cannot show. Do not retry with the flag; tell the user."
    } else {
        "show the plan to the user; only after they approve, call again with the same arguments, confirm=true and plan_hash set to details.plan_hash"
    };
    CoreError::new(
        Code::NeedsConfirmation,
        format!(
            "{} of {} needs confirmation ({why})",
            plan.action,
            plan.target_label()
        ),
    )
    .hint(hint)
    .details(json!({
        "action": plan.action,
        "context": plan.context,
        "server": plan.server,
        "target": plan.target_label(),
        "prod": plan.prod,
        "plan_hash": plan.hash(),
        "runs": plan.params_text(),
        "diff": plan.diff_text(),
        "blast_radius": plan.blast_radius,
        "warnings": plan.warnings,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    fn guard() -> Guard {
        let cfg = Config::from_lookup(|k| {
            (k == "KUBERNETES_CONTEXTS").then(|| "*prod*:danger:prod, *:danger".into())
        })
        .unwrap();
        Guard::new(&cfg)
    }

    fn plan(ctx: &str) -> Plan {
        Plan::new(
            &guard(),
            PlanTarget {
                context: ctx.into(),
                server: "https://k".into(),
                group: "apps".into(),
                version: "v1".into(),
                kind: "Deployment".into(),
                namespace: Some("shop".into()),
                name: "api".into(),
                uid: Some("u1".into()),
                resource_version: Some("7".into()),
            },
            "delete",
        )
    }

    #[test]
    fn flag_is_denied_on_prod_but_dialog_is_not() {
        let g = guard();
        let prod = plan("prod-eks");
        let h = prod.hash();
        let e = Confirmed::by_flag(prod, &g, Some(&h)).unwrap_err();
        assert!(e.is(Code::PolicyDenied), "{e}");
        let ok = Confirmed::by_dialog(plan("prod-eks"));
        assert_eq!(ok.path(), ConfirmPath::Dialog);
        let stg = plan("stg");
        let h = stg.hash();
        let ok = Confirmed::by_flag(stg, &g, Some(&h)).unwrap();
        assert_eq!(ok.path(), ConfirmPath::Flag);
    }

    #[test]
    fn prod_flag_of_the_context_entry_refuses_flag_and_terminal() {
        let cfg = Config::from_lookup(|k| {
            (k == "KUBERNETES_CONTEXTS").then(|| "stg:danger, tpi*:danger:prod, *:danger".into())
        })
        .unwrap();
        let g = Guard::new(&cfg);
        let mk = |ctx: &str| {
            let mut p = plan(ctx);
            p.prod = g.is_prod(ctx);
            p
        };
        let prod = mk("tpi-east");
        assert!(prod.prod);
        let h = prod.hash();
        assert!(
            Confirmed::by_flag(prod.clone(), &g, Some(&h))
                .unwrap_err()
                .is(Code::PolicyDenied)
        );
        assert!(
            Confirmed::by_terminal(prod, &g)
                .unwrap_err()
                .is(Code::PolicyDenied)
        );
        let other = mk("stg");
        assert!(!other.prod);
        assert_eq!(
            Confirmed::by_terminal(other, &g).unwrap().path(),
            ConfirmPath::Terminal
        );
    }

    #[test]
    fn flag_needs_the_hash_of_this_plan() {
        let g = guard();
        let other = plan("stg").with_params(json!({"argv": ["ls"]})).hash();
        for given in [None, Some("deadbeef"), Some(other.as_str())] {
            let e = Confirmed::by_flag(plan("stg"), &g, given).unwrap_err();
            assert!(e.is(Code::NeedsConfirmation), "{given:?}: {e}");
            assert_eq!(
                e.details.as_ref().unwrap()["plan_hash"],
                plan("stg").hash(),
                "the error carries the plan and its hash"
            );
        }
    }

    #[test]
    fn prompt_and_details_show_what_exec_runs() {
        let mut p = plan("stg").with_params(json!({"argv": ["cat", "/etc/pass\u{200b}wd", "a\"b"],
                "container": "app", "timeout_seconds": 30}));
        p.action = "exec".into();
        let s = p.prompt();
        assert!(
            s.contains(r#"argv ["cat", "/etc/passwd" (invisible characters removed), "a\"b"]"#),
            "{s}"
        );
        assert!(
            s.contains("container \"app\"") && s.contains("timeout 30s"),
            "{s}"
        );
        let e = needs_confirmation(&p, "no dialog");
        let runs = e.details.unwrap()["runs"].as_str().unwrap().to_owned();
        assert!(runs.contains("\"cat\""), "{runs}");
    }

    #[test]
    fn prompt_shows_params_of_other_actions_compactly() {
        let p = plan("stg").with_params(json!({"manifest": {"kind": "Pod", "x\u{202e}": 1}}));
        let s = p.prompt();
        assert!(s.contains(r#"{"manifest":{"kind":"Pod","x":1}}"#), "{s}");
    }

    #[test]
    fn long_diff_is_counted_and_keeps_its_end() {
        let d: Vec<String> = (0..100).map(|i| format!("~ f{i}: a -> b")).collect();
        let p = plan("stg").with_diff(d.join("\n"));
        let s = p.prompt();
        assert!(s.contains("100 line(s)"), "{s}");
        assert!(
            s.contains("~ f0:") && s.contains("~ f99:"),
            "first and last lines: {s}"
        );
        assert!(!s.contains("~ f50:"), "{s}");
        assert!(s.contains("60 line(s) not shown"), "{s}");
        let ctl = plan("stg").with_diff("+ a = \u{1b}[31mred\u{200b}");
        assert!(ctl.prompt().contains("+ a = red"), "diff is sanitized");
    }

    #[test]
    fn needs_confirmation_hint_depends_on_prod() {
        let stg = needs_confirmation(&plan("stg"), "no dialog");
        assert!(stg.is(Code::NeedsConfirmation));
        assert!(stg.hint.as_deref().unwrap().contains("confirm=true"));
        let prod = needs_confirmation(&plan("prod-eks"), "no dialog");
        assert!(prod.hint.as_deref().unwrap().contains("not accepted"));
        assert_eq!(
            prod.details.as_ref().unwrap()["plan_hash"],
            plan("prod-eks").hash()
        );
    }

    #[test]
    fn hash_binds_version_and_params() {
        let a = plan("stg");
        let mut b = plan("stg");
        assert_eq!(a.hash(), b.hash());
        assert_eq!(a.hash().len(), 16);
        b.resource_version = Some("8".into());
        assert_ne!(a.hash(), b.hash());
        assert_ne!(
            a.hash(),
            plan("stg").with_params(json!({"grace": 0})).hash()
        );
    }

    #[test]
    fn prompt_shows_what_the_human_needs() {
        let p = plan("prod-eks")
            .with_diff("replicas 3 -> 0")
            .with_blast_radius(json!({"pods": 3}));
        let s = p.prompt();
        for needle in [
            "prod-eks",
            "(PROD)",
            "https://k",
            "Deployment shop/api",
            "replicas 3 -> 0",
            "\"pods\":3",
            "\"api\"",
        ] {
            assert!(s.contains(needle), "{needle} missing in {s}");
        }
    }
}
