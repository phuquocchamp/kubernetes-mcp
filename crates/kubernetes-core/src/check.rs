//! The report behind `kubernetes-mcp --check` and `kx check`: reads the kubeconfig files,
//! never contacts a cluster.

use std::fmt::Write as _;

use serde::Serialize;

use crate::{Core, config::ENV_CONTEXTS, kubeconfig};

#[derive(Debug, Clone, Serialize)]
pub struct CheckContext {
    pub context: String,
    pub tier: String,
    pub prod: bool,
    /// For a glob: some kubeconfig context matches it. `None` when no kubeconfig file could be read.
    pub in_kubeconfig: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub ok: bool,
    pub kubeconfig_files: Vec<String>,
    pub skipped_files: Vec<String>,
    pub contexts: Vec<CheckContext>,
    pub default_context: Option<String>,
    pub sensitive: String,
    pub audit_file: Option<String>,
    /// Filled in by the adapter: tool or command names.
    pub tools: Vec<String>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl Core {
    pub fn check(&self) -> CheckReport {
        let d = kubeconfig::discover();
        let mut errors = vec![];
        if let Err(e) = &d.kubeconfig {
            errors.push(match &e.hint {
                Some(h) => format!("{} ({h})", e.message),
                None => e.message.clone(),
            });
        }
        // A refused merge still leaves the context names of the files that parsed.
        let readable = d.kubeconfig.is_ok() || !d.context_names.is_empty();
        let has = |f: &dyn Fn(&str) -> bool| readable.then(|| d.context_names.iter().any(|c| f(c)));
        let mut contexts: Vec<CheckContext> = self
            .cfg
            .contexts
            .iter()
            .map(|r| CheckContext {
                context: r.pattern.clone(),
                tier: r.tier.to_string(),
                prod: r.prod,
                in_kubeconfig: has(&|c| r.matches(c)),
            })
            .collect();
        let mut warnings = self.cfg.warnings();
        for r in &self.cfg.contexts {
            match has(&|c| r.matches(c)) {
                Some(false) if r.is_glob() => {
                    warnings.push(format!(
                        "{ENV_CONTEXTS} entry '{r}' matches no kubeconfig context"
                    ));
                }
                Some(false) => errors.push(format!(
                    "{ENV_CONTEXTS} entry '{r}' names context '{}', which is not in the kubeconfig",
                    r.pattern
                )),
                _ => {}
            }
        }
        if self.cfg.contexts.is_empty() {
            if let Some(c) = d.current_context.clone().filter(|c| !c.is_empty()) {
                contexts.push(CheckContext {
                    in_kubeconfig: has(&|n| n == c),
                    context: c,
                    tier: "read".to_owned(),
                    prod: false,
                });
            }
            warnings.push(format!(
                "{ENV_CONTEXTS} is not set: only the kubeconfig current-context is allowed, read only"
            ));
        }
        let default_context = match self.cfg.default_context(d.current_context.as_deref()) {
            Ok(c) => Some(c),
            Err(e) => {
                errors.push(e.message);
                None
            }
        };
        CheckReport {
            ok: errors.is_empty(),
            kubeconfig_files: d.files.iter().map(|p| p.display().to_string()).collect(),
            skipped_files: d
                .skipped
                .iter()
                .map(|(p, why)| format!("{}: {why}", p.display()))
                .collect(),
            contexts,
            default_context,
            sensitive: self.guard.sensitive().to_string(),
            audit_file: self
                .cfg
                .audit_file
                .as_ref()
                .map(|p| p.display().to_string()),
            tools: vec![],
            errors,
            warnings,
        }
    }
}

impl CheckReport {
    /// The human form, for stderr.
    pub fn text(&self) -> String {
        let yn = |v: Option<bool>| match v {
            Some(true) => "yes",
            Some(false) => "no",
            None => "?",
        };
        let mut s = String::from(if self.ok { "ok\n" } else { "error\n" });
        s.push_str("kubeconfig files read:\n");
        for f in &self.kubeconfig_files {
            let _ = writeln!(s, "  {f}");
        }
        if !self.skipped_files.is_empty() {
            s.push_str("kubeconfig files skipped:\n");
            for f in &self.skipped_files {
                let _ = writeln!(s, "  {f}");
            }
        }
        let w = self
            .contexts
            .iter()
            .map(|c| c.context.len())
            .max()
            .unwrap_or(0)
            .max(7);
        let _ = writeln!(
            s,
            "{:w$}  {:6}  {:4}  in kubeconfig",
            "context", "tier", "prod"
        );
        for c in &self.contexts {
            let _ = writeln!(
                s,
                "{:w$}  {:6}  {:4}  {}",
                c.context,
                c.tier,
                if c.prod { "yes" } else { "no" },
                yn(c.in_kubeconfig)
            );
        }
        let _ = writeln!(
            s,
            "default context: {}",
            self.default_context.as_deref().unwrap_or("none")
        );
        let _ = writeln!(s, "sensitive: {}", self.sensitive);
        let _ = writeln!(s, "tools ({}): {}", self.tools.len(), self.tools.join(", "));
        for w in &self.warnings {
            let _ = writeln!(s, "warning: {w}");
        }
        for e in &self.errors {
            let _ = writeln!(s, "error: {e}");
        }
        s
    }
}
