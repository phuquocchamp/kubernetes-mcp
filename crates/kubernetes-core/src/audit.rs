//! Audit log of write and danger operations: one JSON line each, to
//! KUBERNETES_AUDIT_FILE or, by default, to stderr through tracing.

use std::{
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use serde_json::Value;

use crate::{Tier, plan::ConfirmPath};

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub tool: String,
    pub tier: String,
    pub context: String,
    pub namespace: Option<String>,
    pub kind: Option<String>,
    pub name: Option<String>,
    /// "ok", "denied", "error" or a short tool-specific word.
    pub outcome: String,
    /// How the human approved: dialog or flag. None for tools without confirmation.
    pub confirm: Option<ConfirmPath>,
    pub extra: Value,
}

impl AuditEntry {
    pub fn new(tool: &str, tier: Tier, context: &str, outcome: &str) -> Self {
        Self {
            tool: tool.to_owned(),
            tier: tier.to_string(),
            context: context.to_owned(),
            namespace: None,
            kind: None,
            name: None,
            outcome: outcome.to_owned(),
            confirm: None,
            extra: Value::Null,
        }
    }
    pub fn object(mut self, ns: Option<&str>, kind: &str, name: &str) -> Self {
        self.namespace = ns.map(str::to_owned);
        self.kind = Some(kind.to_owned());
        self.name = Some(name.to_owned());
        self
    }
    pub fn confirm(mut self, p: ConfirmPath) -> Self {
        self.confirm = Some(p);
        self
    }
    pub fn extra(mut self, v: Value) -> Self {
        self.extra = v;
        self
    }
}

#[derive(Debug)]
pub struct Audit {
    file: Option<PathBuf>,
}

impl Audit {
    pub fn new(file: Option<PathBuf>) -> Self {
        Self { file }
    }

    /// The JSON line written for `e`, with a `ts` in unix milliseconds.
    pub fn line(e: &AuditEntry) -> String {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or_default();
        let mut v = serde_json::to_value(e).unwrap_or(Value::Null);
        if let Value::Object(m) = &mut v {
            m.insert("ts".into(), ts.into());
        }
        v.to_string()
    }

    pub fn write(&self, e: &AuditEntry) {
        let line = Self::line(e);
        match &self.file {
            Some(p) => {
                let res = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)
                    .and_then(|mut f| writeln!(f, "{line}"));
                if let Err(err) = res {
                    tracing::warn!(target: "audit", "cannot write audit file {}: {err}; {line}", p.display());
                }
            }
            None => tracing::info!(target: "audit", "{line}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn writes_jsonl() {
        let dir = std::env::temp_dir().join(format!("k8s-audit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.jsonl");
        let _ = std::fs::remove_file(&path);
        let a = Audit::new(Some(path.clone()));
        a.write(
            &AuditEntry::new("resource_delete", Tier::Danger, "stg", "ok")
                .object(Some("shop"), "Deployment", "api")
                .confirm(ConfirmPath::Dialog)
                .extra(json!({"hash": "abc"})),
        );
        a.write(&AuditEntry::new("scale", Tier::Write, "stg", "denied"));
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["tool"], "resource_delete");
        assert_eq!(lines[0]["tier"], "danger");
        assert_eq!(lines[0]["namespace"], "shop");
        assert_eq!(lines[0]["confirm"], "dialog");
        assert_eq!(lines[0]["extra"]["hash"], "abc");
        assert!(lines[0]["ts"].as_u64().unwrap() > 0);
        assert_eq!(lines[1]["confirm"], Value::Null);
        std::fs::remove_dir_all(dir).ok();
    }
}
