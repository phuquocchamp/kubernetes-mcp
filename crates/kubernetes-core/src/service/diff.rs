//! `env_diff`: one workload compared across several contexts and namespaces. Only the fields
//! that matter are read (images, replicas, env, resources, probes, referenced ConfigMaps and
//! Secrets, HPA bounds, version labels), so noise such as status and resourceVersion never shows.
//! Secret values are compared in memory and reported as "set", "same" or "differs"; nothing
//! derived from them (no hash) leaves this module.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::diagnose::{Entry, arr, clean, flatten_pod_spec, is_soft, str_at, target_req};
use crate::{
    Code, Core, CoreError, Sensitive,
    text::{self, untrusted},
};

/// Most targets one call compares.
const MAX_TARGETS: usize = 6;
/// Longest cell of the table.
const CELL: usize = 60;

/// One place the workload lives: a context and a namespace.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DiffTarget {
    /// Context; default is the pinned one. Each context is checked against the server's allowed contexts.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace.
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EnvDiffIn {
    /// Kind of the workload, e.g. "Deployment".
    pub kind: String,
    /// apiVersion to disambiguate, e.g. "apps/v1".
    pub api_version: Option<String>,
    /// Name of the workload; the same name is looked up in every target.
    pub name: String,
    /// Two to six places to compare, each a context and/or a namespace.
    pub targets: Vec<DiffTarget>,
}

/// How reading one target went. A denied or unreachable target is data, not a failure of the call.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TargetState {
    /// "context/namespace".
    pub target: String,
    /// "ok", or the error code such as "POLICY_DENIED", "NOT_FOUND" or "UNREACHABLE".
    pub status: String,
    pub error: Option<String>,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EnvDiffOut {
    /// One sentence: how many fields differ across how many targets.
    pub verdict: String,
    pub kind: String,
    pub name: String,
    pub targets: Vec<TargetState>,
    /// Fields compared across the readable targets.
    pub compared: usize,
    /// Fields whose value differs (or is missing) in at least one target.
    pub differing: usize,
    /// Only the differing fields, one column per target, wrapped with `text::untrusted`.
    /// Hidden values (Secrets, sensitive env names) show as "set", "same" or "differs".
    pub table: Option<String>,
    pub notes: Vec<String>,
    pub truncated: bool,
    pub next: Option<String>,
}

/// ConfigMaps and Secrets a pod spec refers to. `None` keys means every key is used (envFrom, volume).
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Refs {
    pub configmaps: BTreeSet<String>,
    pub secrets: BTreeMap<String, Option<BTreeSet<String>>>,
}

pub(crate) fn config_refs(spec: &Value) -> Refs {
    let mut r = Refs::default();
    let mut secret = |name: &str, key: Option<&str>| {
        let e = r
            .secrets
            .entry(name.to_owned())
            .or_insert_with(|| Some(BTreeSet::new()));
        match (e.as_mut(), key) {
            (Some(keys), Some(k)) => {
                keys.insert(k.to_owned());
            }
            _ => *e = None,
        }
    };
    let mut cms = BTreeSet::new();
    for key in ["initContainers", "containers"] {
        for c in arr(spec, &format!("/{key}")) {
            for e in arr(c, "/env") {
                if let Some(n) = str_at(e, "/valueFrom/configMapKeyRef/name") {
                    cms.insert(n.to_owned());
                }
                if let Some(n) = str_at(e, "/valueFrom/secretKeyRef/name") {
                    secret(n, str_at(e, "/valueFrom/secretKeyRef/key"));
                }
            }
            for e in arr(c, "/envFrom") {
                if let Some(n) = str_at(e, "/configMapRef/name") {
                    cms.insert(n.to_owned());
                }
                if let Some(n) = str_at(e, "/secretRef/name") {
                    secret(n, None);
                }
            }
        }
    }
    for v in arr(spec, "/volumes") {
        if let Some(n) = str_at(v, "/configMap/name") {
            cms.insert(n.to_owned());
        }
        if let Some(n) = str_at(v, "/secret/secretName") {
            secret(n, None);
        }
    }
    r.configmaps = cms;
    r
}

fn pod_spec(root: &Value) -> Option<&Value> {
    [
        "/spec/template/spec",
        "/spec/jobTemplate/spec/template/spec",
    ]
    .iter()
    .find_map(|p| root.pointer(p))
    .or_else(|| {
        (str_at(root, "/kind") == Some("Pod"))
            .then(|| root.get("spec"))
            .flatten()
    })
}

fn put(
    out: &mut BTreeMap<String, Entry>,
    k: impl Into<String>,
    v: impl Into<String>,
    hidden: bool,
) {
    out.insert(
        k.into(),
        Entry {
            value: v.into(),
            hidden,
        },
    );
}

/// Rows of the fields that differ: field, then one cell per target. `None` means the target has no such field.
pub(crate) fn compare(snaps: &[&BTreeMap<String, Entry>]) -> (usize, Vec<Vec<String>>) {
    let keys: BTreeSet<&String> = snaps.iter().flat_map(|s| s.keys()).collect();
    let mut rows = vec![];
    for k in &keys {
        let vals: Vec<Option<&Entry>> = snaps.iter().map(|s| s.get(*k)).collect();
        if vals
            .iter()
            .all(|v| v.map(|e| &e.value) == vals[0].map(|e| &e.value))
        {
            continue;
        }
        let first_idx = vals.iter().position(Option::is_some);
        let first = first_idx.and_then(|i| vals[i]).map(|e| e.value.as_str());
        let mut row = vec![clean(k)];
        for (i, v) in vals.iter().enumerate() {
            row.push(match v {
                None => "-".to_owned(),
                Some(e) if e.hidden && Some(i) == first_idx => "set".to_owned(),
                Some(e) if e.hidden && Some(e.value.as_str()) == first => "same".to_owned(),
                Some(e) if e.hidden => "differs".to_owned(),
                Some(e) => cell(&e.value),
            });
        }
        rows.push(row);
    }
    (keys.len(), rows)
}

fn cell(v: &str) -> String {
    let c = clean(v);
    if c.chars().count() > CELL {
        let head: String = c.chars().take(CELL).collect();
        format!("{head}...")
    } else {
        c
    }
}

struct Snap {
    label: String,
    fields: BTreeMap<String, Entry>,
    notes: Vec<String>,
}

impl Core {
    /// Compares one workload across targets. Read tier; each target passes the guard on its own,
    /// and a denied, missing or unreachable target is reported in `targets`.
    pub async fn env_diff(&self, input: &EnvDiffIn) -> Result<EnvDiffOut, CoreError> {
        if !(2..=MAX_TARGETS).contains(&input.targets.len()) {
            return Err(CoreError::invalid(format!(
                "env_diff needs 2 to {MAX_TARGETS} targets, got {}",
                input.targets.len()
            ))
            .hint("pass targets as a list of {context, namespace}, e.g. staging and prod"));
        }
        let secrets_ok = self.guard.check_sensitive(Sensitive::Secrets).is_ok();
        let results = futures_util::future::join_all(
            input
                .targets
                .iter()
                .map(|t| self.snapshot(input, t, secrets_ok)),
        )
        .await;
        let mut states = vec![];
        let mut snaps = vec![];
        let mut notes = vec![];
        for (t, r) in input.targets.iter().zip(results) {
            let fallback = format!(
                "{}/{}",
                clean(t.context.as_deref().unwrap_or("(pinned context)")),
                clean(t.namespace.as_deref().unwrap_or("(default namespace)"))
            );
            match r {
                Ok(s) => {
                    states.push(TargetState {
                        target: s.label.clone(),
                        status: "ok".to_owned(),
                        error: None,
                        hint: None,
                    });
                    notes.extend(s.notes.iter().map(|n| format!("{}: {n}", s.label)));
                    snaps.push(s);
                }
                // Transport and auth failures are per-target data as well: the others can still be compared.
                Err(e) => states.push(TargetState {
                    target: fallback,
                    status: serde_json::to_value(e.code)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                    error: Some(clean(&e.message)),
                    hint: e.hint.as_deref().map(clean),
                }),
            }
        }
        if !secrets_ok {
            notes.push("Secret values not compared: KUBERNETES_SENSITIVE is below secrets; Secret references are still compared by name".to_owned());
        }
        let what = format!("{} {}", clean(&input.kind), clean(&input.name));
        let mut out = EnvDiffOut {
            verdict: String::new(),
            kind: clean(&input.kind),
            name: clean(&input.name),
            targets: states,
            compared: 0,
            differing: 0,
            table: None,
            notes,
            truncated: false,
            next: None,
        };
        if snaps.len() < 2 {
            out.verdict = format!(
                "Only {} of {} targets could be read, so {what} was not compared.",
                snaps.len(),
                input.targets.len()
            );
            out.next = Some(
                "fix the targets with an error above (policy, context or name), then call again"
                    .to_owned(),
            );
            return Ok(out);
        }
        let maps: Vec<&BTreeMap<String, Entry>> = snaps.iter().map(|s| &s.fields).collect();
        let (compared, rows) = compare(&maps);
        out.compared = compared;
        out.differing = rows.len();
        out.verdict = if rows.is_empty() {
            format!(
                "{what} is identical across {} targets ({compared} fields compared).",
                snaps.len()
            )
        } else {
            format!(
                "{} of {compared} fields of {what} differ across {} targets.",
                rows.len(),
                snaps.len()
            )
        };
        if !rows.is_empty() {
            let mut headers = vec!["FIELD"];
            let labels: Vec<String> = snaps.iter().map(|s| s.label.clone()).collect();
            headers.extend(labels.iter().map(String::as_str));
            let capped = text::cap(
                &text::table(&headers, &rows),
                self.cfg.max_output.saturating_sub(600),
                Some("compare fewer targets"),
            );
            out.truncated = capped.truncated;
            out.table = Some(untrusted(&format!("env_diff {what}"), &capped.text));
            out.next = Some(format!(
                "workload_diagnose {} in the target that misbehaves, or resource_get it in each target to see the full objects",
                clean(&input.kind)
            ));
        }
        Ok(out)
    }

    async fn snapshot(
        &self,
        input: &EnvDiffIn,
        t: &DiffTarget,
        secrets_ok: bool,
    ) -> Result<Snap, CoreError> {
        let (tg, root) = self
            .get_obj(&target_req(
                t.context.as_deref(),
                t.namespace.as_deref(),
                input.api_version.as_deref(),
                &input.kind,
                Some(&input.name),
            ))
            .await?;
        let ctx = Some(tg.context());
        let ns = tg.namespace_str();
        let label = format!("{}/{}", tg.context(), ns.unwrap_or("-"));
        let Some(spec) = pod_spec(&root) else {
            return Err(CoreError::invalid(format!("{} has no pod template to compare", tg.label()))
                .hint("env_diff compares workloads (Deployment, StatefulSet, DaemonSet, Job, CronJob, Pod)"));
        };
        let mut fields = flatten_pod_spec(spec);
        if let Some(r) = root.pointer("/spec/replicas").and_then(Value::as_i64) {
            put(&mut fields, "replicas", r.to_string(), false);
        }
        for l in ["app.kubernetes.io/version", "helm.sh/chart"] {
            let esc = l.replace('/', "~1");
            let v = str_at(&root, &format!("/metadata/labels/{esc}"))
                .or_else(|| str_at(&root, &format!("/spec/template/metadata/labels/{esc}")));
            if let Some(v) = v {
                put(&mut fields, format!("label/{l}"), v, false);
            }
        }
        let refs = config_refs(spec);
        let mut notes = vec![];

        let Some(ns) = ns else {
            return Ok(Snap {
                label,
                fields,
                notes,
            });
        };
        let cm_futs = refs.configmaps.iter().map(|n| async move {
            (
                n,
                self.get_obj(&target_req(ctx, Some(ns), Some("v1"), "ConfigMap", Some(n)))
                    .await,
            )
        });
        let secret_futs = refs
            .secrets
            .iter()
            .filter(|_| secrets_ok)
            .map(|(n, keys)| async move {
                (
                    n,
                    keys,
                    self.get_obj(&target_req(ctx, Some(ns), Some("v1"), "Secret", Some(n)))
                        .await,
                )
            });
        let hpa_req = target_req(
            ctx,
            Some(ns),
            Some("autoscaling/v2"),
            "HorizontalPodAutoscaler",
            None,
        );
        let (cms, secrets, hpas) = tokio::join!(
            futures_util::future::join_all(cm_futs),
            futures_util::future::join_all(secret_futs),
            self.list_objs(&hpa_req, None, None)
        );
        for (n, r) in cms {
            match r {
                Ok((_, cm)) => {
                    for (k, v) in cm
                        .get("data")
                        .and_then(Value::as_object)
                        .into_iter()
                        .flatten()
                    {
                        put(
                            &mut fields,
                            format!("configmap/{n}/{k}"),
                            v.as_str().unwrap_or_default(),
                            super::diagnose::is_sensitive_name(k),
                        );
                    }
                    for k in cm
                        .get("binaryData")
                        .and_then(Value::as_object)
                        .into_iter()
                        .flat_map(|m| m.keys())
                    {
                        put(&mut fields, format!("configmap/{n}/{k}"), "(binary)", false);
                    }
                }
                Err(e) if e.is(Code::NotFound) => {
                    put(&mut fields, format!("configmap/{n}"), "missing", false)
                }
                Err(e) if is_soft(&e) => notes.push(format!(
                    "ConfigMap {} skipped: {}",
                    clean(n),
                    clean(&e.message)
                )),
                Err(e) => return Err(e),
            }
        }
        for (n, keys, r) in secrets {
            match r {
                Ok((_, s)) => {
                    let data = s.get("data").and_then(Value::as_object);
                    let wanted: Vec<&String> = match keys {
                        Some(k) => k.iter().collect(),
                        None => data.into_iter().flat_map(|m| m.keys()).collect(),
                    };
                    for k in wanted {
                        match data.and_then(|m| m.get(k)).and_then(Value::as_str) {
                            Some(v) => put(&mut fields, format!("secret/{n}/{k}"), v, true),
                            None => put(
                                &mut fields,
                                format!("secret/{n}/{k}"),
                                "(missing key)",
                                false,
                            ),
                        }
                    }
                }
                Err(e) if e.is(Code::NotFound) => {
                    put(&mut fields, format!("secret/{n}"), "missing", false)
                }
                Err(e) if is_soft(&e) => notes.push(format!(
                    "Secret {} skipped: {}",
                    clean(n),
                    clean(&e.message)
                )),
                Err(e) => return Err(e),
            }
        }
        match hpas {
            Ok(l) => {
                let kind = tg.resolved.kind();
                for h in l.items.iter().filter(|h| {
                    str_at(h, "/spec/scaleTargetRef/kind") == Some(kind)
                        && str_at(h, "/spec/scaleTargetRef/name") == Some(input.name.as_str())
                }) {
                    for k in ["minReplicas", "maxReplicas"] {
                        if let Some(v) = h.pointer(&format!("/spec/{k}")).and_then(Value::as_i64) {
                            put(&mut fields, format!("hpa/{k}"), v.to_string(), false);
                        }
                    }
                }
            }
            Err(e) if is_soft(&e) => {
                notes.push(format!("HPA lookup skipped: {}", clean(&e.message)))
            }
            Err(e) => return Err(e),
        }
        Ok(Snap {
            label,
            fields,
            notes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn m(pairs: &[(&str, &str, bool)]) -> BTreeMap<String, Entry> {
        pairs
            .iter()
            .map(|(k, v, h)| {
                (
                    (*k).to_owned(),
                    Entry {
                        value: (*v).to_owned(),
                        hidden: *h,
                    },
                )
            })
            .collect()
    }

    #[test]
    fn compare_lists_only_differences_and_never_shows_hidden_values() {
        let a = m(&[
            ("image", "app:1", false),
            ("same", "x", false),
            ("secret/db/pw", "c2VjcmV0MQ==", true),
            ("only-a", "1", false),
        ]);
        let b = m(&[
            ("image", "app:2", false),
            ("same", "x", false),
            ("secret/db/pw", "c2VjcmV0MQ==", true),
        ]);
        let c = m(&[
            ("image", "app:2", false),
            ("same", "x", false),
            ("secret/db/pw", "b3RoZXI=", true),
        ]);
        let (n, rows) = compare(&[&a, &b, &c]);
        assert_eq!(n, 4);
        let by = |f: &str| rows.iter().find(|r| r[0] == f).unwrap().clone();
        assert_eq!(by("image"), ["image", "app:1", "app:2", "app:2"]);
        assert_eq!(
            by("secret/db/pw"),
            ["secret/db/pw", "set", "same", "differs"]
        );
        assert_eq!(by("only-a"), ["only-a", "1", "-", "-"]);
        assert!(rows.iter().all(|r| r[0] != "same"));
        let all = format!("{rows:?}");
        assert!(!all.contains("c2VjcmV0") && !all.contains("b3RoZXI"));
        assert!(compare(&[&a, &a]).1.is_empty());
    }

    #[test]
    fn refs_collect_configmaps_and_secret_keys() {
        let spec = json!({"containers": [{"name": "a",
            "env": [
                {"name": "A", "valueFrom": {"configMapKeyRef": {"name": "cfg", "key": "k"}}},
                {"name": "B", "valueFrom": {"secretKeyRef": {"name": "db", "key": "user"}}},
                {"name": "C", "valueFrom": {"secretKeyRef": {"name": "db", "key": "pw"}}},
                {"name": "D", "valueFrom": {"secretKeyRef": {"name": "tok", "key": "t"}}}],
            "envFrom": [{"configMapRef": {"name": "more"}}, {"secretRef": {"name": "tok"}}]}],
            "volumes": [{"name": "v", "configMap": {"name": "vol"}}]});
        let r = config_refs(&spec);
        assert_eq!(
            r.configmaps.iter().map(String::as_str).collect::<Vec<_>>(),
            ["cfg", "more", "vol"]
        );
        assert_eq!(r.secrets["db"].as_ref().unwrap().len(), 2);
        assert_eq!(r.secrets["tok"], None);
    }

    #[test]
    fn pod_spec_paths() {
        assert!(pod_spec(&json!({"spec": {"template": {"spec": {"containers": []}}}})).is_some());
        assert!(
            pod_spec(&json!({"spec": {"jobTemplate": {"spec": {"template": {"spec": {}}}}}}))
                .is_some()
        );
        assert!(pod_spec(&json!({"kind": "Pod", "spec": {"containers": []}})).is_some());
        assert!(pod_spec(&json!({"kind": "Widget", "spec": {}})).is_none());
    }
}
