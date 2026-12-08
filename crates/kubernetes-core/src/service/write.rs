//! Write tier: resource_apply, resource_patch, scale, rollout_restart, rollout_undo,
//! rollout_guard. Every change is dry-run first and shown as a compact field diff; every
//! call is audited. The tier is the gate, so none of them needs the confirmation dialog.
//! The helpers at the top are shared with `danger` (apply_force, delete, drain, exec).

use std::collections::BTreeMap;

use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, SelfSubjectAccessReview, SelfSubjectAccessReviewSpec,
};
use kube::{
    Api,
    api::{DynamicObject, ListParams, Patch, PatchParams, PostParams},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    diagnose::{DiagnoseRequest, Diagnosis},
    watch::{RolloutWatchOut, watch_limit},
};
use crate::{
    AuditEntry, Code, Core, CoreError, Target, TargetReq, Tier, plan::ConfirmPath, text::untrusted,
};

pub(crate) const FIELD_MANAGER: &str = "kubernetes-mcp";
const LAST_APPLIED: &str = "kubectl.kubernetes.io/last-applied-configuration";
const MAX_DOCS: usize = 20;
const MAX_MANIFEST: usize = 1 << 20;
const MAX_DIFF_LINES: usize = 60;
const MAX_VALUE_CHARS: usize = 100;
const GITOPS_MANAGERS: [&str; 4] = [
    "argocd-controller",
    "argocd-application-controller",
    "kustomize-controller",
    "helm-controller",
];

// ---------------------------------------------------------------------------------------
// shared pure helpers
// ---------------------------------------------------------------------------------------

/// Who manages this object from Git, if anyone: Argo CD, Flux (kustomize or helm controller)
/// or Helm, judged from labels, annotations and managedFields managers.
pub(crate) fn gitops_owner(obj: &Value) -> Option<String> {
    const PREFIXES: [(&str, &str); 3] = [
        ("argocd.argoproj.io/", "Argo CD"),
        ("kustomize.toolkit.fluxcd.io/", "Flux kustomize-controller"),
        ("helm.toolkit.fluxcd.io/", "Flux helm-controller"),
    ];
    for field in ["labels", "annotations"] {
        let Some(map) = obj
            .pointer(&format!("/metadata/{field}"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        for key in map.keys() {
            if let Some((_, who)) = PREFIXES.iter().find(|(p, _)| key.starts_with(p)) {
                return Some(format!("{who} ({field} {key})"));
            }
        }
    }
    if obj
        .pointer("/metadata/labels/app.kubernetes.io~1managed-by")
        .and_then(Value::as_str)
        == Some("Helm")
    {
        return Some("Helm (label app.kubernetes.io/managed-by=Helm)".into());
    }
    obj.pointer("/metadata/managedFields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("manager").and_then(Value::as_str))
        .find(|m| GITOPS_MANAGERS.contains(m))
        .map(|m| format!("field manager {m}"))
}

fn strip_noise(v: &Value) -> Value {
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("status");
        if let Some(Value::Object(meta)) = o.get_mut("metadata") {
            for k in [
                "managedFields",
                "resourceVersion",
                "generation",
                "uid",
                "creationTimestamp",
                "selfLink",
            ] {
                meta.remove(k);
            }
            if let Some(Value::Object(a)) = meta.get_mut("annotations") {
                a.remove(LAST_APPLIED);
                if a.is_empty() {
                    meta.remove("annotations");
                }
            }
        }
    }
    v
}

fn flatten(v: &Value, path: &str, out: &mut BTreeMap<String, Value>) {
    let join = |k: &str| {
        if path.is_empty() {
            k.to_owned()
        } else {
            format!("{path}.{k}")
        }
    };
    match v {
        Value::Object(m) if !m.is_empty() => m.iter().for_each(|(k, x)| flatten(x, &join(k), out)),
        Value::Array(a) if !a.is_empty() => a
            .iter()
            .enumerate()
            .for_each(|(i, x)| flatten(x, &format!("{path}[{i}]"), out)),
        _ if path.is_empty() => {}
        other => {
            out.insert(path.to_owned(), other.clone());
        }
    }
}

/// Compact field-level diff, one line per leaf: `+ path = new`, `- path = old`,
/// `~ path: old -> new`. Noise (status, managedFields, versions) is ignored. Secret values
/// are never printed unless `secrets_allowed`; a changed value shows as `<hidden>`.
/// Text values pass the token scrubber and are shortened.
pub(crate) fn diff_lines(live: &Value, new: &Value, secrets_allowed: bool) -> Vec<String> {
    let (mut a, mut b) = (BTreeMap::new(), BTreeMap::new());
    flatten(&strip_noise(live), "", &mut a);
    flatten(&strip_noise(new), "", &mut b);
    let hide = !secrets_allowed
        && new
            .get("kind")
            .or_else(|| live.get("kind"))
            .and_then(Value::as_str)
            == Some("Secret");
    let show = |path: &str, v: &Value| {
        if hide && (path.starts_with("data.") || path.starts_with("stringData.")) {
            return "<hidden>".to_owned();
        }
        let s = match v {
            Value::String(s) => crate::scrub(s),
            other => crate::scrub(&other.to_string()),
        };
        if s.chars().count() > MAX_VALUE_CHARS {
            format!("{}...", s.chars().take(MAX_VALUE_CHARS).collect::<String>())
        } else {
            s
        }
    };
    let mut lines = vec![];
    for (path, nv) in &b {
        match a.get(path) {
            None => lines.push(format!("+ {path} = {}", show(path, nv))),
            Some(ov) if ov != nv => {
                lines.push(format!(
                    "~ {path}: {} -> {}",
                    show(path, ov),
                    show(path, nv)
                ));
            }
            _ => {}
        }
    }
    for (path, ov) in &a {
        if !b.contains_key(path) {
            lines.push(format!("- {path} = {}", show(path, ov)));
        }
    }
    if lines.len() > MAX_DIFF_LINES {
        let more = lines.len() - MAX_DIFF_LINES;
        lines.truncate(MAX_DIFF_LINES);
        lines.push(format!("... and {more} more changes"));
    }
    lines
}

/// One or more YAML or JSON documents. Each must be an object with apiVersion, kind and metadata.name.
pub(crate) fn parse_manifest(text: &str) -> Result<Vec<Value>, CoreError> {
    if text.len() > MAX_MANIFEST {
        return Err(CoreError::invalid(format!(
            "manifest is larger than {MAX_MANIFEST} bytes"
        )));
    }
    let docs: Vec<Value> = serde_saphyr::from_multiple(text)
        .map_err(|e| CoreError::invalid(format!("manifest is not valid YAML or JSON: {e}")))?;
    let docs: Vec<Value> = docs.into_iter().filter(|d| !d.is_null()).collect();
    if docs.is_empty() {
        return Err(CoreError::invalid("manifest has no documents"));
    }
    if docs.len() > MAX_DOCS {
        return Err(CoreError::invalid(format!(
            "manifest has {} documents, the limit is {MAX_DOCS}",
            docs.len()
        ))
        .hint("split it into several calls"));
    }
    for (i, d) in docs.iter().enumerate() {
        let ok = ["/apiVersion", "/kind", "/metadata/name"].iter().all(|p| {
            d.pointer(p)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        });
        if !ok {
            return Err(CoreError::invalid(format!(
                "document {} needs string apiVersion, kind and metadata.name",
                i + 1
            )));
        }
    }
    Ok(docs)
}

fn sanitize_manifest_doc(mut d: Value) -> Value {
    if let Some(o) = d.as_object_mut() {
        o.remove("status");
        if let Some(Value::Object(m)) = o.get_mut("metadata") {
            m.remove("managedFields");
        }
    }
    d
}

pub(crate) fn rv_of(v: &Value) -> Option<&str> {
    v.pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
}
pub(crate) fn uid_of(v: &Value) -> Option<&str> {
    v.pointer("/metadata/uid").and_then(Value::as_str)
}

fn name_of(t: &Target) -> &str {
    t.name_str().unwrap_or_default()
}

fn str_field<'a>(d: &'a Value, p: &str) -> &'a str {
    d.pointer(p).and_then(Value::as_str).unwrap_or_default()
}

/// Audit outcome word of a failed call.
pub(crate) fn outcome_of(e: &CoreError) -> &'static str {
    match e.code {
        Code::NeedsConfirmation => "needs_confirmation",
        Code::PolicyDenied | Code::Forbidden => "denied",
        _ => "error",
    }
}

// ---------------------------------------------------------------------------------------
// shared Core helpers
// ---------------------------------------------------------------------------------------

impl Core {
    /// Writes the audit line for a finished call and passes the result through.
    /// Policy refusals are "denied", a missing confirmation "needs_confirmation", every other failure "error".
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn audited<T>(
        &self,
        tool: &str,
        tier: Tier,
        context: Option<&str>,
        obj: (Option<&str>, &str, &str),
        confirm: Option<ConfirmPath>,
        res: Result<T, CoreError>,
        extra: impl FnOnce(&T) -> Value,
    ) -> Result<T, CoreError> {
        self.audit_result(tool, tier, context, obj, confirm, &res, extra)
            .await;
        res
    }

    /// Like `audited`, but only writes the line (a multi-document call writes one per document).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn audit_result<T>(
        &self,
        tool: &str,
        tier: Tier,
        context: Option<&str>,
        obj: (Option<&str>, &str, &str),
        confirm: Option<ConfirmPath>,
        res: &Result<T, CoreError>,
        extra: impl FnOnce(&T) -> Value,
    ) {
        let ctx = match context.map(str::trim).filter(|c| !c.is_empty()) {
            Some(c) => c.to_owned(),
            None => self
                .pinned_context()
                .await
                .map(str::to_owned)
                .unwrap_or_default(),
        };
        let (outcome, extra) = match res {
            Ok(v) => ("ok", extra(v)),
            Err(e) => (outcome_of(e), json!({"code": e.code, "message": e.message})),
        };
        let mut entry = AuditEntry::new(tool, tier, &ctx, outcome)
            .object(obj.0, obj.1, obj.2)
            .extra(extra);
        if let Some(c) = confirm {
            entry = entry.confirm(c);
        }
        self.audit(&entry);
    }

    pub(crate) async fn obj_target(
        &self,
        tier: Tier,
        context: Option<&str>,
        namespace: Option<&str>,
        api_version: Option<&str>,
        kind: &str,
        name: &str,
    ) -> Result<Target, CoreError> {
        self.target(
            tier,
            &TargetReq {
                context,
                namespace,
                api_version,
                kind,
                name: Some(name),
                ..Default::default()
            },
        )
        .await
    }

    /// The live object as JSON, `None` when it does not exist.
    pub(crate) async fn read_live(&self, t: &Target) -> Result<Option<Value>, CoreError> {
        t.api()
            .get_opt(name_of(t))
            .await
            .map_err(|e| CoreError::from_kube(e, &t.label()))
            .map(|o| o.and_then(|o| serde_json::to_value(o).ok()))
    }

    pub(crate) async fn require_live(&self, t: &Target) -> Result<Value, CoreError> {
        self.read_live(t).await?.ok_or_else(|| {
            CoreError::not_found(format!("{} does not exist", t.label()))
                .hint("resource_list shows what exists in the namespace")
        })
    }

    /// POLICY_DENIED for a GitOps managed object unless overridden; the override is returned as a warning.
    pub(crate) fn check_gitops(
        &self,
        owner: Option<String>,
        override_gitops: bool,
        label: &str,
    ) -> Result<Option<String>, CoreError> {
        match owner {
            None => Ok(None),
            Some(o) if override_gitops => Ok(Some(format!(
                "{label} is managed by {o}; the controller may revert this change"
            ))),
            Some(o) => Err(CoreError::denied(format!("{label} is managed by {o}"))
                .hint("change the Git source instead; if the user explicitly wants a live change, call again with override_gitops=true")),
        }
    }

    /// PATCH with a content type the typed client cannot send (json patch) and with
    /// the fixed field manager. `dry_run` sends dryRun=All.
    pub(crate) async fn raw_patch(
        &self,
        t: &Target,
        content_type: &str,
        body: &Value,
        dry_run: bool,
    ) -> Result<Value, CoreError> {
        let ar = &t.resolved.api_resource;
        let mut path = if ar.group.is_empty() {
            format!("/api/{}", ar.version)
        } else {
            format!("/apis/{}/{}", ar.group, ar.version)
        };
        if let (true, Some(ns)) = (t.resolved.namespaced, t.namespace_str()) {
            path.push_str(&format!("/namespaces/{ns}"));
        }
        let mut uri = format!(
            "{path}/{}/{}?fieldManager={FIELD_MANAGER}",
            ar.plural,
            name_of(t)
        );
        if dry_run {
            uri.push_str("&dryRun=All");
        }
        let req = http::Request::builder()
            .method(http::Method::PATCH)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, content_type)
            .body(body.to_string().into_bytes())
            .map_err(|e| CoreError::invalid(format!("cannot build the request: {e}")))?;
        t.conn
            .client()
            .request::<DynamicObject>(req)
            .await
            .map_err(|e| CoreError::from_kube(e, &t.label()))
            .and_then(|o| {
                serde_json::to_value(o)
                    .map_err(|e| CoreError::upstream(format!("unreadable response: {e}")))
            })
    }

    pub(crate) fn diff_text(&self, source: &str, lines: &[String]) -> String {
        if lines.is_empty() {
            "no changes".to_owned()
        } else {
            untrusted(source, &lines.join("\n"))
        }
    }

    /// Answer of SelfSubjectAccessReview: `(allowed, reason)`.
    pub(crate) async fn can_do(
        &self,
        t: &Target,
        verb: &str,
        subresource: Option<&str>,
    ) -> Result<(bool, String), CoreError> {
        let ar = &t.resolved.api_resource;
        let review = SelfSubjectAccessReview {
            spec: SelfSubjectAccessReviewSpec {
                resource_attributes: Some(ResourceAttributes {
                    verb: Some(verb.to_owned()),
                    group: Some(ar.group.clone()),
                    resource: Some(ar.plural.clone()),
                    subresource: subresource.map(str::to_owned),
                    namespace: t.namespace_str().map(str::to_owned),
                    name: t.name_str().map(str::to_owned),
                    ..Default::default()
                }),
                non_resource_attributes: None,
            },
            ..Default::default()
        };
        let r = Api::<SelfSubjectAccessReview>::all(t.conn.client())
            .create(&PostParams::default(), &review)
            .await
            .map_err(|e| CoreError::from_kube(e, "SelfSubjectAccessReview"))?;
        let st = r.status.unwrap_or_default();
        Ok((st.allowed, st.reason.unwrap_or_default()))
    }
}

// ---------------------------------------------------------------------------------------
// resource_apply
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApplyIn {
    /// Context; default is the pinned one.
    pub context: Option<String>,
    /// Namespace for documents that name none; default is the context's namespace.
    pub namespace: Option<String>,
    /// One or more YAML or JSON documents (at most 20, 1 MiB).
    pub manifest: String,
    /// Only plan: dry-run on the server and show the diff, change nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// Apply even when Argo CD, Flux or Helm manages the object. Only on the user's explicit say-so.
    #[serde(default)]
    pub override_gitops: bool,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApplyItem {
    pub namespace: Option<String>,
    pub kind: String,
    pub name: String,
    /// "create", "update" or "unchanged".
    pub action: String,
    /// Field diff against the live object (secret values hidden), as untrusted cluster data.
    pub diff: String,
    pub gitops: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApplyOut {
    pub context: String,
    /// False when `dry_run` was set or nothing changed.
    pub applied: bool,
    pub dry_run: bool,
    pub items: Vec<ApplyItem>,
    pub warnings: Vec<String>,
    /// A diff was cut to fit KUBERNETES_MAX_OUTPUT.
    pub truncated: bool,
    pub next: Option<String>,
}

/// One manifest document after its server-side dry run.
pub(crate) struct Prepared {
    pub target: Target,
    pub doc: Value,
    pub live: Option<Value>,
    pub diff: Vec<String>,
    pub warning: Option<String>,
    pub gitops: Option<String>,
}

impl Prepared {
    pub fn action(&self) -> &'static str {
        match (&self.live, self.diff.is_empty()) {
            (None, _) => "create",
            (Some(_), true) => "unchanged",
            (Some(_), false) => "update",
        }
    }
}

impl Core {
    /// Guard chain, GitOps check and server-side dry run for every document. Nothing is
    /// changed. `force` makes the dry run (and the later apply) take over conflicting fields.
    pub(crate) async fn prepare_apply(
        &self,
        tier: Tier,
        context: Option<&str>,
        namespace: Option<&str>,
        manifest: &str,
        override_gitops: bool,
        force: bool,
    ) -> Result<Vec<Prepared>, CoreError> {
        let mut out = vec![];
        for doc in parse_manifest(manifest)? {
            let doc = sanitize_manifest_doc(doc);
            let doc_ns = doc.pointer("/metadata/namespace").and_then(Value::as_str);
            if let (Some(d), Some(i)) = (doc_ns, namespace)
                && d != i
            {
                return Err(CoreError::invalid(format!(
                    "document names namespace '{d}' but the call says '{i}'"
                ))
                .hint("drop one of them"));
            }
            let target = self
                .obj_target(
                    tier,
                    context,
                    doc_ns.or(namespace),
                    Some(str_field(&doc, "/apiVersion")),
                    str_field(&doc, "/kind"),
                    str_field(&doc, "/metadata/name"),
                )
                .await?;
            let live = self.read_live(&target).await?;
            let gitops = live
                .as_ref()
                .and_then(gitops_owner)
                .or_else(|| gitops_owner(&doc));
            let warning = self.check_gitops(gitops.clone(), override_gitops, &target.label())?;
            let mut pp = PatchParams::apply(FIELD_MANAGER).dry_run();
            pp.force = force;
            let result = target
                .api()
                .patch(name_of(&target), &pp, &Patch::Apply(&doc))
                .await
                .map_err(|e| CoreError::from_kube(e, &target.label()))?;
            let result = serde_json::to_value(result).unwrap_or(Value::Null);
            let empty = json!({});
            let diff = diff_lines(
                live.as_ref().unwrap_or(&empty),
                &result,
                self.redactor.secrets_allowed(),
            );
            out.push(Prepared {
                target,
                doc,
                live,
                diff,
                warning,
                gitops,
            });
        }
        Ok(out)
    }

    pub async fn resource_apply(&self, p: &ApplyIn) -> Result<ApplyOut, CoreError> {
        let docs = parse_manifest(&p.manifest).unwrap_or_default();
        let r = self.resource_apply_inner(p).await;
        // One audit line per document, so a multi-document apply leaves a trace of every object.
        let ns = |d: &Value| {
            d.pointer("/metadata/namespace")
                .and_then(Value::as_str)
                .or(p.namespace.as_deref())
                .map(str::to_owned)
        };
        let extra = |o: &ApplyOut| json!({"dry_run": o.dry_run, "applied": o.applied, "documents": o.items.len()});
        if docs.is_empty() {
            self.audit_result(
                "resource_apply",
                Tier::Write,
                p.context.as_deref(),
                (p.namespace.as_deref(), "?", "?"),
                None,
                &r,
                extra,
            )
            .await;
        }
        for d in &docs {
            self.audit_result(
                "resource_apply",
                Tier::Write,
                p.context.as_deref(),
                (
                    ns(d).as_deref(),
                    str_field(d, "/kind"),
                    str_field(d, "/metadata/name"),
                ),
                None,
                &r,
                extra,
            )
            .await;
        }
        r
    }

    async fn resource_apply_inner(&self, p: &ApplyIn) -> Result<ApplyOut, CoreError> {
        let prepared = self
            .prepare_apply(
                Tier::Write,
                p.context.as_deref(),
                p.namespace.as_deref(),
                &p.manifest,
                p.override_gitops,
                false,
            )
            .await?;
        let mut applied = false;
        if !p.dry_run {
            let pp = PatchParams::apply(FIELD_MANAGER);
            for it in prepared.iter().filter(|i| i.action() != "unchanged") {
                it.target
                    .api()
                    .patch(name_of(&it.target), &pp, &Patch::Apply(&it.doc))
                    .await
                    .map_err(|e| {
                        let applied_so_far = if applied {
                            " (earlier documents of this call were already applied)"
                        } else {
                            ""
                        };
                        CoreError::from_kube(e, &it.target.label()).with_prefix(&format!(
                            "apply of {} failed{applied_so_far}",
                            it.target.label()
                        ))
                    })?;
                applied = true;
            }
        }
        let conn = &prepared.first().map(|i| i.target.conn.clone());
        let warnings = prepared.iter().filter_map(|i| i.warning.clone()).collect();
        // One output budget for all documents; the fixed fields and envelopes take a reserve.
        let per_diff = (self.cfg.max_output / prepared.len().max(1)).saturating_sub(600);
        let mut truncated = false;
        let items = prepared
            .iter()
            .map(|i| {
                let source = format!("resource_apply {}", i.target.label());
                let diff = if i.diff.is_empty() {
                    "no changes".to_owned()
                } else {
                    let c = crate::text::cap(
                        &i.diff.join("\n"),
                        per_diff,
                        Some("apply fewer documents per call or dry_run one document at a time"),
                    );
                    truncated |= c.truncated;
                    untrusted(&source, &c.text)
                };
                ApplyItem {
                    namespace: i.target.namespace_str().map(str::to_owned),
                    kind: i.target.resolved.kind().to_owned(),
                    name: name_of(&i.target).to_owned(),
                    action: i.action().to_owned(),
                    diff,
                    gitops: i.gitops.clone(),
                }
            })
            .collect();
        Ok(ApplyOut {
            context: conn.as_ref().map(|c| c.context.clone()).unwrap_or_default(),
            applied,
            dry_run: p.dry_run,
            items,
            warnings,
            truncated,
            next: p
                .dry_run
                .then(|| "call again with dry_run=false to apply".to_owned()),
        })
    }
}

// ---------------------------------------------------------------------------------------
// resource_patch
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PatchType {
    /// RFC 7386 JSON merge patch: `patch` is an object.
    #[default]
    Merge,
    /// RFC 6902 JSON patch: `patch` is an array of operations.
    Json,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PatchIn {
    /// Context; default is the pinned one.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace.
    pub namespace: Option<String>,
    /// Kind or plural, e.g. "Deployment".
    pub kind: String,
    /// apiVersion to disambiguate, e.g. "apps/v1".
    pub api_version: Option<String>,
    pub name: String,
    /// "merge" (default) or "json".
    #[serde(default)]
    pub patch_type: PatchType,
    /// The patch: an object for merge, an array of operations for json.
    pub patch: Value,
    /// Refuse with CONFLICT unless the live object still has this resourceVersion.
    pub expected_resource_version: Option<String>,
    /// Only plan: dry-run on the server and show the diff.
    #[serde(default)]
    pub dry_run: bool,
    /// Patch even when Argo CD, Flux or Helm manages the object. Only on the user's explicit say-so.
    #[serde(default)]
    pub override_gitops: bool,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PatchOut {
    pub context: String,
    pub namespace: Option<String>,
    pub kind: String,
    pub name: String,
    pub applied: bool,
    pub dry_run: bool,
    /// Field diff against the live object, as untrusted cluster data.
    pub diff: String,
    pub resource_version: Option<String>,
    pub warnings: Vec<String>,
    pub next: Option<String>,
}

fn patch_body(p: &PatchIn, live_rv: Option<&str>) -> Result<(Value, &'static str), CoreError> {
    match p.patch_type {
        PatchType::Merge => {
            let mut body = p.patch.clone();
            let Some(obj) = body.as_object_mut() else {
                return Err(CoreError::invalid("a merge patch must be a JSON object"));
            };
            if let (Some(_), Some(rv)) = (&p.expected_resource_version, live_rv) {
                let meta = obj.entry("metadata").or_insert_with(|| json!({}));
                let Some(m) = meta.as_object_mut() else {
                    return Err(CoreError::invalid("patch.metadata must be an object"));
                };
                m.insert("resourceVersion".into(), json!(rv));
            }
            Ok((body, "application/merge-patch+json"))
        }
        PatchType::Json => {
            let Some(ops) = p.patch.as_array() else {
                return Err(CoreError::invalid(
                    "a json patch must be an array of operations",
                ));
            };
            let valid = ops.iter().all(|o| {
                o.get("op").and_then(Value::as_str).is_some_and(|op| {
                    ["add", "remove", "replace", "move", "copy", "test"].contains(&op)
                }) && o.get("path").and_then(Value::as_str).is_some()
            });
            if !valid {
                return Err(CoreError::invalid(
                    "every json patch operation needs an op (add, remove, replace, move, copy, test) and a path",
                ));
            }
            let mut ops = ops.clone();
            if let (Some(_), Some(rv)) = (&p.expected_resource_version, live_rv) {
                ops.insert(
                    0,
                    json!({"op": "test", "path": "/metadata/resourceVersion", "value": rv}),
                );
            }
            Ok((Value::Array(ops), "application/json-patch+json"))
        }
    }
}

pub(crate) fn conflict_if(
    live: &Value,
    expected_uid: Option<&str>,
    expected_rv: Option<&str>,
    label: &str,
) -> Result<(), CoreError> {
    let bad = |what: &str, want: &str, have: Option<&str>| {
        Err(CoreError::new(
            Code::Conflict,
            format!(
                "{label} changed: expected {what} {want}, found {}",
                have.unwrap_or("none")
            ),
        )
        .hint("read the object again, check the change still makes sense, and plan again"))
    };
    if let Some(w) = expected_uid
        && uid_of(live) != Some(w)
    {
        return bad("uid", w, uid_of(live));
    }
    if let Some(w) = expected_rv
        && rv_of(live) != Some(w)
    {
        return bad("resourceVersion", w, rv_of(live));
    }
    Ok(())
}

impl Core {
    pub async fn resource_patch(&self, p: &PatchIn) -> Result<PatchOut, CoreError> {
        let r = self.resource_patch_inner(p).await;
        self.audited(
            "resource_patch",
            Tier::Write,
            p.context.as_deref(),
            (p.namespace.as_deref(), &p.kind, &p.name),
            None,
            r,
            |o| json!({"dry_run": o.dry_run, "applied": o.applied, "patch_type": p.patch_type}),
        )
        .await
    }

    async fn resource_patch_inner(&self, p: &PatchIn) -> Result<PatchOut, CoreError> {
        let t = self
            .obj_target(
                Tier::Write,
                p.context.as_deref(),
                p.namespace.as_deref(),
                p.api_version.as_deref(),
                &p.kind,
                &p.name,
            )
            .await?;
        let live = self.require_live(&t).await?;
        conflict_if(
            &live,
            None,
            p.expected_resource_version.as_deref(),
            &t.label(),
        )?;
        let warning = self.check_gitops(gitops_owner(&live), p.override_gitops, &t.label())?;
        let (body, ct) = patch_body(p, rv_of(&live))?;
        let dry = self.raw_patch(&t, ct, &body, true).await?;
        let lines = diff_lines(&live, &dry, self.redactor.secrets_allowed());
        let mut applied = false;
        let mut rv = None;
        if !p.dry_run {
            let done = self.raw_patch(&t, ct, &body, false).await?;
            rv = rv_of(&done).map(str::to_owned);
            applied = true;
        }
        Ok(PatchOut {
            context: t.context().to_owned(),
            namespace: t.namespace_str().map(str::to_owned),
            kind: t.resolved.kind().to_owned(),
            name: name_of(&t).to_owned(),
            applied,
            dry_run: p.dry_run,
            diff: self.diff_text(&format!("resource_patch {}", t.label()), &lines),
            resource_version: rv,
            warnings: warning.into_iter().collect(),
            next: p
                .dry_run
                .then(|| "call again with dry_run=false to apply".to_owned()),
        })
    }
}

// ---------------------------------------------------------------------------------------
// scale
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ScaleIn {
    /// Context; default is the pinned one.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace.
    pub namespace: Option<String>,
    /// Deployment, StatefulSet or ReplicaSet.
    pub kind: String,
    /// apiVersion to disambiguate, e.g. "apps/v1".
    pub api_version: Option<String>,
    pub name: String,
    /// Desired replica count (0 to 10000).
    pub replicas: u32,
    /// Refuse with CONFLICT unless the live object still has this resourceVersion.
    pub expected_resource_version: Option<String>,
    /// Only plan: server-side dry run, change nothing.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ScaleOut {
    pub context: String,
    pub namespace: Option<String>,
    pub kind: String,
    pub name: String,
    pub from_replicas: Option<i64>,
    pub to_replicas: i64,
    pub applied: bool,
    pub dry_run: bool,
    pub warnings: Vec<String>,
}

const SCALABLE: [&str; 3] = ["Deployment", "StatefulSet", "ReplicaSet"];
const ROLLOUT_KINDS: [&str; 3] = ["Deployment", "StatefulSet", "DaemonSet"];

impl Core {
    pub async fn scale(&self, p: &ScaleIn) -> Result<ScaleOut, CoreError> {
        let r = self.scale_inner(p).await;
        self.audited(
            "scale",
            Tier::Write,
            p.context.as_deref(),
            (p.namespace.as_deref(), &p.kind, &p.name),
            None,
            r,
            |o| json!({"from": o.from_replicas, "to": o.to_replicas, "dry_run": o.dry_run}),
        )
        .await
    }

    async fn scale_inner(&self, p: &ScaleIn) -> Result<ScaleOut, CoreError> {
        if p.replicas > 10_000 {
            return Err(CoreError::invalid("replicas must be at most 10000"));
        }
        let t = self
            .obj_target(
                Tier::Write,
                p.context.as_deref(),
                p.namespace.as_deref(),
                p.api_version.as_deref(),
                &p.kind,
                &p.name,
            )
            .await?;
        if !SCALABLE.contains(&t.resolved.kind()) {
            return Err(CoreError::invalid(format!(
                "scale supports {}, not {}",
                SCALABLE.join(", "),
                t.resolved.kind()
            ))
            .hint("resource_patch can change other fields"));
        }
        let live = self.require_live(&t).await?;
        conflict_if(
            &live,
            None,
            p.expected_resource_version.as_deref(),
            &t.label(),
        )?;
        let mut warnings = vec![];
        if let Some(o) = gitops_owner(&live) {
            warnings.push(format!(
                "{} is managed by {o}; the controller may revert the replica count",
                t.label()
            ));
        }
        let pp = PatchParams {
            field_manager: Some(FIELD_MANAGER.to_owned()),
            dry_run: p.dry_run,
            ..Default::default()
        };
        t.api()
            .patch_scale(
                name_of(&t),
                &pp,
                &Patch::Merge(json!({"spec": {"replicas": p.replicas}})),
            )
            .await
            .map_err(|e| CoreError::from_kube(e, &t.label()))?;
        Ok(ScaleOut {
            context: t.context().to_owned(),
            namespace: t.namespace_str().map(str::to_owned),
            kind: t.resolved.kind().to_owned(),
            name: name_of(&t).to_owned(),
            from_replicas: live.pointer("/spec/replicas").and_then(Value::as_i64),
            to_replicas: i64::from(p.replicas),
            applied: !p.dry_run,
            dry_run: p.dry_run,
            warnings,
        })
    }
}

// ---------------------------------------------------------------------------------------
// rollout_restart
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RestartIn {
    /// Context; default is the pinned one.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace.
    pub namespace: Option<String>,
    /// Deployment, StatefulSet or DaemonSet.
    pub kind: String,
    /// apiVersion to disambiguate, e.g. "apps/v1".
    pub api_version: Option<String>,
    pub name: String,
    /// Refuse with CONFLICT unless the live object still has this resourceVersion.
    pub expected_resource_version: Option<String>,
    /// Only plan: server-side dry run, change nothing.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RestartOut {
    pub context: String,
    pub namespace: Option<String>,
    pub kind: String,
    pub name: String,
    /// Value written to the kubectl.kubernetes.io/restartedAt annotation of the pod template.
    pub restarted_at: String,
    pub applied: bool,
    pub dry_run: bool,
    pub warnings: Vec<String>,
    pub next: String,
}

impl Core {
    pub async fn rollout_restart(&self, p: &RestartIn) -> Result<RestartOut, CoreError> {
        let r = self.rollout_restart_inner(p).await;
        self.audited(
            "rollout_restart",
            Tier::Write,
            p.context.as_deref(),
            (p.namespace.as_deref(), &p.kind, &p.name),
            None,
            r,
            |o| json!({"dry_run": o.dry_run, "restarted_at": o.restarted_at}),
        )
        .await
    }

    async fn rollout_restart_inner(&self, p: &RestartIn) -> Result<RestartOut, CoreError> {
        let t = self
            .obj_target(
                Tier::Write,
                p.context.as_deref(),
                p.namespace.as_deref(),
                p.api_version.as_deref(),
                &p.kind,
                &p.name,
            )
            .await?;
        require_rollout_kind(&t)?;
        let live = self.require_live(&t).await?;
        conflict_if(
            &live,
            None,
            p.expected_resource_version.as_deref(),
            &t.label(),
        )?;
        let mut warnings = vec![];
        if let Some(o) = gitops_owner(&live) {
            warnings.push(format!(
                "{} is managed by {o}; the controller may revert the restart",
                t.label()
            ));
        }
        let now = k8s_openapi::jiff::Timestamp::now().to_string();
        let patch = json!({"spec": {"template": {"metadata": {"annotations": {
            "kubectl.kubernetes.io/restartedAt": now}}}}});
        let pp = PatchParams {
            field_manager: Some(FIELD_MANAGER.to_owned()),
            dry_run: p.dry_run,
            ..Default::default()
        };
        t.api()
            .patch(name_of(&t), &pp, &Patch::Merge(patch))
            .await
            .map_err(|e| CoreError::from_kube(e, &t.label()))?;
        Ok(RestartOut {
            context: t.context().to_owned(),
            namespace: t.namespace_str().map(str::to_owned),
            kind: t.resolved.kind().to_owned(),
            name: name_of(&t).to_owned(),
            restarted_at: now,
            applied: !p.dry_run,
            dry_run: p.dry_run,
            warnings,
            next: "rollout_watch follows the restart until it completes".to_owned(),
        })
    }
}

fn require_rollout_kind(t: &Target) -> Result<(), CoreError> {
    if ROLLOUT_KINDS.contains(&t.resolved.kind()) {
        Ok(())
    } else {
        Err(CoreError::invalid(format!(
            "{} is not a rollout kind; use {}",
            t.resolved.kind(),
            ROLLOUT_KINDS.join(", ")
        )))
    }
}

// ---------------------------------------------------------------------------------------
// rollout_undo
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UndoIn {
    /// Context; default is the pinned one.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace.
    pub namespace: Option<String>,
    /// Deployment name.
    pub name: String,
    /// Revision to return to; default is the one before the current revision.
    pub to_revision: Option<i64>,
    /// Only plan: server-side dry run and diff, change nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// Undo even when Argo CD, Flux or Helm manages the Deployment. Only on the user's explicit say-so.
    #[serde(default)]
    pub override_gitops: bool,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UndoOut {
    pub context: String,
    pub namespace: Option<String>,
    pub kind: String,
    pub name: String,
    pub from_revision: Option<i64>,
    pub to_revision: i64,
    pub applied: bool,
    pub dry_run: bool,
    /// Pod template diff, as untrusted cluster data.
    pub diff: String,
    pub warnings: Vec<String>,
    pub next: String,
}

fn revision(v: &Value) -> Option<i64> {
    v.pointer("/metadata/annotations/deployment.kubernetes.io~1revision")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
}

fn selector_string(dep: &Value) -> Option<String> {
    let m = dep.pointer("/spec/selector/matchLabels")?.as_object()?;
    let s: Vec<String> = m
        .iter()
        .filter_map(|(k, v)| v.as_str().map(|v| format!("{k}={v}")))
        .collect();
    (!s.is_empty()).then(|| s.join(","))
}

impl Core {
    pub async fn rollout_undo(&self, p: &UndoIn) -> Result<UndoOut, CoreError> {
        let r = self.rollout_undo_inner(p).await;
        self.audited(
            "rollout_undo",
            Tier::Write,
            p.context.as_deref(),
            (p.namespace.as_deref(), "Deployment", &p.name),
            None,
            r,
            |o| json!({"from": o.from_revision, "to": o.to_revision, "dry_run": o.dry_run}),
        )
        .await
    }

    async fn rollout_undo_inner(&self, p: &UndoIn) -> Result<UndoOut, CoreError> {
        let t = self
            .obj_target(
                Tier::Write,
                p.context.as_deref(),
                p.namespace.as_deref(),
                Some("apps/v1"),
                "Deployment",
                &p.name,
            )
            .await?;
        let live = self.require_live(&t).await?;
        let warning = self.check_gitops(gitops_owner(&live), p.override_gitops, &t.label())?;
        let selector = selector_string(&live)
            .ok_or_else(|| CoreError::invalid("the Deployment has no spec.selector.matchLabels"))?;
        let rs_target = self
            .target(
                Tier::Write,
                &TargetReq {
                    context: p.context.as_deref(),
                    namespace: t.namespace_str(),
                    api_version: Some("apps/v1"),
                    kind: "ReplicaSet",
                    ..Default::default()
                },
            )
            .await?;
        let list = rs_target
            .api()
            .list(&ListParams::default().labels(&selector).limit(500))
            .await
            .map_err(|e| CoreError::from_kube(e, "ReplicaSet list"))?;
        let uid = uid_of(&live);
        let mut sets: Vec<(i64, Value)> = list
            .items
            .into_iter()
            .filter_map(|o| serde_json::to_value(o).ok())
            .filter(|rs| {
                rs.pointer("/metadata/ownerReferences")
                    .and_then(Value::as_array)
                    .is_some_and(|o| {
                        o.iter()
                            .any(|r| r.get("uid").and_then(Value::as_str) == uid)
                    })
            })
            .filter_map(|rs| revision(&rs).map(|r| (r, rs)))
            .collect();
        sets.sort_by_key(|(r, _)| *r);
        let current = revision(&live);
        let want = match p.to_revision {
            Some(r) => r,
            None => sets
                .iter()
                .map(|(r, _)| *r)
                .filter(|r| Some(*r) < current)
                .max()
                .ok_or_else(|| {
                    CoreError::not_found("there is no earlier revision to return to").hint(
                        "the Deployment's revisionHistoryLimit may have removed old ReplicaSets",
                    )
                })?,
        };
        let Some((_, rs)) = sets.iter().find(|(r, _)| *r == want) else {
            let known: Vec<String> = sets.iter().map(|(r, _)| r.to_string()).collect();
            return Err(CoreError::not_found(format!(
                "revision {want} of {} is not available",
                t.label()
            ))
            .hint(format!("available revisions: {}", known.join(", "))));
        };
        let mut template = rs.pointer("/spec/template").cloned().unwrap_or(Value::Null);
        if let Some(Value::Object(l)) = template.pointer_mut("/metadata/labels") {
            l.remove("pod-template-hash");
        }
        let body = json!([
            {"op": "test", "path": "/metadata/resourceVersion", "value": rv_of(&live)},
            {"op": "replace", "path": "/spec/template", "value": template},
        ]);
        let ct = "application/json-patch+json";
        let dry = self.raw_patch(&t, ct, &body, true).await?;
        let lines = diff_lines(&live, &dry, self.redactor.secrets_allowed());
        if !p.dry_run {
            self.raw_patch(&t, ct, &body, false).await?;
        }
        Ok(UndoOut {
            context: t.context().to_owned(),
            namespace: t.namespace_str().map(str::to_owned),
            kind: "Deployment".to_owned(),
            name: name_of(&t).to_owned(),
            from_revision: current,
            to_revision: want,
            applied: !p.dry_run,
            dry_run: p.dry_run,
            diff: self.diff_text(&format!("rollout_undo {}", t.label()), &lines),
            warnings: warning.into_iter().collect(),
            next: if p.dry_run {
                "call again with dry_run=false to undo".to_owned()
            } else {
                "rollout_watch follows the undo until it completes".to_owned()
            },
        })
    }
}

// ---------------------------------------------------------------------------------------
// rollout_guard
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GuardIn {
    /// Context; default is the pinned one.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace.
    pub namespace: Option<String>,
    /// Deployment, StatefulSet or DaemonSet.
    pub kind: String,
    /// apiVersion to disambiguate, e.g. "apps/v1".
    pub api_version: Option<String>,
    pub name: String,
    /// New image for `container`. Give either `image` or `manifest`.
    pub image: Option<String>,
    /// Container to change with `image`; may be left out when the pod has exactly one.
    pub container: Option<String>,
    /// One YAML or JSON document for this workload, applied server-side. Give either `image` or `manifest`.
    pub manifest: Option<String>,
    /// Longest wait for the rollout in seconds; default 120, at most 900.
    pub timeout_seconds: Option<u64>,
    /// Only plan: diff, RBAC and GitOps check, change nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// Change even when Argo CD, Flux or Helm manages the workload. Only on the user's explicit say-so.
    #[serde(default)]
    pub override_gitops: bool,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GuardPlan {
    /// Field diff from the server-side dry run, as untrusted cluster data.
    pub diff: String,
    /// SelfSubjectAccessReview for the change; None when the cluster could not answer.
    pub rbac_allowed: Option<bool>,
    pub gitops: Option<String>,
}

/// The arguments for the tool call that returns to the previous revision.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UndoPlan {
    pub tool: String,
    pub args: Value,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GuardOut {
    pub context: String,
    pub namespace: Option<String>,
    pub kind: String,
    pub name: String,
    /// "planned", "complete", "failed" or "stalled" (the time bound passed and the rollout still runs).
    pub status: String,
    pub plan: GuardPlan,
    pub watch: Option<RolloutWatchOut>,
    /// Set when the rollout failed or stalled.
    pub diagnosis: Option<Diagnosis>,
    /// Why there is no diagnosis although the rollout failed or stalled.
    pub diagnosis_error: Option<String>,
    /// Set for a Deployment that failed or stalled.
    pub undo_plan: Option<UndoPlan>,
    pub warnings: Vec<String>,
    pub next: Option<String>,
}

fn image_patch(live: &Value, container: Option<&str>, image: &str) -> Result<Value, CoreError> {
    let names: Vec<&str> = live
        .pointer("/spec/template/spec/containers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| c.get("name").and_then(Value::as_str))
        .collect();
    let name = match (container, names.as_slice()) {
        (Some(c), n) if n.contains(&c) => c,
        (Some(c), n) => {
            return Err(CoreError::invalid(format!(
                "no container '{c}'; the pod has {}",
                n.join(", ")
            )));
        }
        (None, [only]) => only,
        (None, n) => {
            return Err(CoreError::invalid(format!(
                "the pod has {} containers; say which one with `container`",
                n.len()
            )));
        }
    };
    Ok(json!({"spec": {"template": {"spec": {"containers": [{"name": name, "image": image}]}}}}))
}

impl Core {
    /// Apply, watch with progress, and diagnose on failure or stall. `progress` receives
    /// one line per observed change.
    pub async fn rollout_guard(
        &self,
        p: &GuardIn,
        progress: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    ) -> Result<GuardOut, CoreError> {
        let r = self.rollout_guard_inner(p, progress).await;
        self.audited(
            "rollout_guard",
            Tier::Write,
            p.context.as_deref(),
            (p.namespace.as_deref(), &p.kind, &p.name),
            None,
            r,
            |o| json!({"status": o.status, "dry_run": p.dry_run}),
        )
        .await
    }

    async fn rollout_guard_inner(
        &self,
        p: &GuardIn,
        progress: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    ) -> Result<GuardOut, CoreError> {
        let t = self
            .obj_target(
                Tier::Write,
                p.context.as_deref(),
                p.namespace.as_deref(),
                p.api_version.as_deref(),
                &p.kind,
                &p.name,
            )
            .await?;
        require_rollout_kind(&t)?;
        let limit = watch_limit(p.timeout_seconds);
        let live = self.require_live(&t).await?;
        let gitops = gitops_owner(&live);
        let warning = self.check_gitops(gitops.clone(), p.override_gitops, &t.label())?;

        // The change: a strategic merge patch for `image`, a server-side apply for `manifest`.
        enum Change {
            Image(Value),
            Manifest(Value),
        }
        let change = match (&p.image, &p.manifest) {
            (Some(img), None) => Change::Image(image_patch(&live, p.container.as_deref(), img)?),
            (None, Some(m)) => {
                let mut docs = parse_manifest(m)?;
                if docs.len() != 1 {
                    return Err(CoreError::invalid(
                        "rollout_guard takes exactly one document",
                    ));
                }
                let doc = sanitize_manifest_doc(docs.remove(0));
                if str_field(&doc, "/kind") != t.resolved.kind()
                    || str_field(&doc, "/metadata/name") != name_of(&t)
                {
                    return Err(CoreError::invalid(format!(
                        "the document is not {}",
                        t.label()
                    )));
                }
                Change::Manifest(doc)
            }
            _ => {
                return Err(CoreError::invalid(
                    "give exactly one of `image` and `manifest`",
                ));
            }
        };
        let strategic = "application/strategic-merge-patch+json";
        let dry = match &change {
            Change::Image(body) => self.raw_patch(&t, strategic, body, true).await?,
            Change::Manifest(doc) => {
                let pp = PatchParams::apply(FIELD_MANAGER).dry_run();
                let r = t
                    .api()
                    .patch(name_of(&t), &pp, &Patch::Apply(doc))
                    .await
                    .map_err(|e| CoreError::from_kube(e, &t.label()))?;
                serde_json::to_value(r).unwrap_or(Value::Null)
            }
        };
        let lines = diff_lines(&live, &dry, self.redactor.secrets_allowed());
        let mut warnings: Vec<String> = warning.into_iter().collect();
        let rbac_allowed = match self.can_do(&t, "patch", None).await {
            Ok((allowed, reason)) => {
                if !allowed {
                    return Err(CoreError::new(
                        Code::Forbidden,
                        format!("the cluster identity may not patch {}: {reason}", t.label()),
                    )
                    .hint(
                        "whoami shows the identity; ask the user for a role that allows the change",
                    ));
                }
                Some(allowed)
            }
            Err(e) => {
                warnings.push(format!("RBAC could not be checked: {}", e.message));
                None
            }
        };
        let plan = GuardPlan {
            diff: self.diff_text(&format!("rollout_guard {}", t.label()), &lines),
            rbac_allowed,
            gitops,
        };
        let mut out = GuardOut {
            context: t.context().to_owned(),
            namespace: t.namespace_str().map(str::to_owned),
            kind: t.resolved.kind().to_owned(),
            name: name_of(&t).to_owned(),
            status: "planned".to_owned(),
            plan,
            watch: None,
            diagnosis: None,
            diagnosis_error: None,
            undo_plan: None,
            warnings,
            next: None,
        };
        if p.dry_run {
            out.next = Some("call again with dry_run=false to apply and watch".to_owned());
            return Ok(out);
        }
        match &change {
            Change::Image(body) => {
                self.raw_patch(&t, strategic, body, false).await?;
            }
            Change::Manifest(doc) => {
                t.api()
                    .patch(
                        name_of(&t),
                        &PatchParams::apply(FIELD_MANAGER),
                        &Patch::Apply(doc),
                    )
                    .await
                    .map_err(|e| CoreError::from_kube(e, &t.label()))?;
            }
        }
        let w = self.watch_rollout(&t, limit, progress).await?;
        out.status = match w.status.as_str() {
            "complete" => "complete",
            "failed" => "failed",
            _ => "stalled",
        }
        .to_owned();
        if out.status != "complete" {
            let req = DiagnoseRequest {
                context: p.context.clone(),
                namespace: t.namespace_str().map(str::to_owned),
                kind: t.resolved.kind().to_owned(),
                api_version: p.api_version.clone(),
                name: name_of(&t).to_owned(),
                ..Default::default()
            };
            match self.workload_diagnose(req).await {
                Ok(d) => out.diagnosis = Some(d),
                Err(e) => {
                    out.diagnosis_error = Some(format!(
                        "{}{}",
                        e.message,
                        e.hint.map(|h| format!(" ({h})")).unwrap_or_default()
                    ));
                }
            }
            if t.resolved.kind() == "Deployment" {
                out.undo_plan = Some(UndoPlan {
                    tool: "rollout_undo".to_owned(),
                    args: json!({
                        "context": t.context(),
                        "namespace": t.namespace_str(),
                        "name": name_of(&t),
                    }),
                });
            }
            out.next = Some(if out.status == "stalled" {
                "the rollout still runs; rollout_watch continues it, rollout_undo (undo_plan) returns to the previous revision".to_owned()
            } else {
                "rollout_undo with undo_plan.args returns to the previous revision".to_owned()
            });
        }
        out.watch = Some(w);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitops_owners_are_detected() {
        let argo = json!({"metadata": {"annotations": {"argocd.argoproj.io/tracking-id": "x"}}});
        assert!(gitops_owner(&argo).unwrap().contains("Argo CD"));
        let flux = json!({"metadata": {"labels": {"kustomize.toolkit.fluxcd.io/name": "apps"}}});
        assert!(gitops_owner(&flux).unwrap().contains("kustomize"));
        let flux = json!({"metadata": {"labels": {"helm.toolkit.fluxcd.io/name": "apps"}}});
        assert!(gitops_owner(&flux).unwrap().contains("helm-controller"));
        let helm = json!({"metadata": {"labels": {"app.kubernetes.io/managed-by": "Helm"}}});
        assert!(gitops_owner(&helm).unwrap().contains("Helm"));
        let mf = json!({"metadata": {"managedFields": [{"manager": "kubectl"}, {"manager": "argocd-controller"}]}});
        assert!(gitops_owner(&mf).unwrap().contains("argocd-controller"));
        let plain = json!({"metadata": {"labels": {"app": "api"}, "managedFields": [{"manager": "kubectl"}]}});
        assert!(gitops_owner(&plain).is_none());
    }

    #[test]
    fn diff_is_field_level_and_ignores_noise() {
        let live = json!({"metadata": {"name": "a", "resourceVersion": "1", "managedFields": [1]},
            "spec": {"replicas": 2, "image": "a:1", "gone": true}, "status": {"x": 1}});
        let new = json!({"metadata": {"name": "a", "resourceVersion": "2"},
            "spec": {"replicas": 3, "image": "a:1", "added": "x"}, "status": {"x": 2}});
        let d = diff_lines(&live, &new, false);
        assert_eq!(
            d,
            [
                "+ spec.added = x",
                "~ spec.replicas: 2 -> 3",
                "- spec.gone = true"
            ]
        );
        assert!(diff_lines(&live, &live, false).is_empty());
    }

    #[test]
    fn diff_hides_secret_values_and_scrubs_text() {
        let live = json!({"kind": "Secret", "data": {"p": "b2xk"}, "metadata": {"name": "s"}});
        let new = json!({"kind": "Secret", "data": {"p": "bmV3"}, "metadata": {"name": "s"}});
        let d = diff_lines(&live, &new, false);
        assert_eq!(d, ["~ data.p: <hidden> -> <hidden>"]);
        assert!(diff_lines(&live, &new, true)[0].contains("bmV3"));
        let cm = json!({"kind": "ConfigMap", "data": {"u": "password=hunter2"}});
        let d = diff_lines(&json!({"kind": "ConfigMap"}), &cm, false);
        assert!(!d.join("").contains("hunter2"), "{d:?}");
    }

    #[test]
    fn diff_is_bounded() {
        let big: serde_json::Map<String, Value> =
            (0..200).map(|i| (format!("k{i:03}"), json!(i))).collect();
        let d = diff_lines(&json!({}), &Value::Object(big), false);
        assert_eq!(d.len(), MAX_DIFF_LINES + 1);
        assert!(d.last().unwrap().contains("140 more"));
    }

    #[test]
    fn manifests_parse_yaml_and_json_and_are_validated() {
        let docs = parse_manifest("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\n---\n{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"b\"}}").unwrap();
        assert_eq!(docs.len(), 2);
        assert!(parse_manifest("").is_err());
        assert!(parse_manifest("kind: ConfigMap").is_err());
        assert!(parse_manifest("just: [unclosed").is_err());
    }

    #[test]
    fn patch_bodies_carry_the_precondition() {
        let mut p = PatchIn {
            patch: json!({"spec": {"replicas": 1}}),
            expected_resource_version: Some("7".into()),
            ..Default::default()
        };
        let (b, ct) = patch_body(&p, Some("7")).unwrap();
        assert_eq!(b["metadata"]["resourceVersion"], "7");
        assert_eq!(ct, "application/merge-patch+json");
        p.patch_type = PatchType::Json;
        p.patch = json!([{"op": "remove", "path": "/spec/x"}]);
        let (b, _) = patch_body(&p, Some("7")).unwrap();
        assert_eq!(b[0]["op"], "test");
        p.patch = json!([{"op": "frobnicate", "path": "/x"}]);
        assert!(patch_body(&p, None).is_err());
        p.patch_type = PatchType::Merge;
        assert!(patch_body(&p, None).is_err());
    }

    #[test]
    fn image_patch_needs_an_unambiguous_container() {
        let live =
            json!({"spec": {"template": {"spec": {"containers": [{"name": "a"}, {"name": "b"}]}}}});
        assert!(image_patch(&live, None, "x:1").is_err());
        assert!(image_patch(&live, Some("c"), "x:1").is_err());
        let p = image_patch(&live, Some("b"), "x:1").unwrap();
        assert_eq!(
            p["spec"]["template"]["spec"]["containers"][0]["image"],
            "x:1"
        );
        let one = json!({"spec": {"template": {"spec": {"containers": [{"name": "a"}]}}}});
        assert!(image_patch(&one, None, "x:1").is_ok());
    }

    #[test]
    fn conflicts_name_the_stale_field() {
        let live = json!({"metadata": {"uid": "u", "resourceVersion": "8"}});
        assert!(conflict_if(&live, Some("u"), Some("8"), "x").is_ok());
        let e = conflict_if(&live, Some("u"), Some("7"), "x").unwrap_err();
        assert!(e.is(Code::Conflict) && e.message.contains("resourceVersion"));
        assert!(conflict_if(&live, Some("other"), None, "x").is_err());
    }
}
