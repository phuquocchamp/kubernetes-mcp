//! Lane A: can_i, context_list, api_resources, resource_list, resource_get, events_list,
//! top and secret_get. pod_logs lives in `logs.rs`.

use std::{
    collections::HashMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use k8s_openapi::{
    api::{
        authorization::v1::{
            ResourceAttributes, ResourceRule, SelfSubjectAccessReview, SelfSubjectAccessReviewSpec,
            SelfSubjectRulesReview, SelfSubjectRulesReviewSpec,
        },
        core::v1::Secret,
    },
    jiff::Timestamp,
};
use kube::{
    Api,
    api::{ListParams, PostParams},
    config::Kubeconfig,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    AuditEntry, Code, Core, CoreError, Sensitive, TargetReq, Tier, hidden_note,
    names::K8sName,
    service::whoami::rule_warnings,
    text::{self, table},
};

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 500;
/// Chars the untrusted envelope adds around a capped body.
const ENVELOPE_RESERVE: usize = 400;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONTEXTS: usize = 100;
const MAX_RULE_LINES: usize = 40;

pub(crate) fn page_limit(limit: Option<u32>) -> u32 {
    limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT)
}

pub(crate) fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

fn epoch(ts: &str) -> Option<i64> {
    ts.parse::<Timestamp>().ok().map(|t| t.as_second())
}

fn human(secs: i64) -> String {
    let d = secs.max(0);
    match d {
        0..120 => format!("{d}s"),
        120..7200 => format!("{}m", d / 60),
        7200..172_800 => format!("{}h", d / 3600),
        _ => format!("{}d", d / 86_400),
    }
}

fn age(now: i64, ts: &str) -> String {
    epoch(ts).map_or_else(|| "?".to_owned(), |t| human(now - t))
}

fn code_name(c: Code) -> String {
    serde_json::to_value(c)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// `ptr` as a string, empty when absent.
fn sv<'a>(v: &'a Value, ptr: &str) -> &'a str {
    v.pointer(ptr).and_then(Value::as_str).unwrap_or("")
}

fn iv(v: &Value, ptr: &str) -> i64 {
    v.pointer(ptr).and_then(Value::as_i64).unwrap_or(0)
}

fn arr<'a>(v: &'a Value, ptr: &str) -> &'a [Value] {
    v.pointer(ptr)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// A lowercase token such as a verb or subresource.
fn token(what: &str, s: &str) -> Result<String, CoreError> {
    let ok = !s.is_empty()
        && s.len() <= 63
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '*');
    if ok {
        Ok(s.to_owned())
    } else {
        Err(CoreError::invalid(format!(
            "{what} must be lowercase letters, digits or '-' (at most 63 chars)"
        )))
    }
}

/// Output format of list and get tools.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Output {
    /// Compact table with per-kind columns (for a single object this means yaml).
    #[default]
    Table,
    Yaml,
    Json,
}

impl Core {
    /// Caps `body` so that the envelope still fits, then wraps it as untrusted data.
    pub(crate) fn capped_untrusted(&self, source: &str, body: &str, next: &str) -> (String, bool) {
        let c = text::cap(
            body,
            self.cfg.max_output.saturating_sub(ENVELOPE_RESERVE),
            Some(next),
        );
        (text::untrusted(source, &c.text), c.truncated)
    }
}

// ---------------------------------------------------------------- can_i

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CanIIn {
    /// Context to check; default is the pinned context.
    pub context: Option<String>,
    /// Namespace of the check; default is the context's namespace. Ignored for cluster-scoped kinds.
    pub namespace: Option<String>,
    /// Verb: get, list, watch, create, update, patch, delete, or another verb such as impersonate.
    pub verb: String,
    /// Kind or plural, any case (Deployment, deployments).
    pub kind: String,
    /// API version such as apps/v1, to narrow an ambiguous kind.
    pub api_version: Option<String>,
    /// Object name, to check one object instead of the whole kind.
    pub name: Option<String>,
    /// Subresource such as log, exec or scale.
    pub subresource: Option<String>,
    /// Also summarise everything the identity may do in the namespace (SelfSubjectRulesReview).
    #[serde(default)]
    pub rules: bool,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CanIOut {
    pub context: String,
    /// None for cluster-scoped kinds.
    pub namespace: Option<String>,
    pub kind: String,
    pub name: Option<String>,
    pub verb: String,
    pub allowed: bool,
    /// An authorizer explicitly denied it.
    pub denied: bool,
    pub reason: Option<String>,
    pub evaluation_error: Option<String>,
    /// One line per RBAC rule of the namespace; only when `rules` was asked.
    pub rules: Vec<String>,
    pub rules_incomplete: bool,
    pub warnings: Vec<String>,
}

fn rule_line(r: &ResourceRule) -> String {
    let list = |l: &Option<Vec<String>>| {
        l.as_ref().map_or_else(
            || "-".to_owned(),
            |v| {
                v.iter()
                    .map(|s| if s.is_empty() { "core" } else { s.as_str() })
                    .collect::<Vec<_>>()
                    .join(",")
            },
        )
    };
    let mut s = format!(
        "{} {} (groups {})",
        r.verbs.join(","),
        list(&r.resources),
        list(&r.api_groups)
    );
    if r.resource_names.as_ref().is_some_and(|n| !n.is_empty()) {
        s.push_str(&format!(" names {}", list(&r.resource_names)));
    }
    text::sanitize(&s)
}

impl Core {
    pub async fn can_i(&self, input: &CanIIn) -> Result<CanIOut, CoreError> {
        self.guard.check_tier(Tier::Read)?;
        let verb = token("verb", &input.verb)?;
        let subresource = input
            .subresource
            .as_deref()
            .map(|s| token("subresource", s))
            .transpose()?;
        let t = self
            .target(
                Tier::Read,
                &TargetReq {
                    context: input.context.as_deref(),
                    namespace: input.namespace.as_deref(),
                    all_namespaces: false,
                    api_version: input.api_version.as_deref(),
                    kind: &input.kind,
                    name: input.name.as_deref(),
                },
            )
            .await?;
        let review = SelfSubjectAccessReview {
            spec: SelfSubjectAccessReviewSpec {
                resource_attributes: Some(ResourceAttributes {
                    namespace: t.namespace_str().map(str::to_owned),
                    verb: Some(verb.clone()),
                    group: Some(t.resolved.group().to_owned()),
                    resource: Some(t.resolved.api_resource.plural.clone()),
                    subresource,
                    name: t.name_str().map(str::to_owned),
                    ..Default::default()
                }),
                non_resource_attributes: None,
            },
            ..Default::default()
        };
        let reviews: Api<SelfSubjectAccessReview> = Api::all(t.conn.client());
        let st = reviews
            .create(&PostParams::default(), &review)
            .await
            .map_err(|e| CoreError::from_kube(e, "SelfSubjectAccessReview"))?
            .status
            .unwrap_or_default();
        let (mut rules, mut rules_incomplete, mut warnings) = (vec![], false, vec![]);
        if input.rules {
            let ns = t
                .namespace_str()
                .map_or_else(|| t.conn.default_namespace.clone(), str::to_owned);
            let rr = SelfSubjectRulesReview {
                spec: SelfSubjectRulesReviewSpec {
                    namespace: Some(ns),
                },
                ..Default::default()
            };
            let api: Api<SelfSubjectRulesReview> = Api::all(t.conn.client());
            match api.create(&PostParams::default(), &rr).await {
                Ok(r) => {
                    let s = r.status.unwrap_or_default();
                    rules_incomplete = s.incomplete;
                    warnings = rule_warnings(&s.resource_rules);
                    if s.resource_rules.len() > MAX_RULE_LINES {
                        warnings.push(format!(
                            "{} rules, showing the first {MAX_RULE_LINES}",
                            s.resource_rules.len()
                        ));
                    }
                    rules = s
                        .resource_rules
                        .iter()
                        .take(MAX_RULE_LINES)
                        .map(rule_line)
                        .collect();
                }
                Err(e) => {
                    let e = CoreError::from_kube(e, "SelfSubjectRulesReview");
                    if matches!(e.code, Code::Unreachable | Code::Unauthorized) {
                        return Err(e);
                    }
                    warnings.push(format!("RBAC rules could not be listed: {}", e.message));
                }
            }
        }
        let clean = |s: String| text::sanitize(&self.redactor.text(&s));
        Ok(CanIOut {
            context: t.context().to_owned(),
            namespace: t.namespace_str().map(str::to_owned),
            kind: t.resolved.kind().to_owned(),
            name: t.name_str().map(str::to_owned),
            verb,
            allowed: st.allowed,
            denied: st.denied.unwrap_or(false),
            reason: st.reason.map(clean),
            evaluation_error: st.evaluation_error.map(clean),
            rules,
            rules_incomplete,
            warnings,
        })
    }
}

// ---------------------------------------------------------------- context_list

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ContextListIn {
    /// Contact every listed context's API server (version request, short timeout) and report
    /// reachability. Default false: the list comes from the kubeconfig only.
    #[serde(default)]
    pub probe: bool,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Probe {
    pub reachable: bool,
    pub server_version: Option<String>,
    pub error: Option<String>,
    pub millis: u64,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ContextInfo {
    pub name: String,
    /// API server URL from the kubeconfig, without credentials.
    pub server: Option<String>,
    pub namespace: Option<String>,
    pub pinned: bool,
    /// Matches KUBERNETES_PROD_CONTEXTS.
    pub prod: bool,
    pub probe: Option<Probe>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ContextListOut {
    pub pinned_context: String,
    pub contexts: Vec<ContextInfo>,
    pub truncated: bool,
}

fn strip_userinfo(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let end = rest.find('/').unwrap_or(rest.len());
            let host = rest[..end].rsplit('@').next().unwrap_or("");
            format!("{scheme}://{host}{}", &rest[end..])
        }
        None => url.to_owned(),
    }
}

impl Core {
    pub async fn context_list(&self, input: &ContextListIn) -> Result<ContextListOut, CoreError> {
        let kc = Kubeconfig::read().map_err(|e| {
            CoreError::config(format!("cannot read the kubeconfig: {e}"))
                .hint("set KUBECONFIG, or create ~/.kube/config")
        })?;
        self.context_list_from(&kc, input).await
    }

    /// `context_list` over an already loaded kubeconfig.
    pub async fn context_list_from(
        &self,
        kc: &Kubeconfig,
        input: &ContextListIn,
    ) -> Result<ContextListOut, CoreError> {
        self.guard.check_tier(Tier::Read)?;
        let pinned = self.pinned_context().await?.to_owned();
        let mut matching: Vec<ContextInfo> = kc
            .contexts
            .iter()
            .filter(|c| self.guard.context_allowed(&c.name, &pinned))
            .map(|c| {
                let ctx = c.context.as_ref();
                let server = ctx
                    .and_then(|x| kc.clusters.iter().find(|cl| cl.name == x.cluster))
                    .and_then(|cl| cl.cluster.as_ref())
                    .and_then(|cl| cl.server.as_deref())
                    .map(|s| text::sanitize(&strip_userinfo(s)));
                ContextInfo {
                    name: text::sanitize(&c.name),
                    server,
                    namespace: ctx.and_then(|x| x.namespace.clone()),
                    pinned: c.name == pinned,
                    prod: self.guard.is_prod(&c.name),
                    probe: None,
                }
            })
            .collect();
        let truncated = matching.len() > MAX_CONTEXTS;
        matching.truncate(MAX_CONTEXTS);
        if input.probe {
            let probes =
                futures_util::future::join_all(matching.iter().map(|c| self.probe(&c.name))).await;
            for (c, p) in matching.iter_mut().zip(probes) {
                c.probe = Some(p);
            }
        }
        Ok(ContextListOut {
            pinned_context: pinned,
            contexts: matching,
            truncated,
        })
    }

    async fn probe(&self, context: &str) -> Probe {
        let start = Instant::now();
        let limit = self.cfg.timeout.min(PROBE_TIMEOUT);
        let run = async {
            let conn = self.conn(Some(context)).await?;
            conn.client()
                .apiserver_version()
                .await
                .map_err(|e| CoreError::from_kube(e, context))
        };
        let res = tokio::time::timeout(limit, run).await;
        let millis = start.elapsed().as_millis() as u64;
        match res {
            Ok(Ok(v)) => Probe {
                reachable: true,
                server_version: Some(text::sanitize(&v.git_version)),
                error: None,
                millis,
            },
            Ok(Err(e)) => Probe {
                reachable: false,
                server_version: None,
                error: Some(format!("{}: {}", code_name(e.code), e.message)),
                millis,
            },
            Err(_) => Probe {
                reachable: false,
                server_version: None,
                error: Some(format!("no answer within {}s", limit.as_secs())),
                millis,
            },
        }
    }
}

// ---------------------------------------------------------------- api_resources

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApiResourcesIn {
    /// Context to ask; default is the pinned context.
    pub context: Option<String>,
    /// Only this API group; use "core" for the core group.
    pub group: Option<String>,
    /// Only kinds or plurals containing this text, any case.
    pub filter: Option<String>,
    /// Rows to return; default 50, at most 500.
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApiResourcesOut {
    pub context: String,
    /// Resources matching the filters, before the limit.
    pub total: usize,
    pub table: String,
    pub truncated: bool,
    pub next: Option<String>,
}

impl Core {
    pub async fn api_resources(
        &self,
        input: &ApiResourcesIn,
    ) -> Result<ApiResourcesOut, CoreError> {
        self.guard.check_tier(Tier::Read)?;
        let conn = self.conn(input.context.as_deref()).await?;
        let d = conn.discovery(false).await?;
        let group = input
            .group
            .as_deref()
            .map(str::trim)
            .filter(|g| !g.is_empty());
        let group = group.map(|g| {
            if g.eq_ignore_ascii_case("core") {
                ""
            } else {
                g
            }
        });
        let needle = input.filter.as_deref().map(str::to_lowercase);
        let mut rows: Vec<Vec<String>> = vec![];
        for g in d.groups_alphabetical() {
            for (ar, caps) in g.recommended_resources() {
                let hit = group.is_none_or(|x| ar.group.eq_ignore_ascii_case(x))
                    && needle.as_deref().is_none_or(|n| {
                        ar.kind.to_lowercase().contains(n) || ar.plural.to_lowercase().contains(n)
                    });
                if hit {
                    rows.push(vec![
                        if ar.group.is_empty() {
                            "core".to_owned()
                        } else {
                            ar.group.clone()
                        },
                        ar.version.clone(),
                        ar.kind.clone(),
                        ar.plural.clone(),
                        (caps.scope == kube::discovery::Scope::Namespaced).to_string(),
                        caps.operations.join(","),
                    ]);
                }
            }
        }
        rows.sort();
        let total = rows.len();
        let limit = page_limit(input.limit) as usize;
        rows.truncate(limit);
        let rendered = table(
            &["GROUP", "VERSION", "KIND", "PLURAL", "NAMESPACED", "VERBS"],
            &rows,
        );
        let capped = self.cap(&rendered, Some("narrow with group or filter"));
        let more = total > rows.len();
        Ok(ApiResourcesOut {
            context: conn.context.clone(),
            total,
            table: capped.text,
            truncated: more || capped.truncated,
            next: more
                .then(|| "narrow with group or filter, or raise limit (at most 500)".to_owned()),
        })
    }
}

// ---------------------------------------------------------------- tables

fn pod_status(p: &Value) -> String {
    let mut reason = sv(p, "/status/phase").to_owned();
    if !sv(p, "/status/reason").is_empty() {
        reason = sv(p, "/status/reason").to_owned();
    }
    let inits = arr(p, "/status/initContainerStatuses");
    let init_total = arr(p, "/spec/initContainers").len();
    let mut initializing = false;
    for (i, c) in inits.iter().enumerate() {
        if c.pointer("/state/terminated").is_some() {
            let code = iv(c, "/state/terminated/exitCode");
            if code == 0 {
                continue;
            }
            let r = sv(c, "/state/terminated/reason");
            reason = if r.is_empty() {
                format!("Init:ExitCode:{code}")
            } else {
                format!("Init:{r}")
            };
        } else {
            let r = sv(c, "/state/waiting/reason");
            reason = if r.is_empty() || r == "PodInitializing" {
                format!("Init:{i}/{init_total}")
            } else {
                format!("Init:{r}")
            };
        }
        initializing = true;
        break;
    }
    if !initializing {
        for c in arr(p, "/status/containerStatuses").iter().rev() {
            let waiting = sv(c, "/state/waiting/reason");
            let terminated = sv(c, "/state/terminated/reason");
            if !waiting.is_empty() {
                reason = waiting.to_owned();
            } else if !terminated.is_empty() {
                reason = terminated.to_owned();
            } else if c.pointer("/state/terminated").is_some() {
                reason = format!("ExitCode:{}", iv(c, "/state/terminated/exitCode"));
            }
        }
    }
    if p.pointer("/metadata/deletionTimestamp").is_some() {
        reason = if reason == "NodeLost" {
            "Unknown".to_owned()
        } else {
            "Terminating".to_owned()
        };
    }
    reason
}

fn pod_row(p: &Value, now: i64) -> Vec<String> {
    let statuses = arr(p, "/status/containerStatuses");
    let ready = statuses
        .iter()
        .filter(|c| c.get("ready").and_then(Value::as_bool) == Some(true))
        .count();
    let restarts: i64 = statuses.iter().map(|c| iv(c, "/restartCount")).sum();
    vec![
        sv(p, "/metadata/name").to_owned(),
        format!("{ready}/{}", arr(p, "/spec/containers").len()),
        pod_status(p),
        restarts.to_string(),
        age(now, sv(p, "/metadata/creationTimestamp")),
        sv(p, "/spec/nodeName").to_owned(),
    ]
}

fn deployment_row(d: &Value, now: i64) -> Vec<String> {
    vec![
        sv(d, "/metadata/name").to_owned(),
        format!(
            "{}/{}",
            iv(d, "/status/readyReplicas"),
            iv(d, "/spec/replicas")
        ),
        iv(d, "/status/updatedReplicas").to_string(),
        iv(d, "/status/availableReplicas").to_string(),
        age(now, sv(d, "/metadata/creationTimestamp")),
    ]
}

fn service_row(s: &Value, now: i64) -> Vec<String> {
    let ports = arr(s, "/spec/ports")
        .iter()
        .map(|p| {
            let proto = match sv(p, "/protocol") {
                "" => "TCP",
                x => x,
            };
            format!("{}/{proto}", iv(p, "/port"))
        })
        .collect::<Vec<_>>()
        .join(",");
    vec![
        sv(s, "/metadata/name").to_owned(),
        sv(s, "/spec/type").to_owned(),
        sv(s, "/spec/clusterIP").to_owned(),
        ports,
        age(now, sv(s, "/metadata/creationTimestamp")),
    ]
}

fn node_row(n: &Value, now: i64) -> Vec<String> {
    let ready = arr(n, "/status/conditions")
        .iter()
        .find(|c| sv(c, "/type") == "Ready")
        .map_or("Unknown", |c| {
            if sv(c, "/status") == "True" {
                "Ready"
            } else {
                "NotReady"
            }
        });
    let status = if n.pointer("/spec/unschedulable").and_then(Value::as_bool) == Some(true) {
        format!("{ready},SchedulingDisabled")
    } else {
        ready.to_owned()
    };
    let mut roles: Vec<&str> = n
        .pointer("/metadata/labels")
        .and_then(Value::as_object)
        .map(|l| {
            l.keys()
                .filter_map(|k| k.strip_prefix("node-role.kubernetes.io/"))
                .collect()
        })
        .unwrap_or_default();
    roles.sort_unstable();
    vec![
        sv(n, "/metadata/name").to_owned(),
        status,
        if roles.is_empty() {
            "<none>".to_owned()
        } else {
            roles.join(",")
        },
        sv(n, "/status/nodeInfo/kubeletVersion").to_owned(),
        age(now, sv(n, "/metadata/creationTimestamp")),
    ]
}

fn default_row(o: &Value, now: i64) -> Vec<String> {
    vec![
        sv(o, "/metadata/name").to_owned(),
        sv(o, "/metadata/namespace").to_owned(),
        age(now, sv(o, "/metadata/creationTimestamp")),
    ]
}

/// The table for a list: per-kind columns for the common kinds, name, namespace and age otherwise.
pub(crate) fn kind_table(
    group: &str,
    kind: &str,
    items: &[Value],
    all_namespaces: bool,
    now: i64,
) -> String {
    type RowFn = fn(&Value, i64) -> Vec<String>;
    let (headers, row, has_ns): (&[&str], RowFn, bool) = match (group, kind) {
        ("", "Pod") => (
            &["NAME", "READY", "STATUS", "RESTARTS", "AGE", "NODE"],
            pod_row,
            false,
        ),
        ("apps", "Deployment") => (
            &["NAME", "READY", "UP-TO-DATE", "AVAILABLE", "AGE"],
            deployment_row,
            false,
        ),
        ("", "Service") => (
            &["NAME", "TYPE", "CLUSTER-IP", "PORTS", "AGE"],
            service_row,
            false,
        ),
        ("", "Node") => (
            &["NAME", "STATUS", "ROLES", "VERSION", "AGE"],
            node_row,
            false,
        ),
        _ => (&["NAME", "NAMESPACE", "AGE"], default_row, true),
    };
    let with_ns = all_namespaces && !has_ns;
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|o| {
            let mut r = row(o, now);
            if with_ns {
                r.insert(0, sv(o, "/metadata/namespace").to_owned());
            }
            r
        })
        .collect();
    if with_ns {
        let mut h = vec!["NAMESPACE"];
        h.extend_from_slice(headers);
        table(&h, &rows)
    } else {
        table(headers, &rows)
    }
}

// ---------------------------------------------------------------- resource_list

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ResourceListIn {
    /// Context to read; default is the pinned context.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace. Ignored for cluster-scoped kinds.
    pub namespace: Option<String>,
    /// List across all namespaces (a namespace allow list denies it).
    #[serde(default)]
    pub all_namespaces: bool,
    /// Kind or plural, any case (Deployment, deployments). No short names such as deploy.
    pub kind: String,
    /// API version such as apps/v1, to narrow an ambiguous kind.
    pub api_version: Option<String>,
    /// Label selector, passed to the API as is.
    pub label_selector: Option<String>,
    /// Field selector, passed to the API as is.
    pub field_selector: Option<String>,
    /// Page size; default 50, at most 500.
    pub limit: Option<u32>,
    /// Token from the previous result's `next`, for the next page.
    #[serde(rename = "continue")]
    pub continue_token: Option<String>,
    /// table (default), yaml or json. yaml and json are redacted objects.
    #[serde(default)]
    pub output: Output,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ResourceListOut {
    pub context: String,
    /// "*" for all namespaces, None for cluster-scoped kinds.
    pub namespace: Option<String>,
    pub kind: String,
    pub api_version: String,
    /// Objects in this page.
    pub count: usize,
    pub output: Output,
    /// The table, or the objects as yaml or json wrapped as untrusted data.
    pub body: String,
    pub truncated: bool,
    /// Continue token for the next page, when there is one.
    pub next: Option<String>,
    /// Set when the policy hid items of this page (their number, never their names).
    pub note: Option<String>,
}

fn render(v: &Value, output: Output) -> Result<String, CoreError> {
    match output {
        Output::Json => {
            serde_json::to_string_pretty(v).map_err(|e| CoreError::upstream(e.to_string()))
        }
        Output::Yaml | Output::Table => {
            serde_saphyr::to_string(v).map_err(|e| CoreError::upstream(e.to_string()))
        }
    }
}

impl Core {
    pub async fn resource_list(
        &self,
        input: &ResourceListIn,
    ) -> Result<ResourceListOut, CoreError> {
        let t = self
            .target(
                Tier::Read,
                &TargetReq {
                    context: input.context.as_deref(),
                    namespace: input.namespace.as_deref(),
                    all_namespaces: input.all_namespaces,
                    api_version: input.api_version.as_deref(),
                    kind: &input.kind,
                    name: None,
                },
            )
            .await?;
        let lp = ListParams {
            label_selector: input.label_selector.clone(),
            field_selector: input.field_selector.clone(),
            limit: Some(page_limit(input.limit)),
            continue_token: input.continue_token.clone().filter(|c| !c.is_empty()),
            ..Default::default()
        };
        let list = t
            .api()
            .list(&lp)
            .await
            .map_err(|e| CoreError::from_kube(e, &t.label()))?;
        let next = list.metadata.continue_.clone().filter(|c| !c.is_empty());
        let kind = t.resolved.kind().to_owned();
        let (allowed, hidden) = self.filter_allowed(
            t.context(),
            (t.resolved.group(), &kind),
            t.namespace_str().unwrap_or_default(),
            list.items,
        );
        let mut items: Vec<Value> = allowed
            .iter()
            .map(|o| serde_json::to_value(o).map_err(|e| CoreError::upstream(e.to_string())))
            .collect::<Result<_, _>>()?;
        for it in &mut items {
            self.redactor.object_kind(it, Some(&kind));
            crate::redact::scrub_strings(it);
        }
        let count = items.len();
        let hint = "lower limit, add a label_selector or field_selector, or use output=table";
        let (body, cut) = match input.output {
            Output::Table => {
                let rendered = kind_table(
                    t.resolved.group(),
                    &kind,
                    &items,
                    t.all_namespaces,
                    now_secs(),
                );
                let c = self.cap(&rendered, Some(hint));
                (c.text, c.truncated)
            }
            out => {
                let text = render(&json!({"items": items}), out)?;
                self.capped_untrusted(&format!("resource_list {kind}"), &text, hint)
            }
        };
        Ok(ResourceListOut {
            context: t.context().to_owned(),
            namespace: if t.all_namespaces {
                Some("*".to_owned())
            } else {
                t.namespace_str().map(str::to_owned)
            },
            kind,
            api_version: t.resolved.api_version().to_owned(),
            count,
            output: input.output,
            body,
            truncated: cut || next.is_some(),
            next,
            note: hidden_note(hidden),
        })
    }
}

// ---------------------------------------------------------------- resource_get

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ResourceGetIn {
    /// Context to read; default is the pinned context.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace. Ignored for cluster-scoped kinds.
    pub namespace: Option<String>,
    /// Kind or plural, any case (Deployment, deployments). No short names such as deploy.
    pub kind: String,
    /// API version such as apps/v1, to narrow an ambiguous kind.
    pub api_version: Option<String>,
    /// Object name.
    pub name: String,
    /// yaml (default) or json. table is treated as yaml.
    #[serde(default)]
    pub output: Output,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ResourceGetOut {
    pub context: String,
    pub namespace: Option<String>,
    pub kind: String,
    pub name: String,
    pub api_version: String,
    pub resource_version: Option<String>,
    pub output: Output,
    /// The redacted object wrapped as untrusted data: managedFields and last-applied are
    /// removed, Secret values are replaced by their type and length.
    pub body: String,
    pub truncated: bool,
}

impl Core {
    pub async fn resource_get(&self, input: &ResourceGetIn) -> Result<ResourceGetOut, CoreError> {
        let t = self
            .target(
                Tier::Read,
                &TargetReq {
                    context: input.context.as_deref(),
                    namespace: input.namespace.as_deref(),
                    all_namespaces: false,
                    api_version: input.api_version.as_deref(),
                    kind: &input.kind,
                    name: Some(&input.name),
                },
            )
            .await?;
        let obj = t
            .api()
            .get(&input.name)
            .await
            .map_err(|e| CoreError::from_kube(e, &t.label()))?;
        let resource_version = obj.metadata.resource_version.clone();
        let mut v = serde_json::to_value(&obj).map_err(|e| CoreError::upstream(e.to_string()))?;
        self.redactor.object_kind(&mut v, Some(t.resolved.kind()));
        crate::redact::scrub_strings(&mut v);
        let output = match input.output {
            Output::Json => Output::Json,
            _ => Output::Yaml,
        };
        let text = render(&v, output)?;
        let (body, truncated) = self.capped_untrusted(
            &format!("resource_get {}", t.label()),
            &text,
            "use output=json, or read a smaller object",
        );
        Ok(ResourceGetOut {
            context: t.context().to_owned(),
            namespace: t.namespace_str().map(str::to_owned),
            kind: t.resolved.kind().to_owned(),
            name: input.name.clone(),
            api_version: t.resolved.api_version().to_owned(),
            resource_version,
            output,
            body,
            truncated,
        })
    }
}

// ---------------------------------------------------------------- events_list

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EventsListIn {
    /// Context to read; default is the pinned context.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace.
    pub namespace: Option<String>,
    /// List across all namespaces (a namespace allow list denies it).
    #[serde(default)]
    pub all_namespaces: bool,
    /// Only events about this kind of object (Pod, Deployment).
    pub involved_kind: Option<String>,
    /// Only events about the object with this name.
    pub involved_name: Option<String>,
    /// Events to fetch; default 50, at most 500.
    pub limit: Option<u32>,
    /// Token from the previous result's `next`.
    #[serde(rename = "continue")]
    pub continue_token: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EventsListOut {
    pub context: String,
    /// "*" for all namespaces.
    pub namespace: String,
    /// Events fetched in this page.
    pub fetched: usize,
    /// Distinct (type, reason, object) groups shown.
    pub groups: usize,
    /// Warnings first, then newest first, wrapped as untrusted data.
    pub text: String,
    pub truncated: bool,
    pub next: Option<String>,
    /// Set when the policy hid events (their number, never their names).
    pub note: Option<String>,
}

#[derive(Debug)]
struct EventGroup {
    type_: String,
    reason: String,
    kind: String,
    namespace: String,
    name: String,
    count: i64,
    last: i64,
    message: String,
}

fn group_events(items: &[Value]) -> Vec<EventGroup> {
    let mut by_key: HashMap<(String, String, String, String, String), EventGroup> = HashMap::new();
    for e in items {
        let when = [
            "/lastTimestamp",
            "/series/lastObservedTime",
            "/eventTime",
            "/metadata/creationTimestamp",
        ]
        .iter()
        .map(|p| sv(e, p))
        .find_map(epoch)
        .unwrap_or(0);
        let count = [iv(e, "/count"), iv(e, "/series/count")]
            .into_iter()
            .max()
            .unwrap_or(0)
            .max(1);
        let key = (
            sv(e, "/type").to_owned(),
            sv(e, "/reason").to_owned(),
            sv(e, "/involvedObject/kind").to_owned(),
            sv(e, "/involvedObject/namespace").to_owned(),
            sv(e, "/involvedObject/name").to_owned(),
        );
        let g = by_key.entry(key.clone()).or_insert_with(|| EventGroup {
            type_: key.0.clone(),
            reason: key.1.clone(),
            kind: key.2.clone(),
            namespace: key.3.clone(),
            name: key.4.clone(),
            count: 0,
            last: i64::MIN,
            message: String::new(),
        });
        g.count += count;
        if when >= g.last {
            g.last = when;
            g.message = sv(e, "/message").to_owned();
        }
    }
    let mut groups: Vec<EventGroup> = by_key.into_values().collect();
    groups.sort_by(|a, b| {
        let warn = |g: &EventGroup| g.type_ != "Warning";
        warn(a)
            .cmp(&warn(b))
            .then(b.last.cmp(&a.last))
            .then(a.reason.cmp(&b.reason))
            .then(a.name.cmp(&b.name))
    });
    groups
}

impl Core {
    /// Whether the policy lets the model see the object an event is about.
    pub(crate) fn involved_allowed(&self, ctx: &str, event: &Value) -> bool {
        let group = sv(event, "/involvedObject/apiVersion")
            .split_once('/')
            .map_or("", |(g, _)| g);
        self.guard
            .check_target(
                ctx,
                sv(event, "/involvedObject/namespace"),
                group,
                sv(event, "/involvedObject/kind"),
                sv(event, "/involvedObject/name"),
                Tier::Read,
            )
            .is_ok()
    }

    pub async fn events_list(&self, input: &EventsListIn) -> Result<EventsListOut, CoreError> {
        self.guard.check_tier(Tier::Read)?;
        self.guard.check_sensitive(Sensitive::Logs)?;
        let mut selectors = vec![];
        if let Some(k) = input.involved_kind.as_deref() {
            let ok = !k.is_empty() && k.len() <= 63 && k.chars().all(|c| c.is_ascii_alphanumeric());
            if !ok {
                return Err(CoreError::invalid(
                    "involved_kind must be a Kind such as Pod",
                ));
            }
            selectors.push(format!("involvedObject.kind={k}"));
        }
        if let Some(n) = input.involved_name.as_deref() {
            selectors.push(format!("involvedObject.name={}", K8sName::parse(n)?));
        }
        let t = self
            .target(
                Tier::Read,
                &TargetReq {
                    context: input.context.as_deref(),
                    namespace: input.namespace.as_deref(),
                    all_namespaces: input.all_namespaces,
                    api_version: Some("v1"),
                    kind: "Event",
                    name: None,
                },
            )
            .await?;
        let lp = ListParams {
            field_selector: (!selectors.is_empty()).then(|| selectors.join(",")),
            limit: Some(page_limit(input.limit)),
            continue_token: input.continue_token.clone().filter(|c| !c.is_empty()),
            ..Default::default()
        };
        let list = t
            .api()
            .list(&lp)
            .await
            .map_err(|e| CoreError::from_kube(e, &t.label()))?;
        let next = list.metadata.continue_.clone().filter(|c| !c.is_empty());
        let (allowed, mut hidden) = self.filter_allowed(
            t.context(),
            ("", "Event"),
            t.namespace_str().unwrap_or_default(),
            list.items,
        );
        let all_items: Vec<Value> = allowed
            .iter()
            .filter_map(|o| serde_json::to_value(o).ok())
            .collect();
        // The event is readable, but it must not describe an object the policy hides.
        let items: Vec<Value> = all_items
            .into_iter()
            .filter(|e| self.involved_allowed(t.context(), e))
            .collect();
        hidden += allowed.len() - items.len();
        let groups = group_events(&items);
        let now = now_secs();
        let mut headers = vec!["TYPE", "REASON", "OBJECT", "COUNT", "LAST", "MESSAGE"];
        if t.all_namespaces {
            headers.insert(0, "NAMESPACE");
        }
        let rows: Vec<Vec<String>> = groups
            .iter()
            .map(|g| {
                let msg: String = self.redactor.text(&g.message).chars().take(300).collect();
                let mut r = vec![
                    g.type_.clone(),
                    g.reason.clone(),
                    format!("{}/{}", g.kind, g.name),
                    g.count.to_string(),
                    if g.last > 0 {
                        human(now - g.last)
                    } else {
                        "?".to_owned()
                    },
                    msg,
                ];
                if t.all_namespaces {
                    r.insert(0, g.namespace.clone());
                }
                r
            })
            .collect();
        let rendered = if rows.is_empty() {
            "no events".to_owned()
        } else {
            table(&headers, &rows)
        };
        let scope = if t.all_namespaces {
            "*".to_owned()
        } else {
            t.namespace_str().unwrap_or_default().to_owned()
        };
        let (text, cut) = self.capped_untrusted(
            &format!("events_list {scope}"),
            &rendered,
            "filter with involved_kind and involved_name",
        );
        Ok(EventsListOut {
            context: t.context().to_owned(),
            namespace: scope,
            fetched: items.len(),
            groups: groups.len(),
            text,
            truncated: cut || next.is_some(),
            next,
            note: hidden_note(hidden),
        })
    }
}

// ---------------------------------------------------------------- top

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum TopResource {
    #[default]
    Pods,
    Nodes,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum TopSort {
    #[default]
    Cpu,
    Memory,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TopIn {
    /// Context to read; default is the pinned context.
    pub context: Option<String>,
    /// pods (default) or nodes.
    #[serde(default)]
    pub resource: TopResource,
    /// Namespace for pods; default is the context's namespace.
    pub namespace: Option<String>,
    /// Pods of all namespaces (a namespace allow list denies it).
    #[serde(default)]
    pub all_namespaces: bool,
    /// Label selector, passed to the API as is.
    pub label_selector: Option<String>,
    /// cpu (default) or memory; the biggest consumers come first.
    #[serde(default)]
    pub sort_by: TopSort,
    /// Rows to show; default 50, at most 500.
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TopOut {
    pub context: String,
    pub namespace: Option<String>,
    pub resource: TopResource,
    /// Objects the metrics API returned.
    pub total: usize,
    /// CPU in millicores, memory in MiB, sorted descending.
    pub table: String,
    pub truncated: bool,
    pub next: Option<String>,
    /// Set when the policy hid objects (their number, never their names).
    pub note: Option<String>,
}

/// CPU quantity in millicores.
pub(crate) fn cpu_millis(q: &str) -> Option<f64> {
    let q = q.trim();
    let (num, scale) = if let Some(n) = q.strip_suffix('n') {
        (n, 1e-6)
    } else if let Some(n) = q.strip_suffix('u') {
        (n, 1e-3)
    } else if let Some(n) = q.strip_suffix('m') {
        (n, 1.0)
    } else {
        (q, 1000.0)
    };
    num.parse::<f64>().ok().map(|v| v * scale)
}

/// Memory quantity in MiB.
pub(crate) fn mem_mib(q: &str) -> Option<f64> {
    let q = q.trim();
    const UNITS: [(&str, f64); 11] = [
        ("Ki", 1024.0),
        ("Mi", 1024.0 * 1024.0),
        ("Gi", 1024.0 * 1024.0 * 1024.0),
        ("Ti", 1024.0 * 1024.0 * 1024.0 * 1024.0),
        ("k", 1e3),
        ("K", 1e3),
        ("M", 1e6),
        ("G", 1e9),
        ("T", 1e12),
        ("m", 1e-3),
        ("", 1.0),
    ];
    let (num, scale) = UNITS
        .iter()
        .find_map(|(suffix, scale)| q.strip_suffix(suffix).map(|n| (n, *scale)))?;
    num.parse::<f64>()
        .ok()
        .map(|v| v * scale / (1024.0 * 1024.0))
}

fn metrics_missing(e: CoreError) -> CoreError {
    if e.is(Code::NotFound) {
        CoreError::not_found("metrics.k8s.io is not available (metrics-server missing)").hint(
            "a human must install metrics-server; resource_get shows requests and limits meanwhile",
        )
    } else {
        e
    }
}

impl Core {
    pub async fn top(&self, input: &TopIn) -> Result<TopOut, CoreError> {
        let kind = match input.resource {
            TopResource::Pods => "PodMetrics",
            TopResource::Nodes => "NodeMetrics",
        };
        let t = self
            .target(
                Tier::Read,
                &TargetReq {
                    context: input.context.as_deref(),
                    namespace: input.namespace.as_deref(),
                    all_namespaces: input.all_namespaces,
                    api_version: Some("metrics.k8s.io/v1beta1"),
                    kind,
                    name: None,
                },
            )
            .await
            .map_err(metrics_missing)?;
        let lp = ListParams {
            label_selector: input.label_selector.clone(),
            ..Default::default()
        };
        let list = t
            .api()
            .list(&lp)
            .await
            .map_err(|e| metrics_missing(CoreError::from_kube(e, &t.label())))?;
        // Metrics are about pods or nodes: the metrics object and the object itself must be allowed.
        let under = match input.resource {
            TopResource::Pods => "Pod",
            TopResource::Nodes => "Node",
        };
        let before = list.items.len();
        let scope_ns = t.namespace_str().unwrap_or_default();
        let (allowed, _) = self.filter_allowed(
            t.context(),
            (t.resolved.group(), kind),
            scope_ns,
            list.items,
        );
        let allowed: Vec<_> = allowed
            .into_iter()
            .filter(|o| {
                self.guard
                    .check_target(
                        t.context(),
                        o.metadata.namespace.as_deref().unwrap_or(scope_ns),
                        "",
                        under,
                        o.metadata.name.as_deref().unwrap_or(""),
                        Tier::Read,
                    )
                    .is_ok()
            })
            .collect();
        let hidden = before - allowed.len();
        let mut rows: Vec<(String, String, f64, f64)> = allowed
            .iter()
            .filter_map(|o| serde_json::to_value(o).ok())
            .map(|o| {
                let usages: Vec<&Value> = match input.resource {
                    TopResource::Pods => arr(&o, "/containers")
                        .iter()
                        .filter_map(|c| c.get("usage"))
                        .collect(),
                    TopResource::Nodes => o.get("usage").into_iter().collect(),
                };
                let cpu = usages
                    .iter()
                    .filter_map(|u| cpu_millis(sv(u, "/cpu")))
                    .sum();
                let mem = usages
                    .iter()
                    .filter_map(|u| mem_mib(sv(u, "/memory")))
                    .sum();
                (
                    sv(&o, "/metadata/namespace").to_owned(),
                    sv(&o, "/metadata/name").to_owned(),
                    cpu,
                    mem,
                )
            })
            .collect();
        let by_cpu = input.sort_by == TopSort::Cpu;
        rows.sort_by(|a, b| {
            let (x, y) = if by_cpu { (a.2, b.2) } else { (a.3, b.3) };
            y.total_cmp(&x).then_with(|| a.1.cmp(&b.1))
        });
        let total = rows.len();
        rows.truncate(page_limit(input.limit) as usize);
        let mut headers = vec!["NAME", "CPU(m)", "MEMORY(MiB)"];
        if t.all_namespaces {
            headers.insert(0, "NAMESPACE");
        }
        let cells: Vec<Vec<String>> = rows
            .iter()
            .map(|(ns, name, cpu, mem)| {
                let mut r = vec![name.clone(), format!("{cpu:.0}"), format!("{mem:.0}")];
                if t.all_namespaces {
                    r.insert(0, ns.clone());
                }
                r
            })
            .collect();
        let capped = self.cap(
            &table(&headers, &cells),
            Some("lower limit or add a label_selector"),
        );
        let more = total > rows.len();
        Ok(TopOut {
            context: t.context().to_owned(),
            namespace: if t.all_namespaces {
                Some("*".to_owned())
            } else {
                t.namespace_str().map(str::to_owned)
            },
            resource: input.resource,
            total,
            table: capped.text,
            truncated: more || capped.truncated,
            next: more.then(|| "raise limit (at most 500) or add a label_selector".to_owned()),
            note: hidden_note(hidden),
        })
    }
}

// ---------------------------------------------------------------- secret_get

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SecretGetIn {
    /// Context to read; default is the pinned context.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace.
    pub namespace: Option<String>,
    /// Secret name.
    pub name: String,
    /// Return the values too. Refused on prod contexts and audited. Default false: keys and sizes only.
    #[serde(default)]
    pub reveal: bool,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SecretKey {
    pub name: String,
    /// Size of the value in bytes.
    pub len: usize,
    /// Only with reveal=true.
    pub value: Option<String>,
    /// utf8 or base64, set with `value`.
    pub encoding: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SecretGetOut {
    pub context: String,
    pub namespace: String,
    pub name: String,
    #[serde(rename = "type")]
    pub type_: Option<String>,
    pub immutable: Option<bool>,
    pub keys: Vec<SecretKey>,
    pub revealed: bool,
}

impl Core {
    pub async fn secret_get(&self, input: &SecretGetIn) -> Result<SecretGetOut, CoreError> {
        self.guard.check_tier(Tier::Read)?;
        self.guard.check_sensitive(Sensitive::Secrets)?;
        let t = self
            .target(
                Tier::Read,
                &TargetReq {
                    context: input.context.as_deref(),
                    namespace: input.namespace.as_deref(),
                    all_namespaces: false,
                    api_version: Some("v1"),
                    kind: "Secret",
                    name: Some(&input.name),
                },
            )
            .await?;
        let ns = t.namespace_str().unwrap_or_default().to_owned();
        let audit = |outcome: &str, keys: usize| {
            self.audit(
                &AuditEntry::new("secret_get", Tier::Read, t.context(), outcome)
                    .object(Some(&ns), "Secret", &input.name)
                    .extra(json!({"reveal": input.reveal, "keys": keys})),
            );
        };
        if input.reveal && self.guard.is_prod(t.context()) {
            audit("denied", 0);
            return Err(CoreError::denied(format!(
                "secret values are not revealed on prod context '{}'",
                t.context()
            ))
            .hint("call secret_get without reveal to see keys and sizes"));
        }
        let api: Api<Secret> = Api::namespaced(t.conn.client(), &ns);
        let secret = match api.get(&input.name).await {
            Ok(s) => s,
            Err(e) => {
                audit("error", 0);
                return Err(CoreError::from_kube(e, &t.label()));
            }
        };
        let mut keys: Vec<SecretKey> = secret
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|(name, v)| {
                let (value, encoding) = if input.reveal {
                    match String::from_utf8(v.0.clone()) {
                        Ok(s) => (Some(s), Some("utf8".to_owned())),
                        Err(_) => (
                            serde_json::to_value(&v)
                                .ok()
                                .and_then(|b| b.as_str().map(str::to_owned)),
                            Some("base64".to_owned()),
                        ),
                    }
                } else {
                    (None, None)
                };
                SecretKey {
                    name: text::sanitize(&name),
                    len: v.0.len(),
                    value,
                    encoding,
                }
            })
            .collect();
        keys.sort_by(|a, b| a.name.cmp(&b.name));
        audit("ok", keys.len());
        Ok(SecretGetOut {
            context: t.context().to_owned(),
            namespace: ns.clone(),
            name: input.name.clone(),
            type_: secret.type_,
            immutable: secret.immutable,
            keys,
            revealed: input.reveal,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantities() {
        assert_eq!(cpu_millis("250m"), Some(250.0));
        assert_eq!(cpu_millis("2"), Some(2000.0));
        assert_eq!(cpu_millis("1500000n"), Some(1.5));
        assert_eq!(cpu_millis("x"), None);
        assert_eq!(mem_mib("128Mi"), Some(128.0));
        assert_eq!(mem_mib("1Gi"), Some(1024.0));
        assert_eq!(mem_mib("1048576"), Some(1.0));
        assert_eq!(mem_mib("2048Ki"), Some(2.0));
        assert_eq!(mem_mib("lots"), None);
    }

    #[test]
    fn ages() {
        assert_eq!(human(30), "30s");
        assert_eq!(human(300), "5m");
        assert_eq!(human(3 * 3600), "3h");
        assert_eq!(human(5 * 86_400), "5d");
        assert_eq!(age(1_000_000, "garbage"), "?");
    }

    #[test]
    fn server_url_loses_credentials() {
        assert_eq!(
            strip_userinfo("https://u:p@host:6443/x"),
            "https://host:6443/x"
        );
        assert_eq!(strip_userinfo("https://host"), "https://host");
    }

    const NOW: &str = "2024-01-01T01:00:00Z";

    fn now() -> i64 {
        epoch(NOW).unwrap()
    }

    #[test]
    fn pod_columns_and_status() {
        let p = json!({
            "metadata": {"name": "api", "creationTimestamp": "2024-01-01T00:00:00Z"},
            "spec": {"nodeName": "n1", "containers": [{"name": "a"}, {"name": "b"}]},
            "status": {"phase": "Running", "containerStatuses": [
                {"ready": true, "restartCount": 2, "state": {"running": {}}},
                {"ready": false, "restartCount": 5, "state": {"waiting": {"reason": "CrashLoopBackOff"}}}
            ]}
        });
        assert_eq!(
            pod_row(&p, now()),
            ["api", "1/2", "CrashLoopBackOff", "7", "60m", "n1"]
        );
        let init = json!({"spec": {"initContainers": [{}, {}]}, "status": {"phase": "Pending",
            "initContainerStatuses": [
                {"state": {"terminated": {"exitCode": 0}}},
                {"state": {"waiting": {"reason": "PodInitializing"}}}]}});
        assert_eq!(pod_status(&init), "Init:1/2");
        let gone = json!({"metadata": {"deletionTimestamp": "x"}, "status": {"phase": "Running"}});
        assert_eq!(pod_status(&gone), "Terminating");
    }

    #[test]
    fn other_kind_columns() {
        let created = "2024-01-01T00:00:00Z";
        let d = json!({"metadata": {"name": "web", "creationTimestamp": created},
            "spec": {"replicas": 3}, "status": {"readyReplicas": 2, "updatedReplicas": 3, "availableReplicas": 2}});
        assert_eq!(deployment_row(&d, now()), ["web", "2/3", "3", "2", "60m"]);
        let s = json!({"metadata": {"name": "web", "creationTimestamp": created},
            "spec": {"type": "ClusterIP", "clusterIP": "10.0.0.1",
                "ports": [{"port": 80, "protocol": "TCP"}, {"port": 53, "protocol": "UDP"}]}});
        assert_eq!(
            service_row(&s, now()),
            ["web", "ClusterIP", "10.0.0.1", "80/TCP,53/UDP", "60m"]
        );
        let n = json!({"metadata": {"name": "n1", "creationTimestamp": created,
                "labels": {"node-role.kubernetes.io/control-plane": "", "x": "y"}},
            "spec": {"unschedulable": true},
            "status": {"conditions": [{"type": "Ready", "status": "True"}], "nodeInfo": {"kubeletVersion": "v1.31.0"}}});
        assert_eq!(
            node_row(&n, now()),
            [
                "n1",
                "Ready,SchedulingDisabled",
                "control-plane",
                "v1.31.0",
                "60m"
            ]
        );
        let t = kind_table("", "Node", &[n], true, now());
        assert!(t.starts_with("NAMESPACE"), "{t}");
        let t = kind_table(
            "x.io",
            "Widget",
            &[json!({"metadata": {"name": "w"}})],
            true,
            now(),
        );
        assert_eq!(t, "NAME  NAMESPACE  AGE\nw                ?");
    }

    #[test]
    fn events_are_grouped_warnings_first() {
        let ev = |ty: &str, reason: &str, msg: &str, last: &str, count: i64| {
            json!({"type": ty, "reason": reason, "message": msg, "lastTimestamp": last, "count": count,
                "involvedObject": {"kind": "Pod", "name": "api", "namespace": "shop"}})
        };
        let g = group_events(&[
            ev("Normal", "Pulled", "pulled", "2024-01-01T00:59:00Z", 1),
            ev("Warning", "BackOff", "old", "2024-01-01T00:10:00Z", 3),
            ev("Warning", "BackOff", "new", "2024-01-01T00:50:00Z", 2),
        ]);
        assert_eq!(g.len(), 2);
        assert_eq!((g[0].reason.as_str(), g[0].count), ("BackOff", 5));
        assert_eq!(g[0].message, "new");
        assert_eq!(g[1].reason, "Pulled");
    }
}
