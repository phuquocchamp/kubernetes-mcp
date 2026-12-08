//! `traffic_trace`: walks Ingress or HTTPRoute, Service, pods, EndpointSlices, target port and
//! NetworkPolicies, and reports the first broken hop with its evidence.
//!
//! Every string that comes from the cluster (names, selectors, hosts) passes `clean` before it
//! reaches a hop: sanitised, token-scrubbed, one line, short. The pure parts (selector
//! matching, backend choice, NetworkPolicy evaluation) are plain functions over `serde_json::Value`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::diagnose::{
    Listed, arr, clean, i64_at, is_soft, labels_at, pod_ready, str_at, target_req,
};
use crate::{Code, Core, CoreError, NsName};

const API_NET: &str = "networking.k8s.io/v1";
const API_GATEWAY: &str = "gateway.networking.k8s.io/v1";

/// Where to start and what to check. Give one of `service`, `ingress`, `httproute` or `host`.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TraceIn {
    /// Context; default is the pinned one.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace.
    pub namespace: Option<String>,
    /// Start at this Service.
    pub service: Option<String>,
    /// Start at this Ingress. With `host` and `path` it picks the matching rule.
    pub ingress: Option<String>,
    /// Start at this Gateway API HTTPRoute (needs the Gateway API CRDs).
    pub httproute: Option<String>,
    /// Request host. Alone (no ingress name) it searches the namespace's Ingresses for a rule with this host.
    pub host: Option<String>,
    /// Request path, e.g. "/api/v1"; picks the longest matching rule path.
    pub path: Option<String>,
    /// Service port to trace, a number or a port name. Default: the entry's backend port, else the first Service port.
    #[serde(default, deserialize_with = "string_or_number")]
    pub port: Option<String>,
    /// Source pod whose labels are used to evaluate NetworkPolicy ingress rules.
    pub from_pod: Option<String>,
    /// Source namespace for the NetworkPolicy evaluation (default: `namespace`, or the namespace of `from_pod`).
    pub from_namespace: Option<String>,
}

/// Models often send a port number where a string is declared; accept both.
fn string_or_number<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    match Option::<Value>::deserialize(d)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(Value::Number(n)) => Ok(Some(n.to_string())),
        Some(_) => Err(serde::de::Error::custom("expected a port number or name")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum HopStatus {
    Ok,
    Broken,
    Skipped,
}

/// One step of the path.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Hop {
    /// "entry", "service", "pods", "ready", "endpoints", "target_port" or "network_policy".
    pub hop: String,
    pub status: HopStatus,
    pub detail: String,
    /// Facts behind the status: names, counts, ports.
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TraceOut {
    /// One sentence: where the path breaks, or that no broken hop was found.
    pub verdict: String,
    /// "ok" or "broken".
    pub status: String,
    pub first_broken: Option<Hop>,
    pub hops: Vec<Hop>,
    pub context: String,
    pub namespace: String,
    /// What was traced, e.g. "Ingress shop/web host shop.example.com path /api".
    pub entry: String,
    /// Limits of the evaluation: ipBlock rules, egress, lists cut at 500.
    pub notes: Vec<String>,
    pub truncated: bool,
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum PortRef {
    Num(i64),
    Name(String),
}

impl PortRef {
    fn of(v: Option<&Value>) -> Option<Self> {
        match v? {
            Value::Number(n) => n.as_i64().map(Self::Num),
            Value::String(s) if !s.is_empty() => Some(Self::Name(s.clone())),
            _ => None,
        }
    }
    fn show(&self) -> String {
        match self {
            Self::Num(n) => n.to_string(),
            Self::Name(s) => clean(s),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Backend {
    pub service: String,
    pub namespace: Option<String>,
    pub port: Option<PortRef>,
}

// ---------------------------------------------------------------- pure logic

/// Kubernetes label selector over a label map: matchLabels and matchExpressions. `{}` matches all.
pub(crate) fn selector_matches(sel: &Value, labels: &BTreeMap<String, String>) -> bool {
    if let Some(m) = sel.get("matchLabels").and_then(Value::as_object) {
        for (k, v) in m {
            if labels.get(k).map(String::as_str) != v.as_str() {
                return false;
            }
        }
    }
    arr(sel, "/matchExpressions").iter().all(|e| {
        let key = str_at(e, "/key").unwrap_or_default();
        let have = labels.get(key);
        let values: Vec<&str> = arr(e, "/values").iter().filter_map(Value::as_str).collect();
        match str_at(e, "/operator") {
            Some("In") => have.is_some_and(|v| values.contains(&v.as_str())),
            Some("NotIn") => !have.is_some_and(|v| values.contains(&v.as_str())),
            Some("Exists") => have.is_some(),
            Some("DoesNotExist") => have.is_none(),
            _ => false,
        }
    })
}

fn is_empty_selector(sel: &Value) -> bool {
    sel.get("matchLabels")
        .and_then(Value::as_object)
        .is_none_or(|m| m.is_empty())
        && arr(sel, "/matchExpressions").is_empty()
}

fn host_matches(rule_host: &str, host: &str) -> bool {
    let (r, h) = (rule_host.to_ascii_lowercase(), host.to_ascii_lowercase());
    match r.strip_prefix("*.") {
        Some(suffix) => h
            .strip_suffix(suffix)
            .and_then(|p| p.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty() && !label.contains('.')),
        None => r == h,
    }
}

fn path_matches(kind: &str, rule: &str, req: &str) -> bool {
    match kind {
        "Exact" => rule == req,
        "ImplementationSpecific" | "PathPrefix" => req.starts_with(rule),
        _ => {
            let base = rule.trim_end_matches('/');
            base.is_empty() || req == base || req.starts_with(&format!("{base}/"))
        }
    }
}

struct Candidate {
    host: Option<String>,
    path: String,
    kind: String,
    backend: Option<Backend>,
    problem: Option<String>,
}

/// Picks the rule for a request: host filter, then the longest matching path (or the first when no path is given).
fn choose(
    cands: Vec<Candidate>,
    host: Option<&str>,
    path: Option<&str>,
    what: &str,
) -> Result<(Backend, usize), String> {
    let total = cands.len();
    let mut hits: Vec<Candidate> = cands
        .into_iter()
        .filter(|c| match (host, c.host.as_deref()) {
            (Some(h), Some(ch)) => host_matches(ch, h),
            _ => true,
        })
        .filter(|c| path.is_none_or(|p| path_matches(&c.kind, &c.path, p)))
        .collect();
    hits.sort_by_key(|c| std::cmp::Reverse(c.path.len()));
    let Some(best) = hits.into_iter().next() else {
        return Err(format!(
            "no {what} rule matches host {} path {} ({total} rules)",
            host.map_or("(any)".to_owned(), clean),
            path.map_or("(any)".to_owned(), clean)
        ));
    };
    match (best.backend, best.problem) {
        (Some(b), _) => Ok((b, total)),
        (None, p) => Err(p.unwrap_or_else(|| format!("the {what} rule has no Service backend"))),
    }
}

fn ingress_backend_of(b: &Value) -> (Option<Backend>, Option<String>) {
    match str_at(b, "/service/name") {
        Some(n) => (
            Some(Backend {
                service: n.to_owned(),
                namespace: None,
                port: PortRef::of(b.pointer("/service/port/number"))
                    .or_else(|| PortRef::of(b.pointer("/service/port/name"))),
            }),
            None,
        ),
        None => (
            None,
            Some("the Ingress backend is a resource, not a Service".to_owned()),
        ),
    }
}

/// The backend an Ingress sends a request to. The second value is how many rules were considered.
pub(crate) fn ingress_backend(
    ing: &Value,
    host: Option<&str>,
    path: Option<&str>,
) -> Result<(Backend, usize), String> {
    let mut cands = vec![];
    for rule in arr(ing, "/spec/rules") {
        for p in arr(rule, "/http/paths") {
            let (backend, problem) = p.get("backend").map_or((None, None), ingress_backend_of);
            cands.push(Candidate {
                host: str_at(rule, "/host").map(str::to_owned),
                path: str_at(p, "/path").unwrap_or("/").to_owned(),
                kind: str_at(p, "/pathType").unwrap_or("Prefix").to_owned(),
                backend,
                problem,
            });
        }
    }
    let chosen = choose(cands, host, path, "Ingress");
    match (chosen, ing.pointer("/spec/defaultBackend")) {
        (Err(_), Some(d)) => {
            let (b, p) = ingress_backend_of(d);
            b.map(|b| (b, 1)).ok_or_else(|| p.unwrap_or_default())
        }
        (r, _) => r,
    }
}

/// The backend a Gateway API HTTPRoute sends a request to.
pub(crate) fn httproute_backend(
    route: &Value,
    host: Option<&str>,
    path: Option<&str>,
) -> Result<(Backend, usize), String> {
    let hostnames: Vec<&str> = arr(route, "/spec/hostnames")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if let Some(h) = host
        && !hostnames.is_empty()
        && !hostnames.iter().any(|n| host_matches(n, h))
    {
        return Err(format!(
            "the HTTPRoute hostnames do not include {}",
            clean(h)
        ));
    }
    let mut cands = vec![];
    for rule in arr(route, "/spec/rules") {
        let matches: Vec<(String, String)> = arr(rule, "/matches")
            .iter()
            .map(|m| {
                (
                    str_at(m, "/path/value").unwrap_or("/").to_owned(),
                    str_at(m, "/path/type").unwrap_or("PathPrefix").to_owned(),
                )
            })
            .collect();
        let matches = if matches.is_empty() {
            vec![("/".to_owned(), "PathPrefix".to_owned())]
        } else {
            matches
        };
        for r in arr(rule, "/backendRefs") {
            let service = matches!(str_at(r, "/kind"), None | Some("Service"))
                && matches!(str_at(r, "/group"), None | Some(""));
            let backend = (service && str_at(r, "/name").is_some()).then(|| Backend {
                service: str_at(r, "/name").unwrap_or_default().to_owned(),
                namespace: str_at(r, "/namespace").map(str::to_owned),
                port: PortRef::of(r.get("port")),
            });
            for (p, k) in &matches {
                cands.push(Candidate {
                    host: None,
                    path: p.clone(),
                    kind: k.clone(),
                    backend: backend.clone(),
                    problem: Some("the HTTPRoute backendRef is not a core Service".to_owned()),
                });
            }
        }
    }
    choose(cands, None, path, "HTTPRoute")
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ServicePort {
    pub port: i64,
    pub name: Option<String>,
    pub target: PortRef,
    pub protocol: String,
}

fn service_ports(svc: &Value) -> Vec<ServicePort> {
    arr(svc, "/spec/ports")
        .iter()
        .filter_map(|p| {
            let port = i64_at(p, "/port")?;
            Some(ServicePort {
                port,
                name: str_at(p, "/name").map(str::to_owned),
                target: PortRef::of(p.get("targetPort")).unwrap_or(PortRef::Num(port)),
                protocol: str_at(p, "/protocol").unwrap_or("TCP").to_owned(),
            })
        })
        .collect()
}

/// The Service port to trace: the wanted one by number or name, else the first.
pub(crate) fn pick_port(
    ports: &[ServicePort],
    want: Option<&PortRef>,
) -> Result<ServicePort, String> {
    let found = match want {
        None => ports.first(),
        Some(PortRef::Num(n)) => ports.iter().find(|p| p.port == *n),
        Some(PortRef::Name(s)) => ports.iter().find(|p| p.name.as_deref() == Some(s)),
    };
    found.cloned().ok_or_else(|| {
        let have: Vec<String> = ports
            .iter()
            .map(|p| match &p.name {
                Some(n) => format!("{} ({})", p.port, clean(n)),
                None => p.port.to_string(),
            })
            .collect();
        format!(
            "the Service has no port {}; it exposes: {}",
            want.map_or("(any)".to_owned(), PortRef::show),
            if have.is_empty() {
                "none".to_owned()
            } else {
                have.join(", ")
            }
        )
    })
}

type PodPort = Option<(i64, Option<String>)>;

/// Port number and declared name a pod receives traffic on for a Service target port.
pub(crate) fn pod_target_port(pod: &Value, target: &PortRef) -> PodPort {
    let declared: Vec<(i64, Option<String>)> = arr(pod, "/spec/containers")
        .iter()
        .flat_map(|c| arr(c, "/ports"))
        .filter_map(|p| {
            Some((
                i64_at(p, "/containerPort")?,
                str_at(p, "/name").map(str::to_owned),
            ))
        })
        .collect();
    match target {
        PortRef::Num(n) => Some((
            *n,
            declared
                .into_iter()
                .find(|(p, _)| p == n)
                .and_then(|(_, name)| name),
        )),
        PortRef::Name(s) => declared.into_iter().find(|(_, n)| n.as_deref() == Some(s)),
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PortInfo {
    pub number: i64,
    pub name: Option<String>,
    pub protocol: String,
}

#[derive(Debug, Clone)]
pub(crate) struct Source {
    pub namespace: String,
    pub ns_labels: BTreeMap<String, String>,
    /// None when only a namespace was given.
    pub pod_labels: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Netpol {
    /// No policy selects the pod: all ingress is allowed.
    Open,
    Allowed(String),
    Denied(String),
    /// A rule might allow it but cannot be evaluated here (ipBlock, or a pod selector without source pod).
    Undecided(String),
}

fn rule_allows_port(rule: &Value, port: &PortInfo) -> bool {
    let ports = arr(rule, "/ports");
    ports.is_empty()
        || ports.iter().any(|p| {
            if str_at(p, "/protocol").unwrap_or("TCP") != port.protocol {
                return false;
            }
            match p.get("port") {
                None | Some(Value::Null) => true,
                Some(Value::Number(n)) => n.as_i64().is_some_and(|lo| {
                    let hi = i64_at(p, "/endPort").unwrap_or(lo);
                    (lo..=hi).contains(&port.number)
                }),
                Some(Value::String(s)) => port.name.as_deref() == Some(s),
                _ => false,
            }
        })
}

/// `Some(true)` the peer matches the source, `Some(false)` it does not, `None` it cannot be told.
fn peer_matches(peer: &Value, policy_ns: &str, src: &Source) -> Option<bool> {
    if peer.get("ipBlock").is_some() {
        return None;
    }
    let ns_ok = match peer.get("namespaceSelector") {
        Some(sel) => selector_matches(sel, &src.ns_labels),
        None => src.namespace == policy_ns,
    };
    if !ns_ok {
        return Some(false);
    }
    let pod_ok = match (peer.get("podSelector"), &src.pod_labels) {
        (None, _) => true,
        (Some(sel), Some(l)) => selector_matches(sel, l),
        (Some(sel), None) if is_empty_selector(sel) => true,
        (Some(_), None) => return None,
    };
    Some(pod_ok)
}

fn selects_ingress(pol: &Value, pod_labels: &BTreeMap<String, String>) -> bool {
    let types = arr(pol, "/spec/policyTypes");
    let ingress = types.is_empty() || types.iter().any(|t| t.as_str() == Some("Ingress"));
    ingress
        && selector_matches(
            pol.pointer("/spec/podSelector").unwrap_or(&json!({})),
            pod_labels,
        )
}

/// Static NetworkPolicy evaluation for ingress to one pod on one port. Without a source, a rule
/// that admits the port counts as allowing (some peer can reach it).
pub(crate) fn netpol_ingress(
    policies: &[Value],
    policy_ns: &str,
    pod_labels: &BTreeMap<String, String>,
    port: &PortInfo,
    src: Option<&Source>,
) -> Netpol {
    let selecting: Vec<&Value> = policies
        .iter()
        .filter(|p| selects_ingress(p, pod_labels))
        .collect();
    if selecting.is_empty() {
        return Netpol::Open;
    }
    let mut undecided: Option<String> = None;
    for pol in &selecting {
        let name = clean(str_at(pol, "/metadata/name").unwrap_or("?"));
        for rule in arr(pol, "/spec/ingress") {
            if !rule_allows_port(rule, port) {
                continue;
            }
            let from = arr(rule, "/from");
            if from.is_empty() {
                return Netpol::Allowed(format!(
                    "policy {name} allows port {} from any source",
                    port.number
                ));
            }
            let Some(src) = src else {
                return Netpol::Allowed(format!(
                    "policy {name} allows port {} from specific peers only; pass from_pod to evaluate a source",
                    port.number
                ));
            };
            for peer in from {
                match peer_matches(peer, policy_ns, src) {
                    Some(true) => {
                        return Netpol::Allowed(format!(
                            "policy {name} allows port {} from the source",
                            port.number
                        ));
                    }
                    Some(false) => {}
                    None => {
                        undecided.get_or_insert_with(|| {
                            format!("policy {name} has an ipBlock or pod-selector peer that is not evaluated")
                        });
                    }
                }
            }
        }
    }
    match undecided {
        Some(why) => Netpol::Undecided(why),
        None => Netpol::Denied(format!(
            "{} policies select the pod and none has an ingress rule for port {}{}",
            selecting.len(),
            port.number,
            if src.is_some() {
                " from this source"
            } else {
                ""
            }
        )),
    }
}

fn selector_text(sel: &BTreeMap<String, String>) -> String {
    sel.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn labels_of(v: &Value) -> BTreeMap<String, String> {
    labels_at(v, "/metadata/labels")
}

// ---------------------------------------------------------------- the tool

fn hop(name: &str, status: HopStatus, detail: impl AsRef<str>, evidence: Vec<String>) -> Hop {
    Hop {
        hop: name.to_owned(),
        status,
        detail: clean(detail.as_ref()),
        evidence: evidence.iter().map(|e| clean(e)).collect(),
    }
}

fn skipped(names: &[&str], why: &str) -> Vec<Hop> {
    names
        .iter()
        .map(|n| hop(n, HopStatus::Skipped, why, vec![]))
        .collect()
}

/// A soft error becomes the reason text; anything else propagates.
fn lenient<T>(r: Result<T, CoreError>) -> Result<Result<T, String>, CoreError> {
    match r {
        Ok(v) => Ok(Ok(v)),
        Err(e) if is_soft(&e) => Ok(Err(e.message)),
        Err(e) => Err(e),
    }
}

/// Only NOT_FOUND becomes the reason text (the object is missing); a denial or an outage fails the call.
fn found<T>(r: Result<T, CoreError>) -> Result<Result<T, String>, CoreError> {
    match r {
        Err(e) if e.is(Code::NotFound) => Ok(Err(e.message)),
        other => other.map(Ok),
    }
}

const AFTER_SERVICE: [&str; 5] = [
    "pods",
    "ready",
    "endpoints",
    "target_port",
    "network_policy",
];

impl Core {
    /// Traces the path of a request to the pods. Read tier; each object read passes the guard.
    pub async fn traffic_trace(&self, input: &TraceIn) -> Result<TraceOut, CoreError> {
        if [
            &input.service,
            &input.ingress,
            &input.httproute,
            &input.host,
        ]
        .iter()
        .all(|x| x.is_none())
        {
            return Err(CoreError::invalid("traffic_trace needs service, ingress, httproute or host")
                .hint("pass service for an in-cluster trace, or ingress / host / httproute to start at the edge"));
        }
        let ctx = input.context.as_deref();
        let conn = self.conn(ctx).await?;
        let ns = match input.namespace.as_deref() {
            Some(n) => NsName::parse(n)?.to_string(),
            None => conn.default_namespace.clone(),
        };
        let ctx = Some(conn.context.as_str());
        let mut notes: Vec<String> = vec![];
        let mut hops: Vec<Hop> = vec![];
        let want_port = input.port.as_deref().map(|p| {
            p.parse::<i64>()
                .map_or_else(|_| PortRef::Name(p.to_owned()), PortRef::Num)
        });

        // Hop 1: the entry.
        let (entry, backend): (String, Option<Backend>) = if let Some(svc) = &input.service {
            hops.push(hop(
                "entry",
                HopStatus::Skipped,
                "the trace starts at the Service",
                vec![],
            ));
            (
                format!("Service {ns}/{}", clean(svc)),
                Some(Backend {
                    service: svc.clone(),
                    namespace: None,
                    port: want_port.clone(),
                }),
            )
        } else {
            let (what, route, api) = if input.httproute.is_some() {
                ("HTTPRoute", true, API_GATEWAY)
            } else {
                ("Ingress", false, API_NET)
            };
            let name = input.httproute.as_deref().or(input.ingress.as_deref());
            let fetched = match name {
                Some(n) => found(
                    self.get_obj(&target_req(ctx, Some(&ns), Some(api), what, Some(n)))
                        .await
                        .map(|(_, v)| vec![v]),
                )?,
                None => found(
                    self.list_objs(
                        &target_req(ctx, Some(&ns), Some(api), what, None),
                        None,
                        None,
                    )
                    .await
                    .map(|l| l.items),
                )?,
            };
            let label = format!(
                "{what} {ns}/{}{}{}",
                name.map(clean).unwrap_or_default(),
                input
                    .host
                    .as_deref()
                    .map_or(String::new(), |h| format!(" host {}", clean(h))),
                input
                    .path
                    .as_deref()
                    .map_or(String::new(), |p| format!(" path {}", clean(p))),
            );
            let picked = match fetched {
                Err(why) => Err(format!(
                    "{what} not found (or its API is not installed): {why}"
                )),
                Ok(objs) => objs
                    .iter()
                    .map(|o| {
                        if route {
                            httproute_backend(o, input.host.as_deref(), input.path.as_deref())
                        } else {
                            ingress_backend(o, input.host.as_deref(), input.path.as_deref())
                        }
                    })
                    .reduce(|a, b| a.or(b))
                    .unwrap_or_else(|| Err(format!("no {what} found in namespace {ns}"))),
            };
            match picked {
                Ok((mut b, n)) => {
                    hops.push(hop(
                        "entry",
                        HopStatus::Ok,
                        format!("{what} routes to Service {}", clean(&b.service)),
                        vec![format!(
                            "backend port {}",
                            b.port.as_ref().map_or("(unset)".to_owned(), PortRef::show)
                        )],
                    ));
                    if n > 1 && input.host.is_none() && input.path.is_none() {
                        notes.push(format!("the {what} has {n} rules; traced the longest path, pass host and path to choose"));
                    }
                    b.port = want_port.clone().or(b.port);
                    (label, Some(b))
                }
                Err(why) => {
                    hops.push(hop("entry", HopStatus::Broken, why, vec![]));
                    (label, None)
                }
            }
        };
        let Some(backend) = backend else {
            hops.extend(skipped(&["service"], "the entry is broken"));
            hops.extend(skipped(&AFTER_SERVICE, "the entry is broken"));
            return Ok(self.finish_trace(&conn.context, &ns, entry, hops, notes));
        };
        let svc_ns = backend.namespace.clone().unwrap_or_else(|| ns.clone());

        // Hop 2: the Service and its port.
        let svc = match found(
            self.get_obj(&target_req(
                ctx,
                Some(&svc_ns),
                Some("v1"),
                "Service",
                Some(&backend.service),
            ))
            .await
            .map(|(_, v)| v),
        )? {
            Ok(v) => v,
            Err(why) => {
                hops.push(hop(
                    "service",
                    HopStatus::Broken,
                    format!(
                        "Service {svc_ns}/{} not found: {why}",
                        clean(&backend.service)
                    ),
                    vec![],
                ));
                hops.extend(skipped(&AFTER_SERVICE, "the Service is broken"));
                return Ok(self.finish_trace(&conn.context, &ns, entry, hops, notes));
            }
        };
        if str_at(&svc, "/spec/type") == Some("ExternalName") {
            hops.push(hop(
                "service",
                HopStatus::Ok,
                "ExternalName Service: traffic leaves the cluster",
                vec![format!(
                    "externalName {}",
                    clean(str_at(&svc, "/spec/externalName").unwrap_or("?"))
                )],
            ));
            hops.extend(skipped(
                &AFTER_SERVICE,
                "ExternalName Services have no pods",
            ));
            return Ok(self.finish_trace(&conn.context, &ns, entry, hops, notes));
        }
        let ports = service_ports(&svc);
        let sp = match pick_port(&ports, backend.port.as_ref()) {
            Ok(p) => p,
            Err(why) => {
                hops.push(hop("service", HopStatus::Broken, why, vec![]));
                hops.extend(skipped(&AFTER_SERVICE, "the Service port is broken"));
                return Ok(self.finish_trace(&conn.context, &ns, entry, hops, notes));
            }
        };
        hops.push(hop(
            "service",
            HopStatus::Ok,
            format!(
                "Service {svc_ns}/{} exposes port {}",
                clean(&backend.service),
                sp.port
            ),
            vec![format!("targetPort {}", sp.target.show())],
        ));
        let Some(selector) = svc
            .pointer("/spec/selector")
            .and_then(Value::as_object)
            .filter(|m| !m.is_empty())
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                    .collect::<BTreeMap<_, _>>()
            })
        else {
            hops.push(hop(
                "pods",
                HopStatus::Skipped,
                "the Service has no selector; its endpoints are managed by hand",
                vec![],
            ));
            hops.extend(skipped(&["ready"], "no selector"));
            // endpoints can still be read below by name, so only pod based hops are skipped
            let slices = lenient(self.slices(ctx, &svc_ns, &backend.service).await)?;
            hops.push(endpoints_hop(slices, &sp, &mut notes).0);
            hops.extend(skipped(
                &["target_port", "network_policy"],
                "no selector, so no pods to check",
            ));
            return Ok(self.finish_trace(&conn.context, &ns, entry, hops, notes));
        };

        // Fan out: pods, EndpointSlices, NetworkPolicies and the source pod.
        let sel_text = selector_text(&selector);
        let sel_json = json!({"matchLabels": selector});
        let (pods_r, slices_r, pols_r, src_r) = tokio::join!(
            async {
                lenient(
                    self.list_objs(
                        &target_req(ctx, Some(&svc_ns), Some("v1"), "Pod", None),
                        Some(&sel_text),
                        None,
                    )
                    .await,
                )
            },
            async { lenient(self.slices(ctx, &svc_ns, &backend.service).await) },
            async {
                lenient(
                    self.list_objs(
                        &target_req(ctx, Some(&svc_ns), Some(API_NET), "NetworkPolicy", None),
                        None,
                        None,
                    )
                    .await,
                )
            },
            self.source(ctx, &ns, input),
        );
        let pods_l = pods_r?;
        let slices = slices_r?;
        let pols = pols_r?;
        let (source, src_notes) = src_r?;
        notes.extend(src_notes);

        // Hop 3 and 4: pods behind the selector, and their readiness.
        let pods_list: Option<Listed> = match pods_l {
            Ok(l) => Some(l),
            Err(why) => {
                hops.push(hop(
                    "pods",
                    HopStatus::Skipped,
                    format!("pods cannot be listed: {why}"),
                    vec![],
                ));
                hops.extend(skipped(&["ready"], "pods cannot be listed"));
                None
            }
        };
        let pods: Vec<Value> = pods_list
            .map(|l| {
                if l.cut {
                    notes.push("pods were cut at 500 items".to_owned());
                }
                l.items
                    .into_iter()
                    .filter(|p| selector_matches(&sel_json, &labels_of(p)))
                    .collect()
            })
            .unwrap_or_default();
        let have_pods = hops.iter().all(|h| h.hop != "pods");
        if have_pods {
            if pods.is_empty() {
                hops.push(hop(
                    "pods",
                    HopStatus::Broken,
                    format!("no pod in {svc_ns} matches the Service selector"),
                    vec![format!("selector {sel_text}")],
                ));
                hops.extend(skipped(&["ready"], "there are no pods"));
            } else {
                let names: Vec<String> = pods
                    .iter()
                    .take(5)
                    .map(|p| str_at(p, "/metadata/name").unwrap_or("?").to_owned())
                    .collect();
                hops.push(hop(
                    "pods",
                    HopStatus::Ok,
                    format!("{} pods match the selector", pods.len()),
                    names,
                ));
                let ready = pods.iter().filter(|p| pod_ready(p)).count();
                if ready == 0 {
                    let why: Vec<String> = pods
                        .iter()
                        .take(5)
                        .map(|p| {
                            format!(
                                "{} is {}",
                                str_at(p, "/metadata/name").unwrap_or("?"),
                                str_at(p, "/status/phase").unwrap_or("Unknown")
                            )
                        })
                        .collect();
                    hops.push(hop(
                        "ready",
                        HopStatus::Broken,
                        format!("0 of {} pods are Ready", pods.len()),
                        why,
                    ));
                } else {
                    hops.push(hop(
                        "ready",
                        HopStatus::Ok,
                        format!("{ready} of {} pods are Ready", pods.len()),
                        vec![],
                    ));
                }
            }
        }

        // Hop 5: EndpointSlices.
        let (ep_hop, slice_port) = endpoints_hop(slices, &sp, &mut notes);
        hops.push(ep_hop);

        // Hop 6 and 7 need pods.
        if pods.is_empty() {
            hops.extend(skipped(
                &["target_port", "network_policy"],
                "there are no pods to check",
            ));
            return Ok(self.finish_trace(&conn.context, &ns, entry, hops, notes));
        }
        let resolved: Vec<(&Value, PodPort)> = pods
            .iter()
            .map(|p| (p, pod_target_port(p, &sp.target)))
            .collect();
        let numbers: Vec<i64> = {
            let mut n: Vec<i64> = resolved
                .iter()
                .filter_map(|(_, r)| r.as_ref().map(|r| r.0))
                .collect();
            n.sort_unstable();
            n.dedup();
            n
        };
        let tp = if numbers.is_empty() {
            let declared: Vec<String> = pods
                .iter()
                .flat_map(|p| arr(p, "/spec/containers"))
                .flat_map(|c| arr(c, "/ports"))
                .filter_map(|p| str_at(p, "/name").map(str::to_owned))
                .collect();
            hop(
                "target_port",
                HopStatus::Broken,
                format!(
                    "no pod declares a container port named {}",
                    sp.target.show()
                ),
                vec![format!(
                    "declared port names: {}",
                    if declared.is_empty() {
                        "none".to_owned()
                    } else {
                        declared.join(", ")
                    }
                )],
            )
        } else if let Some(sl) = slice_port.filter(|s| !numbers.contains(s)) {
            hop(
                "target_port",
                HopStatus::Broken,
                format!("the EndpointSlice port {sl} differs from the port the pods declare"),
                vec![format!(
                    "pods resolve targetPort {} to {:?}",
                    sp.target.show(),
                    numbers
                )],
            )
        } else {
            let declared = pods.iter().any(|p| {
                arr(p, "/spec/containers")
                    .iter()
                    .flat_map(|c| arr(c, "/ports"))
                    .any(|c| i64_at(c, "/containerPort") == numbers.first().copied())
            });
            hop(
                "target_port",
                HopStatus::Ok,
                format!("targetPort {} resolves to {:?}", sp.target.show(), numbers),
                vec![if declared {
                    "declared as a containerPort".to_owned()
                } else {
                    "not declared as a containerPort (declaring is optional for a numeric port)"
                        .to_owned()
                }],
            )
        };
        hops.push(tp);
        hops.push(self.netpol_hop(pols, &resolved, &sp, &svc_ns, source.as_ref(), &mut notes));
        notes.push("egress policies of the source are not evaluated".to_owned());
        Ok(self.finish_trace(&conn.context, &ns, entry, hops, notes))
    }

    async fn slices(&self, ctx: Option<&str>, ns: &str, svc: &str) -> Result<Listed, CoreError> {
        let mut l = self
            .list_objs(
                &target_req(
                    ctx,
                    Some(ns),
                    Some("discovery.k8s.io/v1"),
                    "EndpointSlice",
                    None,
                ),
                Some(&format!("kubernetes.io/service-name={svc}")),
                None,
            )
            .await?;
        l.items
            .retain(|s| str_at(s, "/metadata/labels/kubernetes.io~1service-name") == Some(svc));
        Ok(l)
    }

    /// The traffic source for NetworkPolicy evaluation, when `from_pod` or `from_namespace` is given.
    async fn source(
        &self,
        ctx: Option<&str>,
        ns: &str,
        input: &TraceIn,
    ) -> Result<(Option<Source>, Vec<String>), CoreError> {
        let mut notes = vec![];
        if input.from_pod.is_none() && input.from_namespace.is_none() {
            return Ok((None, vec![]));
        }
        let src_ns = match input.from_namespace.as_deref() {
            Some(n) => NsName::parse(n)?.to_string(),
            None => ns.to_owned(),
        };
        let mut ns_labels =
            BTreeMap::from([("kubernetes.io/metadata.name".to_owned(), src_ns.clone())]);
        if let Ok(v) = self
            .get_obj(&target_req(
                ctx,
                None,
                Some("v1"),
                "Namespace",
                Some(&src_ns),
            ))
            .await
        {
            ns_labels.extend(labels_of(&v.1));
        }
        let mut pod_labels = None;
        if let Some(p) = input.from_pod.as_deref() {
            match lenient(
                self.get_obj(&target_req(ctx, Some(&src_ns), Some("v1"), "Pod", Some(p)))
                    .await,
            )? {
                Ok((_, v)) => pod_labels = Some(labels_of(&v)),
                Err(why) => notes.push(format!(
                    "source pod {}/{} cannot be read: {}",
                    src_ns,
                    clean(p),
                    clean(&why)
                )),
            }
        }
        Ok((
            Some(Source {
                namespace: src_ns,
                ns_labels,
                pod_labels,
            }),
            notes,
        ))
    }

    fn netpol_hop(
        &self,
        pols: Result<Listed, String>,
        pods: &[(&Value, PodPort)],
        sp: &ServicePort,
        ns: &str,
        source: Option<&Source>,
        notes: &mut Vec<String>,
    ) -> Hop {
        let pols = match pols {
            Ok(l) => l,
            Err(why) => {
                return hop(
                    "network_policy",
                    HopStatus::Skipped,
                    format!("NetworkPolicies cannot be read: {why}"),
                    vec![],
                );
            }
        };
        if pols.cut {
            notes.push("NetworkPolicies were cut at 500 items".to_owned());
        }
        if pols.items.iter().any(|p| p.to_string().contains("ipBlock")) {
            notes.push("ipBlock peers are not evaluated".to_owned());
        }
        let (mut denied, mut undecided, mut allowed, mut open) = (vec![], vec![], vec![], 0);
        for (pod, port) in pods {
            let Some((number, name)) = port else { continue };
            let info = PortInfo {
                number: *number,
                name: name.clone(),
                protocol: sp.protocol.clone(),
            };
            let pn = str_at(pod, "/metadata/name").unwrap_or("?");
            match netpol_ingress(&pols.items, ns, &labels_of(pod), &info, source) {
                Netpol::Open => open += 1,
                Netpol::Allowed(w) => allowed.push(w),
                Netpol::Denied(w) => denied.push(format!("{pn}: {w}")),
                Netpol::Undecided(w) => undecided.push(format!("{pn}: {w}")),
            }
        }
        allowed.sort();
        allowed.dedup();
        if !denied.is_empty() {
            denied.truncate(3);
            hop(
                "network_policy",
                HopStatus::Broken,
                "a NetworkPolicy blocks the traffic",
                denied,
            )
        } else if !undecided.is_empty() {
            undecided.truncate(3);
            hop(
                "network_policy",
                HopStatus::Skipped,
                "cannot decide: a rule is not evaluated",
                undecided,
            )
        } else if allowed.is_empty() {
            hop(
                "network_policy",
                HopStatus::Ok,
                "no NetworkPolicy selects the pods: ingress is open",
                vec![format!("{open} pods")],
            )
        } else {
            hop(
                "network_policy",
                HopStatus::Ok,
                "NetworkPolicies allow the traffic",
                allowed,
            )
        }
    }

    fn finish_trace(
        &self,
        context: &str,
        ns: &str,
        entry: String,
        hops: Vec<Hop>,
        notes: Vec<String>,
    ) -> TraceOut {
        let first = hops.iter().find(|h| h.status == HopStatus::Broken).cloned();
        let (status, verdict, next) = match &first {
            Some(h) => (
                "broken",
                format!("Broken at hop '{}': {}", h.hop, h.detail),
                Some(next_for(&h.hop).to_owned()),
            ),
            None => ("ok", "No broken hop found on the path.".to_owned(), None),
        };
        TraceOut {
            verdict,
            status: status.to_owned(),
            first_broken: first,
            hops,
            context: context.to_owned(),
            namespace: ns.to_owned(),
            entry,
            notes,
            truncated: false,
            next,
        }
    }
}

fn next_for(hop: &str) -> &'static str {
    match hop {
        "entry" => {
            "resource_list Ingresses (or HTTPRoutes) in the namespace and check host, path and backend"
        }
        "service" => {
            "resource_list Services in the namespace and compare the name and ports with the backend"
        }
        "pods" => {
            "resource_list pods with the Service selector as label_selector; fix the labels or the selector"
        }
        "ready" => "workload_diagnose the Deployment or StatefulSet that owns the pods",
        "endpoints" => {
            "workload_diagnose the owning workload: the pods are not Ready, so no endpoint is published"
        }
        "target_port" => {
            "resource_get the Service and a pod; make targetPort match a containerPort name or number"
        }
        "network_policy" => {
            "resource_get the NetworkPolicy named in the evidence and add an ingress rule for the port and source"
        }
        _ => "resource_get the objects named in the evidence",
    }
}

/// The endpoints hop and the port number the EndpointSlices report for the Service port.
fn endpoints_hop(
    slices: Result<Listed, String>,
    sp: &ServicePort,
    notes: &mut Vec<String>,
) -> (Hop, Option<i64>) {
    let l = match slices {
        Ok(l) => l,
        Err(why) => {
            return (
                hop(
                    "endpoints",
                    HopStatus::Skipped,
                    format!("EndpointSlices cannot be read: {why}"),
                    vec![],
                ),
                None,
            );
        }
    };
    if l.cut {
        notes.push("EndpointSlices were cut at 500 items".to_owned());
    }
    let (mut ready, mut total) = (0, 0);
    let mut slice_port = None;
    for s in &l.items {
        for e in arr(s, "/endpoints") {
            total += 1;
            let r = e
                .pointer("/conditions/ready")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if r {
                ready += arr(e, "/addresses").len().max(1);
            }
        }
        for p in arr(s, "/ports") {
            if str_at(p, "/name").unwrap_or("") == sp.name.as_deref().unwrap_or("") {
                slice_port = slice_port.or(i64_at(p, "/port"));
            }
        }
    }
    let h = if l.items.is_empty() {
        hop(
            "endpoints",
            HopStatus::Broken,
            "no EndpointSlice exists for the Service",
            vec![],
        )
    } else if ready == 0 {
        hop(
            "endpoints",
            HopStatus::Broken,
            "the EndpointSlices have no ready address",
            vec![format!(
                "{} slices, {total} endpoints, 0 ready",
                l.items.len()
            )],
        )
    } else {
        hop(
            "endpoints",
            HopStatus::Ok,
            format!("{ready} ready addresses"),
            vec![format!("{} slices, {total} endpoints", l.items.len())],
        )
    };
    (h, slice_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn selectors() {
        let l = lab(&[("app", "api"), ("tier", "be")]);
        assert!(selector_matches(&json!({}), &l));
        assert!(selector_matches(
            &json!({"matchLabels": {"app": "api"}}),
            &l
        ));
        assert!(!selector_matches(
            &json!({"matchLabels": {"app": "web"}}),
            &l
        ));
        let ex = |op: &str, vals: Value| json!({"matchExpressions": [{"key": "tier", "operator": op, "values": vals}]});
        assert!(selector_matches(&ex("In", json!(["be", "fe"])), &l));
        assert!(!selector_matches(&ex("NotIn", json!(["be"])), &l));
        assert!(selector_matches(&ex("Exists", json!([])), &l));
        assert!(!selector_matches(&ex("DoesNotExist", json!([])), &l));
    }

    fn ing() -> Value {
        json!({"spec": {"rules": [
            {"host": "shop.example.com", "http": {"paths": [
                {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}},
                {"path": "/api", "pathType": "Prefix", "backend": {"service": {"name": "api", "port": {"name": "http"}}}}]}},
            {"host": "*.example.org", "http": {"paths": [
                {"path": "/x", "pathType": "Exact", "backend": {"service": {"name": "x", "port": {"number": 1}}}}]}}]}})
    }

    #[test]
    fn ingress_picks_longest_path_and_host() {
        let (b, n) = ingress_backend(&ing(), Some("shop.example.com"), Some("/api/v1")).unwrap();
        assert_eq!(
            (b.service.as_str(), b.port, n),
            ("api", Some(PortRef::Name("http".into())), 3)
        );
        assert_eq!(
            ingress_backend(&ing(), Some("shop.example.com"), Some("/apix"))
                .unwrap()
                .0
                .service,
            "web"
        );
        assert_eq!(
            ingress_backend(&ing(), Some("a.example.org"), Some("/x"))
                .unwrap()
                .0
                .service,
            "x"
        );
        assert!(ingress_backend(&ing(), Some("a.example.org"), Some("/x/y")).is_err());
        assert!(ingress_backend(&ing(), Some("nope.dev"), None).is_err());
        let mut d = ing();
        d["spec"]["defaultBackend"] =
            json!({"service": {"name": "fallback", "port": {"number": 8}}});
        assert_eq!(
            ingress_backend(&d, Some("nope.dev"), None)
                .unwrap()
                .0
                .service,
            "fallback"
        );
    }

    #[test]
    fn httproute_backend_choice() {
        let r = json!({"spec": {"hostnames": ["shop.example.com"], "rules": [
            {"matches": [{"path": {"type": "PathPrefix", "value": "/api"}}], "backendRefs": [{"name": "api", "port": 8080}]},
            {"backendRefs": [{"name": "web", "port": 80, "namespace": "other"}]}]}});
        let (b, _) = httproute_backend(&r, Some("shop.example.com"), Some("/api/x")).unwrap();
        assert_eq!(
            (b.service.as_str(), b.port),
            ("api", Some(PortRef::Num(8080)))
        );
        let (b, _) = httproute_backend(&r, None, Some("/other")).unwrap();
        assert_eq!(
            (b.service.as_str(), b.namespace.as_deref()),
            ("web", Some("other"))
        );
        assert!(httproute_backend(&r, Some("evil.com"), None).is_err());
    }

    #[test]
    fn service_port_choice() {
        let svc = json!({"spec": {"ports": [{"name": "http", "port": 80, "targetPort": "web"}, {"port": 443}]}});
        let ports = service_ports(&svc);
        assert_eq!(
            pick_port(&ports, None).unwrap().target,
            PortRef::Name("web".into())
        );
        assert_eq!(
            pick_port(&ports, Some(&PortRef::Num(443))).unwrap().target,
            PortRef::Num(443)
        );
        assert_eq!(
            pick_port(&ports, Some(&PortRef::Name("http".into())))
                .unwrap()
                .port,
            80
        );
        let e = pick_port(&ports, Some(&PortRef::Num(81))).unwrap_err();
        assert!(e.contains("80 (http)") && e.contains("443"), "{e}");
    }

    #[test]
    fn target_port_resolves_by_name_and_number() {
        let pod =
            json!({"spec": {"containers": [{"ports": [{"name": "web", "containerPort": 8080}]}]}});
        assert_eq!(
            pod_target_port(&pod, &PortRef::Name("web".into())),
            Some((8080, Some("web".into())))
        );
        assert_eq!(pod_target_port(&pod, &PortRef::Name("other".into())), None);
        assert_eq!(
            pod_target_port(&pod, &PortRef::Num(8080)),
            Some((8080, Some("web".into())))
        );
        assert_eq!(pod_target_port(&pod, &PortRef::Num(9)), Some((9, None)));
    }

    fn port(n: i64, name: Option<&str>) -> PortInfo {
        PortInfo {
            number: n,
            name: name.map(str::to_owned),
            protocol: "TCP".into(),
        }
    }

    fn pol(spec: Value) -> Value {
        json!({"metadata": {"name": "p1"}, "spec": spec})
    }

    #[test]
    fn netpol_semantics() {
        let pod = lab(&[("app", "api")]);
        let src = Source {
            namespace: "shop".into(),
            ns_labels: lab(&[("kubernetes.io/metadata.name", "shop")]),
            pod_labels: Some(lab(&[("app", "web")])),
        };
        let eval = |p: Value, port: &PortInfo, s: Option<&Source>| {
            netpol_ingress(&[p], "shop", &pod, port, s)
        };
        // no policy, or a policy that does not select the pod, or one that is Egress only
        assert_eq!(
            netpol_ingress(&[], "shop", &pod, &port(80, None), None),
            Netpol::Open
        );
        let other = pol(json!({"podSelector": {"matchLabels": {"app": "x"}}}));
        assert_eq!(eval(other, &port(80, None), None), Netpol::Open);
        let egress = pol(json!({"podSelector": {}, "policyTypes": ["Egress"]}));
        assert_eq!(eval(egress, &port(80, None), None), Netpol::Open);
        // default deny
        let deny = pol(json!({"podSelector": {}}));
        assert!(matches!(
            eval(deny, &port(80, None), Some(&src)),
            Netpol::Denied(_)
        ));
        // pod selector peer means the policy namespace; namespace selector alone means all pods there
        let same_ns = pol(
            json!({"podSelector": {}, "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "web"}}}], "ports": [{"port": 8080}]}]}),
        );
        assert!(matches!(
            eval(same_ns.clone(), &port(8080, None), Some(&src)),
            Netpol::Allowed(_)
        ));
        assert!(matches!(
            eval(same_ns.clone(), &port(9090, None), Some(&src)),
            Netpol::Denied(_)
        ));
        let mut other_ns = src.clone();
        other_ns.namespace = "other".into();
        other_ns.ns_labels = lab(&[("kubernetes.io/metadata.name", "other")]);
        assert!(matches!(
            eval(same_ns, &port(8080, None), Some(&other_ns)),
            Netpol::Denied(_)
        ));
        let by_ns = pol(
            json!({"podSelector": {}, "ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "other"}}}]}]}),
        );
        assert!(matches!(
            eval(by_ns.clone(), &port(1, None), Some(&other_ns)),
            Netpol::Allowed(_)
        ));
        assert!(matches!(
            eval(by_ns, &port(1, None), Some(&src)),
            Netpol::Denied(_)
        ));
        let all_ns =
            pol(json!({"podSelector": {}, "ingress": [{"from": [{"namespaceSelector": {}}]}]}));
        assert!(matches!(
            eval(all_ns, &port(1, None), Some(&other_ns)),
            Netpol::Allowed(_)
        ));
        // named port resolves against the pod's container port name; ranges
        let named = pol(json!({"podSelector": {}, "ingress": [{"ports": [{"port": "metrics"}]}]}));
        assert!(matches!(
            eval(named.clone(), &port(9100, Some("metrics")), None),
            Netpol::Allowed(_)
        ));
        assert!(matches!(
            eval(named, &port(9100, None), None),
            Netpol::Denied(_)
        ));
        let range = pol(
            json!({"podSelector": {}, "ingress": [{"ports": [{"port": 8000, "endPort": 8100}]}]}),
        );
        assert!(matches!(
            eval(range.clone(), &port(8050, None), None),
            Netpol::Allowed(_)
        ));
        assert!(matches!(
            eval(range, &port(8200, None), None),
            Netpol::Denied(_)
        ));
        // ipBlock is not evaluated; without a source a restricted rule still admits the port
        let ip = pol(
            json!({"podSelector": {}, "ingress": [{"from": [{"ipBlock": {"cidr": "10.0.0.0/8"}}]}]}),
        );
        assert!(matches!(
            eval(ip.clone(), &port(80, None), Some(&src)),
            Netpol::Undecided(_)
        ));
        assert!(
            matches!(eval(ip, &port(80, None), None), Netpol::Allowed(m) if m.contains("from_pod"))
        );
    }
}
