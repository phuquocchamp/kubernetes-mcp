//! Blast radius: what else a delete, drain or force apply touches. Bounded (one page per
//! list) and parallel; a part that cannot be read is reported in `warnings`, never fatal.

use std::{collections::BTreeMap, fmt::Debug};

use futures_util::FutureExt;
use k8s_openapi::{
    NamespaceResourceScope,
    api::{
        apps::v1::{DaemonSet, Deployment, ReplicaSet, StatefulSet},
        autoscaling::v2::HorizontalPodAutoscaler,
        batch::v1::{CronJob, Job},
        core::v1::{ConfigMap, PersistentVolume, PersistentVolumeClaim, Pod, Secret, Service},
        networking::v1::Ingress,
        policy::v1::PodDisruptionBudget,
    },
    apimachinery::pkg::apis::meta::v1::LabelSelector,
};
use kube::{Api, Client, Resource, api::ListParams};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::{Core, CoreError, Target, hidden_note, service::write::gitops_owner};

const PAGE: u32 = 500;
const LISTED: usize = 20;

type Labels = BTreeMap<String, String>;

/// True when `labels` satisfy `sel`. An empty selector matches everything (PDB semantics).
pub(crate) fn selector_matches(sel: &LabelSelector, labels: &Labels) -> bool {
    let eq = sel
        .match_labels
        .as_ref()
        .is_none_or(|m| m.iter().all(|(k, v)| labels.get(k) == Some(v)));
    let exprs = sel.match_expressions.as_ref().is_none_or(|es| {
        es.iter().all(|e| {
            let vals = e.values.clone().unwrap_or_default();
            let cur = labels.get(&e.key);
            match e.operator.as_str() {
                "In" => cur.is_some_and(|c| vals.contains(c)),
                "NotIn" => cur.is_none_or(|c| !vals.contains(c)),
                "Exists" => cur.is_some(),
                "DoesNotExist" => cur.is_none(),
                _ => false,
            }
        })
    });
    eq && exprs
}

/// Labels of the pods a workload creates (or of the pod itself).
fn pod_labels(kind: &str, live: &Value) -> Option<Labels> {
    let at = match kind {
        "Pod" => live.pointer("/metadata/labels"),
        "Deployment"
        | "StatefulSet"
        | "DaemonSet"
        | "ReplicaSet"
        | "Job"
        | "ReplicationController" => live.pointer("/spec/template/metadata/labels"),
        _ => None,
    }?;
    serde_json::from_value(at.clone()).ok()
}

async fn count<K>(client: Client, ns: String, label: &'static str) -> (String, Value)
where
    K: Resource<Scope = NamespaceResourceScope> + Clone + DeserializeOwned + Debug,
    K::DynamicType: Default,
{
    let api: Api<K> = Api::namespaced(client, &ns);
    let n = match api.list_metadata(&ListParams::default().limit(1)).await {
        Ok(l) => json!(l.items.len() as i64 + l.metadata.remaining_item_count.unwrap_or(0)),
        Err(_) => Value::Null,
    };
    (label.to_owned(), n)
}

/// A list result reduced to the items the policy lets the model see; errors become scrubbed text.
fn allowed_items<K: kube::ResourceExt + Clone>(
    core: &Core,
    (ctx, ns): (&str, &str),
    (group, kind): (&str, &str),
    r: Result<kube::core::ObjectList<K>, kube::Error>,
    hidden: &mut usize,
) -> Result<Vec<K>, String> {
    r.map_err(|e| CoreError::from_kube(e, kind).message)
        .map(|l| {
            let (kept, h) = core.filter_allowed(ctx, (group, kind), ns, l.items);
            *hidden += h;
            kept
        })
}

impl Core {
    /// Everything a human should see before approving a destructive change to `live`.
    /// `live` is the raw object (managedFields still present, for GitOps detection).
    pub async fn blast_radius(&self, t: &Target, live: &Value) -> Value {
        let client = t.conn.client();
        let kind = t.resolved.kind();
        let mut out = json!({
            "target": t.label(),
            "context": t.context(),
            "is_prod": self.guard.is_prod(t.context()),
            "finalizers": live.pointer("/metadata/finalizers").cloned().unwrap_or(json!([])),
            "owner_references": owners(live),
            "gitops": gitops_owner(live),
        });
        let mut warnings: Vec<String> = vec![];
        let ns = t.namespace_str().unwrap_or_default().to_owned();

        if kind == "Namespace" {
            let ns_name = t.name_str().unwrap_or_default().to_owned();
            out["object_counts"] = namespace_counts(&client, &ns_name).await;
        } else if kind == "PersistentVolumeClaim" {
            out["volume"] = self.pvc_volume(&client, live, &mut warnings).await;
        } else if kind == "Node" {
            let name = t.name_str().unwrap_or_default();
            let lp = ListParams::default()
                .fields(&format!("spec.nodeName={name}"))
                .limit(PAGE);
            match Api::<Pod>::all(client.clone()).list(&lp).await {
                Ok(l) => {
                    let (pods, hidden) = self.filter_allowed(t.context(), ("", "Pod"), "", l.items);
                    out["pods_on_node"] = json!(pods.len());
                    if let Some(n) = hidden_note(hidden) {
                        warnings.push(format!("pods on node: {n}"));
                    }
                }
                Err(e) => warnings.push(format!(
                    "pods on node unavailable: {}",
                    CoreError::from_kube(e, "Pod list").message
                )),
            }
        } else if !ns.is_empty() {
            let labels = pod_labels(kind, live);
            let lp = ListParams::default().limit(PAGE);
            let svc_api = Api::<Service>::namespaced(client.clone(), &ns);
            let hpa_api = Api::<HorizontalPodAutoscaler>::namespaced(client.clone(), &ns);
            let pdb_api = Api::<PodDisruptionBudget>::namespaced(client.clone(), &ns);
            let pod_api = Api::<Pod>::namespaced(client.clone(), &ns);
            let rs_api = Api::<ReplicaSet>::namespaced(client.clone(), &ns);
            let (svcs, hpas, pdbs, pods, rss) = tokio::join!(
                svc_api.list(&lp),
                hpa_api.list(&lp),
                pdb_api.list(&lp),
                pod_api.list(&lp),
                rs_api.list(&lp),
            );
            let ctx = t.context();
            // Only objects the policy lets the model see are listed; the rest is counted.
            let mut hidden = 0;
            let svcs = allowed_items(self, (ctx, &ns), ("", "Service"), svcs, &mut hidden);
            let hpas = allowed_items(
                self,
                (ctx, &ns),
                ("autoscaling", "HorizontalPodAutoscaler"),
                hpas,
                &mut hidden,
            );
            let pdbs = allowed_items(
                self,
                (ctx, &ns),
                ("policy", "PodDisruptionBudget"),
                pdbs,
                &mut hidden,
            );
            let pods = allowed_items(self, (ctx, &ns), ("", "Pod"), pods, &mut hidden);
            let rss = allowed_items(self, (ctx, &ns), ("apps", "ReplicaSet"), rss, &mut hidden);
            if let Some(n) = hidden_note(hidden) {
                warnings.push(n);
            }
            let mut note =
                |what: &str, e: &String| warnings.push(format!("{what} unavailable: {e}"));
            if let Some(labels) = &labels {
                match &svcs {
                    Ok(l) => {
                        let names: Vec<String> = l
                            .iter()
                            .filter(|s| {
                                s.spec
                                    .as_ref()
                                    .and_then(|p| p.selector.as_ref())
                                    .is_some_and(|sel| {
                                        !sel.is_empty()
                                            && sel.iter().all(|(k, v)| labels.get(k) == Some(v))
                                    })
                            })
                            .map(|s| s.metadata.name.clone().unwrap_or_default())
                            .collect();
                        out["services"] = json!(names);
                    }
                    Err(e) => note("services", e),
                }
                match &pdbs {
                    Ok(l) => {
                        let v: Vec<Value> = l                            .iter()
                            .filter(|p| {
                                p.spec
                                    .as_ref()
                                    .and_then(|s| s.selector.as_ref())
                                    .is_some_and(|sel| selector_matches(sel, labels))
                            })
                            .map(|p| {
                                json!({
                                    "name": p.metadata.name,
                                    "disruptions_allowed": p.status.as_ref().map(|s| s.disruptions_allowed),
                                })
                            })
                            .collect();
                        out["pdbs"] = json!(v);
                    }
                    Err(e) => note("pdbs", e),
                }
            }
            match &hpas {
                Ok(l) => {
                    let name = t.name_str().unwrap_or_default();
                    let v: Vec<Value> = l
                        .iter()
                        .filter(|h| {
                            h.spec.scale_target_ref.kind == kind
                                && h.spec.scale_target_ref.name == name
                        })
                        .map(|h| {
                            json!({"name": h.metadata.name,
                            "min": h.spec.min_replicas,
                            "max": h.spec.max_replicas})
                        })
                        .collect();
                    out["hpas"] = json!(v);
                }
                Err(e) => note("hpas", e),
            }
            let uid = live.pointer("/metadata/uid").and_then(Value::as_str);
            let mut dependents: Vec<String> = vec![];
            match &pods {
                Ok(l) => {
                    let selector: Option<LabelSelector> = live
                        .pointer("/spec/selector")
                        .and_then(|s| serde_json::from_value(s.clone()).ok());
                    let matching: Vec<&Pod> = l
                        .iter()
                        .filter(|p| {
                            let pl = p.metadata.labels.clone().unwrap_or_default();
                            if kind == "Pod" {
                                p.metadata.uid.as_deref() == uid
                            } else {
                                selector.as_ref().is_some_and(|s| selector_matches(s, &pl))
                            }
                        })
                        .collect();
                    out["pods"] = json!({
                        "count": matching.len(),
                        "names": matching.iter().take(LISTED)
                            .map(|p| p.metadata.name.clone().unwrap_or_default()).collect::<Vec<_>>(),
                    });
                    dependents.extend(
                        l.iter()
                            .filter(|p| owned_by(p.metadata.owner_references.as_deref(), uid))
                            .map(|p| {
                                format!("Pod/{}", p.metadata.name.clone().unwrap_or_default())
                            }),
                    );
                }
                Err(e) => note("pods", e),
            }
            match &rss {
                Ok(l) => dependents.extend(
                    l.iter()
                        .filter(|r| owned_by(r.metadata.owner_references.as_deref(), uid))
                        .map(|r| {
                            format!("ReplicaSet/{}", r.metadata.name.clone().unwrap_or_default())
                        }),
                ),
                Err(e) => note("replicasets", e),
            }
            if kind != "Pod" && !dependents.is_empty() {
                dependents.truncate(LISTED);
                out["dependents"] = json!(dependents);
                out["propagation"] = json!(
                    "Background: the delete returns at once and the garbage collector removes the dependents afterwards"
                );
            }
        }
        if !warnings.is_empty() {
            out["warnings"] = json!(warnings);
        }
        out
    }

    async fn pvc_volume(&self, client: &Client, live: &Value, warnings: &mut Vec<String>) -> Value {
        let Some(pv) = live.pointer("/spec/volumeName").and_then(Value::as_str) else {
            return json!({"bound": false});
        };
        match Api::<PersistentVolume>::all(client.clone())
            .get_opt(pv)
            .await
        {
            Ok(Some(v)) => json!({
                "bound": true,
                "pv": pv,
                "reclaim_policy": v.spec.and_then(|s| s.persistent_volume_reclaim_policy),
            }),
            Ok(None) => json!({"bound": true, "pv": pv, "reclaim_policy": null}),
            Err(e) => {
                warnings.push(format!(
                    "persistent volume unavailable: {}",
                    CoreError::from_kube(e, "PersistentVolume").message
                ));
                json!({"bound": true, "pv": pv})
            }
        }
    }
}

fn owners(live: &Value) -> Vec<String> {
    live.pointer("/metadata/ownerReferences")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|o| {
                    format!(
                        "{}/{}",
                        o.get("kind").and_then(Value::as_str).unwrap_or("?"),
                        o.get("name").and_then(Value::as_str).unwrap_or("?")
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn owned_by(
    refs: Option<&[k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference]>,
    uid: Option<&str>,
) -> bool {
    uid.is_some() && refs.is_some_and(|r| r.iter().any(|o| Some(o.uid.as_str()) == uid))
}

async fn namespace_counts(client: &Client, ns: &str) -> Value {
    let c = |ns: &str| (client.clone(), ns.to_owned());
    let futs = vec![
        {
            let (cl, n) = c(ns);
            count::<Pod>(cl, n, "pods").boxed()
        },
        {
            let (cl, n) = c(ns);
            count::<Service>(cl, n, "services").boxed()
        },
        {
            let (cl, n) = c(ns);
            count::<ConfigMap>(cl, n, "configmaps").boxed()
        },
        {
            let (cl, n) = c(ns);
            count::<Secret>(cl, n, "secrets").boxed()
        },
        {
            let (cl, n) = c(ns);
            count::<Deployment>(cl, n, "deployments").boxed()
        },
        {
            let (cl, n) = c(ns);
            count::<StatefulSet>(cl, n, "statefulsets").boxed()
        },
        {
            let (cl, n) = c(ns);
            count::<DaemonSet>(cl, n, "daemonsets").boxed()
        },
        {
            let (cl, n) = c(ns);
            count::<Job>(cl, n, "jobs").boxed()
        },
        {
            let (cl, n) = c(ns);
            count::<CronJob>(cl, n, "cronjobs").boxed()
        },
        {
            let (cl, n) = c(ns);
            count::<PersistentVolumeClaim>(cl, n, "persistentvolumeclaims").boxed()
        },
        {
            let (cl, n) = c(ns);
            count::<Ingress>(cl, n, "ingresses").boxed()
        },
    ];
    Value::Object(
        futures_util::future::join_all(futs)
            .await
            .into_iter()
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelectorRequirement;

    fn labels(p: &[(&str, &str)]) -> Labels {
        p.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn selectors_match_like_kubernetes() {
        let l = labels(&[("app", "api"), ("tier", "web")]);
        let eq = LabelSelector {
            match_labels: Some(labels(&[("app", "api")])),
            ..Default::default()
        };
        assert!(selector_matches(&eq, &l));
        assert!(selector_matches(&LabelSelector::default(), &l));
        let ne = LabelSelector {
            match_labels: Some(labels(&[("app", "other")])),
            ..Default::default()
        };
        assert!(!selector_matches(&ne, &l));
        let expr = |op: &str, vals: &[&str]| LabelSelector {
            match_expressions: Some(vec![LabelSelectorRequirement {
                key: "tier".into(),
                operator: op.into(),
                values: Some(vals.iter().map(|s| s.to_string()).collect()),
            }]),
            ..Default::default()
        };
        assert!(selector_matches(&expr("In", &["web", "db"]), &l));
        assert!(!selector_matches(&expr("NotIn", &["web"]), &l));
        assert!(selector_matches(&expr("Exists", &[]), &l));
        assert!(!selector_matches(&expr("DoesNotExist", &[]), &l));
    }

    #[test]
    fn pod_labels_come_from_the_template_for_workloads() {
        let d = json!({"spec": {"template": {"metadata": {"labels": {"app": "api"}}}}});
        assert_eq!(pod_labels("Deployment", &d).unwrap()["app"], "api");
        assert!(pod_labels("ConfigMap", &d).is_none());
        let p = json!({"metadata": {"labels": {"app": "x"}}});
        assert_eq!(pod_labels("Pod", &p).unwrap()["app"], "x");
    }
}
