//! rollout_watch: waits for a Deployment, StatefulSet or DaemonSet rollout with a kube
//! watcher on the stream client, one progress line per observed change, completion by
//! status semantics, fail fast on ProgressDeadlineExceeded, hard time bound.

use std::time::{Duration, Instant};

use futures_util::StreamExt;
use kube::{
    Api,
    api::DynamicObject,
    runtime::{WatchStreamExt, watcher},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::json;
use tokio::sync::mpsc::UnboundedSender;

use crate::{Core, CoreError, Target, Tier, text::untrusted};

const DEFAULT_WAIT: u64 = 120;
const MAX_WAIT: u64 = 900;

/// The wait for a rollout: `timeout_seconds` clamped to 1..=900, default 120.
pub fn watch_limit(timeout_seconds: Option<u64>) -> Duration {
    Duration::from_secs(timeout_seconds.unwrap_or(DEFAULT_WAIT).clamp(1, MAX_WAIT))
}

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RolloutWatchIn {
    /// Context; default is the pinned one.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace.
    pub namespace: Option<String>,
    /// Deployment, StatefulSet or DaemonSet.
    pub kind: String,
    /// apiVersion to disambiguate, e.g. "apps/v1".
    pub api_version: Option<String>,
    pub name: String,
    /// Longest wait in seconds; default 120, at most 900.
    pub timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RolloutWatchOut {
    pub context: String,
    pub namespace: Option<String>,
    pub kind: String,
    pub name: String,
    /// "complete", "failed" (ProgressDeadlineExceeded) or "still_progressing" (the time bound passed).
    pub status: String,
    /// Last observed counts, e.g. "2/3 updated, 2 ready, 2 available, 1 old".
    pub summary: String,
    /// Condition message of a failed rollout, as untrusted cluster data.
    pub detail: Option<String>,
    /// Status changes observed while waiting.
    pub changes: u32,
    pub elapsed_seconds: u64,
    /// Arguments for the next call when the rollout still progresses.
    pub next: Option<String>,
}

/// Where a rollout stands, judged from one object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RolloutState {
    pub complete: bool,
    pub failed: bool,
    pub summary: String,
    pub detail: Option<String>,
}

fn num(v: &Value, p: &str) -> i64 {
    v.pointer(p).and_then(Value::as_i64).unwrap_or(0)
}

fn condition<'a>(v: &'a Value, kind: &str) -> Option<&'a Value> {
    v.pointer("/status/conditions")?
        .as_array()?
        .iter()
        .find(|c| c.get("type").and_then(Value::as_str) == Some(kind))
}

/// Completion by status semantics (as `kubectl rollout status`): the controller observed the
/// latest generation, every replica is updated and available, no old replica is left.
pub(crate) fn rollout_state(kind: &str, v: &Value) -> RolloutState {
    let generation = num(v, "/metadata/generation");
    let observed = num(v, "/status/observedGeneration") >= generation;
    let waiting = format!("waiting for the controller to observe generation {generation}");
    match kind {
        "Deployment" => {
            let replicas = v
                .pointer("/spec/replicas")
                .and_then(Value::as_i64)
                .unwrap_or(1);
            let (updated, total) = (
                num(v, "/status/updatedReplicas"),
                num(v, "/status/replicas"),
            );
            let (ready, available) = (
                num(v, "/status/readyReplicas"),
                num(v, "/status/availableReplicas"),
            );
            let old = (total - updated).max(0);
            let progressing = condition(v, "Progressing");
            let reason = progressing
                .and_then(|c| c.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let failed = reason == "ProgressDeadlineExceeded";
            let detail = failed
                .then(|| {
                    progressing
                        .and_then(|c| c.get("message"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .flatten();
            let summary = if observed {
                format!(
                    "{updated}/{replicas} updated, {ready} ready, {available} available, {old} old"
                )
            } else {
                waiting
            };
            let settled = progressing.is_none() || reason == "NewReplicaSetAvailable";
            RolloutState {
                complete: observed
                    && !failed
                    && settled
                    && updated >= replicas
                    && old == 0
                    && available >= replicas,
                failed,
                summary,
                detail,
            }
        }
        "StatefulSet" => {
            let replicas = v
                .pointer("/spec/replicas")
                .and_then(Value::as_i64)
                .unwrap_or(1);
            let partition = num(v, "/spec/updateStrategy/rollingUpdate/partition");
            let on_delete = v
                .pointer("/spec/updateStrategy/type")
                .and_then(Value::as_str)
                == Some("OnDelete");
            let (ready, updated) = (
                num(v, "/status/readyReplicas"),
                num(v, "/status/updatedReplicas"),
            );
            let want_updated = if on_delete {
                0
            } else {
                (replicas - partition).max(0)
            };
            let revisions_match = partition > 0
                || on_delete
                || v.pointer("/status/currentRevision") == v.pointer("/status/updateRevision");
            RolloutState {
                complete: observed
                    && ready >= replicas
                    && updated >= want_updated
                    && revisions_match,
                failed: false,
                summary: if observed {
                    format!("{updated}/{want_updated} updated, {ready}/{replicas} ready")
                } else {
                    waiting
                },
                detail: None,
            }
        }
        _ => {
            let desired = num(v, "/status/desiredNumberScheduled");
            let (updated, available) = (
                num(v, "/status/updatedNumberScheduled"),
                num(v, "/status/numberAvailable"),
            );
            let unavailable = num(v, "/status/numberUnavailable");
            RolloutState {
                complete: observed
                    && updated >= desired
                    && available >= desired
                    && unavailable == 0,
                failed: false,
                summary: if observed {
                    format!(
                        "{updated}/{desired} updated, {available} available, {unavailable} unavailable"
                    )
                } else {
                    waiting
                },
                detail: None,
            }
        }
    }
}

impl Core {
    pub async fn rollout_watch(
        &self,
        p: &RolloutWatchIn,
        progress: Option<UnboundedSender<String>>,
    ) -> Result<RolloutWatchOut, CoreError> {
        let t = self
            .obj_target(
                Tier::Read,
                p.context.as_deref(),
                p.namespace.as_deref(),
                p.api_version.as_deref(),
                &p.kind,
                &p.name,
            )
            .await?;
        self.watch_rollout(&t, watch_limit(p.timeout_seconds), progress)
            .await
    }

    /// The watch itself, also used by rollout_guard. `limit` bounds the whole call.
    pub(crate) async fn watch_rollout(
        &self,
        t: &Target,
        limit: Duration,
        progress: Option<UnboundedSender<String>>,
    ) -> Result<RolloutWatchOut, CoreError> {
        let kind = t.resolved.kind().to_owned();
        if !["Deployment", "StatefulSet", "DaemonSet"].contains(&kind.as_str()) {
            return Err(CoreError::invalid(format!(
                "rollout_watch supports Deployment, StatefulSet and DaemonSet, not {kind}"
            ))
            .hint("events_list and resource_get show the state of other kinds"));
        }
        let name = t.name_str().unwrap_or_default().to_owned();
        let ar = &t.resolved.api_resource;
        let client = t.conn.stream_client()?;
        let api: Api<DynamicObject> = match t.namespace_str() {
            Some(ns) => Api::namespaced_with(client, ns, ar),
            None => Api::all_with(client, ar),
        };
        let cfg = watcher::Config::default().fields(&format!("metadata.name={name}"));
        let mut stream = Box::pin(watcher(api, cfg).default_backoff().applied_objects());

        let start = Instant::now();
        let deadline = tokio::time::Instant::now() + limit;
        let mut changes = 0u32;
        let mut last = String::new();
        let mut state = rollout_state(&kind, &Value::Null);
        let status = loop {
            let ev = match tokio::time::timeout_at(deadline, stream.next()).await {
                Err(_) | Ok(None) => break "still_progressing",
                Ok(Some(ev)) => ev,
            };
            let obj = match ev {
                Ok(o) => o,
                Err(e) => {
                    if let Some(fatal) = fatal_watch_error(e, &t.label()) {
                        return Err(fatal);
                    }
                    continue;
                }
            };
            let v = serde_json::to_value(obj).unwrap_or(Value::Null);
            state = rollout_state(&kind, &v);
            if state.summary != last {
                changes += 1;
                last.clone_from(&state.summary);
                if let Some(tx) = &progress {
                    let _ = tx.send(format!("{kind} {name}: {}", state.summary));
                }
            }
            if state.failed {
                break "failed";
            }
            if state.complete {
                break "complete";
            }
        };
        let ns = t.namespace_str();
        Ok(RolloutWatchOut {
            context: t.context().to_owned(),
            namespace: ns.map(str::to_owned),
            kind: kind.clone(),
            name: name.clone(),
            status: status.to_owned(),
            summary: self.redactor.text(&state.summary),
            detail: state.detail.map(|d| {
                untrusted(
                    &format!("rollout_watch {kind} {name}"),
                    &self.redactor.text(&d),
                )
            }),
            changes,
            elapsed_seconds: start.elapsed().as_secs(),
            next: (status == "still_progressing").then(|| {
                format!(
                    "the rollout still runs; call rollout_watch again with {}",
                    json!({"context": t.context(), "namespace": ns, "kind": kind, "name": name,
                        "timeout_seconds": limit.as_secs()})
                )
            }),
        })
    }
}

/// A watcher error that retrying cannot fix (no access, kind gone); transient ones are left to the backoff.
fn fatal_watch_error(e: watcher::Error, what: &str) -> Option<CoreError> {
    let kube_err = match e {
        watcher::Error::InitialListFailed(e)
        | watcher::Error::WatchStartFailed(e)
        | watcher::Error::WatchFailed(e) => e,
        _ => return None,
    };
    match &kube_err {
        kube::Error::Api(s) if matches!(s.code, 401 | 403 | 404) => {
            Some(CoreError::from_kube(kube_err, what))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dep(status: serde_json::Value, replicas: i64) -> serde_json::Value {
        json!({"metadata": {"generation": 3}, "spec": {"replicas": replicas}, "status": status})
    }

    #[test]
    fn deployment_completes_only_when_fully_rolled_out() {
        let done = json!({"observedGeneration": 3, "replicas": 3, "updatedReplicas": 3,
            "readyReplicas": 3, "availableReplicas": 3, "conditions": [
            {"type": "Progressing", "status": "True", "reason": "NewReplicaSetAvailable"}]});
        assert!(rollout_state("Deployment", &dep(done, 3)).complete);
        let old = json!({"observedGeneration": 3, "replicas": 4, "updatedReplicas": 3,
            "readyReplicas": 3, "availableReplicas": 3});
        let s = rollout_state("Deployment", &dep(old, 3));
        assert!(!s.complete && s.summary.contains("1 old"), "{s:?}");
        let stale = json!({"observedGeneration": 2, "replicas": 3, "updatedReplicas": 3, "availableReplicas": 3});
        let s = rollout_state("Deployment", &dep(stale, 3));
        assert!(!s.complete && s.summary.contains("generation 3"));
        let mid = json!({"observedGeneration": 3, "replicas": 3, "updatedReplicas": 3,
            "availableReplicas": 3, "conditions": [{"type": "Progressing", "reason": "ReplicaSetUpdated"}]});
        assert!(!rollout_state("Deployment", &dep(mid, 3)).complete);
    }

    #[test]
    fn deployment_fails_fast_on_progress_deadline() {
        let st = json!({"observedGeneration": 3, "replicas": 3, "updatedReplicas": 1, "conditions": [
            {"type": "Progressing", "status": "False", "reason": "ProgressDeadlineExceeded",
             "message": "ReplicaSet api-7 has timed out progressing."}]});
        let s = rollout_state("Deployment", &dep(st, 3));
        assert!(s.failed && !s.complete);
        assert!(s.detail.unwrap().contains("timed out"));
    }

    #[test]
    fn statefulset_and_daemonset_semantics() {
        let sts = |status: serde_json::Value, partition: i64| {
            json!({"metadata": {"generation": 1}, "spec": {"replicas": 3,
                "updateStrategy": {"rollingUpdate": {"partition": partition}}}, "status": status})
        };
        let done = json!({"observedGeneration": 1, "readyReplicas": 3, "updatedReplicas": 3,
            "currentRevision": "r2", "updateRevision": "r2"});
        assert!(rollout_state("StatefulSet", &sts(done, 0)).complete);
        let mid = json!({"observedGeneration": 1, "readyReplicas": 3, "updatedReplicas": 1,
            "currentRevision": "r1", "updateRevision": "r2"});
        assert!(!rollout_state("StatefulSet", &sts(mid.clone(), 0)).complete);
        // a partitioned rollout is complete once replicas - partition are updated
        let mut part = mid;
        part["updatedReplicas"] = json!(1);
        assert!(rollout_state("StatefulSet", &sts(part, 2)).complete);

        let ds = |updated: i64, unavailable: i64| {
            json!({"metadata": {"generation": 2}, "status": {"observedGeneration": 2,
                "desiredNumberScheduled": 4, "updatedNumberScheduled": updated,
                "numberAvailable": 4 - unavailable, "numberUnavailable": unavailable}})
        };
        assert!(rollout_state("DaemonSet", &ds(4, 0)).complete);
        assert!(!rollout_state("DaemonSet", &ds(3, 0)).complete);
        assert!(!rollout_state("DaemonSet", &ds(4, 1)).complete);
    }

    #[test]
    fn wait_is_clamped() {
        assert_eq!(watch_limit(None), Duration::from_secs(120));
        assert_eq!(watch_limit(Some(0)), Duration::from_secs(1));
        assert_eq!(watch_limit(Some(99_999)), Duration::from_secs(900));
    }
}
