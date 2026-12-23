//! Shared helpers for HTTP-level tests against a mock API server.
//! Every integration test file declares `mod common;`.
#![allow(dead_code)]

use kubernetes_core::{Config, Core};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

/// Context name used by `core`.
pub const CTX: &str = "test";

/// Config from `(key, value)` pairs on top of KUBERNETES_CONTEXTS=test:danger.
pub fn config(extra: &[(&str, &str)]) -> Config {
    let mut env = vec![("KUBERNETES_CONTEXTS", "test:danger")];
    env.extend_from_slice(extra);
    Config::from_lookup(|k| {
        env.iter()
            .rev()
            .find(|(key, _)| *key == k)
            .map(|(_, v)| v.to_string())
    })
    .unwrap()
}

/// A core whose only context `test` (the pinned one) talks to the mock server.
pub fn core(server: &MockServer, extra: &[(&str, &str)]) -> Core {
    Core::for_test(config(extra), CTX, &server.uri()).unwrap()
}

pub fn input<T: serde::de::DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).unwrap()
}

/// Mounts a GET mock answering 200 with `body`.
pub async fn get_json(server: &MockServer, p: &str, body: Value) {
    Mock::given(method("GET"))
        .and(path(p))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

fn res(name: &str, kind: &str, namespaced: bool, verbs: &[&str]) -> Value {
    json!({"name": name, "singularName": "", "namespaced": namespaced, "kind": kind, "verbs": verbs})
}

/// Minimal discovery: core v1 (Pod, pods/log, Namespace, Secret, Event, Service, ConfigMap),
/// apps/v1 (Deployment, deployments/scale, ReplicaSet, StatefulSet),
/// metrics.k8s.io/v1beta1 (PodMetrics, plural "pods": the name clashes with core Pod on purpose).
/// Everything supports get, list, watch, create, update, patch, delete.
pub async fn mount_discovery(server: &MockServer) {
    let all = [
        "get", "list", "watch", "create", "update", "patch", "delete",
    ];
    get_json(
        server,
        "/api",
        json!({"kind": "APIVersions", "versions": ["v1"]}),
    )
    .await;
    get_json(
        server,
        "/api/v1",
        json!({"kind": "APIResourceList", "groupVersion": "v1", "resources": [
            res("pods", "Pod", true, &all),
            res("pods/log", "Pod", true, &["get"]),
            res("namespaces", "Namespace", false, &all),
            res("secrets", "Secret", true, &all),
            res("events", "Event", true, &all),
            res("services", "Service", true, &all),
            res("configmaps", "ConfigMap", true, &all),
        ]}),
    )
    .await;
    let group = |name: &str, version: &str| {
        json!({"name": name, "versions": [{"groupVersion": format!("{name}/{version}"), "version": version}],
            "preferredVersion": {"groupVersion": format!("{name}/{version}"), "version": version}})
    };
    get_json(
        server,
        "/apis",
        json!({"kind": "APIGroupList", "groups": [group("apps", "v1"), group("metrics.k8s.io", "v1beta1")]}),
    )
    .await;
    get_json(
        server,
        "/apis/apps/v1",
        json!({"kind": "APIResourceList", "groupVersion": "apps/v1", "resources": [
            res("deployments", "Deployment", true, &all),
            res("deployments/scale", "Scale", true, &["get", "update", "patch"]),
            res("replicasets", "ReplicaSet", true, &all),
            res("statefulsets", "StatefulSet", true, &all),
        ]}),
    )
    .await;
    get_json(
        server,
        "/apis/metrics.k8s.io/v1beta1",
        json!({"kind": "APIResourceList", "groupVersion": "metrics.k8s.io/v1beta1", "resources": [
            res("pods", "PodMetrics", true, &["get", "list"]),
        ]}),
    )
    .await;
}
