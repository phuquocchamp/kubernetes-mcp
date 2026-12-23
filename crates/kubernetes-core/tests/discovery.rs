//! Aggregated discovery (2 requests) and the fallback for API servers without it.

mod common;

use common::{core, mount_discovery};
use kubernetes_core::Code;
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, Request, ResponseTemplate,
    matchers::{method, path},
};

fn wants_aggregated(r: &Request) -> bool {
    r.headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("as=APIGroupDiscoveryList"))
}

/// Answers the aggregated form of `p`, ahead of the mocks of `mount_discovery`.
async fn aggregated(server: &MockServer, p: &str, response: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(p))
        .and(wants_aggregated)
        .respond_with(response)
        .with_priority(1)
        .mount(server)
        .await;
}

fn list(group: &str, resources: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "kind": "APIGroupDiscoveryList", "apiVersion": "apidiscovery.k8s.io/v2", "metadata": {},
        "items": [{"metadata": {"name": group}, "versions": [{"version": "v1", "resources": resources}]}]
    }))
}

async fn paths(server: &MockServer) -> Vec<String> {
    let mut p: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| r.url.path().to_owned())
        .collect();
    p.sort();
    p
}

#[tokio::test]
async fn aggregated_discovery_takes_two_requests() {
    let server = MockServer::start().await;
    aggregated(
        &server,
        "/apis",
        list(
            "apps",
            json!([{"resource": "deployments", "scope": "Namespaced", "verbs": ["get", "list"],
                "responseKind": {"group": "apps", "version": "v1", "kind": "Deployment"},
                "subresources": [{"subresource": "scale", "verbs": ["get"],
                    "responseKind": {"group": "autoscaling", "version": "v1", "kind": "Scale"}}]}]),
        ),
    )
    .await;
    aggregated(
        &server,
        "/api",
        list(
            "",
            json!([{"resource": "namespaces", "scope": "Cluster", "verbs": ["get"],
                "responseKind": {"group": "", "version": "v1", "kind": "Namespace"}}]),
        ),
    )
    .await;
    let core = core(&server, &[]);
    let conn = core.conn(None).await.unwrap();
    let d = core.resolve_kind(&conn, None, "Deployment").await.unwrap();
    assert_eq!((d.api_version(), d.namespaced), ("apps/v1", true));
    assert_eq!(d.subresources, ["scale"]);
    assert_eq!(d.operations, ["get", "list"]);
    let n = core.resolve_kind(&conn, None, "namespaces").await.unwrap();
    assert_eq!((n.api_version(), n.namespaced), ("v1", false));
    assert_eq!(paths(&server).await, ["/api", "/apis"]);
}

#[tokio::test]
async fn falls_back_when_aggregated_discovery_is_not_served() {
    // 406, and an older server that ignores the Accept header
    for not_acceptable in [true, false] {
        let server = MockServer::start().await;
        mount_discovery(&server).await;
        if not_acceptable {
            aggregated(&server, "/apis", ResponseTemplate::new(406)).await;
        }
        let core = core(&server, &[]);
        let conn = core.conn(None).await.unwrap();
        let d = core.resolve_kind(&conn, None, "Deployment").await.unwrap();
        assert_eq!((d.api_version(), d.namespaced), ("apps/v1", true));
        assert_eq!(d.subresources, ["scale"]);
    }
}

#[tokio::test]
async fn other_errors_are_not_retried() {
    let server = MockServer::start().await;
    aggregated(&server, "/apis", ResponseTemplate::new(401)).await;
    let core = core(&server, &[]);
    let conn = core.conn(None).await.unwrap();
    let e = core
        .resolve_kind(&conn, None, "Deployment")
        .await
        .unwrap_err();
    assert!(e.is(Code::Unauthorized), "{e}");
    assert_eq!(paths(&server).await, ["/apis"]);
}
