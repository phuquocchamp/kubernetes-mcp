//! Foundation tests: client wiring, whoami, kind resolution and the target guard chain.
//! Copy the shape of `whoami_*` for a new tool's wiremock test.

mod common;

use common::*;
use kubernetes_core::{Code, Core, TargetReq, Tier, service::whoami::WhoamiIn};
use serde_json::json;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_partial_json, header_regex, method, path},
};

async fn mount_whoami(s: &MockServer, rules: serde_json::Value) {
    Mock::given(method("POST"))
        .and(path("/apis/authentication.k8s.io/v1/selfsubjectreviews"))
        // The user agent is set on every request.
        .and(header_regex("user-agent", r"^kubernetes-mcp/\d"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview",
            "status": {"userInfo": {"username": "alice", "uid": "u1", "groups": ["devs", "system:authenticated"]}}
        })))
        .expect(1)
        .mount(s)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
        ))
        .and(body_partial_json(json!({"spec": {"namespace": "shop"}})))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectRulesReview",
            "status": {"resourceRules": rules, "nonResourceRules": [], "incomplete": false}
        })))
        .expect(1)
        .mount(s)
        .await;
}

#[tokio::test]
async fn whoami_reports_identity_policy_and_warnings() {
    let s = MockServer::start().await;
    mount_whoami(
        &s,
        json!([
            {"verbs": ["get", "list"], "apiGroups": [""], "resources": ["secrets"]},
            {"verbs": ["impersonate"], "apiGroups": [""], "resources": ["users"]}
        ]),
    )
    .await;
    let core = core(
        &s,
        &[
            ("KUBERNETES_CONTEXTS", "test:danger:prod"),
            ("KUBERNETES_SENSITIVE", "none"),
        ],
    );
    let w = core
        .whoami(&input(json!({"namespace": "shop"})))
        .await
        .unwrap();
    assert_eq!(w.identity.as_ref().unwrap().username, "alice");
    assert_eq!(w.identity.unwrap().groups, ["devs", "system:authenticated"]);
    assert_eq!(
        (w.context.as_str(), w.pinned_context.as_str()),
        ("test", "test")
    );
    assert_eq!(w.server, s.uri());
    assert_eq!((w.tier.as_str(), w.sensitive.as_str()), ("danger", "none"));
    assert!(w.prod);
    assert_eq!(w.allowed_contexts, ["test:danger:prod"]);
    assert_eq!(w.rules_namespace, "shop");
    let all = w.warnings.join("|");
    assert!(
        all.contains("list secrets") && all.contains("impersonate"),
        "{all}"
    );
}

#[tokio::test]
async fn whoami_degrades_when_self_subject_review_is_missing() {
    let s = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/apis/authentication.k8s.io/v1/selfsubjectreviews"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404,
            "message": "the server could not find the requested resource"
        })))
        .mount(&s)
        .await;
    Mock::given(method("POST"))
        .and(path("/apis/authorization.k8s.io/v1/selfsubjectrulesreviews"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectRulesReview",
            "status": {"resourceRules": [{"verbs": ["*"], "resources": ["*"], "apiGroups": ["*"]}], "nonResourceRules": [], "incomplete": true}
        })))
        .mount(&s)
        .await;
    let w = core(&s, &[]).whoami(&WhoamiIn::default()).await.unwrap();
    assert!(w.identity.is_none());
    assert_eq!(w.rules_namespace, "default");
    assert!(w.rules_incomplete);
    let all = w.warnings.join("|");
    assert!(
        all.contains("identity unknown") && all.contains("cluster-admin"),
        "{all}"
    );
}

#[tokio::test]
async fn whoami_rejects_other_context_and_bad_namespace_without_a_request() {
    let s = MockServer::start().await;
    let core = core(&s, &[]);
    let e = core
        .whoami(&input(json!({"context": "prod-eks"})))
        .await
        .unwrap_err();
    assert!(e.is(Code::PolicyDenied), "{e}");
    let e = core
        .whoami(&input(json!({"namespace": "x --server=evil"})))
        .await
        .unwrap_err();
    assert!(e.is(Code::InvalidArgument), "{e}");
    assert!(s.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn forbidden_maps_to_an_actionable_error() {
    let s = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/apis/authentication.k8s.io/v1/selfsubjectreviews"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "Unauthorized", "code": 401,
            "message": "Unauthorized"
        })))
        .mount(&s)
        .await;
    let e = core(&s, &[])
        .whoami(&WhoamiIn::default())
        .await
        .unwrap_err();
    assert!(e.is(Code::Unauthorized), "{e}");
    assert!(e.hint.is_some());
}

#[tokio::test]
async fn resolve_kind_uses_discovery_and_prefers_core() {
    let s = MockServer::start().await;
    mount_discovery(&s).await;
    let core = core(&s, &[]);
    let conn = core.conn(None).await.unwrap();
    let pod = core.resolve_kind(&conn, None, "pods").await.unwrap();
    assert_eq!((pod.group(), pod.kind(), pod.namespaced), ("", "Pod", true));
    assert_eq!(pod.subresources, ["log"]);
    let dep = core.resolve_kind(&conn, None, "Deployment").await.unwrap();
    assert_eq!((dep.group(), dep.api_version()), ("apps", "apps/v1"));
    let ns = core
        .resolve_kind(&conn, Some("v1"), "namespace")
        .await
        .unwrap();
    assert!(!ns.namespaced);
    let metrics = core
        .resolve_kind(&conn, Some("metrics.k8s.io/v1beta1"), "pods")
        .await
        .unwrap();
    assert_eq!(metrics.kind(), "PodMetrics");
    let e = core.resolve_kind(&conn, None, "Widget").await.unwrap_err();
    assert!(e.is(Code::NotFound), "{e}");
    let e = core
        .resolve_kind(&conn, None, "pods; rm -rf")
        .await
        .unwrap_err();
    assert!(e.is(Code::InvalidArgument), "{e}");
}

#[tokio::test]
async fn target_runs_the_guard_chain() {
    let s = MockServer::start().await;
    mount_discovery(&s).await;
    let core = core(
        &s,
        &[("KUBERNETES_ALLOWED", "*/shop/**,!*/shop/*/Secret/*")],
    );
    let req = |ns, kind, name| TargetReq {
        namespace: Some(ns),
        kind,
        name: Some(name),
        ..Default::default()
    };
    let t = core
        .target(Tier::Read, &req("shop", "Deployment", "api"))
        .await
        .unwrap();
    assert_eq!(t.label(), "Deployment shop/api");
    assert_eq!(t.context(), "test");
    // a different namespace, a denied kind and a bad name are all refused
    for (ns, kind, name, code) in [
        ("billing", "Deployment", "api", Code::PolicyDenied),
        ("shop", "Secret", "db", Code::PolicyDenied),
        (
            "shop",
            "Deployment",
            "api --server=https://evil",
            Code::InvalidArgument,
        ),
    ] {
        let e = core
            .target(Tier::Read, &req(ns, kind, name))
            .await
            .unwrap_err();
        assert_eq!(e.code, code, "{ns}/{kind}/{name}: {e}");
    }
    // the built-in kube-system deny applies to write tiers only
    let open = common::core(&s, &[]);
    assert!(
        open.target(Tier::Read, &req("kube-system", "Pod", "p"))
            .await
            .is_ok()
    );
    let e = open
        .target(Tier::Write, &req("kube-system", "Pod", "p"))
        .await
        .unwrap_err();
    assert!(e.is(Code::PolicyDenied), "{e}");
    // tier above the configured one
    let read_only = common::core(&s, &[("KUBERNETES_CONTEXTS", "test:read")]);
    let e = read_only
        .target(Tier::Write, &req("shop", "Pod", "p"))
        .await
        .unwrap_err();
    assert!(e.is(Code::PolicyDenied), "{e}");
}

#[tokio::test]
async fn target_api_scopes_follow_the_kind() {
    let s = MockServer::start().await;
    mount_discovery(&s).await;
    let core = core(&s, &[]);
    let all = TargetReq {
        kind: "pods",
        all_namespaces: true,
        ..Default::default()
    };
    let t = core.target(Tier::Read, &all).await.unwrap();
    assert!(t.all_namespaces && t.namespace.is_none());
    let node = TargetReq {
        kind: "Namespace",
        name: Some("shop"),
        namespace: Some("ignored"),
        ..Default::default()
    };
    let t = core.target(Tier::Read, &node).await.unwrap();
    assert!(
        t.namespace.is_none(),
        "cluster-scoped kinds have no namespace"
    );
    let dflt = TargetReq {
        kind: "Pod",
        name: Some("p"),
        ..Default::default()
    };
    assert_eq!(
        core.target(Tier::Read, &dflt)
            .await
            .unwrap()
            .namespace_str(),
        Some("default")
    );
}

#[tokio::test]
async fn tier_is_enforced_per_context_before_any_request() {
    let (write, read) = (MockServer::start().await, MockServer::start().await);
    mount_discovery(&write).await;
    let cfg = config(&[("KUBERNETES_CONTEXTS", "local:write, tpi*:read:prod")]);
    let core = Core::for_test_contexts(cfg, &[("local", &write.uri()), ("tpi-east", &read.uri())])
        .unwrap();
    let pod = |context| TargetReq {
        context,
        namespace: Some("shop"),
        kind: "Pod",
        name: Some("p"),
        ..Default::default()
    };
    // the same server, two contexts: write passes on one and is denied on the other
    assert!(core.target(Tier::Write, &pod(None)).await.is_ok());
    let e = core
        .target(Tier::Write, &pod(Some("tpi-east")))
        .await
        .unwrap_err();
    assert!(e.is(Code::PolicyDenied), "{e}");
    let hint = e.hint.unwrap();
    assert!(
        hint.contains("KUBERNETES_CONTEXTS") && hint.contains("tpi*:read:prod"),
        "{hint}"
    );
    assert!(
        read.received_requests().await.unwrap().is_empty(),
        "the denial happens before discovery"
    );
    // a whole write tool on the read context: denied, nothing sent
    let e = core
        .scale(&input(
            json!({"context": "tpi-east", "kind": "Deployment", "name": "api", "replicas": 1}),
        ))
        .await
        .unwrap_err();
    assert!(e.is(Code::PolicyDenied), "{e}");
    assert!(read.received_requests().await.unwrap().is_empty());
    // danger is above both
    assert!(core.target(Tier::Danger, &pod(None)).await.is_err());
    // reading on the read context works
    mount_discovery(&read).await;
    assert!(
        core.target(Tier::Read, &pod(Some("tpi-east")))
            .await
            .is_ok()
    );
    assert_eq!(core.max_tier(), Tier::Write);
}

#[tokio::test]
async fn whoami_reports_the_tier_and_prod_flag_of_the_context_used() {
    let (a, b) = (MockServer::start().await, MockServer::start().await);
    for s in [&a, &b] {
        mount_whoami(s, json!([])).await;
    }
    let cfg = config(&[("KUBERNETES_CONTEXTS", "a:write, b:read:prod")]);
    let core = Core::for_test_contexts(cfg, &[("a", &a.uri()), ("b", &b.uri())]).unwrap();
    let wa = core
        .whoami(&input(json!({"namespace": "shop"})))
        .await
        .unwrap();
    assert_eq!((wa.tier.as_str(), wa.prod), ("write", false));
    let wb = core
        .whoami(&input(json!({"context": "b", "namespace": "shop"})))
        .await
        .unwrap();
    assert_eq!((wb.tier.as_str(), wb.prod), ("read", true));
}
