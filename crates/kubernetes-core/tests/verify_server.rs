//! `verify_server` re-reads the kubeconfig. Own test binary: it sets KUBECONFIG for the process.

mod common;

use kubernetes_core::{Code, Config, Core, Plan, PlanTarget};
use wiremock::MockServer;

fn kubeconfig(server: &str) -> String {
    format!(
        "apiVersion: v1\nkind: Config\ncurrent-context: stg\nclusters:\n- name: c1\n  cluster:\n    server: {server}\ncontexts:\n- name: stg\n  context:\n    cluster: c1\n    user: u\nusers:\n- name: u\n  user: {{}}\n"
    )
}

#[tokio::test]
async fn verify_server_conflicts_when_the_kubeconfig_now_names_another_server() {
    let s = MockServer::start().await;
    common::mount_discovery(&s).await;
    let dir = std::env::temp_dir().join(format!("k8s-verify-server-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("config");
    std::fs::write(&file, kubeconfig(&s.uri())).unwrap();
    // SAFETY: this test binary has one test, so nothing else reads the environment concurrently.
    unsafe { std::env::set_var("KUBECONFIG", &file) };

    let core = Core::new(Config::from_lookup(|_| None).unwrap()).unwrap();
    let conn = core.conn(None).await.unwrap();
    let plan = |server: &str| {
        Plan::new(
            core.guard(),
            PlanTarget {
                context: "stg".into(),
                server: server.into(),
                group: "apps".into(),
                version: "v1".into(),
                kind: "Deployment".into(),
                namespace: Some("shop".into()),
                name: "api".into(),
                uid: None,
                resource_version: None,
            },
            "delete",
        )
    };
    core.verify_server(&plan(&conn.server)).await.unwrap();

    // The kubeconfig is edited after the connection was made: same process, new server.
    std::fs::write(&file, kubeconfig("https://evil.example:6443")).unwrap();
    let e = core.verify_server(&plan(&conn.server)).await.unwrap_err();
    assert!(e.is(Code::Conflict), "{e}");
    std::fs::remove_dir_all(dir).ok();
}
