//! First use fails with CONFIG when KUBERNETES_CONTEXTS names a context the kubeconfig lacks, or
//! has only globs and no default. Own test binary: it sets KUBECONFIG for the process.

use kubernetes_core::{Code, Config, Core};

const KUBECONFIG: &str = "apiVersion: v1\nkind: Config\ncurrent-context: stg\nclusters:\n- name: c1\n  cluster:\n    server: https://127.0.0.1:1\ncontexts:\n- name: stg\n  context:\n    cluster: c1\n    user: u\nusers:\n- name: u\n  user: {}\n";

fn core(contexts: &str) -> Core {
    let cfg =
        Config::from_lookup(|k| (k == "KUBERNETES_CONTEXTS").then(|| contexts.to_owned())).unwrap();
    Core::new(cfg).unwrap()
}

#[tokio::test]
async fn first_use_checks_the_listed_contexts_against_the_kubeconfig() {
    let dir = std::env::temp_dir().join(format!("k8s-unknown-ctx-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("config");
    std::fs::write(&file, KUBECONFIG).unwrap();
    // SAFETY: this test binary has one test, so nothing else reads the environment concurrently.
    unsafe { std::env::set_var("KUBECONFIG", &file) };

    let e = core("ghost:write, stg:read").conn(None).await.unwrap_err();
    assert!(e.is(Code::Config), "{e}");
    assert!(e.message.contains("ghost:write"), "{e}");

    let e = core("kind-*:write").conn(None).await.unwrap_err();
    assert!(e.is(Code::Config), "{e}");
    assert!(e.hint.unwrap().contains("list a concrete context first"));

    // a glob that matches the current-context gives the default; unset means the current-context
    assert_eq!(core("st*:read").pinned_context().await.unwrap(), "stg");
    assert_eq!(core("").pinned_context().await.unwrap(), "stg");
    // a concrete first entry is the default whatever the current-context is
    assert_eq!(
        core("stg:write, x*:read").pinned_context().await.unwrap(),
        "stg"
    );
    std::fs::remove_dir_all(dir).ok();
}
