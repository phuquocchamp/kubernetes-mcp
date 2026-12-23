//! Runs the built `kx` binary. No cluster is contacted.

use std::process::{Command, Output};

use serde_json::Value;

fn kx(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kx"));
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null());
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("kx runs")
}

fn json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(bytes)))
}

#[test]
fn version_prints_json_on_stdout() {
    for args in [&["version", "--json"][..], &["version"][..]] {
        let out = kx(args, &[]);
        assert_eq!(out.status.code(), Some(0));
        let v = json(&out.stdout);
        assert_eq!(v["name"], "kx");
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert!(out.stderr.is_empty());
    }
    let out = kx(&["version", "--output", "text"], &[]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("version: "));
}

#[test]
fn check_validates_the_env_without_a_cluster() {
    let file = std::env::temp_dir().join(format!("kx-check-{}.yaml", std::process::id()));
    std::fs::write(
        &file,
        "apiVersion: v1\nkind: Config\ncurrent-context: stg\nclusters:\n- name: c\n  cluster:\n    server: https://127.0.0.1:1\ncontexts:\n- name: stg\n  context:\n    cluster: c\n    user: u\nusers:\n- name: u\n  user: {}\n",
    )
    .unwrap();
    let out = kx(
        &["check"],
        &[
            ("KUBECONFIG", file.to_str().unwrap()),
            ("KUBERNETES_CONTEXTS", "stg:write"),
        ],
    );
    std::fs::remove_file(&file).ok();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = json(&out.stdout);
    assert_eq!(v["ok"], true);
    assert_eq!(v["default_context"], "stg");
    assert_eq!(v["contexts"][0]["tier"], "write");
    assert_eq!(v["contexts"][0]["in_kubeconfig"], true);
    let cmds: Vec<&str> = v["commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(cmds.contains(&"apply") && cmds.contains(&"whoami"));
    assert!(
        !cmds.contains(&"delete"),
        "danger commands are off at tier write"
    );
}

#[test]
fn check_with_a_bad_env_is_a_config_error() {
    for (key, value) in [
        ("KUBERNETES_CONTEXTS", "stg:root"),
        ("KUBERNETES_TIER", "write"),
    ] {
        let out = kx(&["check"], &[(key, value)]);
        assert_eq!(out.status.code(), Some(8), "{key}");
        assert!(out.stdout.is_empty());
        assert_eq!(json(&out.stderr)["error"]["code"], "CONFIG");
    }
}

#[test]
fn check_fails_when_a_listed_context_is_not_in_the_kubeconfig() {
    let out = kx(
        &["check"],
        &[
            ("KUBECONFIG", "/nonexistent/kubeconfig"),
            ("KUBERNETES_CONTEXTS", "stg:write"),
        ],
    );
    assert_eq!(out.status.code(), Some(8));
    let v = json(&out.stdout);
    assert_eq!(v["ok"], false);
    assert!(!v["errors"].as_array().unwrap().is_empty());
}

#[test]
fn missing_kubeconfig_gives_an_error_envelope_and_exit_code() {
    let out = kx(
        &["whoami"],
        &[
            ("KUBECONFIG", "/nonexistent/kubeconfig"),
            ("HOME", "/nonexistent"),
        ],
    );
    assert!(out.stdout.is_empty(), "stdout carries data only");
    let v = json(&out.stderr);
    let e = &v["error"];
    assert_eq!(e["code"], "CONFIG", "{v}");
    assert_eq!(out.status.code(), Some(8));
    for key in ["message", "hint", "retryable", "details"] {
        assert!(e.get(key).is_some(), "{key} missing in {v}");
    }
}

#[test]
fn usage_errors_use_the_envelope_and_exit_2() {
    let out = kx(&["get", "deployment"], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json(&out.stderr)["error"]["code"], "INVALID_ARGUMENT");
    let out = kx(&["nonsense"], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json(&out.stderr)["error"]["code"], "INVALID_ARGUMENT");
}

#[test]
fn danger_command_is_denied_by_tier_before_any_cluster_call() {
    let out = kx(
        &["delete", "deployment", "api", "-n", "shop"],
        &[("KUBECONFIG", "/nonexistent/kubeconfig")],
    );
    // The default tier is read: either the guard or the missing kubeconfig refuses, never a plan.
    assert!(matches!(out.status.code(), Some(4 | 8)));
    assert!(out.stdout.is_empty());
}

#[test]
fn help_documents_the_exit_codes() {
    let out = kx(&["--help"], &[]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    for needle in ["NEEDS_CONFIRMATION", "POLICY_DENIED", "130", "--confirm"] {
        assert!(text.contains(needle), "{needle}");
    }
    assert!(!text.contains('\u{2014}') && !text.contains('\u{2013}') && !text.contains('\u{b7}'));
}
