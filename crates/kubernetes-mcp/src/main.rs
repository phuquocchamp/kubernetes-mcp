//! `kubernetes-mcp`: MCP server over stdio for Kubernetes.
//!
//! stdout carries JSON-RPC only; all logs go to stderr. Nothing contacts a cluster at start-up.

mod error;
mod server;
mod tools;

use std::{process::ExitCode, sync::Arc};

use kubernetes_core::{Config, Core};
use rmcp::{ServiceExt, transport::stdio};
use tracing_subscriber::EnvFilter;

const HELP: &str = "kubernetes-mcp: MCP server (stdio) for Kubernetes

USAGE:
    kubernetes-mcp            serve MCP over stdin/stdout
    kubernetes-mcp --check    validate KUBERNETES_* env, show the pinned context and the tools, then exit (no cluster call)
    kubernetes-mcp --version

ENV:
    KUBECONFIG                    kubeconfig path(s), default ~/.kube/config
    KUBERNETES_CONTEXT            pinned default context, default the kubeconfig's current-context
    KUBERNETES_ALLOWED_CONTEXTS   comma-separated context globs, default only the pinned context
    KUBERNETES_PROD_CONTEXTS      comma-separated context globs; the confirm flag is refused there
    KUBERNETES_TIER               read | write | danger, default read
    KUBERNETES_SENSITIVE          none | logs | secrets, default logs
    KUBERNETES_ALLOWED            comma-separated globs over context/namespace/group/kind/name, ! prefix denies
    KUBERNETES_AUDIT_FILE         audit JSONL path, default stderr
    KUBERNETES_MAX_OUTPUT         output cap in chars, default 32000, hard cap 48000
    KUBERNETES_TIMEOUT_SECS       request timeout, default 30
    RUST_LOG                      log filter (stderr), default kubernetes_mcp=info,kubernetes_core=info";

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("kubernetes_mcp=info,kubernetes_core=info")),
        )
        .init();

    let arg = std::env::args().nth(1);
    match arg.as_deref() {
        Some("-h" | "--help") => {
            eprintln!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Some("-V" | "--version") => {
            eprintln!("kubernetes-mcp {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some("--check") | None => {}
        Some(other) => {
            eprintln!("unknown argument '{other}'\n\n{HELP}");
            return ExitCode::from(2);
        }
    }

    let core = match Config::from_env().and_then(Core::new) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!(
                "kubernetes-mcp: {e}\nRun `kubernetes-mcp --help` for the environment variables."
            );
            return ExitCode::FAILURE;
        }
    };
    for w in core.config().warnings() {
        eprintln!("kubernetes-mcp: warning: {w}");
    }
    let server = server::KubernetesServer::new(core.clone());

    if arg.as_deref() == Some("--check") {
        let ctx = match core.pinned_context().await {
            Ok(c) => c.to_owned(),
            Err(e) => format!("not resolved ({e})"),
        };
        eprintln!(
            "ok\ncontext: {ctx}\ntier: {}\nsensitive: {}\ntools: {}",
            core.tier(),
            core.guard().sensitive(),
            server.tool_names().join(", ")
        );
        return ExitCode::SUCCESS;
    }

    tracing::info!(tier = %core.tier(), "starting kubernetes-mcp on stdio");
    let service = match server.serve(stdio()).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("MCP initialisation failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    match service.waiting().await {
        Ok(reason) => {
            tracing::info!(?reason, "kubernetes-mcp stopped");
            ExitCode::SUCCESS
        }
        Err(e) => {
            tracing::error!("kubernetes-mcp stopped with error: {e}");
            ExitCode::FAILURE
        }
    }
}
