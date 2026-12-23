//! Kubernetes core: configuration, guard, client pool, redactor, plans, audit and the
//! services the MCP server (and later the `kx` CLI) call. It knows nothing about MCP or CLI types.

mod audit;
mod check;
mod client;
pub mod config;
pub mod error;
pub mod guard;
pub mod kubeconfig;
pub mod names;
pub mod plan;
pub mod redact;
mod resolve;
pub mod service;
mod target;
pub mod text;

use std::{sync::Arc, time::Duration};

pub use audit::{Audit, AuditEntry};
pub use check::{CheckContext, CheckReport};
pub use client::Conn;
pub use config::Config;
pub use error::{Code, CoreError};
pub use guard::{Guard, Sensitive, Tier};
pub use names::{K8sName, NsName};
pub use plan::{ConfirmPath, Confirmed, Plan, PlanTarget, needs_confirmation};
pub use redact::{Redactor, scrub};
pub use resolve::Resolved;
pub use target::{Target, TargetReq, hidden_note};
pub use text::Capped;

use client::Pool;

/// Entry point for all operations. Cheap to share behind an `Arc`.
/// Creating it reads no kubeconfig and contacts no cluster.
#[derive(Debug)]
pub struct Core {
    pub(crate) cfg: Config,
    pub(crate) guard: Guard,
    pub(crate) pool: Pool,
    pub(crate) redactor: Redactor,
    pub(crate) audit_log: Audit,
}

impl Core {
    pub fn new(cfg: Config) -> Result<Self, CoreError> {
        let pool = Pool::new(&cfg);
        Ok(Self::build(cfg, pool))
    }

    /// A core whose single context `context` talks to `url` without any kubeconfig
    /// (wiremock tests). `context` is also the pinned default context.
    pub fn for_test(cfg: Config, context: &str, url: &str) -> Result<Self, CoreError> {
        Self::for_test_contexts(cfg, &[(context, url)])
    }

    /// Like `for_test` with several `(context, url)` pairs; the first is the pinned default context.
    pub fn for_test_contexts(cfg: Config, contexts: &[(&str, &str)]) -> Result<Self, CoreError> {
        let conns = contexts
            .iter()
            .map(|(c, url)| client::conn_for_url(c, url, cfg.timeout))
            .collect::<Result<Vec<_>, _>>()?;
        let pool = Pool::with_conns(&cfg, conns);
        Ok(Self::build(cfg, pool))
    }

    fn build(cfg: Config, pool: Pool) -> Self {
        Self {
            guard: Guard::new(&cfg),
            redactor: Redactor::new(cfg.sensitive >= Sensitive::Secrets),
            audit_log: Audit::new(cfg.audit_file.clone()),
            pool,
            cfg,
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }
    /// The highest tier of any configured context: the tools registered are those up to it.
    pub fn max_tier(&self) -> Tier {
        self.guard.max_tier()
    }
    pub fn guard(&self) -> &Guard {
        &self.guard
    }
    pub fn redactor(&self) -> &Redactor {
        &self.redactor
    }
    /// Request timeout, also the upper bound for a single call that has no better bound.
    pub fn timeout(&self) -> Duration {
        self.cfg.timeout
    }

    /// The default context: the first concrete KUBERNETES_CONTEXTS entry, else the kubeconfig's current-context.
    pub async fn pinned_context(&self) -> Result<&str, CoreError> {
        self.pool.pinned().await
    }

    /// The connection for `context` (default: the pinned one) after the context guard, for reading.
    /// Created on first use; the first use records the server URL.
    pub async fn conn(&self, context: Option<&str>) -> Result<Arc<Conn>, CoreError> {
        self.conn_at(Tier::Read, context).await
    }

    /// Like `conn`, and the context's own tier must cover `tier`. Anything that changes a cluster
    /// goes through this (via `target`); no request has been sent when it fails.
    pub async fn conn_at(&self, tier: Tier, context: Option<&str>) -> Result<Arc<Conn>, CoreError> {
        let pinned = self.pinned_context().await?;
        let ctx = context
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .unwrap_or(pinned);
        self.guard.check_context(ctx, pinned)?;
        self.guard.check_tier(ctx, tier)?;
        self.pool.conn(ctx).await
    }

    /// Fails with CONFLICT when the plan was made against another API server than the one this
    /// context points at now: the server recorded on first use and, for kubeconfig contexts, the
    /// one the kubeconfig names at this moment. Call before executing a plan.
    pub async fn verify_server(&self, plan: &Plan) -> Result<(), CoreError> {
        let conn = self.conn(Some(&plan.context)).await?;
        let now = if conn.kubeconfig_backed {
            client::current_server(&plan.context)?
        } else {
            conn.server.clone()
        };
        if conn.server == plan.server && now == plan.server {
            Ok(())
        } else {
            Err(CoreError::new(
                Code::Conflict,
                "the context now points at another API server than the plan",
            )
            .hint("plan again"))
        }
    }

    /// Writes one audit line.
    pub fn audit(&self, e: &AuditEntry) {
        self.audit_log.write(e);
    }

    /// Caps `text` to KUBERNETES_MAX_OUTPUT chars; `next` tells the model how to narrow or continue.
    pub fn cap(&self, text: &str, next: Option<&str>) -> Capped {
        text::cap(text, self.cfg.max_output, next)
    }
}
