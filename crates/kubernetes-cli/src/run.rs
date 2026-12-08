//! Runs a request against the core. Every command calls exactly one core operation
//! (danger commands: its plan, the confirmation, then the operation).

use kubernetes_core::{Confirmed, Core, CoreError, Plan, Tier};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

use crate::{
    confirm::{self, Ask},
    req::{Danger, Req},
};

/// Every command that reaches the cluster, with the lowest tier that registers it.
pub const COMMANDS: [(&str, Tier); 24] = [
    ("whoami", Tier::Read),
    ("can-i", Tier::Read),
    ("contexts", Tier::Read),
    ("api-resources", Tier::Read),
    ("get", Tier::Read),
    ("list", Tier::Read),
    ("events", Tier::Read),
    ("logs", Tier::Read),
    ("top", Tier::Read),
    ("secret", Tier::Read),
    ("diagnose", Tier::Read),
    ("trace", Tier::Read),
    ("diff", Tier::Read),
    ("rollout watch", Tier::Read),
    ("apply", Tier::Write),
    ("patch", Tier::Write),
    ("scale", Tier::Write),
    ("rollout restart", Tier::Write),
    ("rollout undo", Tier::Write),
    ("rollout guard", Tier::Write),
    ("delete", Tier::Danger),
    ("drain", Tier::Danger),
    ("exec", Tier::Danger),
    ("apply-force", Tier::Danger),
];

fn val<T: Serialize>(r: Result<T, CoreError>) -> Result<Value, CoreError> {
    let out = r?;
    serde_json::to_value(out)
        .map_err(|e| CoreError::upstream(format!("cannot serialize the result: {e}")))
}

/// Progress lines go to stderr as they arrive; stdout stays for the final result.
fn progress() -> (UnboundedSender<String>, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = unbounded_channel::<String>();
    let drain = tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            eprintln!("{line}");
        }
    });
    (tx, drain)
}

/// The plan has been made; now the confirmation. A refusal is audited like the MCP adapter does.
fn confirmed(
    core: &Core,
    tool: &str,
    plan: Plan,
    flag: (bool, Option<&str>),
    ask: Option<Ask<'_>>,
) -> Result<Confirmed<Plan>, CoreError> {
    confirm::decide(core.guard(), plan.clone(), flag, ask).inspect_err(|e| {
        core.audit_plan_failure(tool, &plan, e);
    })
}

pub async fn run(core: &Core, req: Req, prompt: bool) -> Result<Value, CoreError> {
    let ask: Option<Ask<'_>> = prompt.then_some(&confirm::ask_on_terminal);
    match req {
        Req::Whoami(p) => val(core.whoami(&p).await),
        Req::CanI(p) => val(core.can_i(&p).await),
        Req::Contexts(p) => val(core.context_list(&p).await),
        Req::ApiResources(p) => val(core.api_resources(&p).await),
        Req::Get(p) => val(core.resource_get(&p).await),
        Req::List(p) => val(core.resource_list(&p).await),
        Req::Events(p) => val(core.events_list(&p).await),
        Req::Logs(p) => val(core.pod_logs(&p).await),
        Req::Top(p) => val(core.top(&p).await),
        Req::Secret(p) => val(core.secret_get(&p).await),
        Req::Diagnose(p) => val(core.workload_diagnose(p).await),
        Req::Trace(p) => val(core.traffic_trace(&p).await),
        Req::Diff(p) => val(core.env_diff(&p).await),
        Req::RolloutWatch(p) => {
            let (tx, drain) = progress();
            let r = core.rollout_watch(&p, Some(tx)).await;
            let _ = drain.await;
            val(r)
        }
        Req::RolloutGuard(p) => {
            let (tx, drain) = progress();
            let r = core.rollout_guard(&p, Some(tx)).await;
            let _ = drain.await;
            val(r)
        }
        Req::RolloutRestart(p) => val(core.rollout_restart(&p).await),
        Req::RolloutUndo(p) => val(core.rollout_undo(&p).await),
        Req::Apply(p) => val(core.resource_apply(&p).await),
        Req::Patch(p) => val(core.resource_patch(&p).await),
        Req::Scale(p) => val(core.scale(&p).await),
        Req::Delete(Danger {
            input: p,
            confirm,
            plan_hash,
        }) => {
            let plan = core.resource_delete_plan(&p).await?;
            let c = confirmed(
                core,
                "resource_delete",
                plan,
                (confirm, plan_hash.as_deref()),
                ask,
            )?;
            val(core.resource_delete(c).await)
        }
        Req::Drain(Danger {
            input: p,
            confirm,
            plan_hash,
        }) => {
            let plan = core.node_drain_plan(&p).await?;
            let c = confirmed(
                core,
                "node_drain",
                plan,
                (confirm, plan_hash.as_deref()),
                ask,
            )?;
            val(core.node_drain(c).await)
        }
        Req::Exec(Danger {
            input: p,
            confirm,
            plan_hash,
        }) => {
            let plan = core.pod_exec_plan(&p).await?;
            let c = confirmed(core, "pod_exec", plan, (confirm, plan_hash.as_deref()), ask)?;
            val(core.pod_exec(c).await)
        }
        Req::ApplyForce(Danger {
            input: p,
            confirm,
            plan_hash,
        }) => {
            let plan = core.apply_force_plan(&p).await?;
            let c = confirmed(
                core,
                "apply_force",
                plan,
                (confirm, plan_hash.as_deref()),
                ask,
            )?;
            val(core.apply_force(c).await)
        }
    }
}

/// `kx check`: validates the environment, contacts no cluster.
pub async fn check(core: &Core) -> Value {
    let (context, context_error) = match core.pinned_context().await {
        Ok(c) => (Some(c.to_owned()), None),
        Err(e) => (None, Some(e.message)),
    };
    let cfg = core.config();
    let commands: Vec<&str> = COMMANDS
        .iter()
        .filter(|(_, t)| *t <= core.tier())
        .map(|(n, _)| *n)
        .collect();
    json!({
        "ok": true,
        "context": context,
        "context_error": context_error,
        "tier": core.tier().to_string(),
        "sensitive": core.guard().sensitive().to_string(),
        "allowed_contexts": cfg.allowed_contexts,
        "prod_contexts": cfg.prod_contexts,
        "audit_file": cfg.audit_file,
        "commands": commands,
        "warnings": cfg.warnings(),
    })
}
