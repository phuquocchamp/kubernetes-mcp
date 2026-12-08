//! One module per tier group. Each defines a named router; `KubernetesServer::new` sums them by tier.
//! Tools are registered without touching a cluster.

mod analyze;
mod danger;
mod read;
mod watch;
mod write;

use kubernetes_core::{Confirmed, Core, CoreError, Plan, needs_confirmation};
use rmcp::{
    RoleServer,
    service::{ElicitationError, ElicitationMode, RequestContext},
};
use schemars::JsonSchema;
use serde::Deserialize;

/// The server is capped below 2026-07-28, so only the client capability matters.
pub(crate) fn can_elicit(ctx: &RequestContext<RoleServer>) -> bool {
    ctx.peer
        .supported_elicitation_modes()
        .contains(&ElicitationMode::Form)
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ConfirmName {
    /// Retype the object name exactly to approve; anything else declines.
    name: String,
}

rmcp::elicit_safe!(ConfirmName);

/// The one confirmation path for write and danger tools (lane C must not write its own).
/// With a dialog the human is asked even when `flag` (the agent's confirm=true) is set,
/// and must retype the object name. A broken dialog fails closed. Without a dialog the
/// flag is accepted only outside prod contexts and only with the plan's own hash
/// (`Confirmed::by_flag` enforces both).
pub(crate) async fn confirm(
    ctx: &RequestContext<RoleServer>,
    core: &Core,
    plan: Plan,
    flag: bool,
    plan_hash: Option<&str>,
) -> Result<Confirmed<Plan>, CoreError> {
    if can_elicit(ctx) {
        match ctx.peer.elicit::<ConfirmName>(plan.prompt()).await {
            Ok(Some(c)) if c.name.trim() == plan.confirm_token() => Ok(Confirmed::by_dialog(plan)),
            Ok(Some(_)) => Err(CoreError::denied(format!(
                "the retyped name did not match; {} of {} was not approved",
                plan.action,
                plan.target_label()
            ))
            .hint("do not retry; ask the user what to do instead")),
            Ok(None) | Err(ElicitationError::UserDeclined | ElicitationError::UserCancelled) => {
                Err(CoreError::denied(format!(
                    "the user declined {} of {}",
                    plan.action,
                    plan.target_label()
                ))
                .hint("do not retry; ask the user what to do instead"))
            }
            // Fail closed: a broken dialog never falls back to the agent's flag.
            Err(e) => Err(needs_confirmation(
                &plan,
                &format!("the dialog failed: {e}"),
            )),
        }
    } else if flag {
        Confirmed::by_flag(plan, core.guard(), plan_hash)
    } else {
        Err(needs_confirmation(
            &plan,
            "the client cannot show a confirmation dialog",
        ))
    }
}
