//! Lane C: rollout_watch (read tier).

use std::time::{Duration, Instant};

use kubernetes_core::{
    Code, CoreError,
    service::watch::{RolloutWatchIn, RolloutWatchOut, watch_limit},
};
use rmcp::{
    Json, RoleServer, handler::server::wrapper::Parameters, model::ProgressNotificationParam,
    service::RequestContext, tool, tool_router,
};
use tokio::{sync::mpsc::UnboundedSender, task::JoinHandle};

use crate::{error::ToolFailure, server::KubernetesServer};

/// Forwards each line sent on the channel as one progress notification, in order, through one
/// task. Without a progress token from the client the lines are dropped. `max` is the total.
pub(super) fn progress_channel(
    ctx: &RequestContext<RoleServer>,
    max: Duration,
) -> (UnboundedSender<String>, JoinHandle<()>) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let (peer, token, t0) = (
        ctx.peer.clone(),
        ctx.meta.get_progress_token(),
        Instant::now(),
    );
    let drain = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if let Some(tok) = &token {
                let param = ProgressNotificationParam::new(tok.clone(), t0.elapsed().as_secs_f64())
                    .with_total(max.as_secs_f64())
                    .with_message(msg);
                let _ = peer.notify_progress(param).await;
            }
        }
    });
    (tx, drain)
}

pub(super) fn cancelled() -> CoreError {
    CoreError::new(Code::Cancelled, "the client cancelled the call")
}

#[tool_router(router = watch_router, vis = "pub(crate)")]
impl KubernetesServer {
    #[tool(
        description = "Wait for a Deployment, StatefulSet or DaemonSet rollout to finish. Sends progress per change and returns when the rollout is complete (all replicas updated and available, no old replicas), fails fast on ProgressDeadlineExceeded (status failed), or at the time bound (status still_progressing, with `next` holding the arguments to continue). timeout_seconds default 120, at most 900.",
        annotations(
            title = "Watch rollout",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn rollout_watch(
        &self,
        Parameters(p): Parameters<RolloutWatchIn>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<Json<RolloutWatchOut>, ToolFailure> {
        let max = watch_limit(p.timeout_seconds);
        let (tx, drain) = progress_channel(&ctx, max);
        let res = tokio::select! {
            r = self.core.rollout_watch(&p, Some(tx)) => r,
            () = ctx.ct.cancelled() => Err(cancelled()),
        };
        let _ = drain.await;
        Ok(Json(res?))
    }
}
