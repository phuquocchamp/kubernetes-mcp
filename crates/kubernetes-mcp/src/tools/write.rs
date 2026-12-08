//! Lane C: write-tier tools. The tier is the gate; every call is dry-run first and audited.

use kubernetes_core::service::{
    watch::watch_limit,
    write::{
        ApplyIn, ApplyOut, GuardIn, GuardOut, PatchIn, PatchOut, RestartIn, RestartOut, ScaleIn,
        ScaleOut, UndoIn, UndoOut,
    },
};
use rmcp::{
    Json, RoleServer, handler::server::wrapper::Parameters, service::RequestContext, tool,
    tool_router,
};

use super::watch::{cancelled, progress_channel};
use crate::{error::ToolFailure, server::KubernetesServer};

#[tool_router(router = write_router, vis = "pub(crate)")]
impl KubernetesServer {
    #[tool(
        description = "Apply one or more YAML or JSON documents with server-side apply (field manager kubernetes-mcp, never forced). Always runs a server-side dry run first and returns a field-level diff per document (secret values hidden). dry_run=true stops there. Refuses objects managed by Argo CD, Flux or Helm (POLICY_DENIED) unless override_gitops=true, which only the user may ask for. Use apply_force only for field-owner conflicts.",
        annotations(
            title = "Apply manifest",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn resource_apply(
        &self,
        Parameters(p): Parameters<ApplyIn>,
    ) -> Result<Json<ApplyOut>, ToolFailure> {
        Ok(Json(self.core.resource_apply(&p).await?))
    }

    #[tool(
        description = "Patch one object with a JSON merge patch (patch_type merge, `patch` is an object) or a JSON patch (patch_type json, `patch` is an array of operations). Runs a dry run first and returns the field diff. expected_resource_version makes the patch fail with CONFLICT when the object changed. Refuses GitOps managed objects unless override_gitops=true. dry_run=true only plans.",
        annotations(
            title = "Patch resource",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn resource_patch(
        &self,
        Parameters(p): Parameters<PatchIn>,
    ) -> Result<Json<PatchOut>, ToolFailure> {
        Ok(Json(self.core.resource_patch(&p).await?))
    }

    #[tool(
        description = "Set the replica count of a Deployment, StatefulSet or ReplicaSet through the scale subresource. Returns the old and new count. Scaling to 0 stops the workload. dry_run=true only validates.",
        annotations(
            title = "Scale",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn scale(
        &self,
        Parameters(p): Parameters<ScaleIn>,
    ) -> Result<Json<ScaleOut>, ToolFailure> {
        Ok(Json(self.core.scale(&p).await?))
    }

    #[tool(
        description = "Restart a Deployment, StatefulSet or DaemonSet the way `kubectl rollout restart` does: sets the kubectl.kubernetes.io/restartedAt annotation on the pod template, which starts a rolling update. Follow it with rollout_watch.",
        annotations(
            title = "Rollout restart",
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn rollout_restart(
        &self,
        Parameters(p): Parameters<RestartIn>,
    ) -> Result<Json<RestartOut>, ToolFailure> {
        Ok(Json(self.core.rollout_restart(&p).await?))
    }

    #[tool(
        description = "Return a Deployment to an earlier revision (default: the one before the current), by applying that ReplicaSet's pod template. Returns the pod template diff. dry_run=true only plans. Refuses GitOps managed Deployments unless override_gitops=true. Follow it with rollout_watch.",
        annotations(
            title = "Rollout undo",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn rollout_undo(
        &self,
        Parameters(p): Parameters<UndoIn>,
    ) -> Result<Json<UndoOut>, ToolFailure> {
        Ok(Json(self.core.rollout_undo(&p).await?))
    }

    #[tool(
        description = "Change a Deployment, StatefulSet or DaemonSet (new `image`, or one `manifest` document) and guard the rollout: plans with a dry-run diff, an RBAC check and a GitOps check, applies, watches with progress, and when the rollout fails or stalls at the time bound returns the workload_diagnose result and an undo_plan (the arguments for rollout_undo). status is complete, failed, stalled or planned (dry_run). timeout_seconds default 120, at most 900.",
        annotations(
            title = "Guarded rollout",
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn rollout_guard(
        &self,
        Parameters(p): Parameters<GuardIn>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<Json<GuardOut>, ToolFailure> {
        let max = watch_limit(p.timeout_seconds);
        let (tx, drain) = progress_channel(&ctx, max);
        let res = tokio::select! {
            r = self.core.rollout_guard(&p, Some(tx)) => r,
            () = ctx.ct.cancelled() => Err(cancelled()),
        };
        let _ = drain.await;
        Ok(Json(res?))
    }
}
