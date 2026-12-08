//! Lane C: danger-tier tools. Each plans in core, asks through tools::confirm (the only
//! confirmation path), then executes the confirmed plan. Refusals are audited.

use kubernetes_core::service::danger::{
    DeleteIn, DeleteOut, DrainIn, DrainOut, ExecIn, ExecOut, ForceIn, ForceOut,
};
use rmcp::{
    Json, RoleServer, handler::server::wrapper::Parameters, service::RequestContext, tool,
    tool_router,
};

use super::confirm;
use crate::{error::ToolFailure, server::KubernetesServer};

impl KubernetesServer {
    /// Confirms `plan`; a refusal is audited before it is returned.
    async fn confirmed(
        &self,
        tool: &str,
        ctx: &RequestContext<RoleServer>,
        plan: kubernetes_core::Plan,
        flag: (bool, Option<&str>),
    ) -> Result<kubernetes_core::Confirmed<kubernetes_core::Plan>, ToolFailure> {
        match confirm(ctx, &self.core, plan.clone(), flag.0, flag.1).await {
            Ok(c) => Ok(c),
            Err(e) => {
                self.core.audit_plan_failure(tool, &plan, &e);
                Err(e.into())
            }
        }
    }
}

#[tool_router(router = danger_router, vis = "pub(crate)")]
impl KubernetesServer {
    #[tool(
        description = "Delete one object by name (never by selector). The plan lists the blast radius (pods, Services, HPAs and PDBs that select it, dependents, finalizers, PV reclaim policy, object counts of a namespace, GitOps owner, prod flag) and binds the object's uid and resourceVersion; the human confirms in a dialog by retyping the name. Without a dialog the call returns NEEDS_CONFIRMATION with the plan and its plan_hash; only after the user approved that plan, call again with the same arguments, confirm=true and plan_hash set to that hash (a missing or different hash does not confirm); never on prod contexts. Deletes with Background propagation.",
        annotations(
            title = "Delete resource",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn resource_delete(
        &self,
        Parameters(p): Parameters<DeleteIn>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<Json<DeleteOut>, ToolFailure> {
        let plan = self.core.resource_delete_plan(&p).await?;
        let c = self
            .confirmed(
                "resource_delete",
                &ctx,
                plan,
                (p.confirm, p.plan_hash.as_deref()),
            )
            .await?;
        Ok(Json(self.core.resource_delete(c).await?))
    }

    #[tool(
        description = "Cordon a node and evict its pods through the eviction API, which respects PodDisruptionBudgets. Skips DaemonSet pods, mirror pods and pods that policy protects (kube-system). The plan lists the pods to evict, the skipped ones and the PDBs that would block. Evictions blocked by a PDB are retried until timeout_seconds (default 120, at most 600) and then reported as blocked; the node stays cordoned. Confirmation as for resource_delete.",
        annotations(
            title = "Drain node",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn node_drain(
        &self,
        Parameters(p): Parameters<DrainIn>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<Json<DrainOut>, ToolFailure> {
        let plan = self.core.node_drain_plan(&p).await?;
        let c = self
            .confirmed(
                "node_drain",
                &ctx,
                plan,
                (p.confirm, p.plan_hash.as_deref()),
            )
            .await?;
        Ok(Json(self.core.node_drain(c).await?))
    }

    #[tool(
        description = "Run one read-only diagnostic command in a container. `argv` is an array, never a shell line; argv[0] must be a bare name from a fixed allowlist (env, printenv, ls, cat, head, tail, wc, ps, df, du, free, id, whoami, hostname, uname, date, pwd, nslookup, getent, dig, ping), each with a closed set of flags given as separate elements (env and printenv take no arguments); no shell, no paths, no curl, wget or nc; any other flag is refused. The confirmation shows the exact argv. Needs KUBERNETES_SENSITIVE=secrets because the command can read the container's secrets. Time limit (default 30 s, at most 120) and output cap; stdout and stderr come back wrapped as untrusted data. Confirmation as for resource_delete.",
        annotations(
            title = "Exec in pod",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn pod_exec(
        &self,
        Parameters(p): Parameters<ExecIn>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<Json<ExecOut>, ToolFailure> {
        let plan = self.core.pod_exec_plan(&p).await?;
        let c = self
            .confirmed("pod_exec", &ctx, plan, (p.confirm, p.plan_hash.as_deref()))
            .await?;
        Ok(Json(self.core.pod_exec(c).await?))
    }

    #[tool(
        description = "Server-side apply of one document with force=true, which takes over fields that other field managers own. Use only after resource_apply reported a field conflict and the user agreed to take the fields over. Shows the dry-run diff in the plan and needs confirmation as resource_delete does. Refuses GitOps managed objects unless override_gitops=true.",
        annotations(
            title = "Force apply",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn apply_force(
        &self,
        Parameters(p): Parameters<ForceIn>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<Json<ForceOut>, ToolFailure> {
        let plan = self.core.apply_force_plan(&p).await?;
        let c = self
            .confirmed(
                "apply_force",
                &ctx,
                plan,
                (p.confirm, p.plan_hash.as_deref()),
            )
            .await?;
        Ok(Json(self.core.apply_force(c).await?))
    }
}
