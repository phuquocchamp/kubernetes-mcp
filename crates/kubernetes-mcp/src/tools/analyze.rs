//! Lane B: workload_diagnose, traffic_trace, env_diff (read tier).
//! Registered by `KubernetesServer::new` by tier.

use kubernetes_core::service::{
    diagnose::{DiagnoseRequest, Diagnosis},
    diff::{EnvDiffIn, EnvDiffOut},
    trace::{TraceIn, TraceOut},
};
use rmcp::{Json, handler::server::wrapper::Parameters, tool, tool_router};

use crate::{error::ToolFailure, server::KubernetesServer};

#[tool_router(router = analyze_router, vis = "pub(crate)")]
impl KubernetesServer {
    #[tool(
        description = "Diagnose why a workload is unhealthy in one call: Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, Pod or any CRD with status conditions. Walks the owner chain to the pods and returns the verdict first (ranked findings with rule ids such as K8S-OOM-01, K8S-CRASHLOOP-01, K8S-IMGPULL-01, K8S-SCHED-01), what changed in the pod template since the previous revision, deduplicated Warning events, error lines from the worst pod's previous logs (when the server allows logs) and next steps.",
        annotations(
            title = "Diagnose a workload",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn workload_diagnose(
        &self,
        Parameters(p): Parameters<DiagnoseRequest>,
    ) -> Result<Json<Diagnosis>, ToolFailure> {
        Ok(Json(self.core.workload_diagnose(p).await?))
    }

    #[tool(
        description = "Find where traffic to a service breaks, in one call. Start at a Service, an Ingress (by name, or by host and path), or a Gateway API HTTPRoute, and walk: backend, Service and port, selector, pods, readiness, EndpointSlices, targetPort, NetworkPolicy ingress rules (static evaluation; pass from_pod or from_namespace to check a source). Returns every hop as ok, broken or skipped and the first broken hop with evidence.",
        annotations(
            title = "Trace traffic to a service",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn traffic_trace(
        &self,
        Parameters(p): Parameters<TraceIn>,
    ) -> Result<Json<TraceOut>, ToolFailure> {
        Ok(Json(self.core.traffic_trace(&p).await?))
    }

    #[tool(
        description = "Compare one workload across two to six contexts and namespaces (for example staging against prod). Compares images, replicas, env, resources, probes, referenced ConfigMap values, Secret keys (same or differs only, and only when the server allows secrets), HPA bounds and version labels, and returns a compact table of the differing fields with counts. A denied or unreachable target is reported in the result, not as a failure.",
        annotations(
            title = "Compare a workload across environments",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn env_diff(
        &self,
        Parameters(p): Parameters<EnvDiffIn>,
    ) -> Result<Json<EnvDiffOut>, ToolFailure> {
        Ok(Json(self.core.env_diff(&p).await?))
    }
}
