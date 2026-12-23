# Changelog

All notable changes to kubernetes-mcp (server, skill and plugin) are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-23

### Security
- Deny globs now apply to list and all-namespaces results (items are dropped and counted, never named), to the objects events are about, and to the lists behind `workload_diagnose`, `traffic_trace`, `env_diff` and the blast radius.
- A Namespace object follows the policy of its own namespace.
- Confirmation shows what runs (exec argv, params, the end of a long diff). `confirm=true` needs the `plan_hash` of the approved plan (`kx`: `--confirm --plan-hash`).
- `pod_exec` is default deny: curl, wget and nc are gone and every binary has a closed set of flags.
- The token scrubber masks `DB_PASSWORD=`, `GITHUB_TOKEN=`, `AWS_SECRET_ACCESS_KEY=`, `clientSecret:`, JSON `client_secret`, URL userinfo and PEM private keys; error details are scrubbed and raw kube error text no longer reaches the model.
- `node_drain` reads all pods of the node and reports a PodDisruptionBudget list failure in the plan.
- `verify_server` re-reads the kubeconfig; an unexpanded `${...}` in a safety setting is a CONFIG error; danger actions are audited as `started` before they run.
- API discovery uses the aggregated form (2 requests instead of one per API group and version), so the first call on a cluster with many API groups is much faster; older API servers fall back to the previous form.
- The hint of a tier denial keeps the `prod` flag in the entry it suggests.
- Documented: the write tier can run code (apply or patch of workloads), see the README safety section.

### Added
- `kubernetes-core` (no MCP types) and the `kubernetes-mcp` MCP server over stdio (rmcp 3.x), on kube 5.0.
- 24 tools in three tiers, set per context in `KUBERNETES_CONTEXTS` (the server lists the tools of the highest tier, a call is checked against its own context): read (14) `whoami`, `can_i`, `context_list`, `api_resources`, `resource_list`, `resource_get`, `events_list`, `pod_logs`, `top`, `secret_get`, `workload_diagnose`, `traffic_trace`, `env_diff`, `rollout_watch`; write (20) adds `resource_apply`, `resource_patch`, `scale`, `rollout_restart`, `rollout_undo`, `rollout_guard`; danger (24) adds `resource_delete`, `node_drain`, `pod_exec`, `apply_force`.
- Guard chain: tier of the context, sensitive level (`KUBERNETES_SENSITIVE`), the context entries, name validation, and `KUBERNETES_ALLOWED` globs over `context/namespace/group/kind/name`; writes to `kube-system` are always denied.
- Redaction of Secret values, managed fields and tokens in text; cluster text is wrapped as untrusted data; output is capped.
- Plans with blast radius for writes and danger tools; confirmation through an MCP dialog where the person retypes the object name, fails closed, and the `confirm` flag is refused on contexts with the `prod` flag.
- One setting for what the agent may do where: `KUBERNETES_CONTEXTS`, comma-separated `context:tier[:prod]` entries (the context may be a glob, the first entry that matches wins, the first entry that is not a glob is the default context). It replaces the variables for the default context, the context allow list, the prod list and the global tier; setting any of them stops the start-up with a CONFIG error that shows the replacement. Unset: only the kubeconfig current-context, read only.
- Kubeconfig discovery without `KUBECONFIG`: `~/.kube/config` plus `~/.kube/*.yaml` and `*.yml`, merged by the server; the same cluster, user or context name with different content in two files is a CONFIG error naming both files.
- `kubernetes-mcp --check` and `kx check` list the kubeconfig files read and skipped, each context with its tier, prod flag and presence in the kubeconfig, the default context and the tools, and exit non-zero on errors.
- `whoami` and `context_list` report the tier and prod flag of each context.
- JSONL audit of write and danger operations (`KUBERNETES_AUDIT_FILE`).
- Exec credential plugins (aws, gke-gcloud-auth-plugin, kubelogin) never receive the MCP stdin.
- Claude skill `kubernetes`.
- Claude Code plugin and marketplace, a launcher that downloads the release binary for the plugin version (curl, or `gh` for a private repository), checks its sha256 and caches it.
- RBAC manifests per tier in `deploy/rbac/`.
- Release workflow: binaries for macOS (arm64, x64), Linux (x64, arm64, musl via cargo-zigbuild) and Windows (x64) on each `v*` tag.
- Scripts `mcp_smoke.py` (tool lists per `KUBERNETES_CONTEXTS` value) and `elicit_test.py` (delete confirmation against a stub API server).

[Unreleased]: https://github.com/phuquocchamp/kubernetes-mcp/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/phuquocchamp/kubernetes-mcp/releases/tag/v0.1.0
