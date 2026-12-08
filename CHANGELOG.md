# Changelog

All notable changes to kubernetes-mcp (server, skill and plugin) are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- Deny globs now apply to list and all-namespaces results (items are dropped and counted, never named), to the objects events are about, and to the lists behind `workload_diagnose`, `traffic_trace`, `env_diff` and the blast radius.
- A Namespace object follows the policy of its own namespace.
- Confirmation shows what runs (exec argv, params, the end of a long diff). `confirm=true` needs the `plan_hash` of the approved plan (`kx`: `--confirm --plan-hash`).
- `pod_exec` is default deny: curl, wget and nc are gone and every binary has a closed set of flags.
- The token scrubber masks `DB_PASSWORD=`, `GITHUB_TOKEN=`, `AWS_SECRET_ACCESS_KEY=`, `clientSecret:`, JSON `client_secret`, URL userinfo and PEM private keys; error details are scrubbed and raw kube error text no longer reaches the model.
- `node_drain` reads all pods of the node and reports a PodDisruptionBudget list failure in the plan.
- `verify_server` re-reads the kubeconfig; an unexpanded `${...}` in a safety setting is a CONFIG error; danger actions are audited as `started` before they run.
- Documented: the write tier can run code (apply or patch of workloads), see the README safety section.

### Added
- `kubernetes-core` (no MCP types) and the `kubernetes-mcp` MCP server over stdio (rmcp 3.x), on kube 5.0.
- 24 tools in three tiers (`KUBERNETES_TIER`): read (14) `whoami`, `can_i`, `context_list`, `api_resources`, `resource_list`, `resource_get`, `events_list`, `pod_logs`, `top`, `secret_get`, `workload_diagnose`, `traffic_trace`, `env_diff`, `rollout_watch`; write (20) adds `resource_apply`, `resource_patch`, `scale`, `rollout_restart`, `rollout_undo`, `rollout_guard`; danger (24) adds `resource_delete`, `node_drain`, `pod_exec`, `apply_force`.
- Guard chain: tier, sensitive level (`KUBERNETES_SENSITIVE`), context allow list, name validation, and `KUBERNETES_ALLOWED` globs over `context/namespace/group/kind/name`; writes to `kube-system` are always denied.
- Redaction of Secret values, managed fields and tokens in text; cluster text is wrapped as untrusted data; output is capped.
- Plans with blast radius for writes and danger tools; confirmation through an MCP dialog where the person retypes the object name, fails closed, and the `confirm` flag is refused on `KUBERNETES_PROD_CONTEXTS`.
- JSONL audit of write and danger operations (`KUBERNETES_AUDIT_FILE`).
- Exec credential plugins (aws, gke-gcloud-auth-plugin, kubelogin) never receive the MCP stdin.
- Claude skill `kubernetes`.
- Claude Code plugin and marketplace, a launcher that downloads the release binary for the plugin version (curl, or `gh` for a private repository), checks its sha256 and caches it.
- RBAC manifests per tier in `deploy/rbac/`.
- Release workflow: binaries for macOS (arm64, x64), Linux (x64, arm64, musl via cargo-zigbuild) and Windows (x64) on each `v*` tag.
- Scripts `mcp_smoke.py` (tool lists per tier) and `elicit_test.py` (delete confirmation against a stub API server).

[Unreleased]: https://github.com/phuquocchamp/kubernetes-mcp/commits/main
