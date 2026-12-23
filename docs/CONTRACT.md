# kubernetes-mcp: foundation contract

Read this file and the code. The design is `docs/proposal.html`; where they differ, this file wins
(see "Deviations from the proposal"). Three lanes (A, B, C) build on this foundation, each in its
own copy of the tree, owning disjoint files. A later phase builds the `kx` CLI.

Pattern source (read when in doubt, they are the house style):
`/Users/qtphoang/Dev/Labs/qlab-innovation/jenkins-mcp` and `.../bitbucket-mcp`.

## 1. Layout and file ownership

```
Cargo.toml, rust-toolchain.toml, docs/CONTRACT.md          foundation
crates/kubernetes-core/                                    no rmcp dependency
  src/lib.rs            Core struct, accessors            foundation
  src/error.rs          CoreError, Code, kube error map   foundation
  src/config.rs         env config, KUBERNETES_CONTEXTS   foundation
  src/kubeconfig.rs     kubeconfig discovery and merge    foundation
  src/check.rs          CheckReport (--check, kx check)   foundation
  src/guard.rs          Tier, Sensitive, Guard, globs     foundation
  src/names.rs          K8sName, NsName                   foundation
  src/client.rs         per-context pool, Conn            foundation
  src/resolve.rs        resolve_kind (discovery cache)    foundation
  src/target.rs         Core::target prologue, Target     foundation
  src/redact.rs         Redactor, scrub                   foundation
  src/text.rs           sanitize, untrusted, cap, table   foundation
  src/audit.rs          AuditEntry, JSONL                 foundation
  src/plan.rs           Plan, Confirmed<Plan>             foundation
  src/service/mod.rs    module list                       foundation
  src/service/whoami.rs whoami                            foundation
  src/service/diagnose.rs   types + final signature       LANE B (see section 9)
  src/service/read.rs, logs.rs                            LANE A
  src/service/trace.rs, diff.rs                           LANE B
  src/service/watch.rs, write.rs, danger.rs, blast.rs     LANE C
  tests/common/mod.rs, tests/foundation.rs                foundation
  tests/lane_a.rs / lane_b.rs / lane_c.rs                 one lane each
crates/kubernetes-mcp/
  src/main.rs, server.rs, error.rs, tools/mod.rs          foundation
  src/tools/read.rs                                       LANE A (whoami stays as the template)
  src/tools/analyze.rs                                    LANE B
  src/tools/watch.rs, write.rs, danger.rs                 LANE C
crates/kubernetes-cli/                                    placeholder `kx`, later phase
```

Rules:
- Foundation files are read-only for lanes. If a foundation file needs a change, report it; do not edit it.
- Lanes must not edit any `Cargo.toml`. If a dependency is missing, report it with the reason.
- Lanes do not edit `service/mod.rs`, `lib.rs` or `tools/mod.rs`: every lane module is already declared
  (`pub mod`), so a lane's types are reachable as `kubernetes_core::service::read::Foo` and lane
  methods are plain `impl Core { ... }` blocks inside the lane's own file.
- Each lane owns exactly one integration test file in `crates/kubernetes-core/tests/`.
- Dependencies available: core has `kube` (client, config, runtime, ws, gzip, oidc, rustls+ring),
  `k8s-openapi` (feature `latest`, currently v1_37), `http`, `serde`, `serde_json`, `regex`,
  `tokio`, `futures-util`, `tracing`, optional `schemars` (feature `schema`), dev `wiremock`.
  The mcp crate has `rmcp`, `tokio`, `serde`, `serde_json`, `schemars`, `tracing`.

## 2. Tools (24)

The highest tier of any `KUBERNETES_CONTEXTS` entry decides registration (`server.rs`); each call is then checked against the tier of its own context. Read tier registers the read, analyze and watch routers; write adds
`write_router`; danger adds `danger_router`. Registration never touches a cluster. A tool whose API
is missing (for example `top` without metrics.k8s.io) stays registered and fails at call time with a clear error.

| Tool | Tier | Sensitive needed | Lane | MCP file | Core file |
|---|---|---|---|---|---|
| whoami | read | none | foundation | tools/read.rs | service/whoami.rs |
| can_i | read | none | A | tools/read.rs | service/read.rs |
| context_list | read | none | A | tools/read.rs | service/read.rs |
| api_resources | read | none | A | tools/read.rs | service/read.rs |
| resource_list | read | none | A | tools/read.rs | service/read.rs |
| resource_get | read | none | A | tools/read.rs | service/read.rs |
| events_list | read | logs | A | tools/read.rs | service/read.rs |
| pod_logs | read | logs | A | tools/read.rs | service/logs.rs |
| top | read | none | A | tools/read.rs | service/read.rs |
| secret_get | read | secrets | A | tools/read.rs | service/read.rs |
| workload_diagnose | read | none (see below) | B | tools/analyze.rs | service/diagnose.rs |
| traffic_trace | read | none | B | tools/analyze.rs | service/trace.rs |
| env_diff | read | none; Secret values only at `secrets` | B | tools/analyze.rs | service/diff.rs |
| rollout_watch | read | none | C | tools/watch.rs | service/watch.rs |
| resource_apply | write | none | C | tools/write.rs | service/write.rs |
| resource_patch | write | none | C | tools/write.rs | service/write.rs |
| scale | write | none | C | tools/write.rs | service/write.rs |
| rollout_restart | write | none | C | tools/write.rs | service/write.rs |
| rollout_undo | write | none | C | tools/write.rs | service/write.rs |
| rollout_guard | write | none | C | tools/write.rs | service/write.rs |
| resource_delete | danger | none | C | tools/danger.rs | service/danger.rs, blast.rs |
| node_drain | danger | none | C | tools/danger.rs | service/danger.rs, blast.rs |
| pod_exec | danger | secrets | C | tools/danger.rs | service/danger.rs |
| apply_force | danger | none | C | tools/danger.rs | service/danger.rs |

Notes:
- Sensitive checks run at call time, before any request: `core.guard().check_sensitive(Sensitive::Logs)`
  (or `Secrets`), which returns POLICY_DENIED with a hint naming the env var. `Secrets` implies `Logs`.
- `secret_get` needs `Secrets` entirely. `resource_get` on a Secret works at any level but the redactor
  replaces values by `{type, len}` unless secrets are allowed. Use the typed `k8s_openapi::api::core::v1::Secret`
  for `secret_get` (its `ByteString` is already decoded); with `Secrets` on, `Redactor` leaves Secret values alone.
- `workload_diagnose` and the Events part of `rollout_guard` need log and event text. When
  `sensitive` is `none` they leave log and event excerpts out and say so in the result; that is not an error.
- `env_diff` compares Secret values in memory only at sensitive level `secrets` (below it Secrets are compared by name) and reports only "same" or "differs" plus key names.
  It never returns a value or a hash.
- `top` calls metrics.k8s.io through `resolve_kind(conn, Some("metrics.k8s.io/v1beta1"), "PodMetrics" | "NodeMetrics")`.
  When that is NOT_FOUND, return NOT_FOUND with the message "metrics.k8s.io is not available (metrics-server missing)".
- `pod_exec`: argv array only, never `sh -c` and never a joined string; the binary (argv[0]) must be on an allowlist
  (`EXEC_SPECS` in `service/danger.rs`), default deny: each binary has a closed set of exact flag tokens (no clusters such as
  `-sSo`, no `--x=y`), `env` and `printenv` take no arguments, and curl, wget and nc are not on the list (they write files
  or call the API server with the pod's token). Always `Tier::Danger` plus `Sensitive::Secrets`. Never byte-slice model input.
- `resource_delete` plans with `blast_radius`, delete by selector is refused unless the plan lists the names.
- Annotations: read tools `read_only_hint = true, idempotent_hint = true, open_world_hint = true`; write tools
  `read_only_hint = false, destructive_hint = false`, `idempotent_hint = true` where true (apply, patch with the same
  body, scale, undo to a fixed revision; not restart); danger tools `destructive_hint = true`. `tools/list` is sorted by name
  by rmcp (`ToolRouter::list_all` sorts), so no extra work.

## 3. Parameter naming convention (all tools)

Inputs are `serde::Deserialize` structs in core (with `#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]`),
doc comments on every field (they become the schema descriptions). Optional means `Option<T>` unless noted.

| Name | Type | Meaning |
|---|---|---|
| `context` | string | Context name. Default: the pinned context. Every call may name one; there is no "switch context" tool |
| `namespace` | string | Default: the context's namespace, else `default`. Ignored for cluster-scoped kinds |
| `all_namespaces` | bool | List across namespaces. The guard sees namespace `*`, so a namespace allow list denies it |
| `kind` | string | Kind or plural, any case (`Deployment`, `deployments`). No short names (`deploy`) in v1 |
| `api_version` | string | `v1`, `apps/v1`, `metrics.k8s.io/v1beta1`; narrows ambiguous kinds |
| `name` | string | Object name (DNS-1123 subdomain, validated) |
| `label_selector` | string | Passed to the API as is |
| `field_selector` | string | Passed to the API as is |
| `limit` | integer | Page size; default 50, clamp to 500 |
| `continue` | string | Rust field `continue_token` with `#[serde(rename = "continue")]`; from the previous result's `next` |
| `output` | enum | `table` (default for lists), `yaml`, `json` |
| `container`, `tail_lines`, `since_seconds`, `previous`, `grep` | | pod_logs |
| `timeout_seconds` | integer | Longest wait of a watching call; below the client's own limit, see section 7 |
| `dry_run` | bool | Write tools: plan and server-side dry-run only |
| `confirm` | bool | Danger tools only: the agent's flag, honoured only without a dialog, never on prod contexts, and only with a matching `plan_hash` |
| `plan_hash` | string | Danger tools only: the `plan_hash` of the plan the user approved (from NEEDS_CONFIRMATION); with `confirm=true` |
| `expected_uid`, `expected_resource_version` | string | Preconditions for writes and danger tools |

Results echo the target (`context`, `namespace`, `kind`, `name`) so a human reading a transcript sees where it ran,
plus `truncated: bool` and `next: Option<String>` (a plain sentence or a continue token) when output was cut or paged.
Output is `rmcp::Json<T>` (structured content) like the house; tables are a `String` field built with `text::table`.

## 4. How a lane adds a tool

Template: `whoami`. Core side `crates/kubernetes-core/src/service/whoami.rs`, adapter
`crates/kubernetes-mcp/src/tools/read.rs`, test `crates/kubernetes-core/tests/foundation.rs` (`whoami_*`).

1. In your core service file define `XxxIn` (Deserialize) and `XxxOut` (Serialize), both with the `schema` cfg_attr, and
   `impl Core { pub async fn xxx(&self, input: &XxxIn) -> Result<XxxOut, CoreError> }`. All logic lives in core.
2. First lines of `xxx`: the guard chain (section 6). For anything that names an object use `self.target(tier, &TargetReq {..}).await?`.
3. Convert cluster errors with `CoreError::from_kube(e, &target.label())`; never `e.to_string()` a `kube::Error` yourself.
4. Pass objects through `self.redactor().object(&mut v)` / `.list(&mut v, kind)`, free text through `self.redactor().text(s)`,
   cluster-controlled text through `text::untrusted(source, body)`, then `self.cap(&text, Some("how to narrow"))`.
5. Write and danger operations call `self.audit(&AuditEntry::new(..))` (section 8).
6. In the lane's tools file add one `#[tool(description = "...", annotations(...))]` method on `KubernetesServer` that
   calls `self.core.xxx(&p).await?` and returns `Result<Json<XxxOut>, ToolFailure>` (`?` converts `CoreError`).
   Descriptions say when to use the tool and what it returns. When the lane file still has the empty router, remove `allow_empty`.
7. Add wiremock tests (section 10). Run the definition of done (section 11).

## 5. Core API for lanes

All on `Core` (cheap, behind `Arc`), in `kubernetes_core`:

- `config()`, `max_tier()`, `guard() -> &Guard`, `redactor() -> &Redactor`, `timeout()`.
- `pinned_context().await` : the default context, the first `KUBERNETES_CONTEXTS` entry that is not a glob, else the kubeconfig current-context when an entry matches it (reads the kubeconfig files only; CONFIG when a listed context is not in them or when no default can be chosen).
- `conn(Option<&str>).await -> Arc<Conn>` : applies the context guard, creates the client lazily on first use. `conn_at(tier, ctx)` also
  requires the context's own tier to cover `tier`; `target` uses it, so a write tool on a read context is POLICY_DENIED before discovery.
  `Conn { context, server, default_namespace }`, `conn.client()` (request client, read timeout), `conn.stream_client()` (no read timeout).
- `resolve_kind(&conn, api_version, kind).await -> Resolved` : discovery based, cached per context, one refresh on a miss.
  `Resolved { api_resource, namespaced, subresources, operations }`, helpers `group()`, `kind()`, `api_version()`.
  A name served by several groups resolves to the core group; otherwise INVALID_ARGUMENT lists the candidates.
  Short names and singular names other than Kind are not matched. Discovery uses `Discovery::run_aggregated`
  (2 requests once per context) and falls back to `Discovery::run` (N+2 requests) when the API server does not serve it.
- `target(tier, &TargetReq) -> Target` : the shared prologue (section 6). `Target::api()` gives an `Api<DynamicObject>`
  in the right scope; `label()`, `context()`, `namespace_str()`, `name_str()`, and `target.conn` / `target.resolved`.
- `audit(&AuditEntry)`, `cap(text, next) -> Capped { text, truncated, total_chars }`.
- `verify_server(&plan).await` : CONFLICT when the context now points at another API server than the plan did: it compares the
  server recorded on first use and, for kubeconfig contexts, the server the kubeconfig names when it is read again now (test cores
  built with `Core::for_test` skip the re-read).
- Free helpers: `text::{sanitize, untrusted, cap, table}`, `scrub(&str)`, `names::{K8sName, NsName}`.
- Typed APIs (`Api::<Secret>`, `Api::<SelfSubjectAccessReview>`, ...) are fine for fixed kinds; use `conn.client()`.
  Generic tools use `DynamicObject` and write/diff on `DynamicObject`, never on typed structs (older struct versions drop new fields).

## 6. The guard chain, in order

`Core::target` does 1 to 5 for you; call the pieces yourself for tools without an object target.

1. Tier: `guard.check_any_tier(tier)` fails fast when no entry allows it; the enforcement is `guard.check_tier(ctx, tier)` for the context actually used (step 3 does it).
2. Sensitive (when the tool needs it): `guard.check_sensitive(Sensitive::Logs|Secrets)`.
3. Context: `core.conn_at(tier, ctx)` runs `check_context` (an entry must match; with none configured only the default context passes), then `check_tier` for that context, and records the server URL.
4. Names: `K8sName::parse`, `NsName::parse` (reject flags, spaces, slashes, `-x`, `api --server=https://evil`).
5. Kind: `resolve_kind`. Then `guard.check_target(context, ns, group, kind, name, op_tier)`.
   Target string is `context/namespace/group/kind/name`: core group is the empty segment (`ctx/shop//Pod/api`),
   cluster-scoped kinds have an empty namespace, lists have an empty name, all-namespaces is `*`, a `/` inside a context
   name is written `_`. Case-sensitive; `*` matches one segment (also an empty one), `**` any number. Deny wins; empty allow list allows all.
   Built-in deny for `op_tier >= Write`: `*/kube-system/**`; an allow glob cannot lift it.
   Kind discovery is the only request that can precede a policy denial.
6. After the call: redactor (objects and text), untrusted envelope (logs, events, annotations, messages), output cap.

Lists: the list-level check sees an empty name or namespace `*`, which a deny glob such as `*/prod/**` or
`*/prod//Secret/db-root` never matches. So every fetch that returns several objects (resource_list, events_list, top,
the helper lists of diagnose, trace, diff and blast, the node pod list of drain) passes its items through
`Core::filter_allowed(ctx, (group, kind), scope_ns, items)`, which drops each item the guard denies as a single object and
returns the hidden count; results say how many were hidden (a `note`), never which. Events are also checked against the
object they are about. A Namespace object `x` is checked as `c///Namespace/x` and as `c/x//Namespace/x`
(`Guard::check_target`), so a namespace deny and the built-in kube-system deny cover it.

Context entries (`KUBERNETES_CONTEXTS`): `guard.rule_for(ctx)` is the first entry that matches; it alone gives the tier (`tier_of`) and the prod flag
(`is_prod`). Prod matters for confirmation (section 8) and for `secret_get reveal`.

## 7. Clients, timeouts and streams

- Nothing contacts a cluster at start-up. The kubeconfig is read on first use of a context, not at launch.
  A missing or broken kubeconfig lets the server start and list tools; the first call returns CONFIG.
- `conn.client()` has connect, read and write timeouts = `KUBERNETES_TIMEOUT_SECS` (default 30), and
  `reset_reader_on_write`. Silent retries are off (`default_retry = false`).
- `conn.stream_client()` has no read timeout. Use it for watch, log follow, exec and attach, and bound the call yourself:
  `tokio::time::timeout(...)` and, for watches, the server side `timeoutSeconds`. Never run a watch on `client()`: an idle
  watch would be cut at the read timeout. Re-establish a watch after expiry or 410 (CONFLICT with `retryable: true`).
- Progress notifications for long calls: follow `jenkins-mcp/crates/jenkins-mcp/src/tools/watch.rs`.
- User agent on every request: `kubernetes-mcp/<version>`.

### Exec credential plugins and stdin (verified in kube-client 5.0.0)

`kube-client-5.0.0/src/client/auth/mod.rs`, `auth_exec`: `interactive = auth.interactive_mode != Some(ExecInteractiveMode::Never)`;
when interactive it does `cmd.stdin(Stdio::inherit())` and `cmd.stderr(Stdio::inherit())`, otherwise `cmd.stdin(Stdio::piped())`
(stdout and stderr are captured by `cmd.output()`). Under stdio MCP the inherited stdin is the JSON-RPC channel, so an
interactive plugin could read client messages. `client.rs` therefore sets `interactive_mode = Some(Never)` on every
`AuthInfo.exec` of the kubeconfig before `Config::from_custom_kubeconfig` (unit test `exec_plugins_never_get_stdin`).
A plugin that needs a terminal (device-code login) fails; the error is the fixed UNAUTHORIZED message and the human logs in outside.
On failure kube formats `{cmd:?}` (command, args, env incl. `KUBERNETES_EXEC_INFO`) and the plugin output into
`AuthError::AuthExecRun`; `CoreError::from_kube` therefore never prints an auth error, it returns a fixed message plus hint
(also when the auth error is boxed inside `Error::Service`; unit tests in `error.rs`).

## 8. Errors, plans, confirmation, audit

`CoreError { code, message, hint, retryable, details }`. Every string passes `redact::scrub` on construction.
Codes: CONFIG, INVALID_ARGUMENT, POLICY_DENIED, NEEDS_CONFIRMATION, NOT_FOUND, UNAUTHORIZED, FORBIDDEN, UNREACHABLE,
CONFLICT, UPSTREAM, CANCELLED, NOT_IMPLEMENTED. `from_kube` maps: 401 UNAUTHORIZED; 403 FORBIDDEN (the API message
"User x cannot verb resource in namespace" is kept); 404 NOT_FOUND; 409 CONFLICT; 410 CONFLICT retryable (expired
resourceVersion or continue token); 400 and 422 INVALID_ARGUMENT; 429 and 5xx UPSTREAM retryable; connect, timeout, TLS,
service errors UNREACHABLE retryable; auth errors UNAUTHORIZED fixed text. `details.http_status` carries the HTTP code.
Add a `hint` that tells the model what to do next whenever you can.

Write and danger flow (lane C):
1. Fresh read of the object; build `Plan::new(core.guard(), PlanTarget { context, server: conn.server.clone(), group, version,
   kind, namespace, name, uid, resource_version }, "delete")` then `.with_diff(..)`, `.with_blast_radius(..)`, `.with_params(..)`, `.with_warning(..)`.
   `plan.hash()` binds target, uid, resourceVersion, action and params.
2. `tools::confirm(&ctx, &self.core, plan, p.confirm).await?` in the MCP adapter. It is the only confirmation path; lane C must not write another.
   Dialog available: the human is asked even if `confirm=true`, and must retype the object name (`Plan::confirm_token`); a wrong name or decline is
   POLICY_DENIED; a broken dialog is NEEDS_CONFIRMATION (fail closed). The dialog text (`Plan::prompt`) shows what runs: the argv,
   container and timeout of an exec, a compact sanitized JSON of the params otherwise, and the sanitized diff with its line count
   (a long diff shows its first and last lines and says how many are not shown).
   No dialog: `confirm=true` becomes `Confirmed::by_flag(plan, guard, plan_hash)`, which returns POLICY_DENIED when the context
   has the prod flag, and NEEDS_CONFIRMATION (carrying the current plan and its `plan_hash`) when `plan_hash`
   is missing or is not `plan.hash()`; without the flag NEEDS_CONFIRMATION carries the plan.
3. The core function takes `Confirmed<Plan>` (not `Plan`). It calls `core.verify_server(plan)`, re-reads the object and aborts with CONFLICT when
   uid or resourceVersion differ, executes with preconditions (uid and resourceVersion), then audits.
4. Audit: `core.audit(&AuditEntry::new("resource_delete", Tier::Danger, ctx, "ok").object(ns, kind, name).confirm(confirmed.path()).extra(json!({"plan_hash": ..})))`.
   Audit write and danger operations, including denials and failures (`outcome` "started" | "ok" | "denied" | "needs_confirmation" | "error").
   A danger action writes a "started" line before it executes, then the final outcome; a multi-document apply audits every document. Output is JSONL (`ts` in unix ms) to
   `KUBERNETES_AUDIT_FILE` or, if unset, to stderr through `tracing` target `audit`.

Protocol: `MAX_PROTOCOL = V_2025_11_25` in `server.rs` (as jenkins-mcp), so `Peer::elicit` works. Do not change it.

## 9. Final signature owned by lane B, called by lane C

```rust
// kubernetes_core::service::diagnose, already in the tree as a stub returning NOT_IMPLEMENTED
impl Core {
    pub async fn workload_diagnose(&self, req: DiagnoseRequest) -> Result<Diagnosis, CoreError>;
}
```
`DiagnoseRequest` (Deserialize, Default, `JsonSchema` under feature `schema`) and `Diagnosis`, `Finding`, `Change`, `Severity`
(Serialize, `JsonSchema` under feature `schema`) are defined in that file. Decision: types live in core with
`cfg_attr(feature = "schema", derive(JsonSchema))` exactly like jenkins-core; the mcp crate enables the feature, so `Json<Diagnosis>`
works and `rollout_guard` can embed a `Diagnosis` in its own output. Lane B may add fields to `Diagnosis`, add `Option` fields to the
request, and must keep `DiagnoseRequest: Default`. Lane C builds the request with `..Default::default()` and must not depend on any
other `Diagnosis` field than the ones present now (`status`, `verdict`, `findings`, `next`, `target`).

## 10. Tests

Core logic is tested with wiremock against `Core::for_test(cfg, "test", &server.uri())`: no kubeconfig, no cluster.
Shared helpers in `crates/kubernetes-core/tests/common/mod.rs` (declare `mod common;` in your test file):

- `core(&server, &[("KUBERNETES_CONTEXTS", "test:read"), ...]) -> Core` (the default is `test:danger`; `Core::for_test_contexts` takes several `(context, url)` pairs, the first is the default), `config(extra)`, `input::<T>(json!({..}))`.
- `mount_discovery(&server)` mounts `/api`, `/api/v1`, `/apis`, `/apis/apps/v1`, `/apis/metrics.k8s.io/v1beta1` with Pod, pods/log, Namespace, Secret, Event,
  Service, ConfigMap, Deployment, deployments/scale, ReplicaSet, StatefulSet, PodMetrics. Every generic tool test needs it. Mount more with `get_json(&server, "/apis/x/v1", body)`.
- Look at `tests/foundation.rs`: `whoami_reports_identity_policy_and_warnings` (happy path, request matchers on body and the user agent header, `.expect(1)`),
  `whoami_rejects_other_context_and_bad_namespace_without_a_request` (guard denial and "no request was sent" via `server.received_requests()`),
  `target_runs_the_guard_chain`, `forbidden_maps_to_an_actionable_error`.
- Status errors from the API are `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403,"message":"..."}`.

Each tool needs: a happy path test, a guard denial test (tier, context, allow/deny, or sensitive), and, where cluster data comes back, a redaction test
(Secret values, managedFields, last-applied, tokens in text) and an untrusted envelope check for log or event text.
Unit tests (pure functions such as analyzers, diff, glob-like logic) go in the lane's own file under `#[cfg(test)]`.
The adapter crate has one `#[ignore]`d test `full_tool_list_matches_the_contract` in `server.rs`; the integration step runs it with `--ignored`.

## 11. Definition of done per lane

All three green, from the tree root, output pasted into the report:
```
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
Plus: every tool has wiremock tests for the happy path and guard denial (and redaction where relevant); no new `unwrap()` on model input;
no `std::process::Command` anywhere (no subprocess, ever); no em dash, en dash or middle dot in code comments or docs; only files the lane owns were edited;
missing dependencies and foundation problems are reported, not worked around.
The report lists tools implemented, tests added, and anything that needs a foundation change.

## 12. Limits and decisions to know

- Names: `K8sName` is strict DNS-1123 subdomain, so objects whose names contain `:` (for example `system:node` ClusterRoles) are rejected with
  INVALID_ARGUMENT. Relax in `names.rs` only through the foundation owner.
- `KUBERNETES_CONTEXTS` is `context:tier[:prod]`, comma separated, parsed from the right (a context name may contain `:`). The context part is a plain wildcard over
  the whole name (`*` crosses `/`, `?` one character) when it contains `*` or `?`. The first entry that matches decides, so duplicate or overlapping entries
  resolve to the earliest. The first entry that is not a glob is the default context. Unset means the kubeconfig current-context, read, not prod. A malformed value is
  a CONFIG error at start-up; an entry that names a context missing from the kubeconfig is a CONFIG error at first use and in `--check`.
- Kubeconfig discovery (`kubeconfig.rs`): `KUBECONFIG` set and not empty is read as kubectl does; otherwise `~/.kube/config` plus `*.yaml` and `*.yml` files directly in
  `~/.kube` (sorted, config first, no dotfiles, no subdirectories), skipping files that do not parse or whose kind is not Config. The same name defined in two files with
  different content is a CONFIG error naming both files, never the content. `verify_server` and `context_list` use the same discovery.
  `KUBERNETES_ALLOWED` globs are segmented (section 6).
- `KUBERNETES_MAX_OUTPUT` above 48000 is clamped to 48000, not rejected. `Core::cap` includes the truncation notice in the budget.
- `Plan::hash()` is a 64 bit FNV-1a, an identifier for prompts and audit lines, not a security primitive.
- Audit `ts` is unix milliseconds.
- `kubernetes-mcp --check` and `kx check` (`Core::check`) read the kubeconfig files and print them with the skipped ones, a table of context, tier, prod and whether the kubeconfig has it, the default context, the tools and the warnings; exit non-zero on errors; no cluster is contacted.

## Known design limit: the write tier can run code

`resource_apply` of a Pod, Job or CronJob, or a `resource_patch` that sets the command or image of a Deployment, runs arbitrary
code in the cluster, and `pod_logs` reads its output. This is by design and the server does not change behaviour for it. The write
tier is therefore not a read-only tier for untrusted input. Operators who use it with untrusted text should deny the workload kinds in
`KUBERNETES_ALLOWED` (for example `!*/*/*/Pod/*,!*/*/batch/Job/*,!*/*/batch/CronJob/*,!*/*/apps/Deployment/*,!*/*/apps/StatefulSet/*,!*/*/apps/DaemonSet/*`).
`secret_get` with `reveal=true` returns values exactly and does not wrap them as untrusted data.

## Config checks

A value that still contains `${` for `KUBERNETES_CONTEXTS` or `KUBERNETES_ALLOWED` is a CONFIG
error (a safety setting must not be dropped silently). The four variables that `KUBERNETES_CONTEXTS` replaced (the default context, the context allow list,
the prod list and the global tier) make start-up fail with a CONFIG error that names the replacement and shows an example value; there is no compatibility layer. `Config::warnings()` lists `KUBERNETES_ALLOWED` globs that never match (a
lowercase kind segment, or the group `core`); the server prints them to stderr at start and `kx check` includes them.

## Deviations from the proposal

- `rust-version` stays "1.91" (house). kube is pinned `~5.0` (resolves to 5.0.0, MSRV 1.89); 5.1+ needs rustc 1.95. The proposal's "kube 5.3, rust 1.95" is superseded.
- `k8s-openapi` has `features = ["latest"]` at workspace level and the core crate inherits it, so `cargo test -p kubernetes-core` builds alone.
- `deploy/`, `skills/`, `launcher/`, `evals/` and `.claude-plugin/` from the proposal tree are later phases and do not exist yet.
