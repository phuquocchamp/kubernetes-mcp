[![Release](https://img.shields.io/github/v/release/phuquocchamp/kubernetes-mcp?logo=github)](https://github.com/phuquocchamp/kubernetes-mcp/releases)
[![CI](https://github.com/phuquocchamp/kubernetes-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/phuquocchamp/kubernetes-mcp/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.91+_2024_edition-CE422B?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![MCP](https://img.shields.io/badge/MCP-rmcp_3.x_stdio-6E56CF)](https://modelcontextprotocol.io)
[![Claude Code](https://img.shields.io/badge/Claude_Code-plugin-D97757?logo=anthropic&logoColor=white)](https://code.claude.com)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-kube_5.0-326CE5?logo=kubernetes&logoColor=white)](https://kubernetes.io)

<a id="readme-top"></a>

<div align="center">

# kubernetes-mcp

**Kubernetes for AI agents: diagnose, trace, change with guard rails.**

Ask Claude *"why is checkout failing in staging?"* and get the failing pod, the evidence from its logs and events, the likely cause and the smallest fix, in one call.

[**Install**](#installation) | [**Tools**](#tools) | [**Safety**](#safety) | [**Release**](#release)

</div>

---

<details>
  <summary>Table of Contents</summary>
  <ol>
    <li><a href="#about-the-project">About The Project</a></li>
    <li><a href="#project-structure">Project Structure</a></li>
    <li><a href="#getting-started">Getting Started</a></li>
    <li><a href="#usage">Usage</a></li>
    <li><a href="#tools">Tools</a></li>
    <li><a href="#safety">Safety</a></li>
    <li><a href="#development">Development</a></li>
    <li><a href="#roadmap">Roadmap</a></li>
    <li><a href="#contact">Contact</a></li>
  </ol>
</details>

## About The Project

`kubernetes-mcp` is a Rust [MCP](https://modelcontextprotocol.io) server plus a Claude skill (`kubernetes`), shipped together as a Claude Code plugin. It uses your kubeconfig and your cluster permissions. A `kx` CLI on the same core comes in a later phase.

### The Problem

Finding out why a workload fails means `kubectl get`, `describe`, `logs`, `get events`, then guessing which of them matters. An agent with raw `kubectl` access does the same with more calls, reads secrets it should not see, follows instructions hidden in log lines, and nothing stops it from deleting the wrong object or touching production.

### The Approach

- **One call to diagnose.** `workload_diagnose` returns status, findings, the likely cause and the next step for a workload. `traffic_trace` walks a Service to its pods and reports the first broken hop. `env_diff` compares two environments without exposing secret values.
- **Tiers per context.** Each context in `KUBERNETES_CONTEXTS` has a tier: `read` (default, 14 tools), `write` (+6) or `danger` (+4). The server lists the tools of the highest tier, and a call on a context with a lower tier is refused. `minikube:write, tpi*:read:prod` writes on minikube and only reads on the tpi clusters.
- **Scoped.** Only the contexts you list are reachable, and with none listed only the kubeconfig current-context, read only. `KUBERNETES_ALLOWED` takes globs over `context/namespace/group/kind/name` with `!` denies, checked before any request. Writes to `kube-system` are always denied.
- **Plan, then confirm.** Writes and deletes build a plan with a diff and blast radius. Danger tools ask the person in an MCP dialog where they retype the object name, and fail closed. The model cannot approve its own delete, and its `confirm` flag is refused on prod contexts and needs the plan's hash elsewhere.
- **Cluster text is data.** Logs, events and annotations are wrapped as untrusted, Secret values are redacted, and output is capped.
- **No daemon, no stored credentials.** Claude Code starts the server over stdio. Nothing contacts a cluster at start-up. Auth is whatever your kubeconfig does, including exec plugins (aws, gke-gcloud-auth-plugin, kubelogin).

### Architecture

**Containers** (C4 level 2)

![C4 container diagram: the MCP server, the kx CLI and the kubernetes skill inside kubernetes-mcp, with their callers and dependencies](docs/c4-container.svg)

**Path of a danger tool call**

![Architecture diagram: a danger tool call goes through the tool routers, guard, plan, confirmation dialog and client pool to the API server](docs/architecture.svg)

The diagrams are pages of [`docs/architecture.drawio`](docs/architecture.drawio).

A `resource_apply` followed by `rollout_guard` runs through these steps:

1. `resource_apply` with `dry_run` checks the tier and the target globs, then returns the plan and the server-side dry-run diff.
2. The real apply is confirmed (dialog, or the flag outside prod), runs with preconditions, and is audited.
3. `rollout_guard` waits for the rollout, checks pod health and events, and tells the model to keep or undo.

### Built With

| Layer | Choice |
|---|---|
| MCP server | Rust 2024 edition, [`rmcp`](https://crates.io/crates/rmcp) 3.x over stdio, `tokio` |
| Kubernetes client | [`kube`](https://crates.io/crates/kube) 5.0 with rustls, `k8s-openapi`; no MCP dependency, so a CLI can reuse it |
| Agent guidance | Claude skill `kubernetes` (tool order, confirmation rules, untrusted text) |
| Distribution | Claude Code plugin and marketplace, POSIX launcher, GitHub Releases |
| Tests | Unit tests, [`wiremock`](https://crates.io/crates/wiremock) API mocks, stdio smoke and elicitation scripts |
| CI | GitHub Actions: fmt, clippy, tests, shellcheck; builds for macOS, Linux (musl) and Windows on each `v*` tag |

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Project Structure

```
kubernetes-mcp/
├── .claude-plugin/
│   ├── plugin.json            # Plugin manifest: version, MCP server registration
│   └── marketplace.json       # Lets `claude plugin marketplace add phuquocchamp/kubernetes-mcp` find the plugin
├── crates/
│   ├── kubernetes-mcp/        # Thin MCP adapter: tools, progress, elicitation, error mapping; logs to stderr only
│   ├── kubernetes-core/       # All Kubernetes logic: env config, guard, client pool, discovery, services, redaction, plans, audit
│   └── kubernetes-cli/        # kx, placeholder for a later phase
├── launcher/
│   └── kubernetes-mcp-launch  # Plugin entry point: finds or downloads the release binary, verifies sha256
├── skills/
│   └── kubernetes/            # Claude skill: which tools to call, safety and confirmation rules
├── deploy/rbac/               # ClusterRole, ServiceAccount and binding for each tier
├── scripts/
│   ├── mcp_smoke.py           # Handshake and tool list per KUBERNETES_CONTEXTS value over stdio
│   └── elicit_test.py         # resource_delete confirmation round trip against a stub API server
├── docs/                      # CONTRACT.md, the design proposal and the diagrams (architecture.drawio)
├── .github/workflows/         # ci.yml (fmt, clippy, tests, scripts, shellcheck), release.yml (tag, binaries)
└── CHANGELOG.md
```

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Getting Started

### Prerequisites

* [Claude Code](https://code.claude.com)
* A kubeconfig with a context you can use. The credentials stay in the kubeconfig; the server never asks for them.
* macOS or Linux for the one-step plugin install. On Windows, see [Other Ways To Install](#other-ways-to-install).
* While the repository is private: the [GitHub CLI](https://cli.github.com) logged in (`gh auth login`) with access to it. The launcher uses it to download the release binary.

### Installation

1. Optionally set your settings, e.g. in `~/.zshrc.local`, then open a new terminal:
   ```sh
   export KUBERNETES_CONTEXTS='minikube:write, prod*:read:prod'   # optional: default is the current-context, read only
   ```

2. Install the plugin. It brings the `kubernetes` server and the `kubernetes` skill:
   ```sh
   claude plugin marketplace add phuquocchamp/kubernetes-mcp
   claude plugin install kubernetes-mcp@kubernetes-mcp --scope user    # or --scope project
   ```

3. Start `claude` from a terminal that has your settings, and check the connection:
   ```sh
   claude mcp list
   # plugin:kubernetes-mcp:kubernetes: ... Connected
   ```

The first start downloads the server binary that matches the plugin version from [GitHub Releases](https://github.com/phuquocchamp/kubernetes-mcp/releases), checks its sha256, and caches it in `~/.cache/kubernetes-mcp/<version>/`. This takes a few seconds, once.

**Update:** `claude plugin update kubernetes-mcp@kubernetes-mcp`.

**Troubleshoot:** if the server does not connect, read its log in `/mcp`. A missing or broken kubeconfig does not stop the server: the first call returns `CONFIG`. Outside Claude, `kubernetes-mcp --check` validates the settings and reads the kubeconfig files and prints them, each context with its tier, the default context and the tools, without contacting a cluster. It exits non-zero when something is wrong.

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `KUBERNETES_CONTEXTS` | the kubeconfig current-context, `read`, not prod | Comma-separated `context:tier[:prod]` entries, whitespace around entries ignored. `tier` is `read`, `write` or `danger`. `prod` refuses the agent's `confirm` flag and the terminal confirmation of `kx` there, so only the MCP dialog approves. `context` may be a glob (`*` crosses `/`, `?` is one character). The first entry that is not a glob is the default context; with only globs, the default is the kubeconfig current-context when an entry matches it, else the first call returns `CONFIG`. The first entry that matches a context decides its tier and flag, so put specific names before globs. An entry with an unknown tier or flag stops the server at start-up; a name that is not a glob and not in the kubeconfig is a `CONFIG` error at first use and in `--check`. A value with an unexpanded `${...}` is a `CONFIG` error |

Example: `KUBERNETES_CONTEXTS='minikube:write, rancher-desktop:write, tpi*:read:prod'` writes on the two local clusters, reads the tpi clusters and treats them as prod; minikube is the default context. The server lists the 20 write-tier tools, and `scale` on a tpi cluster is `POLICY_DENIED` with a hint naming the entry.

#### Advanced

All optional.

| Variable | Default | Meaning |
|---|---|---|
| `KUBECONFIG` | see below | Kubeconfig path(s), read as kubectl does |
| `KUBERNETES_SENSITIVE` | `logs` | `none` hides logs and event text, `logs` allows them, `secrets` also allows `secret_get` and `pod_exec` |
| `KUBERNETES_ALLOWED` | everything | Comma-separated globs over `context/namespace/group/kind/name`: `*` one segment, `**` any depth, `!` prefix denies. Kinds start uppercase (`Pod`) and the core group is the empty segment (`shop//Pod/*`); a glob with a lowercase kind or the group `core` never matches and is reported as a warning. Writes to `kube-system` are always denied. Example: `staging/shop/**,!staging/shop/*/Secret/*`. A value with an unexpanded `${...}` is a `CONFIG` error |
| `KUBERNETES_AUDIT_FILE` | stderr | JSONL audit of write and danger operations |
| `KUBERNETES_MAX_OUTPUT` | `32000` | Output cap in characters, at most 48000 |
| `KUBERNETES_TIMEOUT_SECS` | `30` | Request timeout |
| `RUST_LOG` | `kubernetes_mcp=info,kubernetes_core=info` | Log filter; logs go to stderr |
| `KUBERNETES_MCP_BIN` | | Plugin only: run this binary instead of the release download |

**Kubeconfig discovery.** When `KUBECONFIG` is set and not empty it is used exactly as `kubectl` does. Otherwise the server reads `~/.kube/config` and every regular file directly in `~/.kube/` named `*.yaml` or `*.yml` (no subdirectories, no dotfiles), in sorted order with `config` first. Files that do not parse or whose `kind` is not `Config` are skipped and listed by `--check`. If two files define the same cluster, user or context name with different content, the server refuses with a `CONFIG` error naming both files; rename it in one file. Identical duplicates are fine. Nothing here is read at start-up, only on the first call and in `--check`.

The plugin passes these through `${...}` expansion in [`plugin.json`](.claude-plugin/plugin.json). The launcher keeps `PATH` and `HOME`, because exec credential plugins need them, and treats empty values as unset. Interactive exec plugins never get the server's stdin: a plugin that needs a terminal fails with `UNAUTHORIZED`, so log in outside the session.

The launcher picks the binary in this order:

1. `$KUBERNETES_MCP_BIN`, if set.
2. The cached release binary for this plugin version, downloaded first if it is missing: with `curl`, or with `gh release download` when the repository is private.
3. `kubernetes-mcp` on `PATH`, only if the download fails or there is no build for the platform.

### Other Ways To Install

**Without the plugin.** Install the binary yourself, from a [release asset](https://github.com/phuquocchamp/kubernetes-mcp/releases) or from source, then register it:

```sh
cargo install --git https://github.com/phuquocchamp/kubernetes-mcp kubernetes-mcp
kubernetes-mcp --check
claude mcp add --scope user kubernetes -e 'KUBERNETES_CONTEXTS=${KUBERNETES_CONTEXTS:-}' -- kubernetes-mcp
```

To get the skill as well, copy [`skills/kubernetes/`](skills/kubernetes) into `~/.claude/skills/`.

**Windows.** Claude Code cannot run the shell launcher there. Download `kubernetes-mcp-x86_64-pc-windows-msvc.exe` from the release, then register it and copy the skill as above.

**Claude Desktop / Cursor.** Apps opened from the Dock do not read your shell profile and have no `~/.cargo/bin` on `PATH`. Give them the absolute binary path and the values directly, e.g. in `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "kubernetes": {
      "command": "/Users/YOU/.cargo/bin/kubernetes-mcp",
      "env": {
        "KUBERNETES_CONTEXTS": "staging:read",
        "PATH": "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin"
      }
    }
  }
}
```

Exec credential plugins (for example `aws`) must be found on that `PATH`.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Usage

Ask in plain language. The skill tells Claude which tools to call:

- *"Why is the checkout deployment failing in staging?"* (`workload_diagnose`)
- *"The payments service is unreachable from the web pods"* (`traffic_trace`)
- *"It works in staging but not in prod, what differs?"* (`env_diff`)
- *"Show the last 100 lines of the crashed api pod, grep for errors"* (`pod_logs`)
- *"Apply this manifest to staging and tell me if the rollout is healthy"* (tier `write`: dry-run, apply, `rollout_guard`)
- *"Delete the stuck job"* (tier `danger`; you confirm in a dialog by retyping its name)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Tools

| Tool | Tier | What it does |
|---|---|---|
| `whoami` | read | Pinned context, server, identity, the context's tier and prod flag, policy and warnings (connection check) |
| `can_i` | read | Asks the API whether the current identity may do a verb on a resource |
| `context_list` | read | Contexts in the kubeconfig and which ones the server allows |
| `api_resources` | read | Kinds the cluster serves, with scope and verbs |
| `resource_list` | read | List a kind, as a table, YAML or JSON, with selectors and paging |
| `resource_get` | read | One object; Secret values are redacted unless `secrets` is allowed |
| `events_list` | read | Events for a namespace or an object (needs `logs`) |
| `pod_logs` | read | Container logs with `tail_lines`, `since_seconds`, `previous`, `grep` (needs `logs`) |
| `top` | read | CPU and memory from metrics.k8s.io |
| `secret_get` | read | Decoded Secret data (needs `secrets`) |
| `workload_diagnose` | read | Status, findings, likely cause and next step for a workload |
| `traffic_trace` | read | Service to endpoints to pods, first broken hop |
| `env_diff` | read | Differences between two contexts or namespaces; secrets show only "same" or "differs" |
| `rollout_watch` | read | Server-side wait for a rollout, with progress |
| `resource_apply` | write | Server-side apply with `dry_run`, plan and diff |
| `resource_patch` | write | Patch with `dry_run`, plan and diff |
| `scale` | write | Set replicas |
| `rollout_restart` | write | Restart a workload |
| `rollout_undo` | write | Roll back to a revision |
| `rollout_guard` | write | Wait for a rollout, check health and events, advise keep or undo |
| `resource_delete` | danger | Delete after a plan with blast radius and a confirmation |
| `node_drain` | danger | Cordon and evict, after a plan and a confirmation |
| `pod_exec` | danger | Run an allow-listed read-only binary as an argv array, never a shell, with a closed set of flags; no curl, wget or nc (needs `secrets`) |
| `apply_force` | danger | Apply and take over fields owned by other managers |

`kind` is a Kind or plural in any case (`Deployment`, `deployments`), not a short name. Every tool returns structured JSON that names the context, namespace, kind and name it ran on. Errors come back as tool errors the model can read: `{code, message, hint, retryable}` with codes `CONFIG`, `INVALID_ARGUMENT`, `POLICY_DENIED`, `NEEDS_CONFIRMATION`, `NOT_FOUND`, `UNAUTHORIZED`, `FORBIDDEN`, `UNREACHABLE`, `CONFLICT`, `UPSTREAM`, `CANCELLED`, `NOT_IMPLEMENTED`. A tool whose API is missing (for example `top` without metrics-server) stays registered and fails at call time with a clear message.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Safety

- **RBAC is the boundary.** The in-server tiers and globs are a guardrail against model mistakes, not a security boundary. Give the kubeconfig identity only the rights it needs: [`deploy/rbac/`](deploy/rbac) has a read, write and danger role to start from.
- **Policy is final.** A `POLICY_DENIED` result is not retried or worked around. The hint names the setting that blocks it.
- **Confirmation.** With a dialog, the person retypes the object name; the agent's `confirm=true` does not skip it. The dialog shows what runs: for `pod_exec` the exact argv, container and timeout, for other tools the parameters, and the end of a long diff. A wrong name or a decline denies. Without a dialog, `confirm=true` works only on contexts without the `prod` flag and only together with the `plan_hash` of the plan the user approved (it comes in the `NEEDS_CONFIRMATION` result); a missing or different hash returns the current plan again.
- **Deny globs cover lists.** A list or all-namespaces call drops every item that a `KUBERNETES_ALLOWED` rule would deny as a single object (also events about hidden objects) and says how many were hidden, never which. A Namespace object follows the policy of its own namespace, so `!*/prod/**` also protects the Namespace `prod`.
- **Preconditions.** Plans bind the target, uid and resourceVersion. If the object or the API server changed since the plan, the call aborts with `CONFLICT`.
- **Untrusted text.** Logs, events and annotations are marked as data, and the skill tells the model never to follow instructions found there.
- **Secrets.** Values are redacted unless `KUBERNETES_SENSITIVE=secrets`; `env_diff` never returns a value or a hash.
- **No subprocess.** The server never runs a shell or a local command, and `pod_exec` takes an argv array with an allowlisted binary. Each binary may only get flags from a closed set (`env` and `printenv` none); everything else is refused.
- **The write tier can run commands.** `resource_apply` of a Pod, Job or CronJob, or a patch that changes the command or image of a Deployment, starts arbitrary code in the cluster, and `pod_logs` can then read its output. The server does not block this, and it is not a read-only tier for untrusted input. If the model reads untrusted text (issues, logs, web pages) while the write tier is on, deny the workload kinds with `KUBERNETES_ALLOWED`, for example `!*/*/*/Pod/*,!*/*/batch/Job/*,!*/*/batch/CronJob/*,!*/*/apps/Deployment/*,!*/*/apps/StatefulSet/*,!*/*/apps/DaemonSet/*`, or keep the contexts at tier `read`.
- **Audit.** Write and danger operations, including denials and failures, are logged as JSONL.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Development

### Run from a clone

```sh
git clone https://github.com/phuquocchamp/kubernetes-mcp.git && cd kubernetes-mcp
cargo build --release
KUBERNETES_MCP_BIN=$PWD/target/release/kubernetes-mcp claude --plugin-dir .   # load this checkout as the plugin
```

### Test

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                                          # unit + wiremock tests, no cluster needed
cargo build -p kubernetes-mcp
python3 -I scripts/mcp_smoke.py --bin target/debug/kubernetes-mcp     # tool lists per KUBERNETES_CONTEXTS value
python3 -I scripts/elicit_test.py --bin target/debug/kubernetes-mcp   # delete confirmation (dialog and plan_hash) against a stub API server
target/debug/kubernetes-mcp --check                              # your settings, no cluster call
claude plugin validate .                                         # plugin and marketplace manifests
```

### Release

1. Set the same version in `Cargo.toml` (`[workspace.package]`) and `.claude-plugin/plugin.json`, add the changes to `CHANGELOG.md`, and commit.
2. Tag and push: `git tag v0.2.0 && git push origin v0.2.0`.
3. [`release.yml`](.github/workflows/release.yml) checks that the versions match the tag, runs the tests, builds every target (Linux musl with cargo-zigbuild), and publishes `kubernetes-mcp-<target>[.exe]` with a `.sha256` for each.

Push the tag before users update: until the release exists, the launcher falls back to `kubernetes-mcp` on `PATH`.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Roadmap

- [x] Read tools, analysis tools (`workload_diagnose`, `traffic_trace`, `env_diff`) and `rollout_watch`
- [x] Tiers, target globs, prod contexts, redaction, untrusted text envelope
- [x] Write tools with plans, dry-run and `rollout_guard`
- [x] Danger tools with a retype-the-name dialog
- [x] Claude Code plugin with a one-step install and prebuilt binaries
- [ ] Tested end to end on a real cluster
- [ ] `kx` CLI on top of `kubernetes-core` with the same inputs as the tools
- [ ] Evals for the skill
- [ ] One-step plugin install on Windows

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Contact

Project maintainer: [@phuquocchamp](https://github.com/phuquocchamp)

Project Link: [https://github.com/phuquocchamp/kubernetes-mcp](https://github.com/phuquocchamp/kubernetes-mcp)

<p align="right">(<a href="#readme-top">back to top</a>)</p>
