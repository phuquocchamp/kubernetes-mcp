# kx

Agent-first Kubernetes CLI over `kubernetes-core`. It uses the same environment, guard, tiers,
sensitive gate, redactor and audit as `kubernetes-mcp`, so the two cannot disagree.
Nothing spawns `kubectl`.

## Output

- stdout carries data only: JSON by default, human text with `--output text`. `--json` forces JSON.
- Errors go to stderr as `{"error":{"code","message","hint","retryable","details"}}`; all five keys are always present.
- `rollout watch` and `rollout guard` print progress lines on stderr and the final result on stdout.
- Audit lines go to `KUBERNETES_AUDIT_FILE`, or to stderr when it is unset.

## Exit codes

One stable exit code per core error code. Check the exit code first; on a non-zero exit read stderr.

| exit | code | what to do |
|---|---|---|
| 0 | | success |
| 1 | UPSTREAM, NOT_IMPLEMENTED | retry only when `retryable` is true, otherwise report |
| 2 | INVALID_ARGUMENT, usage error | fix the command; see `kx <command> --help` |
| 3 | NOT_FOUND | check kind, name and namespace (`kx api-resources`, `kx list`) |
| 4 | POLICY_DENIED, FORBIDDEN | tier, sensitive level, allow list, prod rule or RBAC blocks this; tell the user, do not work around it |
| 5 | CONFLICT | the object changed or the context moved; re-read and plan again |
| 6 | UNAUTHORIZED | the user must log in to the cluster |
| 7 | NEEDS_CONFIRMATION | the plan is on stdout; show it to the user, then run again with `--confirm --plan-hash HASH` |
| 8 | CONFIG | fix the `KUBERNETES_*` environment or the kubeconfig (`kx check`) |
| 9 | UNREACHABLE | cluster not reachable, usually retryable |
| 130 | CANCELLED | the call was cancelled |

A command whose context has a lower tier than the command needs is POLICY_DENIED (exit 4); the hint names the `KUBERNETES_CONTEXTS` entry.

The mapping lives in `src/errout.rs` and is covered by a unit test over every code.

## Commands

Same inputs as the 24 MCP tools. Flags map one to one onto the core input fields.

| kx | tool | tier |
|---|---|---|
| `whoami` | whoami | read |
| `can-i VERB KIND [NAME]` | can_i | read |
| `contexts [--probe]` | context_list | read |
| `api-resources [--group G] [--filter S]` | api_resources | read |
| `get KIND NAME` or `get KIND/NAME` | resource_get | read |
| `list KIND [-A] [-l SEL] [--format table\|yaml\|json]` | resource_list | read |
| `events [-A] [--involved-kind K --involved-name N]` | events_list | read |
| `logs POD [-c C] [--tail N] [-p] [--grep RE]` | pod_logs | read, sensitive logs |
| `top [pods\|nodes] [--sort-by cpu\|memory]` | top | read |
| `secret NAME [--reveal]` | secret_get | read, sensitive secrets |
| `diagnose KIND NAME` | workload_diagnose | read |
| `trace [svc/]NAME [--host H --path P]` | traffic_trace | read |
| `diff KIND NAME --contexts a,b [--namespaces x,y]` | env_diff | read |
| `rollout watch KIND NAME [--timeout S]` | rollout_watch | read |
| `apply -f FILE\|- [--plan\|--dry-run]` | resource_apply | write |
| `patch KIND NAME --patch JSON [--patch-type merge\|json]` | resource_patch | write |
| `scale KIND NAME --replicas N` | scale | write |
| `rollout restart KIND NAME` | rollout_restart | write |
| `rollout undo NAME [--to-revision N]` | rollout_undo | write |
| `rollout guard KIND NAME (--image I --container C \| -f FILE)` | rollout_guard | write |
| `delete KIND NAME` | resource_delete | danger |
| `drain NODE` | node_drain | danger |
| `exec POD [-c C] -- ARGV...` | pod_exec | danger, sensitive secrets |
| `apply-force -f FILE\|-` | apply_force | danger |

Also `kx version [--json]` and `kx check` (validates the environment, reads the kubeconfig files, lists the files read and skipped,
each context with its tier, prod flag and whether the kubeconfig has it, the default context and the commands the highest tier allows;
exits 8 when something is wrong; contacts no cluster). Global flags: `--context`, `-n/--namespace`, `--output`,
`--json`, `--json-input`, `--input-file`, `--no-input`. Short kinds such as `deploy` are not resolved (core v1).

## Escape hatch

`--json-input '<json>'` or `--input-file PATH` (`-` is stdin) passes the core input struct of the
command directly, for example `kx scale --json-input '{"kind":"Deployment","name":"api","replicas":2}'`.
Positionals and the other input flags are then ignored. The short `-f` is the manifest file of
`apply`, `apply-force` and `rollout guard`, so the input file has only the long form.
A `confirm` or `plan_hash` field inside the JSON is never read: only `--confirm --plan-hash` or the terminal prompt approve.

## Confirmation

Danger commands (`delete`, `drain`, `exec`, `apply-force`) use core's `Plan` and `Confirmed` API:

1. Without `--confirm`: the plan is printed on stdout as `{"needs_confirmation":true,"plan":{...}}`
   (it holds `plan_hash` and `runs`, what will run), the error envelope (NEEDS_CONFIRMATION) goes to
   stderr, exit 7. The refusal is audited as `needs_confirmation`.
2. With `--confirm --plan-hash HASH`: `Confirmed::by_flag`. HASH is the `plan_hash` of the plan the
   user approved. `--confirm` with a missing or different hash prints the current plan and exits 7.
   Contexts whose `KUBERNETES_CONTEXTS` entry has the `prod` flag are refused with POLICY_DENIED (exit 4).
3. Without `--confirm`, when stdin and stderr are terminals and `--no-input` is absent: the plan is
   shown on stderr and the human retypes the object name. A match is `Confirmed::by_terminal`
   (audited as `"confirm":"terminal"`); a mismatch is POLICY_DENIED. An agent with a shell can fake a
   terminal, so this path is refused on prod contexts too: kx never changes a prod context; prod
   changes need the MCP confirmation dialog.
   Nothing read from a non-terminal stdin is ever an approval.
   A manifest read from stdin (`-f -`) also disables the prompt.
