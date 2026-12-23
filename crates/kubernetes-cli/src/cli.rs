//! Command line definition. Flags map one to one onto the fields of the core input structs.

use clap::{Args, Parser, Subcommand, ValueEnum};

const AFTER_HELP: &str = "\
OUTPUT:
    stdout carries data only: JSON by default, or text with --output text.
    Errors go to stderr as {\"error\":{\"code\",\"message\",\"hint\",\"retryable\",\"details\"}}.
    Progress of rollout watch and rollout guard goes to stderr.

EXIT CODES (stable, one per error code):
    0    success
    1    UPSTREAM or NOT_IMPLEMENTED (retry only when retryable is true)
    2    INVALID_ARGUMENT or a usage error (fix the command)
    3    NOT_FOUND
    4    POLICY_DENIED or FORBIDDEN (tell the user, do not work around it)
    5    CONFLICT (re-read and plan again)
    6    UNAUTHORIZED (the user must log in to the cluster)
    7    NEEDS_CONFIRMATION (the plan is on stdout; show it, then run again with --confirm --plan-hash HASH)
    8    CONFIG (environment or kubeconfig problem)
    9    UNREACHABLE (cluster not reachable, usually retryable)
    130  CANCELLED

CONFIRMATION (delete, drain, exec, apply-force):
    Without --confirm the plan is printed on stdout (with its plan_hash) and the command exits 7.
    --confirm --plan-hash HASH is accepted only after the user approved that plan, and never on
    contexts whose KUBERNETES_CONTEXTS entry has the prod flag (POLICY_DENIED, exit 4). --confirm with a missing
    or different hash prints the current plan and exits 7. Always pass --no-input when you are an agent.
    In a terminal, without --confirm, the human is asked to retype the object name;
    that approval is audited as the dialog path. Nothing else is read as an approval.

ENV (same as kubernetes-mcp):
    KUBERNETES_CONTEXTS: comma-separated context:tier[:prod] entries (tier read | write | danger;
    the context may be a glob; the first entry that is not a glob is the default context).
    Optional: KUBECONFIG, KUBERNETES_SENSITIVE (none | logs | secrets), KUBERNETES_ALLOWED,
    KUBERNETES_AUDIT_FILE, KUBERNETES_MAX_OUTPUT, KUBERNETES_TIMEOUT_SECS

ESCAPE HATCH:
    --json-input '<json>' or --input-file PATH ('-' is stdin) passes the core input
    struct of the command directly; positionals and the other input flags are then ignored.";

#[derive(Debug, Parser)]
#[command(name = "kx", version, about = "Agent-first Kubernetes CLI over kubernetes-core", after_help = AFTER_HELP)]
pub struct Cli {
    #[command(flatten)]
    pub global: Global,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum OutputMode {
    #[default]
    Json,
    Text,
}

#[derive(Debug, Clone, Default, Args)]
pub struct Global {
    /// Kubeconfig context; default is the pinned context
    #[arg(long, global = true)]
    pub context: Option<String>,
    /// Namespace; default is the context's namespace
    #[arg(short, long, global = true)]
    pub namespace: Option<String>,
    /// Output on stdout: json (default) or text
    #[arg(long, global = true, value_enum, default_value = "json")]
    pub output: OutputMode,
    /// Force JSON output (same as --output json)
    #[arg(long, global = true)]
    pub json: bool,
    /// Pass the core input struct of the command as JSON
    #[arg(
        long,
        global = true,
        value_name = "JSON",
        conflicts_with = "input_file"
    )]
    pub json_input: Option<String>,
    /// Read the core input struct of the command from a JSON file, '-' for stdin
    #[arg(long, global = true, value_name = "PATH")]
    pub input_file: Option<String>,
    /// Never prompt, even in a terminal
    #[arg(long, global = true)]
    pub no_input: bool,
}

impl Global {
    pub fn text(&self) -> bool {
        self.output == OutputMode::Text && !self.json
    }
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum Format {
    #[default]
    Table,
    Yaml,
    Json,
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum TopResource {
    #[default]
    Pods,
    Nodes,
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum TopSort {
    #[default]
    Cpu,
    Memory,
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum PatchKind {
    #[default]
    Merge,
    Json,
}

/// An object named by KIND NAME or KIND/NAME.
#[derive(Debug, Args)]
pub struct Obj {
    /// KIND NAME or KIND/NAME, for example: deployments api
    #[arg(value_name = "KIND NAME")]
    pub target: Vec<String>,
    /// apiVersion to disambiguate, for example apps/v1
    #[arg(long)]
    pub api_version: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Print the kx version
    Version,
    /// Validate the KUBERNETES_* environment, list the kubeconfig files and contexts; contacts no cluster
    Check,
    /// Show the cluster identity, the context's tier, sensitive level and RBAC warnings
    Whoami,
    /// Ask the cluster's authorizer whether a verb is allowed
    CanI(CanI),
    /// List the usable kubeconfig contexts
    Contexts(Contexts),
    /// List the kinds the cluster serves
    ApiResources(ApiResources),
    /// Get one object (redacted)
    Get(Get),
    /// List objects of a kind
    List(List),
    /// List events grouped by reason and object
    Events(Events),
    /// Read pod logs
    Logs(Logs),
    /// Pod or node CPU and memory from metrics.k8s.io
    Top(Top),
    /// Show the keys of a Secret (values only with --reveal)
    Secret(Secret),
    /// Diagnose a workload: status, findings and next steps
    Diagnose(Diagnose),
    /// Trace traffic from an ingress, route or host to a service and its pods
    Trace(Trace),
    /// Compare a workload across contexts or namespaces (env_diff)
    Diff(Diff),
    /// Watch, restart, undo or guard a rollout
    #[command(subcommand)]
    Rollout(Rollout),
    /// Apply a manifest (server-side apply); --plan shows the diff only
    Apply(Apply),
    /// Patch one object
    Patch(Patch),
    /// Scale a workload
    Scale(Scale),
    /// Delete one object (danger tier, needs confirmation)
    Delete(Delete),
    /// Drain a node (danger tier, needs confirmation)
    Drain(Drain),
    /// Run a command in a pod, argv after -- (danger tier, needs confirmation)
    Exec(Exec),
    /// Apply a manifest taking over conflicting fields (danger tier, needs confirmation)
    ApplyForce(ApplyForce),
}

#[derive(Debug, Args)]
pub struct CanI {
    /// VERB KIND [NAME], for example: get deployments api
    #[arg(value_name = "VERB KIND [NAME]")]
    pub target: Vec<String>,
    #[arg(long)]
    pub api_version: Option<String>,
    #[arg(long)]
    pub subresource: Option<String>,
    /// Also list everything the identity may do in the namespace
    #[arg(long)]
    pub rules: bool,
}

#[derive(Debug, Args)]
pub struct Contexts {
    /// Check the reachability of each context with a short timeout
    #[arg(long)]
    pub probe: bool,
}

#[derive(Debug, Args)]
pub struct ApiResources {
    /// API group, 'core' for the core group
    #[arg(long)]
    pub group: Option<String>,
    /// Substring of kind or plural
    #[arg(long)]
    pub filter: Option<String>,
    #[arg(long)]
    pub limit: Option<u32>,
}

#[derive(Debug, Args)]
pub struct Get {
    #[command(flatten)]
    pub obj: Obj,
    /// Body format
    #[arg(long, value_enum, default_value = "yaml")]
    pub format: Format,
}

#[derive(Debug, Args)]
pub struct List {
    /// KIND, for example: pods
    #[arg(value_name = "KIND")]
    pub target: Vec<String>,
    #[arg(long)]
    pub api_version: Option<String>,
    /// List across all namespaces
    #[arg(short = 'A', long)]
    pub all_namespaces: bool,
    #[arg(short = 'l', long)]
    pub label_selector: Option<String>,
    #[arg(long)]
    pub field_selector: Option<String>,
    #[arg(long)]
    pub limit: Option<u32>,
    /// Continue token from the previous result's next
    #[arg(long = "continue")]
    pub continue_token: Option<String>,
    /// Body format
    #[arg(long, value_enum, default_value = "table")]
    pub format: Format,
}

#[derive(Debug, Args)]
pub struct Events {
    #[arg(short = 'A', long)]
    pub all_namespaces: bool,
    #[arg(long)]
    pub involved_kind: Option<String>,
    #[arg(long)]
    pub involved_name: Option<String>,
    #[arg(long)]
    pub limit: Option<u32>,
    #[arg(long = "continue")]
    pub continue_token: Option<String>,
}

#[derive(Debug, Args)]
pub struct Logs {
    /// Pod name
    #[arg(value_name = "POD")]
    pub name: Option<String>,
    #[arg(short = 'c', long)]
    pub container: Option<String>,
    #[arg(long, alias = "tail")]
    pub tail_lines: Option<i64>,
    #[arg(long)]
    pub since_seconds: Option<i64>,
    /// Logs of the previous container instance
    #[arg(short = 'p', long)]
    pub previous: bool,
    /// Regex to keep matching lines only
    #[arg(long)]
    pub grep: Option<String>,
    /// Lines of context around each grep match
    #[arg(long)]
    pub grep_context: Option<u32>,
    #[arg(long)]
    pub limit_bytes: Option<i64>,
}

#[derive(Debug, Args)]
pub struct Top {
    #[arg(value_enum, default_value = "pods")]
    pub resource: TopResource,
    #[arg(short = 'A', long)]
    pub all_namespaces: bool,
    #[arg(short = 'l', long)]
    pub label_selector: Option<String>,
    #[arg(long, value_enum, default_value = "cpu")]
    pub sort_by: TopSort,
    #[arg(long)]
    pub limit: Option<u32>,
}

#[derive(Debug, Args)]
pub struct Secret {
    /// Secret name
    #[arg(value_name = "NAME")]
    pub name: Option<String>,
    /// Show values (needs sensitive level secrets; refused on prod contexts)
    #[arg(long)]
    pub reveal: bool,
}

#[derive(Debug, Args)]
pub struct Diagnose {
    #[command(flatten)]
    pub obj: Obj,
    #[arg(long)]
    pub log_lines: Option<u32>,
}

#[derive(Debug, Args)]
pub struct Trace {
    /// Service name, or svc/NAME
    #[arg(value_name = "SERVICE")]
    pub target: Option<String>,
    #[arg(long)]
    pub service: Option<String>,
    #[arg(long)]
    pub ingress: Option<String>,
    #[arg(long)]
    pub httproute: Option<String>,
    #[arg(long)]
    pub host: Option<String>,
    #[arg(long)]
    pub path: Option<String>,
    #[arg(long)]
    pub port: Option<String>,
    #[arg(long)]
    pub from_pod: Option<String>,
    #[arg(long)]
    pub from_namespace: Option<String>,
}

#[derive(Debug, Args)]
pub struct Diff {
    #[command(flatten)]
    pub obj: Obj,
    /// Comma-separated contexts to compare
    #[arg(long, value_delimiter = ',')]
    pub contexts: Vec<String>,
    /// Comma-separated namespaces; one value applies to every target, else paired with --contexts
    #[arg(long, value_delimiter = ',')]
    pub namespaces: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum Rollout {
    /// Wait for a rollout and report its result; progress on stderr
    Watch(RolloutWatch),
    /// Restart a workload
    Restart(Restart),
    /// Roll a Deployment back to a revision
    Undo(Undo),
    /// Apply a change, watch it, and diagnose on failure; progress on stderr
    Guard(RolloutGuard),
}

#[derive(Debug, Args)]
pub struct RolloutWatch {
    #[command(flatten)]
    pub obj: Obj,
    /// Longest wait in seconds (default 120, at most 900)
    #[arg(long, alias = "timeout")]
    pub timeout_seconds: Option<u64>,
}

#[derive(Debug, Args)]
pub struct Restart {
    #[command(flatten)]
    pub obj: Obj,
    #[arg(long)]
    pub expected_resource_version: Option<String>,
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct Undo {
    /// Deployment name
    #[arg(value_name = "NAME")]
    pub name: Option<String>,
    #[arg(long)]
    pub to_revision: Option<i64>,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub override_gitops: bool,
}

#[derive(Debug, Args)]
pub struct RolloutGuard {
    #[command(flatten)]
    pub obj: Obj,
    /// New image for --container
    #[arg(long)]
    pub image: Option<String>,
    #[arg(short = 'c', long)]
    pub container: Option<String>,
    /// Manifest file to apply instead of an image change, '-' for stdin
    #[arg(short = 'f', long, value_name = "PATH")]
    pub file: Option<String>,
    #[arg(long, alias = "timeout")]
    pub timeout_seconds: Option<u64>,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub override_gitops: bool,
}

#[derive(Debug, Args)]
pub struct Apply {
    /// Manifest file, '-' for stdin
    #[arg(short = 'f', long, value_name = "PATH")]
    pub file: Option<String>,
    /// Plan and server-side dry-run only
    #[arg(long, alias = "plan")]
    pub dry_run: bool,
    #[arg(long)]
    pub override_gitops: bool,
}

#[derive(Debug, Args)]
pub struct Patch {
    #[command(flatten)]
    pub obj: Obj,
    /// Patch body as JSON
    #[arg(long)]
    pub patch: Option<String>,
    #[arg(long, value_enum, default_value = "merge")]
    pub patch_type: PatchKind,
    #[arg(long)]
    pub expected_resource_version: Option<String>,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub override_gitops: bool,
}

#[derive(Debug, Args)]
pub struct Scale {
    #[command(flatten)]
    pub obj: Obj,
    #[arg(long)]
    pub replicas: Option<u32>,
    #[arg(long)]
    pub expected_resource_version: Option<String>,
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct Delete {
    #[command(flatten)]
    pub obj: Obj,
    /// Not supported by the core: delete is by name only
    #[arg(long)]
    pub label_selector: Option<String>,
    #[arg(long)]
    pub expected_uid: Option<String>,
    #[arg(long)]
    pub expected_resource_version: Option<String>,
    /// The user approved the plan; refused on prod contexts. Needs --plan-hash
    #[arg(long)]
    pub confirm: bool,
    /// The plan_hash from the plan the user approved (printed by the run without --confirm)
    #[arg(long, value_name = "HASH")]
    pub plan_hash: Option<String>,
}

#[derive(Debug, Args)]
pub struct Drain {
    /// Node name
    #[arg(value_name = "NODE")]
    pub name: Option<String>,
    #[arg(long, alias = "timeout")]
    pub timeout_seconds: Option<u64>,
    #[arg(long)]
    pub expected_uid: Option<String>,
    /// The user approved the plan; refused on prod contexts. Needs --plan-hash
    #[arg(long)]
    pub confirm: bool,
    /// The plan_hash from the plan the user approved (printed by the run without --confirm)
    #[arg(long, value_name = "HASH")]
    pub plan_hash: Option<String>,
}

#[derive(Debug, Args)]
pub struct Exec {
    /// Pod name
    #[arg(value_name = "POD")]
    pub name: Option<String>,
    #[arg(short = 'c', long)]
    pub container: Option<String>,
    #[arg(long, alias = "timeout")]
    pub timeout_seconds: Option<u64>,
    #[arg(long)]
    pub expected_uid: Option<String>,
    /// The user approved the plan; refused on prod contexts. Needs --plan-hash
    #[arg(long)]
    pub confirm: bool,
    /// The plan_hash from the plan the user approved (printed by the run without --confirm)
    #[arg(long, value_name = "HASH")]
    pub plan_hash: Option<String>,
    /// The command and its arguments, after --
    #[arg(last = true, value_name = "ARGV")]
    pub argv: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ApplyForce {
    /// Manifest file, '-' for stdin
    #[arg(short = 'f', long, value_name = "PATH")]
    pub file: Option<String>,
    #[arg(long)]
    pub override_gitops: bool,
    /// The user approved the plan; refused on prod contexts. Needs --plan-hash
    #[arg(long)]
    pub confirm: bool,
    /// The plan_hash from the plan the user approved (printed by the run without --confirm)
    #[arg(long, value_name = "HASH")]
    pub plan_hash: Option<String>,
}
