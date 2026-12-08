//! Maps parsed arguments onto the core input structs. No cluster access happens here.

use std::io::Read;

use kubernetes_core::{
    CoreError,
    service::{
        danger::{DeleteIn, DrainIn, ExecIn, ForceIn},
        diagnose::DiagnoseRequest,
        diff::{DiffTarget, EnvDiffIn},
        logs::PodLogsIn,
        read::{
            ApiResourcesIn, CanIIn, ContextListIn, EventsListIn, Output, ResourceGetIn,
            ResourceListIn, SecretGetIn, TopIn, TopResource as CoreTop, TopSort as CoreSort,
        },
        trace::TraceIn,
        watch::RolloutWatchIn,
        whoami::WhoamiIn,
        write::{ApplyIn, GuardIn, PatchIn, PatchType, RestartIn, ScaleIn, UndoIn},
    },
};
use serde::de::DeserializeOwned;

use crate::cli::{self, Command, Format, Global, Obj, Rollout};

/// A danger input and the user's `--confirm` flag. The flag is never read from the JSON input.
#[derive(Debug)]
pub struct Danger<T> {
    pub input: T,
    pub confirm: bool,
    /// The plan hash the `--confirm` flag was given for. Never read from the JSON input.
    pub plan_hash: Option<String>,
}

#[derive(Debug)]
pub enum Req {
    Whoami(WhoamiIn),
    CanI(CanIIn),
    Contexts(ContextListIn),
    ApiResources(ApiResourcesIn),
    Get(ResourceGetIn),
    List(ResourceListIn),
    Events(EventsListIn),
    Logs(PodLogsIn),
    Top(TopIn),
    Secret(SecretGetIn),
    Diagnose(DiagnoseRequest),
    Trace(TraceIn),
    Diff(EnvDiffIn),
    RolloutWatch(RolloutWatchIn),
    RolloutRestart(RestartIn),
    RolloutUndo(UndoIn),
    RolloutGuard(GuardIn),
    Apply(ApplyIn),
    Patch(PatchIn),
    Scale(ScaleIn),
    Delete(Danger<DeleteIn>),
    Drain(Danger<DrainIn>),
    Exec(Danger<ExecIn>),
    ApplyForce(Danger<ForceIn>),
}

fn usage(m: impl AsRef<str>) -> CoreError {
    CoreError::invalid(m).hint("run kx <command> --help")
}

fn need(v: Option<String>, what: &str) -> Result<String, CoreError> {
    v.filter(|s| !s.is_empty())
        .ok_or_else(|| usage(format!("missing {what}")))
}

/// Reads a file, or stdin for `-`.
fn read_source(path: &str) -> Result<String, CoreError> {
    let mut s = String::new();
    let r = if path == "-" {
        std::io::stdin().read_to_string(&mut s)
    } else {
        std::fs::File::open(path).and_then(|mut f| f.read_to_string(&mut s))
    };
    r.map_err(|e| usage(format!("cannot read {path}: {e}")))?;
    Ok(s)
}

fn manifest(file: Option<&str>) -> Result<String, CoreError> {
    let path = file.ok_or_else(|| usage("missing -f MANIFEST (a file, or - for stdin)"))?;
    let s = read_source(path)?;
    if s.trim().is_empty() {
        return Err(usage(format!("the manifest {path} is empty")));
    }
    Ok(s)
}

/// The core input struct given directly by `--json-input` or `--input-file`.
fn raw_input(g: &Global) -> Result<Option<serde_json::Value>, CoreError> {
    let text = match (&g.json_input, &g.input_file) {
        (Some(j), _) => j.clone(),
        (None, Some(p)) => read_source(p)?,
        (None, None) => return Ok(None),
    };
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|e| usage(format!("the JSON input is not valid JSON: {e}")))
}

/// The raw JSON input when given, else what `build` makes from the flags.
fn input<T: DeserializeOwned>(
    g: &Global,
    build: impl FnOnce() -> Result<T, CoreError>,
) -> Result<T, CoreError> {
    match raw_input(g)? {
        Some(v) => serde_json::from_value(v).map_err(|e| {
            usage(format!(
                "the JSON input does not match the input of this command: {e}"
            ))
        }),
        None => build(),
    }
}

/// `KIND NAME` or `KIND/NAME`; the name is optional only when `want_name` is false.
fn kind_name(target: &[String], want_name: bool) -> Result<(String, String), CoreError> {
    let (kind, name) = match target {
        [one] => match one.split_once('/') {
            Some((k, n)) => (k.to_owned(), n.to_owned()),
            None => (one.clone(), String::new()),
        },
        [k, n] => (k.clone(), n.clone()),
        _ => return Err(usage("expected KIND NAME or KIND/NAME")),
    };
    if kind.is_empty() || (want_name && name.is_empty()) {
        return Err(usage("expected KIND NAME or KIND/NAME"));
    }
    if !want_name && !name.is_empty() {
        return Err(usage("expected a KIND only, use get for one object"));
    }
    Ok((kind, name))
}

fn obj(o: &Obj) -> Result<(String, Option<String>, String), CoreError> {
    let (kind, name) = kind_name(&o.target, true)?;
    Ok((kind, o.api_version.clone(), name))
}

fn output(f: Format) -> Output {
    match f {
        Format::Table => Output::Table,
        Format::Yaml => Output::Yaml,
        Format::Json => Output::Json,
    }
}

/// One DiffTarget per context or namespace: a single value is broadcast, else lists are paired.
fn diff_targets(contexts: &[String], namespaces: &[String]) -> Result<Vec<DiffTarget>, CoreError> {
    let n = contexts.len().max(namespaces.len());
    let pick = |v: &[String], i: usize, what: &str| match v.len() {
        0 => Ok(None),
        1 => Ok(Some(v[0].clone())),
        l if l == n => Ok(Some(v[i].clone())),
        _ => Err(usage(format!(
            "--{what} must have one value or as many as the other list"
        ))),
    };
    (0..n)
        .map(|i| {
            Ok(DiffTarget {
                context: pick(contexts, i, "contexts")?,
                namespace: pick(namespaces, i, "namespaces")?,
            })
        })
        .collect()
}

pub fn build(cmd: Command, g: &Global) -> Result<Req, CoreError> {
    let (ctx, ns) = (g.context.clone(), g.namespace.clone());
    Ok(match cmd {
        Command::Version | Command::Check => {
            return Err(CoreError::invalid("version and check make no request"));
        }
        Command::Whoami => Req::Whoami(input(g, || {
            Ok(WhoamiIn {
                context: ctx,
                namespace: ns,
            })
        })?),
        Command::CanI(a) => Req::CanI(input(g, || {
            let (verb, kind, name) = match a.target.as_slice() {
                [v, k] => (v, k, None),
                [v, k, n] => (v, k, Some(n.clone())),
                _ => return Err(usage("expected VERB KIND [NAME]")),
            };
            Ok(CanIIn {
                context: ctx,
                namespace: ns,
                verb: verb.clone(),
                kind: kind.clone(),
                api_version: a.api_version,
                name,
                subresource: a.subresource,
                rules: a.rules,
            })
        })?),
        Command::Contexts(a) => Req::Contexts(input(g, || Ok(ContextListIn { probe: a.probe }))?),
        Command::ApiResources(a) => Req::ApiResources(input(g, || {
            Ok(ApiResourcesIn {
                context: ctx,
                group: a.group,
                filter: a.filter,
                limit: a.limit,
            })
        })?),
        Command::Get(a) => Req::Get(input(g, || {
            let (kind, api_version, name) = obj(&a.obj)?;
            Ok(ResourceGetIn {
                context: ctx,
                namespace: ns,
                kind,
                api_version,
                name,
                output: output(a.format),
            })
        })?),
        Command::List(a) => Req::List(input(g, || {
            let (kind, _) = kind_name(&a.target, false)?;
            Ok(ResourceListIn {
                context: ctx,
                namespace: ns,
                all_namespaces: a.all_namespaces,
                kind,
                api_version: a.api_version,
                label_selector: a.label_selector,
                field_selector: a.field_selector,
                limit: a.limit,
                continue_token: a.continue_token,
                output: output(a.format),
            })
        })?),
        Command::Events(a) => Req::Events(input(g, || {
            Ok(EventsListIn {
                context: ctx,
                namespace: ns,
                all_namespaces: a.all_namespaces,
                involved_kind: a.involved_kind,
                involved_name: a.involved_name,
                limit: a.limit,
                continue_token: a.continue_token,
            })
        })?),
        Command::Logs(a) => Req::Logs(input(g, || {
            Ok(PodLogsIn {
                context: ctx,
                namespace: ns,
                name: need(a.name, "POD")?,
                container: a.container,
                tail_lines: a.tail_lines,
                since_seconds: a.since_seconds,
                previous: a.previous,
                grep: a.grep,
                grep_context: a.grep_context,
                limit_bytes: a.limit_bytes,
            })
        })?),
        Command::Top(a) => Req::Top(input(g, || {
            Ok(TopIn {
                context: ctx,
                resource: match a.resource {
                    cli::TopResource::Pods => CoreTop::Pods,
                    cli::TopResource::Nodes => CoreTop::Nodes,
                },
                namespace: ns,
                all_namespaces: a.all_namespaces,
                label_selector: a.label_selector,
                sort_by: match a.sort_by {
                    cli::TopSort::Cpu => CoreSort::Cpu,
                    cli::TopSort::Memory => CoreSort::Memory,
                },
                limit: a.limit,
            })
        })?),
        Command::Secret(a) => Req::Secret(input(g, || {
            Ok(SecretGetIn {
                context: ctx,
                namespace: ns,
                name: need(a.name, "NAME")?,
                reveal: a.reveal,
            })
        })?),
        Command::Diagnose(a) => Req::Diagnose(input(g, || {
            let (kind, api_version, name) = obj(&a.obj)?;
            Ok(DiagnoseRequest {
                context: ctx,
                namespace: ns,
                kind,
                api_version,
                name,
                log_lines: a.log_lines,
            })
        })?),
        Command::Trace(a) => Req::Trace(input(g, || {
            let positional = a.target.map(|t| {
                t.strip_prefix("svc/")
                    .or_else(|| t.strip_prefix("service/"))
                    .map_or(t.clone(), str::to_owned)
            });
            Ok(TraceIn {
                context: ctx,
                namespace: ns,
                service: a.service.or(positional),
                ingress: a.ingress,
                httproute: a.httproute,
                host: a.host,
                path: a.path,
                port: a.port,
                from_pod: a.from_pod,
                from_namespace: a.from_namespace,
            })
        })?),
        Command::Diff(a) => Req::Diff(input(g, || {
            let (kind, api_version, name) = obj(&a.obj)?;
            let namespaces = if a.namespaces.is_empty() {
                ns.into_iter().collect()
            } else {
                a.namespaces
            };
            let contexts = if a.contexts.is_empty() {
                ctx.into_iter().collect()
            } else {
                a.contexts
            };
            Ok(EnvDiffIn {
                kind,
                api_version,
                name,
                targets: diff_targets(&contexts, &namespaces)?,
            })
        })?),
        Command::Rollout(Rollout::Watch(a)) => Req::RolloutWatch(input(g, || {
            let (kind, api_version, name) = obj(&a.obj)?;
            Ok(RolloutWatchIn {
                context: ctx,
                namespace: ns,
                kind,
                api_version,
                name,
                timeout_seconds: a.timeout_seconds,
            })
        })?),
        Command::Rollout(Rollout::Restart(a)) => Req::RolloutRestart(input(g, || {
            let (kind, api_version, name) = obj(&a.obj)?;
            Ok(RestartIn {
                context: ctx,
                namespace: ns,
                kind,
                api_version,
                name,
                expected_resource_version: a.expected_resource_version,
                dry_run: a.dry_run,
            })
        })?),
        Command::Rollout(Rollout::Undo(a)) => Req::RolloutUndo(input(g, || {
            Ok(UndoIn {
                context: ctx,
                namespace: ns,
                name: need(a.name, "NAME")?,
                to_revision: a.to_revision,
                dry_run: a.dry_run,
                override_gitops: a.override_gitops,
            })
        })?),
        Command::Rollout(Rollout::Guard(a)) => Req::RolloutGuard(input(g, || {
            let (kind, api_version, name) = obj(&a.obj)?;
            let manifest = a.file.as_deref().map(|f| manifest(Some(f))).transpose()?;
            Ok(GuardIn {
                context: ctx,
                namespace: ns,
                kind,
                api_version,
                name,
                image: a.image,
                container: a.container,
                manifest,
                timeout_seconds: a.timeout_seconds,
                dry_run: a.dry_run,
                override_gitops: a.override_gitops,
            })
        })?),
        Command::Apply(a) => Req::Apply(input(g, || {
            Ok(ApplyIn {
                context: ctx,
                namespace: ns,
                manifest: manifest(a.file.as_deref())?,
                dry_run: a.dry_run,
                override_gitops: a.override_gitops,
            })
        })?),
        Command::Patch(a) => Req::Patch(input(g, || {
            let (kind, api_version, name) = obj(&a.obj)?;
            let body = need(a.patch, "--patch JSON")?;
            let patch = serde_json::from_str(&body)
                .map_err(|e| usage(format!("--patch is not valid JSON: {e}")))?;
            Ok(PatchIn {
                context: ctx,
                namespace: ns,
                kind,
                api_version,
                name,
                patch_type: match a.patch_type {
                    cli::PatchKind::Merge => PatchType::Merge,
                    cli::PatchKind::Json => PatchType::Json,
                },
                patch,
                expected_resource_version: a.expected_resource_version,
                dry_run: a.dry_run,
                override_gitops: a.override_gitops,
            })
        })?),
        Command::Scale(a) => Req::Scale(input(g, || {
            let (kind, api_version, name) = obj(&a.obj)?;
            Ok(ScaleIn {
                context: ctx,
                namespace: ns,
                kind,
                api_version,
                name,
                replicas: a.replicas.ok_or_else(|| usage("missing --replicas N"))?,
                expected_resource_version: a.expected_resource_version,
                dry_run: a.dry_run,
            })
        })?),
        Command::Delete(a) => Req::Delete(Danger {
            input: input(g, || {
                let (kind, api_version, name) = obj(&a.obj)?;
                Ok(DeleteIn {
                    context: ctx,
                    namespace: ns,
                    kind,
                    api_version,
                    name,
                    label_selector: a.label_selector,
                    expected_uid: a.expected_uid,
                    expected_resource_version: a.expected_resource_version,
                    confirm: false,
                    plan_hash: None,
                })
            })?,
            confirm: a.confirm,
            plan_hash: a.plan_hash,
        }),
        Command::Drain(a) => Req::Drain(Danger {
            input: input(g, || {
                Ok(DrainIn {
                    context: ctx,
                    name: need(a.name, "NODE")?,
                    timeout_seconds: a.timeout_seconds,
                    expected_uid: a.expected_uid,
                    confirm: false,
                    plan_hash: None,
                })
            })?,
            confirm: a.confirm,
            plan_hash: a.plan_hash,
        }),
        Command::Exec(a) => Req::Exec(Danger {
            input: input(g, || {
                if a.argv.is_empty() {
                    return Err(usage("missing the command: kx exec POD -- CMD [ARGS]"));
                }
                Ok(ExecIn {
                    context: ctx,
                    namespace: ns,
                    name: need(a.name, "POD")?,
                    container: a.container,
                    argv: a.argv,
                    timeout_seconds: a.timeout_seconds,
                    expected_uid: a.expected_uid,
                    confirm: false,
                    plan_hash: None,
                })
            })?,
            confirm: a.confirm,
            plan_hash: a.plan_hash,
        }),
        Command::ApplyForce(a) => Req::ApplyForce(Danger {
            input: input(g, || {
                Ok(ForceIn {
                    context: ctx,
                    namespace: ns,
                    manifest: manifest(a.file.as_deref())?,
                    override_gitops: a.override_gitops,
                    confirm: false,
                    plan_hash: None,
                })
            })?,
            confirm: a.confirm,
            plan_hash: a.plan_hash,
        }),
    })
}

/// True when the manifest comes from stdin, so a prompt cannot also read stdin.
pub fn uses_stdin(g: &Global, cmd: &Command) -> bool {
    let file = match cmd {
        Command::Apply(a) => a.file.as_deref(),
        Command::ApplyForce(a) => a.file.as_deref(),
        Command::Rollout(Rollout::Guard(a)) => a.file.as_deref(),
        _ => None,
    };
    file == Some("-") || g.input_file.as_deref() == Some("-")
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use kubernetes_core::Code;

    use super::*;
    use crate::cli::Cli;

    fn req(args: &[&str]) -> Result<Req, CoreError> {
        let cli = Cli::try_parse_from(std::iter::once("kx").chain(args.iter().copied()))
            .unwrap_or_else(|e| panic!("{e}"));
        build(cli.command, &cli.global)
    }

    #[test]
    fn list_maps_flags_to_the_input_fields() {
        let Req::List(p) = req(&[
            "list",
            "pods",
            "-n",
            "shop",
            "-A",
            "-l",
            "app=api",
            "--field-selector",
            "x=y",
            "--limit",
            "10",
            "--continue",
            "tok",
            "--format",
            "json",
            "--context",
            "stg",
        ])
        .unwrap() else {
            panic!("not a list")
        };
        assert_eq!(p.kind, "pods");
        assert_eq!(p.namespace.as_deref(), Some("shop"));
        assert_eq!(p.context.as_deref(), Some("stg"));
        assert!(p.all_namespaces);
        assert_eq!(p.label_selector.as_deref(), Some("app=api"));
        assert_eq!(p.field_selector.as_deref(), Some("x=y"));
        assert_eq!(
            (p.limit, p.continue_token.as_deref()),
            (Some(10), Some("tok"))
        );
        assert_eq!(p.output, Output::Json);
    }

    #[test]
    fn get_takes_kind_name_or_kind_slash_name() {
        for args in [
            ["get", "deployment", "api"].as_slice(),
            ["get", "deployment/api"].as_slice(),
        ] {
            let Req::Get(p) = req(args).unwrap() else {
                panic!()
            };
            assert_eq!((p.kind.as_str(), p.name.as_str()), ("deployment", "api"));
            assert_eq!(p.output, Output::Yaml);
        }
        assert!(
            req(&["get", "deployment"])
                .unwrap_err()
                .is(Code::InvalidArgument)
        );
        assert!(
            req(&["list", "pods/api"])
                .unwrap_err()
                .is(Code::InvalidArgument)
        );
    }

    #[test]
    fn logs_scale_and_patch_map_their_flags() {
        let Req::Logs(p) = req(&[
            "logs", "api-1", "-c", "app", "--tail", "50", "-p", "--grep", "ERR",
        ])
        .unwrap() else {
            panic!()
        };
        assert_eq!(
            (p.name.as_str(), p.container.as_deref()),
            ("api-1", Some("app"))
        );
        assert_eq!(p.tail_lines, Some(50));
        assert!(p.previous);
        assert_eq!(p.grep.as_deref(), Some("ERR"));

        let Req::Scale(p) = req(&[
            "scale",
            "deploy/api",
            "--replicas",
            "0",
            "--dry-run",
            "--api-version",
            "apps/v1",
        ])
        .unwrap() else {
            panic!()
        };
        assert_eq!((p.replicas, p.dry_run), (0, true));
        assert_eq!(p.api_version.as_deref(), Some("apps/v1"));
        assert!(
            req(&["scale", "deploy/api"])
                .unwrap_err()
                .is(Code::InvalidArgument)
        );

        let Req::Patch(p) = req(&[
            "patch",
            "deploy",
            "api",
            "--patch",
            r#"{"spec":{"replicas":2}}"#,
            "--patch-type",
            "json",
        ])
        .unwrap() else {
            panic!()
        };
        assert_eq!(p.patch_type, PatchType::Json);
        assert_eq!(p.patch["spec"]["replicas"], 2);
        assert!(
            req(&["patch", "deploy", "api", "--patch", "{oops"])
                .unwrap_err()
                .is(Code::InvalidArgument)
        );
    }

    #[test]
    fn trace_accepts_svc_prefix_and_diff_pairs_targets() {
        let Req::Trace(p) = req(&["trace", "svc/api", "-n", "shop", "--port", "8080"]).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            (p.service.as_deref(), p.port.as_deref()),
            (Some("api"), Some("8080"))
        );

        let Req::Diff(p) =
            req(&["diff", "deploy/api", "--contexts", "stg,prod", "-n", "shop"]).unwrap()
        else {
            panic!()
        };
        assert_eq!(p.targets.len(), 2);
        assert_eq!(p.targets[1].context.as_deref(), Some("prod"));
        assert_eq!(p.targets[1].namespace.as_deref(), Some("shop"));
        assert!(
            diff_targets(
                &["a".into(), "b".into()],
                &["x".into(), "y".into(), "z".into()]
            )
            .unwrap_err()
            .is(Code::InvalidArgument)
        );
    }

    #[test]
    fn rollout_and_can_i() {
        let Req::RolloutWatch(p) =
            req(&["rollout", "watch", "deploy/api", "--timeout", "300"]).unwrap()
        else {
            panic!()
        };
        assert_eq!(p.timeout_seconds, Some(300));
        let Req::RolloutUndo(p) =
            req(&["rollout", "undo", "api", "--to-revision", "3", "--dry-run"]).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            (p.name.as_str(), p.to_revision, p.dry_run),
            ("api", Some(3), true)
        );
        let Req::CanI(p) =
            req(&["can-i", "get", "pods", "--subresource", "log", "--rules"]).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            (p.verb.as_str(), p.kind.as_str(), p.name),
            ("get", "pods", None)
        );
        assert!(p.rules);
    }

    #[test]
    fn apply_reads_the_manifest_file_and_plan_is_dry_run() {
        let path = std::env::temp_dir().join(format!("kx-test-{}.yaml", std::process::id()));
        std::fs::write(&path, "kind: ConfigMap\n").unwrap();
        let p = path.to_str().unwrap();
        let Req::Apply(a) = req(&["apply", "-f", p, "--plan", "--override-gitops"]).unwrap() else {
            panic!()
        };
        assert_eq!(a.manifest, "kind: ConfigMap\n");
        assert!(a.dry_run && a.override_gitops);
        std::fs::remove_file(&path).unwrap();
        assert!(
            req(&["apply", "-f", p])
                .unwrap_err()
                .is(Code::InvalidArgument)
        );
        assert!(req(&["apply"]).unwrap_err().is(Code::InvalidArgument));
    }

    #[test]
    fn danger_commands_carry_the_flag_but_never_the_json_confirm() {
        let Req::Delete(d) = req(&[
            "delete",
            "deploy",
            "api",
            "--confirm",
            "--expected-uid",
            "u1",
        ])
        .unwrap() else {
            panic!()
        };
        assert!(d.confirm);
        assert_eq!(d.plan_hash, None, "--confirm alone carries no hash");
        assert_eq!(d.input.expected_uid.as_deref(), Some("u1"));

        let Req::Delete(d) = req(&[
            "delete",
            "deploy",
            "api",
            "--confirm",
            "--plan-hash",
            "0123456789abcdef",
        ])
        .unwrap() else {
            panic!()
        };
        assert_eq!(d.plan_hash.as_deref(), Some("0123456789abcdef"));

        let Req::Delete(d) = req(&[
            "delete",
            "--json-input",
            r#"{"kind":"Deployment","name":"api","confirm":true,"plan_hash":"x"}"#,
        ])
        .unwrap() else {
            panic!()
        };
        assert!(
            !d.confirm && d.plan_hash.is_none(),
            "confirm and plan_hash inside the JSON input are not an approval"
        );

        let Req::Exec(d) = req(&["exec", "api-1", "-c", "app", "--", "ls", "-l", "/"]).unwrap()
        else {
            panic!()
        };
        assert_eq!(d.input.argv, ["ls", "-l", "/"]);
        assert_eq!(d.input.container.as_deref(), Some("app"));
        assert!(!d.confirm);
        assert!(
            req(&["exec", "api-1"])
                .unwrap_err()
                .is(Code::InvalidArgument)
        );
        let Req::Drain(d) = req(&["drain", "node-1", "--timeout", "60"]).unwrap() else {
            panic!()
        };
        assert_eq!(
            (d.input.name.as_str(), d.input.timeout_seconds),
            ("node-1", Some(60))
        );
    }

    #[test]
    fn json_input_replaces_the_flags() {
        let Req::Scale(p) = req(&[
            "scale",
            "--json-input",
            r#"{"kind":"Deployment","name":"api","replicas":4}"#,
            "-n",
            "ignored",
        ])
        .unwrap() else {
            panic!()
        };
        assert_eq!((p.name.as_str(), p.replicas, p.namespace), ("api", 4, None));
        let e = req(&["scale", "--json-input", r#"{"kind":1}"#]).unwrap_err();
        assert!(e.is(Code::InvalidArgument));
        let e = req(&["whoami", "--json-input", "not json"]).unwrap_err();
        assert!(e.is(Code::InvalidArgument));
    }

    #[test]
    fn stdin_use_is_detected() {
        let cli = Cli::try_parse_from(["kx", "apply", "-f", "-"]).unwrap();
        assert!(uses_stdin(&cli.global, &cli.command));
        let cli = Cli::try_parse_from(["kx", "whoami"]).unwrap();
        assert!(!uses_stdin(&cli.global, &cli.command));
    }
}
