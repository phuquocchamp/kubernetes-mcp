//! Lane A: pod_logs (tail, since, previous, grep with context, consecutive-line dedupe).

use k8s_openapi::api::core::v1::Pod;
use kube::{Api, api::LogParams};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

use crate::{Core, CoreError, K8sName, Sensitive, TargetReq, Tier};

const DEFAULT_TAIL: i64 = 200;
const MAX_TAIL: i64 = 2000;
const DEFAULT_BYTES: i64 = 256 * 1024;
const MAX_BYTES: i64 = 4 * 1024 * 1024;
const MAX_GREP_CONTEXT: u32 = 10;
const GREP_SIZE_LIMIT: usize = 1 << 20;

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PodLogsIn {
    /// Context to read; default is the pinned context.
    pub context: Option<String>,
    /// Namespace; default is the context's namespace.
    pub namespace: Option<String>,
    /// Pod name.
    pub name: String,
    /// Container name. Omitted: the only container, or every container (each labelled) when the pod has several.
    pub container: Option<String>,
    /// Last lines per container; default 200, at most 2000.
    pub tail_lines: Option<i64>,
    /// Only lines newer than this many seconds.
    pub since_seconds: Option<i64>,
    /// Logs of the previous (crashed) instance of the container.
    #[serde(default)]
    pub previous: bool,
    /// Regex; only matching lines are kept (applied after secrets are masked).
    pub grep: Option<String>,
    /// Lines of context around each grep match; default 0, at most 10.
    pub grep_context: Option<u32>,
    /// Byte limit per container asked from the API server; default 256 KiB, at most 4 MiB.
    pub limit_bytes: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PodLogsOut {
    pub context: String,
    pub namespace: String,
    pub name: String,
    pub containers: Vec<String>,
    pub previous: bool,
    /// Masked log text wrapped as untrusted data; consecutive identical lines are collapsed.
    pub text: String,
    pub truncated: bool,
    pub next: Option<String>,
}

/// Masks secrets, keeps grep matches with context, collapses consecutive identical lines.
pub(crate) fn process_log(
    raw: &str,
    mask: impl Fn(&str) -> String,
    grep: Option<&regex::Regex>,
    context: usize,
) -> Vec<String> {
    let lines: Vec<String> = raw.lines().map(&mask).collect();
    let mut selected: Vec<&str> = vec![];
    match grep {
        None => selected.extend(lines.iter().map(String::as_str)),
        Some(re) => {
            let mut keep = vec![false; lines.len()];
            for (i, l) in lines.iter().enumerate() {
                if re.is_match(l) {
                    let from = i.saturating_sub(context);
                    let to = (i + context).min(lines.len() - 1);
                    keep[from..=to].iter_mut().for_each(|k| *k = true);
                }
            }
            let mut gap = false;
            for (i, l) in lines.iter().enumerate() {
                if keep[i] {
                    if gap && !selected.is_empty() {
                        selected.push("--");
                    }
                    gap = false;
                    selected.push(l);
                } else {
                    gap = true;
                }
            }
        }
    }
    let mut out: Vec<String> = vec![];
    let mut i = 0;
    while i < selected.len() {
        let run = selected[i..]
            .iter()
            .take_while(|l| **l == selected[i])
            .count();
        out.push(if run > 1 {
            format!("{} [repeated {run}x]", selected[i])
        } else {
            selected[i].to_owned()
        });
        i += run;
    }
    out
}

impl Core {
    pub async fn pod_logs(&self, input: &PodLogsIn) -> Result<PodLogsOut, CoreError> {
        self.guard.check_tier(Tier::Read)?;
        self.guard.check_sensitive(Sensitive::Logs)?;
        let re = input
            .grep
            .as_deref()
            .filter(|g| !g.is_empty())
            .map(|g| {
                RegexBuilder::new(g)
                    .size_limit(GREP_SIZE_LIMIT)
                    .build()
                    .map_err(|e| {
                        CoreError::invalid(format!("grep is not a valid regex: {e}"))
                            .hint("use a regex such as 'error|panic'")
                    })
            })
            .transpose()?;
        let container = input.container.as_deref().map(K8sName::parse).transpose()?;
        let t = self
            .target(
                Tier::Read,
                &TargetReq {
                    context: input.context.as_deref(),
                    namespace: input.namespace.as_deref(),
                    all_namespaces: false,
                    api_version: Some("v1"),
                    kind: "Pod",
                    name: Some(&input.name),
                },
            )
            .await?;
        let ns = t.namespace_str().unwrap_or_default().to_owned();
        let pods: Api<Pod> = Api::namespaced(t.conn.client(), &ns);
        let containers: Vec<String> = match container {
            Some(c) => vec![c.to_string()],
            None => {
                let pod = pods
                    .get(&input.name)
                    .await
                    .map_err(|e| CoreError::from_kube(e, &t.label()))?;
                pod.spec
                    .map(|s| s.containers.into_iter().map(|c| c.name).collect())
                    .unwrap_or_default()
            }
        };
        if containers.is_empty() {
            return Err(CoreError::not_found(format!(
                "{} has no containers",
                t.label()
            )));
        }
        let multi = containers.len() > 1;
        let tail = input.tail_lines.unwrap_or(DEFAULT_TAIL).clamp(1, MAX_TAIL);
        let limit_bytes = input
            .limit_bytes
            .unwrap_or(DEFAULT_BYTES)
            .clamp(1, MAX_BYTES);
        let context = input.grep_context.unwrap_or(0).min(MAX_GREP_CONTEXT) as usize;
        let mut sections = vec![];
        for c in &containers {
            let lp = LogParams {
                container: Some(c.clone()),
                tail_lines: Some(tail),
                since_seconds: input.since_seconds.filter(|s| *s > 0),
                previous: input.previous,
                limit_bytes: Some(limit_bytes),
                ..Default::default()
            };
            let body = match pods.logs(&input.name, &lp).await {
                Ok(raw) => {
                    process_log(&raw, |l| self.redactor.text(l), re.as_ref(), context).join("\n")
                }
                Err(e) if multi => {
                    let e = CoreError::from_kube(e, &format!("logs of container {c}"));
                    format!("(no logs: {})", e.message)
                }
                Err(e) => return Err(CoreError::from_kube(e, &format!("logs of {}", t.label()))),
            };
            let body = if body.is_empty() {
                "(no lines)".to_owned()
            } else {
                body
            };
            sections.push(if multi {
                format!("==> container {c} <==\n{body}")
            } else {
                body
            });
        }
        let (text, truncated) = self.capped_untrusted(
            &format!("pod_logs {ns}/{}", input.name),
            &sections.join("\n"),
            "narrow with grep, a smaller tail_lines or since_seconds, or name one container",
        );
        Ok(PodLogsOut {
            context: t.context().to_owned(),
            namespace: ns,
            name: input.name.clone(),
            containers,
            previous: input.previous,
            text,
            truncated,
            next: truncated
                .then(|| "narrow with grep, a smaller tail_lines or since_seconds".to_owned()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(raw: &str, grep: Option<&str>, ctx: usize) -> Vec<String> {
        let re = grep.map(|g| regex::Regex::new(g).unwrap());
        process_log(raw, |l| l.to_owned(), re.as_ref(), ctx)
    }

    #[test]
    fn collapses_consecutive_repeats() {
        assert_eq!(run("a\na\na\nb\na", None, 0), ["a [repeated 3x]", "b", "a"]);
    }

    #[test]
    fn grep_keeps_context_and_marks_gaps() {
        let raw = "l1\nl2\nERR a\nl4\nl5\nl6\nl7\nERR b\nl9";
        assert_eq!(
            run(raw, Some("ERR"), 1),
            ["l2", "ERR a", "l4", "--", "l7", "ERR b", "l9"]
        );
        assert_eq!(run(raw, Some("nothing"), 1), Vec::<String>::new());
        assert_eq!(run("", Some("x"), 1), Vec::<String>::new());
    }

    #[test]
    fn masks_before_grep() {
        let mask = |l: &str| crate::scrub(l);
        let re = regex::Regex::new("hunter2").unwrap();
        assert!(process_log("password=hunter2", mask, Some(&re), 0).is_empty());
    }
}
