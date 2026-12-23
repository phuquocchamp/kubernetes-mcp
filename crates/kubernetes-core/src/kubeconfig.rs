//! Kubeconfig discovery. `KUBECONFIG` set: read exactly as kubectl does. Otherwise `~/.kube/config`
//! plus the `*.yaml` and `*.yml` files directly in `~/.kube`, merged here; a name defined twice
//! with different content is refused instead of silently picking one.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    path::{Path, PathBuf},
};

use kube::config::Kubeconfig;
use serde_json::Value;

use crate::CoreError;

const NO_KUBECONFIG_HINT: &str = "set KUBECONFIG, or create ~/.kube/config";

/// Which files were read and the merged result (or why there is none).
#[derive(Debug)]
pub struct Discovery {
    pub files: Vec<PathBuf>,
    /// Files in `~/.kube` that were left out, with the reason. Never carries file content.
    pub skipped: Vec<(PathBuf, String)>,
    /// Context names of the files read, also when the merge was refused (for `--check`).
    pub context_names: Vec<String>,
    /// The current-context of the first file that has one.
    pub current_context: Option<String>,
    pub kubeconfig: Result<Kubeconfig, CoreError>,
}

/// A name defined in two files with different content.
struct Conflict {
    kind: &'static str,
    name: String,
    files: [PathBuf; 2],
}

pub fn discover() -> Discovery {
    if let Some(v) =
        std::env::var_os("KUBECONFIG").filter(|v| !v.to_string_lossy().trim().is_empty())
    {
        let kubeconfig = Kubeconfig::read().map_err(|e| {
            CoreError::config(format!("cannot read the kubeconfig: {e}")).hint(NO_KUBECONFIG_HINT)
        });
        return Discovery {
            files: std::env::split_paths(&v)
                .filter(|p| !p.as_os_str().is_empty())
                .collect(),
            skipped: vec![],
            context_names: kubeconfig.as_ref().map_or(vec![], context_names),
            current_context: kubeconfig
                .as_ref()
                .ok()
                .and_then(|k| k.current_context.clone()),
            kubeconfig,
        };
    }
    match std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        Some(home) => discover_in(&Path::new(&home).join(".kube")),
        None => Discovery {
            files: vec![],
            skipped: vec![],
            context_names: vec![],
            current_context: None,
            kubeconfig: Err(
                CoreError::config("cannot find the home directory").hint(NO_KUBECONFIG_HINT)
            ),
        },
    }
}

/// The directory form of `discover`, with the directory given (tests use a temp dir).
pub(crate) fn discover_in(dir: &Path) -> Discovery {
    let mut found: Vec<(PathBuf, Kubeconfig)> = vec![];
    let mut skipped = vec![];
    let main = dir.join("config");
    if main.is_file() {
        match Kubeconfig::read_from(&main) {
            Ok(kc) => found.push((main, kc)),
            Err(e) => {
                return Discovery {
                    files: vec![],
                    skipped,
                    context_names: vec![],
                    current_context: None,
                    kubeconfig: Err(CoreError::config(format!(
                        "cannot read the kubeconfig {}: {e}",
                        main.display()
                    ))
                    .hint(NO_KUBECONFIG_HINT)),
                };
            }
        }
    }
    let mut extra: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            !name.starts_with('.')
                && p.extension().is_some_and(|x| x == "yaml" || x == "yml")
                && p.is_file()
        })
        .collect();
    extra.sort();
    for p in extra {
        match Kubeconfig::read_from(&p) {
            Ok(kc) if kc.kind.as_deref() == Some("Config") => found.push((p, kc)),
            Ok(_) => skipped.push((p, "its kind is not Config".to_owned())),
            Err(_) => skipped.push((p, "it does not parse as a kubeconfig".to_owned())),
        }
    }
    let files = found.iter().map(|(p, _)| p.clone()).collect();
    Discovery {
        files,
        skipped,
        context_names: found.iter().flat_map(|(_, k)| context_names(k)).collect(),
        current_context: found
            .iter()
            .find_map(|(_, k)| k.current_context.clone().filter(|c| !c.is_empty())),
        kubeconfig: merge(found, dir),
    }
}

fn context_names(kc: &Kubeconfig) -> Vec<String> {
    kc.contexts.iter().map(|c| c.name.clone()).collect()
}

fn merge(found: Vec<(PathBuf, Kubeconfig)>, dir: &Path) -> Result<Kubeconfig, CoreError> {
    if found.is_empty() {
        return Err(CoreError::config(format!(
            "no kubeconfig found: {0}/config does not exist and {0} has no *.yaml or *.yml kubeconfig",
            dir.display()
        ))
        .hint(NO_KUBECONFIG_HINT));
    }
    let conflicts = conflicts(&found);
    if !conflicts.is_empty() {
        let list: Vec<String> = conflicts
            .iter()
            .map(|c| {
                format!(
                    "{} '{}' is defined in {} and in {} with different content",
                    c.kind,
                    c.name,
                    c.files[0].display(),
                    c.files[1].display()
                )
            })
            .collect();
        return Err(
            CoreError::config(format!("kubeconfig files conflict: {}", list.join("; ")))
                .hint("rename it in one file; identical duplicates are fine"),
        );
    }
    found
        .into_iter()
        .map(|(_, kc)| kc)
        .try_fold(Kubeconfig::default(), Kubeconfig::merge)
        .map_err(|e| CoreError::config(format!("cannot merge the kubeconfig files: {e}")))
}

/// Every cluster, user and context name defined twice with different content. Values are
/// compared in memory and never printed: users carry tokens.
fn conflicts(found: &[(PathBuf, Kubeconfig)]) -> Vec<Conflict> {
    let mut seen: BTreeMap<(&'static str, String), (&Path, Value)> = BTreeMap::new();
    let mut out = vec![];
    for (path, kc) in found {
        let named = kc
            .clusters
            .iter()
            .map(|c| ("cluster", &c.name, serde_json::to_value(c)))
            .chain(
                kc.auth_infos
                    .iter()
                    .map(|u| ("user", &u.name, serde_json::to_value(u))),
            )
            .chain(
                kc.contexts
                    .iter()
                    .map(|c| ("context", &c.name, serde_json::to_value(c))),
            );
        for (kind, name, value) in named {
            let Ok(value) = value else { continue };
            match seen.entry((kind, name.clone())) {
                Entry::Vacant(v) => {
                    v.insert((path, value));
                }
                Entry::Occupied(o) if o.get().1 != value => out.push(Conflict {
                    kind,
                    name: name.clone(),
                    files: [o.get().0.to_path_buf(), path.clone()],
                }),
                Entry::Occupied(_) => {}
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let d =
                std::env::temp_dir().join(format!("k8s-kubeconfig-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Self(d)
        }
        fn write(&self, name: &str, text: &str) {
            let p = self.0.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn kubeconfig(name: &str, user_token: &str, current: Option<&str>) -> String {
        let current = current
            .map(|c| format!("current-context: {c}\n"))
            .unwrap_or_default();
        format!(
            "apiVersion: v1\nkind: Config\n{current}clusters:\n- name: {name}-c\n  cluster:\n    server: https://{name}.example:6443\ncontexts:\n- name: {name}\n  context:\n    cluster: {name}-c\n    user: rancher\nusers:\n- name: rancher\n  user:\n    token: {user_token}\n"
        )
    }

    fn names(d: &Discovery) -> Vec<String> {
        let kc = d.kubeconfig.as_ref().unwrap();
        let mut v: Vec<String> = kc.contexts.iter().map(|c| c.name.clone()).collect();
        v.sort();
        v
    }

    fn file_names(d: &Discovery) -> Vec<String> {
        d.files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn merges_config_and_yaml_files_in_order_and_skips_the_rest() {
        let d = Dir::new("merge");
        d.write("config", &kubeconfig("main", "t1", Some("main")));
        d.write("b.yml", &kubeconfig("beta", "t1", Some("beta")));
        d.write("a.yaml", &kubeconfig("alpha", "t1", None));
        d.write("notes.txt", "not yaml");
        d.write(".hidden.yaml", &kubeconfig("hidden", "t1", None));
        d.write("cache/discovery.yaml", &kubeconfig("cached", "t1", None));
        d.write("http-cache/x.yaml", &kubeconfig("cached2", "t1", None));
        d.write(
            "deploy.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\n",
        );
        d.write("broken.yaml", "{{{ not: [yaml");
        let found = discover_in(&d.0);
        assert_eq!(names(&found), ["alpha", "beta", "main"]);
        assert_eq!(file_names(&found), ["config", "a.yaml", "b.yml"]);
        assert_eq!(
            found.current_context.as_deref(),
            Some("main"),
            "the config file comes first"
        );
        let skipped: Vec<(String, &str)> = found
            .skipped
            .iter()
            .map(|(p, why)| {
                (
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    why.as_str(),
                )
            })
            .collect();
        assert_eq!(
            skipped,
            [
                (
                    "broken.yaml".to_owned(),
                    "it does not parse as a kubeconfig"
                ),
                ("deploy.yaml".to_owned(), "its kind is not Config"),
            ]
        );
    }

    #[test]
    fn works_without_a_config_file_and_fails_when_nothing_is_found() {
        let d = Dir::new("noconfig");
        d.write("only.yaml", &kubeconfig("only", "t", Some("only")));
        assert_eq!(names(&discover_in(&d.0)), ["only"]);
        let empty = Dir::new("empty");
        let e = discover_in(&empty.0).kubeconfig.unwrap_err();
        assert!(
            e.is(crate::Code::Config) && e.message.contains("no kubeconfig found"),
            "{e}"
        );
    }

    #[test]
    fn conflicting_definitions_are_refused_naming_both_files_but_no_values() {
        let d = Dir::new("conflict");
        d.write("a.yaml", &kubeconfig("one", "SECRET-TOKEN-A", None));
        d.write("b.yaml", &kubeconfig("two", "SECRET-TOKEN-B", None));
        let found = discover_in(&d.0);
        let e = found.kubeconfig.unwrap_err();
        assert!(e.is(crate::Code::Config));
        assert!(
            e.message.contains("user 'rancher'")
                && e.message.contains("a.yaml")
                && e.message.contains("b.yaml"),
            "{e}"
        );
        assert!(
            !e.message.contains("SECRET") && !format!("{e:?}").contains("SECRET-TOKEN"),
            "{e}"
        );
        assert!(e.hint.unwrap().contains("rename it in one file"));
        assert_eq!(
            found.context_names,
            ["one", "two"],
            "names stay known for --check"
        );
        assert_eq!(found.files.len(), 2);
    }

    #[test]
    fn conflicts_are_found_for_clusters_and_contexts_too_and_all_are_reported() {
        let d = Dir::new("conflict-all");
        let file = |server: &str| {
            format!(
                "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: {server}\ncontexts:\n- name: x\n  context:\n    cluster: c\n    user: {server}\n"
            )
        };
        d.write("a.yaml", &file("https://a"));
        d.write("b.yaml", &file("https://b"));
        let m = discover_in(&d.0).kubeconfig.unwrap_err().message;
        assert!(
            m.contains("cluster 'c'") && m.contains("context 'x'"),
            "{m}"
        );
    }

    #[test]
    fn identical_duplicates_are_fine() {
        let d = Dir::new("same");
        d.write("config", &kubeconfig("one", "same-token", Some("one")));
        d.write("copy.yaml", &kubeconfig("one", "same-token", None));
        let found = discover_in(&d.0);
        assert_eq!(names(&found), ["one"]);
        assert_eq!(found.kubeconfig.unwrap().auth_infos.len(), 1);
    }

    #[test]
    fn a_broken_config_file_is_an_error_not_a_skip() {
        let d = Dir::new("brokenmain");
        d.write("config", "{{{ not: [yaml");
        d.write("ok.yaml", &kubeconfig("ok", "t", None));
        assert!(discover_in(&d.0).kubeconfig.is_err());
    }
}
