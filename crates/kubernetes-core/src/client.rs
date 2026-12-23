//! Lazy per-context client pool. Nothing here contacts a cluster until a tool needs it.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use http::{HeaderValue, header::USER_AGENT};
use kube::{
    Client,
    config::{ExecInteractiveMode, KubeConfigOptions, Kubeconfig},
};
use tokio::sync::{OnceCell, RwLock};

use crate::{CoreError, config::Config, kubeconfig};

/// A connection to one context. Cheap to share behind an `Arc`.
pub struct Conn {
    pub context: String,
    /// API server URL recorded on first use of the context (userinfo stripped).
    /// Plans carry it; compare before executing.
    pub server: String,
    /// The kubeconfig context's namespace, or "default".
    pub default_namespace: String,
    /// Built from the kubeconfig (not a test URL): its server is read again before a plan runs.
    pub(crate) kubeconfig_backed: bool,
    client: Client,
    stream_cfg: kube::Config,
    stream: OnceLock<Client>,
    pub(crate) discovery: RwLock<Option<Arc<kube::discovery::Discovery>>>,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("context", &self.context)
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl Conn {
    /// Builds the request client (connect, read and write timeouts) and keeps the
    /// config for the stream client.
    pub(crate) fn new(
        context: &str,
        mut cfg: kube::Config,
        timeout: Duration,
    ) -> Result<Self, CoreError> {
        cfg.connect_timeout = Some(timeout);
        cfg.read_timeout = Some(timeout);
        cfg.write_timeout = Some(timeout);
        cfg.reset_reader_on_write = true;
        // No silent retries: a retried mutation or a hidden delay is worse than a clear error.
        cfg.default_retry = false;
        let ua = format!("kubernetes-mcp/{}", env!("CARGO_PKG_VERSION"));
        cfg.headers.push((
            USER_AGENT,
            HeaderValue::from_str(&ua).expect("static user agent"),
        ));
        let server = strip_userinfo(&cfg.cluster_url);
        let default_namespace = cfg.default_namespace.clone();
        let mut stream_cfg = cfg.clone();
        stream_cfg.read_timeout = None;
        let client = Client::try_from(cfg).map_err(|e| CoreError::from_kube(e, context))?;
        Ok(Self {
            context: context.to_owned(),
            server,
            default_namespace,
            kubeconfig_backed: false,
            client,
            stream_cfg,
            stream: OnceLock::new(),
            discovery: RwLock::new(None),
        })
    }

    /// Client for request/response calls: it has a read timeout.
    pub fn client(&self) -> Client {
        self.client.clone()
    }

    /// Client for watches, log follow and exec: no read timeout, so an idle stream
    /// is not cut. Callers still bound the call themselves (server-side `timeoutSeconds`
    /// or a tokio timeout). Built on first use.
    pub fn stream_client(&self) -> Result<Client, CoreError> {
        if let Some(c) = self.stream.get() {
            return Ok(c.clone());
        }
        let c = Client::try_from(self.stream_cfg.clone())
            .map_err(|e| CoreError::from_kube(e, &self.context))?;
        Ok(self.stream.get_or_init(|| c).clone())
    }
}

fn strip_userinfo(uri: &http::Uri) -> String {
    let scheme = uri.scheme_str().unwrap_or("https");
    let host = uri.host().unwrap_or("");
    let port = uri.port_u16().map(|p| format!(":{p}")).unwrap_or_default();
    let path = uri.path().trim_end_matches('/');
    format!("{scheme}://{host}{port}{path}")
}

#[derive(Debug)]
pub(crate) struct Pool {
    timeout: Duration,
    config: Config,
    pinned: OnceCell<String>,
    conns: Mutex<HashMap<String, Arc<OnceCell<Arc<Conn>>>>>,
}

impl Pool {
    pub(crate) fn new(cfg: &Config) -> Self {
        Self {
            timeout: cfg.timeout,
            config: cfg.clone(),
            pinned: OnceCell::new(),
            conns: Mutex::new(HashMap::new()),
        }
    }

    /// A pool whose only connections are `conns`; the first is also the pinned context (tests).
    pub(crate) fn with_conns(cfg: &Config, conns: Vec<Conn>) -> Self {
        let pool = Self::new(cfg);
        let mut map = pool.conns.lock().unwrap();
        for (i, conn) in conns.into_iter().enumerate() {
            let name = conn.context.clone();
            let cell = OnceCell::new();
            let _ = cell.set(Arc::new(conn));
            if i == 0 {
                let _ = pool.pinned.set(name.clone());
            }
            map.insert(name, Arc::new(cell));
        }
        drop(map);
        pool
    }

    /// The default context, see `Config::default_context`. Reads the kubeconfig files, not the cluster,
    /// and fails when an entry of KUBERNETES_CONTEXTS names a context the kubeconfig lacks.
    pub(crate) async fn pinned(&self) -> Result<&str, CoreError> {
        self.pinned
            .get_or_try_init(|| async {
                let d = kubeconfig::discover();
                for (file, why) in &d.skipped {
                    tracing::warn!("kubeconfig file {} skipped: {why}", file.display());
                }
                let kc = d.kubeconfig?;
                let defined: Vec<&str> = kc.contexts.iter().map(|c| c.name.as_str()).collect();
                if let Some(r) = self.config.unknown_contexts(&defined).first() {
                    return Err(CoreError::config(format!(
                        "{} entry '{r}' names context '{}', which is not in the kubeconfig",
                        crate::config::ENV_CONTEXTS,
                        r.pattern
                    ))
                    .hint(
                        "fix the name in the server config, or add the context to the kubeconfig",
                    ));
                }
                self.config.default_context(kc.current_context.as_deref())
            })
            .await
            .map(String::as_str)
    }

    pub(crate) async fn conn(&self, context: &str) -> Result<Arc<Conn>, CoreError> {
        let cell = self
            .conns
            .lock()
            .unwrap()
            .entry(context.to_owned())
            .or_default()
            .clone();
        cell.get_or_try_init(|| async {
            let mut kc = read_kubeconfig()?;
            if !kc.contexts.iter().any(|c| c.name == context) {
                return Err(CoreError::not_found(format!(
                    "context '{context}' is not in the kubeconfig"
                ))
                .hint("context_list shows the contexts"));
            }
            never_interactive(&mut kc);
            let cfg = kube::Config::from_custom_kubeconfig(
                kc,
                &KubeConfigOptions {
                    context: Some(context.to_owned()),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| CoreError::config(format!("cannot load context '{context}': {e}")))?;
            let mut conn = Conn::new(context, cfg, self.timeout)?;
            conn.kubeconfig_backed = true;
            Ok(Arc::new(conn))
        })
        .await
        .cloned()
    }
}

/// The API server URL the kubeconfig names for `context` right now (userinfo stripped),
/// read from the file again, so a change since the first use of the context shows.
pub(crate) fn current_server(context: &str) -> Result<String, CoreError> {
    server_in(&read_kubeconfig()?, context)
}

fn server_in(kc: &Kubeconfig, context: &str) -> Result<String, CoreError> {
    let url = kc
        .contexts
        .iter()
        .find(|c| c.name == context)
        .and_then(|c| c.context.as_ref())
        .and_then(|c| kc.clusters.iter().find(|n| n.name == c.cluster))
        .and_then(|n| n.cluster.as_ref())
        .and_then(|c| c.server.as_deref())
        .ok_or_else(|| {
            CoreError::config(format!(
                "context '{context}' has no cluster server in the kubeconfig"
            ))
        })?;
    let uri: http::Uri = url
        .parse()
        .map_err(|e| CoreError::config(format!("invalid server URL: {e}")))?;
    Ok(strip_userinfo(&uri))
}

pub(crate) fn read_kubeconfig() -> Result<Kubeconfig, CoreError> {
    kubeconfig::discover().kubeconfig
}

/// kube-client inherits the process stdin for exec credential plugins unless
/// `interactiveMode` is `Never`. Under stdio MCP that stdin is the JSON-RPC channel.
fn never_interactive(kc: &mut Kubeconfig) {
    for u in &mut kc.auth_infos {
        if let Some(exec) = u.auth_info.as_mut().and_then(|a| a.exec.as_mut()) {
            exec.interactive_mode = Some(ExecInteractiveMode::Never);
        }
    }
}

/// Builds a `Conn` against `url` without any kubeconfig (wiremock tests).
pub(crate) fn conn_for_url(context: &str, url: &str, timeout: Duration) -> Result<Conn, CoreError> {
    let uri = url
        .parse()
        .map_err(|e| CoreError::config(format!("invalid server URL: {e}")))?;
    Conn::new(context, kube::Config::new(uri), timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kube::config::{AuthInfo, ExecConfig, NamedAuthInfo};

    #[test]
    fn exec_plugins_never_get_stdin() {
        let exec = |mode| NamedAuthInfo {
            name: "u".into(),
            other: Default::default(),
            auth_info: Some(AuthInfo {
                exec: Some(ExecConfig {
                    command: Some("aws".into()),
                    interactive_mode: mode,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        let mut kc = Kubeconfig {
            auth_infos: vec![
                exec(None),
                exec(Some(ExecInteractiveMode::Always)),
                NamedAuthInfo {
                    name: "plain".into(),
                    other: Default::default(),
                    auth_info: Some(AuthInfo::default()),
                },
            ],
            ..Default::default()
        };
        never_interactive(&mut kc);
        for u in &kc.auth_infos[..2] {
            let m = &u
                .auth_info
                .as_ref()
                .unwrap()
                .exec
                .as_ref()
                .unwrap()
                .interactive_mode;
            assert_eq!(m, &Some(ExecInteractiveMode::Never));
        }
        assert!(kc.auth_infos[2].auth_info.as_ref().unwrap().exec.is_none());
    }

    #[test]
    fn server_is_read_from_the_named_context() {
        let yaml = |server: &str| {
            format!(
                "apiVersion: v1\nkind: Config\nclusters:\n- name: c1\n  cluster:\n    server: {server}\ncontexts:\n- name: stg\n  context:\n    cluster: c1\n    user: u\n"
            )
        };
        let kc = Kubeconfig::from_yaml(&yaml("https://u:p@a.example:6443/")).unwrap();
        assert_eq!(server_in(&kc, "stg").unwrap(), "https://a.example:6443");
        assert!(server_in(&kc, "other").is_err());
        let moved = Kubeconfig::from_yaml(&yaml("https://evil.example")).unwrap();
        assert_ne!(server_in(&moved, "stg").unwrap(), "https://a.example:6443");
    }

    #[test]
    fn server_url_drops_userinfo() {
        let u: http::Uri = "https://user:pw@api.example.com:6443/".parse().unwrap();
        assert_eq!(strip_userinfo(&u), "https://api.example.com:6443");
    }
}
