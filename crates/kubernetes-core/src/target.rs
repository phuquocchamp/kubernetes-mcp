//! The shared prologue of object tools: tier, context, names, kind resolution, target guard.

use std::sync::Arc;

use kube::{Api, api::DynamicObject};

use crate::{
    Core, CoreError, Tier,
    client::Conn,
    names::{K8sName, NsName},
    resolve::Resolved,
};

/// What a tool call wants to touch. All strings are untrusted model input.
#[derive(Debug, Clone, Default)]
pub struct TargetReq<'a> {
    pub context: Option<&'a str>,
    /// `None` means the kubeconfig context's default namespace. Ignored for cluster-scoped kinds.
    pub namespace: Option<&'a str>,
    /// List across all namespaces (guard sees namespace `*`).
    pub all_namespaces: bool,
    pub api_version: Option<&'a str>,
    pub kind: &'a str,
    /// `None` for lists.
    pub name: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct Target {
    pub conn: Arc<Conn>,
    pub resolved: Resolved,
    /// `None` for cluster-scoped kinds and all-namespaces lists.
    pub namespace: Option<NsName>,
    pub all_namespaces: bool,
    pub name: Option<K8sName>,
}

impl Target {
    pub fn context(&self) -> &str {
        &self.conn.context
    }
    pub fn namespace_str(&self) -> Option<&str> {
        self.namespace.as_ref().map(NsName::as_str)
    }
    pub fn name_str(&self) -> Option<&str> {
        self.name.as_ref().map(K8sName::as_str)
    }
    /// Dynamic API handle for the resolved kind in the right scope.
    pub fn api(&self) -> Api<DynamicObject> {
        let ar = &self.resolved.api_resource;
        match &self.namespace {
            Some(ns) if self.resolved.namespaced => {
                Api::namespaced_with(self.conn.client(), ns.as_str(), ar)
            }
            _ => Api::all_with(self.conn.client(), ar),
        }
    }
    /// `Kind ns/name`, for messages that print the target back.
    pub fn label(&self) -> String {
        let kind = self.resolved.kind();
        let name = self.name_str().unwrap_or("*");
        match self.namespace_str() {
            Some(ns) => format!("{kind} {ns}/{name}"),
            None => format!("{kind} {name}"),
        }
    }
}

impl Core {
    /// Runs the guard chain for one object or list and returns where to send the request:
    /// 1. tier, 2. context entry and its tier, 3. name and namespace validation,
    /// 4. kind resolution (discovery, one cached read), 5. allow/deny and built-in denies.
    ///
    /// Any failure means the guarded request was not sent.
    pub async fn target(&self, tier: Tier, req: &TargetReq<'_>) -> Result<Target, CoreError> {
        self.guard.check_any_tier(tier)?;
        let conn = self.conn_at(tier, req.context).await?;
        let name = req.name.map(K8sName::parse).transpose()?;
        let ns_in = req.namespace.map(NsName::parse).transpose()?;
        let resolved = self.resolve_kind(&conn, req.api_version, req.kind).await?;
        let all = req.all_namespaces && resolved.namespaced;
        let namespace = if !resolved.namespaced || all {
            None
        } else {
            Some(match ns_in {
                Some(n) => n,
                None => NsName::parse(&conn.default_namespace)?,
            })
        };
        let ns_for_guard = if all {
            "*"
        } else {
            namespace.as_ref().map_or("", NsName::as_str)
        };
        self.guard.check_target(
            &conn.context,
            ns_for_guard,
            resolved.group(),
            resolved.kind(),
            name.as_ref().map_or("", K8sName::as_str),
            tier,
        )?;
        Ok(Target {
            conn,
            resolved,
            namespace,
            all_namespaces: all,
            name,
        })
    }

    /// Drops the items of a list or all-namespaces fetch that the guard would deny as single
    /// objects. The list-level check cannot do it: its target has an empty name or namespace `*`,
    /// which a deny glob such as `*/prod/**` or `*/prod//Secret/db` never matches. `scope_ns` is
    /// the namespace of a namespaced list (empty for all-namespaces and cluster-scoped lists); an
    /// item that names no namespace of its own counts as being in it. Returns the kept items and
    /// how many were hidden.
    pub fn filter_allowed<K: kube::ResourceExt>(
        &self,
        ctx: &str,
        (group, kind): (&str, &str),
        scope_ns: &str,
        items: Vec<K>,
    ) -> (Vec<K>, usize) {
        let total = items.len();
        let kept: Vec<K> = items
            .into_iter()
            .filter(|o| {
                self.guard
                    .check_target(
                        ctx,
                        o.namespace().as_deref().unwrap_or(scope_ns),
                        group,
                        kind,
                        &o.name_any(),
                        Tier::Read,
                    )
                    .is_ok()
            })
            .collect();
        let hidden = total - kept.len();
        (kept, hidden)
    }
}

/// The note that tells the model some items were left out, without naming them.
pub fn hidden_note(hidden: usize) -> Option<String> {
    (hidden > 0).then(|| format!("{hidden} item(s) hidden by KUBERNETES_ALLOWED policy"))
}
