//! Kind to ApiResource resolution through discovery, cached per context.

use std::sync::Arc;

use kube::{
    Client,
    discovery::{ApiCapabilities, ApiResource, Discovery, Scope},
};

use crate::{Core, CoreError, client::Conn};

/// A kind resolved against the cluster's discovery data.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub api_resource: ApiResource,
    pub namespaced: bool,
    /// Subresource names such as "log", "scale", "status".
    pub subresources: Vec<String>,
    /// Verbs the resource supports, e.g. "get", "list", "delete".
    pub operations: Vec<String>,
}

impl Resolved {
    pub fn group(&self) -> &str {
        &self.api_resource.group
    }
    pub fn kind(&self) -> &str {
        &self.api_resource.kind
    }
    pub fn api_version(&self) -> &str {
        &self.api_resource.api_version
    }
}

fn resolved(ar: ApiResource, caps: ApiCapabilities) -> Resolved {
    Resolved {
        namespaced: caps.scope == Scope::Namespaced,
        subresources: caps
            .subresources
            .iter()
            .map(|(a, _)| a.plural.clone())
            .collect(),
        operations: caps.operations,
        api_resource: ar,
    }
}

impl Conn {
    /// The cached discovery of this context; `refresh` re-runs it (a CRD may have appeared).
    pub(crate) async fn discovery(&self, refresh: bool) -> Result<Arc<Discovery>, CoreError> {
        if !refresh && let Some(d) = self.discovery.read().await.as_ref() {
            return Ok(d.clone());
        }
        let d = Arc::new(
            discover(self.client())
                .await
                .map_err(|e| CoreError::from_kube(e, "API discovery"))?,
        );
        *self.discovery.write().await = Some(d.clone());
        Ok(d)
    }
}

/// Aggregated discovery takes 2 requests, the older form one per API group and version.
/// An API server without it answers 406, or the older documents, which parse as an empty list.
async fn discover(client: Client) -> Result<Discovery, kube::Error> {
    match Discovery::new(client.clone()).run_aggregated().await {
        Ok(d) if d.has_group("") => return Ok(d),
        Ok(_) | Err(kube::Error::SerdeError(_) | kube::Error::Discovery(_)) => {}
        Err(kube::Error::Api(s)) if s.code == 406 => {}
        Err(e) => return Err(e),
    }
    Discovery::new(client).run().await
}

fn candidates(
    d: &Discovery,
    api_version: Option<&str>,
    name: &str,
) -> Vec<(ApiResource, ApiCapabilities)> {
    let mut found = vec![];
    let matches = |ar: &ApiResource| {
        ar.kind.eq_ignore_ascii_case(name) || ar.plural.eq_ignore_ascii_case(name)
    };
    match api_version {
        Some(av) => {
            let (group, version) = av.split_once('/').unwrap_or(("", av));
            if let Some(g) = d.get(group) {
                found.extend(
                    g.versioned_resources(version)
                        .into_iter()
                        .filter(|(ar, _)| matches(ar)),
                );
            }
        }
        None => {
            for g in d.groups_alphabetical() {
                found.extend(
                    g.recommended_resources()
                        .into_iter()
                        .filter(|(ar, _)| matches(ar)),
                );
            }
        }
    }
    found
}

impl Core {
    /// Resolves `kind` (Kind or plural, any case; no short names) to an ApiResource.
    /// `api_version` ("v1", "apps/v1") narrows it; otherwise each group's preferred
    /// version is used. When several groups serve the name, the core group wins;
    /// otherwise the call is INVALID_ARGUMENT and lists the candidates.
    pub async fn resolve_kind(
        &self,
        conn: &Conn,
        api_version: Option<&str>,
        kind: &str,
    ) -> Result<Resolved, CoreError> {
        let bad = kind.is_empty()
            || kind.len() > 63
            || !kind.chars().all(|c| c.is_ascii_alphanumeric() || c == '.');
        if bad {
            return Err(CoreError::invalid(format!(
                "invalid kind '{}'",
                kind.chars().take(40).flat_map(char::escape_debug).collect::<String>()
            ))
            .hint("pass a Kind such as Deployment or a plural such as deployments; api_resources lists them"));
        }
        let mut refreshed = false;
        loop {
            let d = conn.discovery(refreshed).await?;
            let mut found = candidates(&d, api_version, kind);
            if found.len() > 1 && found.iter().any(|(ar, _)| ar.group.is_empty()) {
                found.retain(|(ar, _)| ar.group.is_empty());
            }
            match found.len() {
                1 => {
                    let (ar, caps) = found.remove(0);
                    return Ok(resolved(ar, caps));
                }
                0 if !refreshed => refreshed = true,
                0 => {
                    return Err(CoreError::not_found(format!(
                        "this cluster serves no kind '{kind}'{}",
                        api_version.map(|v| format!(" in {v}")).unwrap_or_default()
                    ))
                    .hint("api_resources lists the kinds, including CRDs"));
                }
                _ => {
                    let list: Vec<String> = found
                        .iter()
                        .map(|(ar, _)| format!("{} {}", ar.api_version, ar.kind))
                        .collect();
                    return Err(CoreError::invalid(format!(
                        "'{kind}' is ambiguous: {}",
                        list.join(", ")
                    ))
                    .hint("pass api_version to pick one"));
                }
            }
        }
    }
}
