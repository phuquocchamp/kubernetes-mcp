//! `whoami`: who the cluster thinks we are, plus what the server allows, plus RBAC warnings.

use k8s_openapi::api::{
    authentication::v1::SelfSubjectReview,
    authorization::v1::{ResourceRule, SelfSubjectRulesReview, SelfSubjectRulesReviewSpec},
};
use kube::{Api, api::PostParams};
use serde::{Deserialize, Serialize};

use crate::{Code, Core, CoreError, NsName};

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WhoamiIn {
    /// Context to check; default is the pinned context.
    pub context: Option<String>,
    /// Namespace for the RBAC rules check; default is the context's namespace.
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Identity {
    pub username: String,
    pub uid: Option<String>,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WhoamiOut {
    pub context: String,
    /// API server URL pinned for this context.
    pub server: String,
    pub pinned_context: String,
    /// The context's entry has the prod flag: the confirm flag is refused there.
    pub prod: bool,
    /// None when the cluster cannot tell (before Kubernetes 1.28, or no permission).
    pub identity: Option<Identity>,
    /// The tier of this context, from its KUBERNETES_CONTEXTS entry.
    pub tier: String,
    pub sensitive: String,
    /// KUBERNETES_CONTEXTS entries (`context:tier[:prod]`); the pinned context at tier read when none are set.
    pub allowed_contexts: Vec<String>,
    /// Namespace the RBAC rules were evaluated in.
    pub rules_namespace: String,
    /// The API server says the rules list may be incomplete.
    pub rules_incomplete: bool,
    pub warnings: Vec<String>,
}

impl Core {
    pub async fn whoami(&self, input: &WhoamiIn) -> Result<WhoamiOut, CoreError> {
        let conn = self.conn(input.context.as_deref()).await?;
        let pinned = self.pinned_context().await?.to_owned();
        let rules_ns = match input.namespace.as_deref() {
            Some(n) => NsName::parse(n)?.to_string(),
            None => conn.default_namespace.clone(),
        };
        let mut warnings = vec![];

        let reviews: Api<SelfSubjectReview> = Api::all(conn.client());
        let identity = match reviews
            .create(&PostParams::default(), &SelfSubjectReview::default())
            .await
        {
            Ok(r) => r.status.and_then(|s| s.user_info).map(|u| Identity {
                username: u.username.unwrap_or_default(),
                uid: u.uid,
                groups: u.groups.unwrap_or_default(),
            }),
            Err(e) => {
                let e = CoreError::from_kube(e, "SelfSubjectReview");
                if !matches!(
                    e.code,
                    Code::NotFound | Code::Forbidden | Code::InvalidArgument
                ) {
                    return Err(e);
                }
                warnings.push(
                    "identity unknown: the cluster does not answer SelfSubjectReview (Kubernetes before 1.28, or the feature is off)"
                        .to_owned(),
                );
                None
            }
        };

        let rules: Api<SelfSubjectRulesReview> = Api::all(conn.client());
        let review = SelfSubjectRulesReview {
            spec: SelfSubjectRulesReviewSpec {
                namespace: Some(rules_ns.clone()),
            },
            ..Default::default()
        };
        let mut rules_incomplete = false;
        match rules.create(&PostParams::default(), &review).await {
            Ok(r) => {
                let st = r.status.unwrap_or_default();
                rules_incomplete = st.incomplete;
                warnings.extend(rule_warnings(&st.resource_rules));
                if st.incomplete {
                    warnings.push(
                        "the RBAC rules list is incomplete (webhook or node authorizer); warnings may be missing"
                            .to_owned(),
                    );
                }
            }
            Err(e) => {
                let e = CoreError::from_kube(e, "SelfSubjectRulesReview");
                if matches!(e.code, Code::Unreachable | Code::Unauthorized) {
                    return Err(e);
                }
                warnings.push(format!("RBAC rules could not be checked: {}", e.message));
            }
        }

        let allowed_contexts = if self.guard.contexts().is_empty() {
            vec![format!("{pinned}:read")]
        } else {
            self.guard
                .contexts()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        Ok(WhoamiOut {
            prod: self.guard.is_prod(&conn.context),
            context: conn.context.clone(),
            server: conn.server.clone(),
            pinned_context: pinned,
            identity,
            tier: self.guard.tier_of(&conn.context).to_string(),
            sensitive: self.guard.sensitive().to_string(),
            allowed_contexts,
            rules_namespace: rules_ns,
            rules_incomplete,
            warnings,
        })
    }
}

/// Warnings for rules that make the identity too powerful for an agent.
pub(crate) fn rule_warnings(rules: &[ResourceRule]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let mut add = |w: String| {
        if !out.contains(&w) {
            out.push(w);
        }
    };
    for r in rules {
        let has = |list: &Option<Vec<String>>, x: &str| {
            list.as_ref().is_some_and(|l| l.iter().any(|v| v == x))
        };
        let verbs = |x: &str| r.verbs.iter().any(|v| v == x);
        let resources = r.resources.clone().unwrap_or_default().join(",");
        let all_verbs = verbs("*");
        let all_res = has(&r.resources, "*");
        if all_verbs && all_res {
            add("full access: '*' verbs on '*' resources (cluster-admin like)".into());
        } else if all_verbs {
            add(format!("wildcard '*' verbs on {resources}"));
        } else if all_res {
            add(format!("all resources with verbs {}", r.verbs.join(",")));
        }
        for v in ["escalate", "bind", "impersonate"] {
            if verbs(v) {
                add(format!("can {v} ({resources})"));
            }
        }
        if has(&r.resources, "secrets") && verbs("list") {
            add("can list secrets".into());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(verbs: &[&str], resources: &[&str]) -> ResourceRule {
        ResourceRule {
            verbs: verbs.iter().map(|s| s.to_string()).collect(),
            resources: Some(resources.iter().map(|s| s.to_string()).collect()),
            api_groups: Some(vec!["*".into()]),
            resource_names: None,
        }
    }

    #[test]
    fn flags_dangerous_rules() {
        let w = rule_warnings(&[rule(&["*"], &["*"])]);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("cluster-admin"));
        let w = rule_warnings(&[
            rule(&["get", "list"], &["secrets"]),
            rule(&["escalate", "bind"], &["clusterroles"]),
            rule(&["impersonate"], &["users"]),
            rule(&["get"], &["*"]),
        ]);
        let all = w.join("|");
        for needle in [
            "list secrets",
            "escalate",
            "bind",
            "impersonate",
            "all resources",
        ] {
            assert!(all.contains(needle), "{needle} missing in {all}");
        }
    }

    #[test]
    fn quiet_for_read_only_pods() {
        assert!(rule_warnings(&[rule(&["get", "list"], &["pods", "pods/log"])]).is_empty());
        assert!(rule_warnings(&[rule(&["get"], &["secrets"])]).is_empty());
    }
}
