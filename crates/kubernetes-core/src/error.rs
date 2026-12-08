use std::{error::Error as StdError, fmt};

use serde::Serialize;

use crate::redact::{scrub, scrub_strings};

/// Error category, stable for callers (the model reads it in tool errors).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Code {
    Config,
    InvalidArgument,
    PolicyDenied,
    NeedsConfirmation,
    NotFound,
    Unauthorized,
    Forbidden,
    Unreachable,
    Conflict,
    Upstream,
    Cancelled,
    NotImplemented,
}

/// Errors from the core. Every string passes the token redactor on the way in,
/// so a credential that slipped into an upstream message never reaches the model.
#[derive(Debug, Clone, Serialize)]
pub struct CoreError {
    pub code: Code,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl CoreError {
    pub fn new(code: Code, message: impl AsRef<str>) -> Self {
        Self {
            code,
            message: scrub(message.as_ref()),
            hint: None,
            retryable: false,
            details: None,
        }
    }
    pub fn config(m: impl AsRef<str>) -> Self {
        Self::new(Code::Config, m)
    }
    pub fn invalid(m: impl AsRef<str>) -> Self {
        Self::new(Code::InvalidArgument, m)
    }
    pub fn not_found(m: impl AsRef<str>) -> Self {
        Self::new(Code::NotFound, m)
    }
    pub fn denied(m: impl AsRef<str>) -> Self {
        Self::new(Code::PolicyDenied, m)
    }
    pub fn upstream(m: impl AsRef<str>) -> Self {
        Self::new(Code::Upstream, m)
    }
    pub fn not_implemented(m: impl AsRef<str>) -> Self {
        Self::new(Code::NotImplemented, m)
    }

    pub fn hint(mut self, h: impl AsRef<str>) -> Self {
        self.hint = Some(scrub(h.as_ref()));
        self
    }
    pub fn retryable(mut self, r: bool) -> Self {
        self.retryable = r;
        self
    }
    pub fn details(mut self, d: impl Serialize) -> Self {
        self.details = serde_json::to_value(d).ok().map(|mut v| {
            scrub_strings(&mut v);
            v
        });
        self
    }
    pub fn is(&self, code: Code) -> bool {
        self.code == code
    }

    /// Maps a kube error. `what` names the target for messages, e.g. "Pod shop/api".
    /// Auth errors get a fixed message: kube 5.0 formats the exec plugin command
    /// line, its env and its output into them.
    pub fn from_kube(e: kube::Error, what: &str) -> Self {
        use kube::Error as E;
        if has_auth_error(&e) {
            return auth_failed();
        }
        match e {
            E::Api(status) => from_status(&status, what),
            E::Auth(_) => auth_failed(),
            E::InferKubeconfig(e) => Self::config(format!("kubeconfig problem: {e}")),
            E::InferConfig(_) => {
                Self::config("no usable kubeconfig").hint("set KUBECONFIG or KUBERNETES_CONTEXT")
            }
            E::HyperError(_) | E::Service(_) | E::HttpError(_) | E::ReadEvents(_) => {
                unreachable_api(&e)
            }
            E::RustlsTls(_) | E::TlsRequired | E::ProxyProtocolUnsupported { .. } => {
                Self::new(Code::Unreachable, format!("TLS or proxy setup failed: {e}"))
                    .hint("check the cluster CA and proxy settings of the kubeconfig context")
            }
            E::Discovery(d) => Self::not_found(format!("{d}"))
                .hint("api_resources lists the kinds this cluster serves"),
            E::SerdeError(e) => {
                Self::upstream(format!("unexpected response from the API server: {e}"))
            }
            other => Self::upstream(format!("{what}: {other}")),
        }
    }

    /// Hands out the same upstream error with a context prefix, keeping code and flags.
    pub fn with_prefix(mut self, prefix: &str) -> Self {
        self.message = format!("{prefix}: {}", self.message);
        self
    }
}

fn auth_failed() -> CoreError {
    CoreError::new(Code::Unauthorized, "authentication to the cluster failed")
        .hint("the credentials or exec plugin of this kubeconfig context were rejected or failed; details are withheld, a human must check the kubeconfig user and log in again")
}

fn unreachable_api(e: &kube::Error) -> CoreError {
    let timeout = chain(e).any(|s| s.contains("timed out") || s.contains("deadline"));
    CoreError::new(
        Code::Unreachable,
        if timeout {
            "the API server did not answer in time".to_owned()
        } else {
            format!("cannot reach the API server: {e}")
        },
    )
    .hint("check VPN, network and the server URL of the context; the call can be retried")
    .retryable(true)
}

fn from_status(s: &kube::core::Status, what: &str) -> CoreError {
    let msg = if s.message.is_empty() {
        format!("{what}: {}", s.reason)
    } else {
        s.message.clone()
    };
    let (code, retry, hint) = match s.code {
        401 => (
            Code::Unauthorized,
            false,
            Some("the identity of this context is not accepted; a human must log in again"),
        ),
        403 => (
            Code::Forbidden,
            false,
            Some(
                "the identity lacks this RBAC verb; whoami shows the identity, a human must grant the role",
            ),
        ),
        404 => (Code::NotFound, false, None),
        409 => (
            Code::Conflict,
            false,
            Some("the object changed or exists already; re-read it and decide again"),
        ),
        410 => (
            Code::Conflict,
            true,
            Some("the resourceVersion or continue token expired; start the call again"),
        ),
        400 | 422 => (Code::InvalidArgument, false, None),
        429 => (
            Code::Upstream,
            true,
            Some("the API server throttles; retry later"),
        ),
        500..=599 => (Code::Upstream, true, None),
        _ => (Code::Upstream, false, None),
    };
    let mut e = CoreError::new(code, msg)
        .retryable(retry)
        .details(serde_json::json!({"http_status": s.code, "reason": s.reason}));
    if let Some(h) = hint {
        e = e.hint(h);
    }
    e
}

/// The error and its sources, as strings.
fn chain(e: &(dyn StdError + 'static)) -> impl Iterator<Item = String> {
    let mut out = vec![];
    let mut cur: Option<&(dyn StdError + 'static)> = Some(e);
    while let Some(c) = cur {
        out.push(c.to_string().to_lowercase());
        cur = c.source();
    }
    out.into_iter()
}

/// Auth layer errors can come back boxed inside `Error::Service` or `HyperError`.
fn has_auth_error(e: &(dyn StdError + 'static)) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(e);
    while let Some(c) = cur {
        if c.is::<kube::client::AuthError>() {
            return true;
        }
        cur = c.source();
    }
    false
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if let Some(h) = &self.hint {
            write!(f, " (hint: {h})")?;
        }
        Ok(())
    }
}

impl StdError for CoreError {}

pub type Result<T, E = CoreError> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;
    use kube::{client::AuthError, core::Status};

    fn api(code: u16, reason: &str, msg: &str) -> kube::Error {
        let s: Status = serde_json::from_value(serde_json::json!({
            "status": "Failure", "code": code, "reason": reason, "message": msg
        }))
        .unwrap();
        kube::Error::Api(Box::new(s))
    }

    #[test]
    fn maps_api_statuses() {
        for (code, want, retry) in [
            (401, Code::Unauthorized, false),
            (403, Code::Forbidden, false),
            (404, Code::NotFound, false),
            (409, Code::Conflict, false),
            (410, Code::Conflict, true),
            (422, Code::InvalidArgument, false),
            (429, Code::Upstream, true),
            (503, Code::Upstream, true),
        ] {
            let e = CoreError::from_kube(api(code, "R", "m"), "Pod x");
            assert_eq!((e.code, e.retryable), (want, retry), "{code}");
            assert_eq!(e.details.as_ref().unwrap()["http_status"], code);
        }
        let e = CoreError::from_kube(
            api(
                403,
                "Forbidden",
                "pods is forbidden: User \"alice\" cannot list resource \"pods\"",
            ),
            "x",
        );
        assert!(e.message.contains("cannot list resource"));
        assert!(e.hint.is_some());
    }

    #[test]
    fn auth_errors_are_fixed_text_without_exec_details() {
        let out = std::process::Output {
            status: std::process::ExitStatus::default(),
            stdout: vec![],
            stderr: vec![],
        };
        let e = kube::Error::Auth(AuthError::AuthExecRun {
            cmd: "\"aws\" \"--profile\" \"prod\" env: AWS_SECRET_ACCESS_KEY=abc123".into(),
            out: Box::new(out),
        });
        let c = CoreError::from_kube(e, "Pod x");
        assert_eq!(c.code, Code::Unauthorized);
        let all = format!("{c} {:?}", c.details);
        for leak in ["aws", "prod", "abc123", "AWS_SECRET"] {
            assert!(!all.contains(leak), "{leak} leaked: {all}");
        }
        // boxed inside a service error
        let boxed = kube::Error::Service(Box::new(AuthError::AuthExecStart(
            std::io::Error::other("aws --token abc"),
        )));
        let c = CoreError::from_kube(boxed, "x");
        assert_eq!(c.code, Code::Unauthorized);
        assert!(!c.message.contains("abc"));
    }

    #[test]
    fn details_strings_pass_the_redactor() {
        let e = CoreError::upstream("x").details(serde_json::json!({
            "http_status": 500, "reason": "Authorization: Bearer abcdef0123456789",
            "nested": ["DB_PASSWORD=hunter2"]
        }));
        let d = e.details.unwrap().to_string();
        assert!(
            !d.contains("abcdef0123456789") && !d.contains("hunter2"),
            "{d}"
        );
        assert!(d.contains("500"), "{d}");
    }

    #[test]
    fn strings_pass_the_redactor() {
        let e =
            CoreError::upstream("failed: Authorization: Bearer abcdef0123456789 password=hunter2")
                .hint("token: s3cr3tvalue");
        let all = format!("{e}");
        assert!(
            !all.contains("abcdef0123456789")
                && !all.contains("hunter2")
                && !all.contains("s3cr3tvalue"),
            "{all}"
        );
    }
}
