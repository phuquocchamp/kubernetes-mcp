//! Redactor: removes noise and secrets from objects and free text before they
//! reach the model.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};

const LAST_APPLIED: &str = "kubectl.kubernetes.io/last-applied-configuration";

static BEARER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}").unwrap());
static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*").unwrap()
});
/// `key = value` where the key contains a secret word: `password=`, `DB_PASSWORD=`,
/// `GITHUB_TOKEN=`, `AWS_SECRET_ACCESS_KEY=`, `clientSecret:`, `"client_secret":"x"`.
/// The key may carry a prefix; a suffix must start with `_` or `-`, so `tokens: 5` stays.
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)(?:[_-][A-Za-z0-9_-]+)*)(["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)"#,
    )
    .unwrap()
});

/// `scheme://user:pass@host` and `scheme://token@host`.
static USERINFO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@]+@").unwrap());

/// A PEM private key block; an unterminated one (cut by a limit) is masked to the end.
static PEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)")
        .unwrap()
});

/// Masks PEM private keys, URL userinfo, bearer tokens, JWT-looking strings and
/// `password=...` style assignments.
pub fn scrub(s: &str) -> String {
    let s = PEM.replace_all(s, "***private key***");
    let s = USERINFO.replace_all(&s, "${1}***@");
    let s = BEARER.replace_all(&s, "Bearer ***");
    let s = JWT.replace_all(&s, "***jwt***");
    ASSIGN.replace_all(&s, "$1$2***").into_owned()
}

/// Scrubs the string values of a JSON value in place; keys and structure stay readable.
pub fn scrub_strings(v: &mut Value) {
    match v {
        Value::String(s) => *s = scrub(s),
        Value::Array(a) => a.iter_mut().for_each(scrub_strings),
        Value::Object(o) => o.values_mut().for_each(scrub_strings),
        _ => {}
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Redactor {
    secrets_allowed: bool,
}

impl Redactor {
    pub fn new(secrets_allowed: bool) -> Self {
        Self { secrets_allowed }
    }

    pub fn secrets_allowed(&self) -> bool {
        self.secrets_allowed
    }

    /// Free text (log lines, event messages, error strings).
    pub fn text(&self, s: &str) -> String {
        scrub(s)
    }

    /// One object; its own `kind` decides whether it is a Secret.
    pub fn object(&self, v: &mut Value) {
        let kind = v.get("kind").and_then(Value::as_str).map(str::to_owned);
        self.object_kind(v, kind.as_deref());
    }

    /// One object whose kind is known from outside (list items carry no `kind`).
    pub fn object_kind(&self, v: &mut Value, kind: Option<&str>) {
        let Some(obj) = v.as_object_mut() else { return };
        if let Some(Value::Object(meta)) = obj.get_mut("metadata") {
            meta.remove("managedFields");
            if let Some(Value::Object(ann)) = meta.get_mut("annotations") {
                ann.remove(LAST_APPLIED);
                if ann.is_empty() {
                    meta.remove("annotations");
                }
            }
        }
        if kind == Some("Secret") && !self.secrets_allowed {
            for (key, encoded) in [("data", true), ("stringData", false)] {
                if let Some(Value::Object(map)) = obj.get_mut(key) {
                    for val in map.values_mut() {
                        *val = shape(val, encoded);
                    }
                }
            }
        }
    }

    /// A `List` response: redacts every item, using `kind` when the items have none.
    pub fn list(&self, v: &mut Value, kind: Option<&str>) {
        let list_kind = v
            .get("kind")
            .and_then(Value::as_str)
            .and_then(|k| k.strip_suffix("List"))
            .map(str::to_owned);
        let kind = kind.map(str::to_owned).or(list_kind);
        if let Some(Value::Array(items)) = v.get_mut("items") {
            for it in items {
                let own = it.get("kind").and_then(Value::as_str).map(str::to_owned);
                self.object_kind(it, own.as_deref().or(kind.as_deref()));
            }
        }
    }
}

/// `{type, len}` of a Secret value: `len` is bytes for base64 `data`, chars for `stringData`.
fn shape(v: &Value, encoded: bool) -> Value {
    let s = v.as_str().unwrap_or("");
    if encoded {
        let pad = s.bytes().rev().take_while(|&b| b == b'=').count();
        json!({"type": "base64", "len": (s.len() * 3 / 4).saturating_sub(pad)})
    } else {
        json!({"type": "string", "len": s.chars().count()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret() -> Value {
        json!({
            "kind": "Secret",
            "metadata": {
                "name": "db",
                "managedFields": [{"manager": "kubectl"}],
                "annotations": {LAST_APPLIED: "{\"data\":{\"p\":\"x\"}}", "keep": "1"}
            },
            "data": {"password": "aHVudGVyMg==", "empty": ""},
            "stringData": {"user": "admin"}
        })
    }

    #[test]
    fn strips_noise() {
        let mut v = secret();
        Redactor::new(true).object(&mut v);
        assert!(v["metadata"].get("managedFields").is_none());
        assert!(v["metadata"]["annotations"].get(LAST_APPLIED).is_none());
        assert_eq!(v["metadata"]["annotations"]["keep"], "1");
        // secrets allowed: values stay
        assert_eq!(v["data"]["password"], "aHVudGVyMg==");
    }

    #[test]
    fn hides_secret_values() {
        let mut v = secret();
        Redactor::new(false).object(&mut v);
        assert_eq!(v["data"]["password"], json!({"type": "base64", "len": 7}));
        assert_eq!(v["data"]["empty"], json!({"type": "base64", "len": 0}));
        assert_eq!(v["stringData"]["user"], json!({"type": "string", "len": 5}));
        assert!(!v.to_string().contains("aHVudGVyMg"));
    }

    #[test]
    fn empty_annotations_are_dropped_and_other_kinds_keep_data() {
        let mut v = json!({"kind": "ConfigMap",
            "metadata": {"annotations": {LAST_APPLIED: "x"}}, "data": {"k": "v"}});
        Redactor::new(false).object(&mut v);
        assert!(v["metadata"].get("annotations").is_none());
        assert_eq!(v["data"]["k"], "v");
    }

    #[test]
    fn lists_use_the_list_kind() {
        let mut v = json!({"kind": "SecretList", "items": [
            {"metadata": {"name": "a"}, "data": {"k": "dg=="}}]});
        Redactor::new(false).list(&mut v, None);
        assert_eq!(v["items"][0]["data"]["k"]["type"], "base64");
        let mut w = json!({"items": [{"data": {"k": "dg=="}}]});
        Redactor::new(false).list(&mut w, Some("Secret"));
        assert_eq!(w["items"][0]["data"]["k"]["len"], 1);
    }

    #[test]
    fn masks_tokens_in_text() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJl";
        let s = format!(
            "Authorization: Bearer abcdef0123456789xyz and {jwt} password=hunter2 token: \"s3cr3t\" tokens: 5"
        );
        let out = scrub(&s);
        assert!(!out.contains("abcdef0123456789xyz"), "{out}");
        assert!(!out.contains("eyJhbGci"), "{out}");
        assert!(!out.contains("hunter2") && !out.contains("s3cr3t"), "{out}");
        assert!(
            out.contains("password=***") && out.contains("tokens: 5"),
            "{out}"
        );
    }

    #[test]
    fn masks_every_spelling_of_a_secret_assignment() {
        for (input, leaked) in [
            ("DB_PASSWORD=hunter2", "hunter2"),
            ("GITHUB_TOKEN=ghp_abc123", "ghp_abc123"),
            ("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI", "wJalrXUtnFEMI"),
            ("clientSecret: s3cr3tvalue", "s3cr3tvalue"),
            (r#"{"client_secret":"s3cr3tvalue"}"#, "s3cr3tvalue"),
            ("password: 'p w'", "p w"),
            ("api-key=abcd1234", "abcd1234"),
        ] {
            let out = scrub(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
            assert!(out.contains("***"), "{input} -> {out}");
        }
        assert_eq!(scrub("DB_PASSWORD=x"), "DB_PASSWORD=***");
        assert_eq!(scrub(r#""client_secret":"x""#), r#""client_secret":***"#);
        assert_eq!(scrub("tokens: 5 secretName=db"), "tokens: 5 secretName=db");
    }

    #[test]
    fn masks_url_userinfo() {
        let out =
            scrub("pull https://bob:s3cr3t@registry.example.com/img and postgres://svc@db:5432/x");
        assert!(
            !out.contains("s3cr3t") && !out.contains("bob") && !out.contains("svc@"),
            "{out}"
        );
        assert!(
            out.contains("https://***@registry.example.com/img"),
            "{out}"
        );
        assert_eq!(scrub("https://host/a@b"), "https://host/a@b");
    }

    #[test]
    fn masks_pem_private_keys_even_cut_short() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEabc\n-----END RSA PRIVATE KEY-----";
        let out = scrub(&format!("before {pem} after"));
        assert_eq!(out, "before ***private key*** after");
        let cut = scrub("x -----BEGIN PRIVATE KEY-----\nMIIEabc\nzzz");
        assert_eq!(cut, "x ***private key***");
        assert_eq!(
            scrub("-----BEGIN CERTIFICATE-----\nabc"),
            "-----BEGIN CERTIFICATE-----\nabc"
        );
    }

    #[test]
    fn scrub_strings_masks_leaves_only() {
        let mut v =
            json!({"password": {"k": "DB_PASSWORD=x"}, "list": ["Bearer abcdef0123456789"]});
        scrub_strings(&mut v);
        assert_eq!(v["password"]["k"], "DB_PASSWORD=***");
        assert_eq!(v["list"][0], "Bearer ***");
    }

    #[test]
    fn plain_text_is_untouched() {
        let s = "Back-off restarting failed container api in pod api-7c9x";
        assert_eq!(scrub(s), s);
    }
}
