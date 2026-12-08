//! Validated names. A value of these types cannot carry flags, whitespace or
//! path separators, so it is safe to put into an API path.

use std::fmt;

use crate::CoreError;

/// DNS-1123 subdomain: the rule for most object names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct K8sName(String);

/// DNS-1123 label: the rule for namespace names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NsName(String);

impl K8sName {
    pub fn parse(s: &str) -> Result<Self, CoreError> {
        check(s, 253, true, "name")?;
        Ok(Self(s.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl NsName {
    pub fn parse(s: &str) -> Result<Self, CoreError> {
        check(s, 63, false, "namespace")?;
        Ok(Self(s.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

macro_rules! name_impls {
    ($t:ty) => {
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl AsRef<str> for $t {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}
name_impls!(K8sName);
name_impls!(NsName);

fn check(s: &str, max: usize, dots: bool, what: &str) -> Result<(), CoreError> {
    let bad = |why: &str| {
        // Echo a short, escaped excerpt so the model can see what it sent.
        let shown: String = s.chars().take(40).flat_map(char::escape_debug).collect();
        CoreError::invalid(format!("invalid {what} \"{shown}\": {why}")).hint(
            "use lowercase letters, digits and '-'; a name starts and ends with a letter or digit; never pass flags or paths",
        )
    };
    if s.is_empty() {
        return Err(bad("empty"));
    }
    if s.len() > max {
        return Err(bad(&format!("longer than {max} characters")));
    }
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let (first, last) = (s.chars().next().unwrap(), s.chars().last().unwrap());
    if !ok(first) || !ok(last) {
        return Err(bad("must start and end with a lowercase letter or digit"));
    }
    if let Some(c) = s
        .chars()
        .find(|&c| !(ok(c) || c == '-' || (dots && c == '.')))
    {
        return Err(bad(&format!(
            "character '{}' is not allowed",
            c.escape_debug()
        )));
    }
    if dots && s.split('.').any(str::is_empty) {
        return Err(bad("empty label between dots"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_names() {
        for n in [
            "api",
            "api-7c9x",
            "a",
            "my.app.v1",
            "0abc",
            &"a".repeat(253),
        ] {
            assert!(K8sName::parse(n).is_ok(), "{n}");
        }
        assert!(NsName::parse("kube-system").is_ok());
        assert!(NsName::parse(&"a".repeat(63)).is_ok());
    }

    #[test]
    fn rejects_injection_and_malformed() {
        for n in [
            "api --server=https://evil",
            "--server=https://evil",
            "-api",
            "api-",
            "a/b",
            "../x",
            "a b",
            "a\nb",
            "",
            "UPPER",
            "a..b",
            ".a",
            "a_b",
            "a:b",
            "*",
            &"a".repeat(254),
        ] {
            assert!(K8sName::parse(n).is_err(), "{n:?}");
        }
        assert!(NsName::parse("a.b").is_err());
        assert!(NsName::parse(&"a".repeat(64)).is_err());
        assert!(NsName::parse("-x").is_err());
    }

    #[test]
    fn error_is_invalid_argument_with_escaped_excerpt() {
        let e = K8sName::parse("api\n--server=x").unwrap_err();
        assert!(e.is(crate::Code::InvalidArgument));
        assert!(!e.message.contains('\n'), "{}", e.message);
    }
}
