//! The error envelope and the exit code of every core error code.

use kubernetes_core::{Code, CoreError};
use serde_json::{Value, json};

/// One exit code per error code. Keep in sync with `AFTER_HELP` in cli.rs and the README.
pub fn exit_code(c: Code) -> u8 {
    match c {
        Code::Upstream | Code::NotImplemented => 1,
        Code::InvalidArgument => 2,
        Code::NotFound => 3,
        Code::PolicyDenied | Code::Forbidden => 4,
        Code::Conflict => 5,
        Code::Unauthorized => 6,
        Code::NeedsConfirmation => 7,
        Code::Config => 8,
        Code::Unreachable => 9,
        Code::Cancelled => 130,
    }
}

pub fn code_name(c: Code) -> String {
    serde_json::to_value(c)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// `{"error":{"code","message","hint","retryable","details"}}` with every key always present.
pub fn envelope(e: &CoreError) -> Value {
    json!({"error": {
        "code": code_name(e.code),
        "message": e.message,
        "hint": e.hint,
        "retryable": e.retryable,
        "details": e.details,
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [(Code, &str, u8); 12] = [
        (Code::Upstream, "UPSTREAM", 1),
        (Code::NotImplemented, "NOT_IMPLEMENTED", 1),
        (Code::InvalidArgument, "INVALID_ARGUMENT", 2),
        (Code::NotFound, "NOT_FOUND", 3),
        (Code::PolicyDenied, "POLICY_DENIED", 4),
        (Code::Forbidden, "FORBIDDEN", 4),
        (Code::Conflict, "CONFLICT", 5),
        (Code::Unauthorized, "UNAUTHORIZED", 6),
        (Code::NeedsConfirmation, "NEEDS_CONFIRMATION", 7),
        (Code::Config, "CONFIG", 8),
        (Code::Unreachable, "UNREACHABLE", 9),
        (Code::Cancelled, "CANCELLED", 130),
    ];

    #[test]
    fn every_code_has_its_documented_exit_code_and_name() {
        for (c, name, exit) in ALL {
            assert_eq!(code_name(c), name);
            assert_eq!(exit_code(c), exit, "{name}");
        }
    }

    #[test]
    fn envelope_always_has_all_keys() {
        let v = envelope(&CoreError::not_found("no such pod"));
        let e = &v["error"];
        assert_eq!(e["code"], "NOT_FOUND");
        assert_eq!(e["message"], "no such pod");
        assert!(e["hint"].is_null() && e["details"].is_null());
        assert_eq!(e["retryable"], false);
        let v = envelope(&CoreError::denied("no").hint("ask").details(json!({"a": 1})));
        assert_eq!(v["error"]["hint"], "ask");
        assert_eq!(v["error"]["details"]["a"], 1);
    }
}
