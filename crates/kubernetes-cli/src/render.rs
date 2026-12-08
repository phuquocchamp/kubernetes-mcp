//! Stdout rendering: compact JSON, or a human text form of the same value.

use kubernetes_core::text::table;
use serde_json::{Map, Value};

/// String fields printed as blocks (below the key: value lines).
const BLOCKS: [&str; 5] = ["table", "body", "text", "diff", "logs"];

pub fn json(v: &Value) -> String {
    v.to_string()
}

fn scalar(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn is_scalar(v: &Value) -> bool {
    !matches!(v, Value::Array(_) | Value::Object(_))
}

fn rows(a: &[Value]) -> Option<String> {
    let first = a.first()?.as_object()?;
    let cols: Vec<&String> = first
        .iter()
        .filter(|(_, v)| is_scalar(v))
        .map(|(k, _)| k)
        .collect();
    if cols.is_empty() || !a.iter().all(Value::is_object) {
        return None;
    }
    let heads: Vec<&str> = cols.iter().map(|c| c.as_str()).collect();
    let body: Vec<Vec<String>> = a
        .iter()
        .map(|o| cols.iter().map(|c| scalar(&o[c.as_str()])).collect())
        .collect();
    Some(table(&heads, &body))
}

fn object(m: &Map<String, Value>) -> String {
    let mut lines = Vec::new();
    let mut blocks: Vec<(&str, String)> = Vec::new();
    for (k, v) in m {
        match v {
            Value::Null => {}
            Value::String(s) if s.contains('\n') || BLOCKS.contains(&k.as_str()) => {
                blocks.push((k, s.trim_end().to_owned()));
            }
            Value::Array(a) if a.is_empty() => {}
            Value::Array(a) if a.iter().all(is_scalar) => {
                let items: Vec<String> = a.iter().map(scalar).collect();
                lines.push(format!("{k}: {}", items.join(", ")));
            }
            Value::Array(a) => match rows(a) {
                Some(t) => blocks.push((k, t)),
                None => lines.push(format!("{k}: {v}")),
            },
            Value::Object(_) => lines.push(format!("{k}: {v}")),
            other => lines.push(format!("{k}: {}", scalar(other))),
        }
    }
    let mut out = lines.join("\n");
    let titled = blocks.len() > 1;
    for (k, body) in blocks {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        if titled {
            out.push_str(&format!("{k}:\n"));
        }
        out.push_str(&body);
    }
    out
}

pub fn text(v: &Value) -> String {
    match v {
        Value::Object(m) => object(m),
        Value::Array(a) => {
            rows(a).unwrap_or_else(|| a.iter().map(scalar).collect::<Vec<_>>().join("\n"))
        }
        other => scalar(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn text_shows_fields_then_blocks() {
        let s = text(
            &json!({"context": "stg", "count": 2, "skip": null, "body": "a\nb\n", "next": ["x", "y"]}),
        );
        assert_eq!(s, "context: stg\ncount: 2\nnext: x, y\n\na\nb");
    }

    #[test]
    fn arrays_of_objects_become_tables_and_blocks_get_titles() {
        let s = text(
            &json!({"ok": true, "findings": [{"id": "a", "n": 1}, {"id": "bb", "n": 2}], "table": "T"}),
        );
        assert!(
            s.starts_with("ok: true\n\nfindings:\nid  n\na   1\nbb  2"),
            "{s}"
        );
        assert!(s.ends_with("table:\nT"), "{s}");
    }
}
