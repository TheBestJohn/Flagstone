//! Checking a record's data against its collection's fields.

use serde_json::{Map, Value};

use crate::config::{Collection, Field, FieldType};
use crate::error::FieldError;

/// Checks `data` and tidies it, so that each value is stored one way only (and doesn't collide in
/// a unique index): optional fields sent as `null` are dropped, and datetimes are put in the one
/// form they're kept in (see [`datetime`]).
pub fn check(collection: &Collection, data: Value) -> Result<Map<String, Value>, Vec<FieldError>> {
    let Value::Object(mut map) = data else {
        return Err(vec![err("", "a record is a JSON object")]);
    };
    let mut errors = vec![];
    for (name, field) in &collection.fields {
        let Some(value) = map.get_mut(name).filter(|v| !v.is_null()) else {
            map.remove(name);
            if field.required {
                errors.push(err(name, "is required"));
            }
            continue;
        };
        match check_value(field, field.kind, value) {
            Ok(()) => keep_one_form(field, value),
            Err(msg) => errors.push(err(name, &msg)),
        }
    }
    if !collection.additional_fields {
        for name in map.keys() {
            if !collection.fields.contains_key(name) {
                errors.push(err(name, "isn't a field of this collection"));
            }
        }
    }
    if errors.is_empty() {
        Ok(map)
    } else {
        Err(errors)
    }
}

/// The one form a datetime is kept in: UTC, to the nanosecond, such as
/// `2026-11-28T09:30:00.000000000Z`. The same moment is always the same text, and sorting the text
/// sorts by time. `None` if it isn't an RFC 3339 timestamp, or is before the year 0 (the year would
/// need a sign, and the text would no longer sort by time).
pub fn datetime(raw: &str) -> Option<String> {
    let t: jiff::Timestamp = raw.parse().ok()?;
    let kept = format!("{t:.9}");
    (!kept.starts_with('-')).then_some(kept)
}

const DATETIME: &str = "an RFC 3339 timestamp from the year 0 on, like 2026-11-28T09:30:00Z";

/// Puts a checked value's datetimes, if it has any, in the form they're kept in.
fn keep_one_form(field: &Field, value: &mut Value) {
    let datetimes = match (field.kind, value) {
        (FieldType::Datetime, value) => std::slice::from_mut(value),
        (FieldType::Array, Value::Array(items)) if field.items == Some(FieldType::Datetime) => {
            items.as_mut_slice()
        }
        _ => return,
    };
    for v in datetimes {
        if let Some(kept) = v.as_str().and_then(datetime) {
            *v = Value::String(kept);
        }
    }
}

fn err(field: &str, message: &str) -> FieldError {
    FieldError {
        field: field.to_string(),
        message: message.to_string(),
    }
}

fn check_value(field: &Field, kind: FieldType, value: &Value) -> Result<(), String> {
    let want = |what: &str| Err(format!("should be {what}"));
    match kind {
        FieldType::String | FieldType::Text => {
            let Some(s) = value.as_str() else {
                return want("a string");
            };
            let n = s.chars().count();
            if let Some(min) = field.min_length.filter(|m| n < *m) {
                return Err(format!("should be at least {min} characters"));
            }
            if let Some(max) = field.max_length.filter(|m| n > *m) {
                return Err(format!("should be at most {max} characters"));
            }
            if kind == FieldType::String && field.max_length.is_none() && n > 1000 {
                return Err(
                    "is longer than 1000 characters; use a text field for long values".into(),
                );
            }
            Ok(())
        }
        FieldType::Integer => {
            if !(value.is_i64() || value.is_u64()) {
                return want("a whole number");
            }
            range(field, value.as_f64().unwrap())
        }
        FieldType::Number => match value.as_f64() {
            Some(n) => range(field, n),
            None => want("a number"),
        },
        FieldType::Boolean => {
            if value.is_boolean() {
                Ok(())
            } else {
                want("true or false")
            }
        }
        FieldType::Datetime => match value.as_str().and_then(datetime) {
            Some(_) => Ok(()),
            None => want(DATETIME),
        },
        FieldType::Enum => match value.as_str() {
            Some(s) if field.values.iter().any(|v| v == s) => Ok(()),
            _ => Err(format!("should be one of {}", field.values.join(", "))),
        },
        FieldType::Uuid => match value.as_str().map(uuid::Uuid::parse_str) {
            Some(Ok(_)) => Ok(()),
            _ => want("a UUID"),
        },
        FieldType::Array => {
            let Some(items) = value.as_array() else {
                return want("an array");
            };
            if let Some(max) = field.max_items.filter(|m| items.len() > *m) {
                return Err(format!("should have at most {max} items"));
            }
            let item_kind = field.items.unwrap_or(FieldType::Json);
            let item_field = Field {
                kind: item_kind,
                ..field.clone()
            };
            for (i, item) in items.iter().enumerate() {
                check_value(&item_field, item_kind, item).map_err(|m| format!("item {i} {m}"))?;
            }
            Ok(())
        }
        FieldType::Object => {
            if value.is_object() {
                Ok(())
            } else {
                want("an object")
            }
        }
        FieldType::Json => Ok(()),
        FieldType::Files => crate::files::check_shape(field, value),
    }
}

fn range(field: &Field, n: f64) -> Result<(), String> {
    if let Some(min) = field.min.filter(|m| n < *m) {
        return Err(format!("should be at least {min}"));
    }
    if let Some(max) = field.max.filter(|m| n > *m) {
        return Err(format!("should be at most {max}"));
    }
    Ok(())
}

/// A query-string value as the JSON a field holds, for an equality filter.
pub fn filter_value(field: &Field, raw: &str) -> Result<Value, String> {
    let v = match field.kind {
        FieldType::Integer => raw
            .parse::<i64>()
            .map(Value::from)
            .map_err(|_| "should be a whole number")?,
        FieldType::Number => raw
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .ok_or("should be a number")?,
        FieldType::Boolean => match raw {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => return Err("should be true or false".into()),
        },
        FieldType::String | FieldType::Enum | FieldType::Uuid => Value::String(raw.into()),
        // In the form it's kept in, so any offset finds the same moment.
        FieldType::Datetime => {
            Value::String(datetime(raw).ok_or_else(|| format!("should be {DATETIME}"))?)
        }
        // An array field matches records whose array contains the value.
        FieldType::Array => {
            let item = Field {
                kind: field.items.unwrap_or(FieldType::String),
                ..field.clone()
            };
            Value::Array(vec![filter_value(&item, raw)?])
        }
        _ => return Err(format!("{} fields can't be filtered on", field.kind.name())),
    };
    Ok(v)
}

/// RFC 7386 JSON merge patch.
pub fn merge_patch(target: &mut Value, patch: &Value) {
    match patch {
        Value::Object(p) => {
            if !target.is_object() {
                *target = Value::Object(Map::new());
            }
            let t = target.as_object_mut().unwrap();
            for (k, v) in p {
                if v.is_null() {
                    t.remove(k);
                } else {
                    merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        }
        other => *target = other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use serde_json::json;

    fn decks() -> Collection {
        let c = Config::parse(
            r#"
            [server]
            public_url = "http://127.0.0.1:8090"
            [collections.decks.fields]
            title = { type = "string", required = true, max_length = 20 }
            status = { type = "enum", values = ["draft", "issued"] }
            pages = { type = "integer", min = 1 }
            tags = { type = "array", items = "string", max_items = 2 }
            source = { type = "text" }
            "#,
        )
        .unwrap();
        c.collections["decks"].clone()
    }

    #[test]
    fn checks_fields() {
        let c = decks();
        assert!(
            check(
                &c,
                json!({"title": "Q4", "status": "draft", "pages": 3, "tags": ["a"]})
            )
            .is_ok()
        );
        let errs = check(
            &c,
            json!({"status": "gone", "pages": 0, "tags": ["a", 2], "extra": 1}),
        )
        .unwrap_err();
        let fields: Vec<_> = errs.iter().map(|e| e.field.as_str()).collect();
        assert_eq!(fields, ["pages", "status", "tags", "title", "extra"]);
        assert!(check(&c, json!([1])).is_err());
    }

    #[test]
    fn keeps_text_verbatim_and_drops_nulls() {
        let c = decks();
        let md = "---\nid: DOC-1\nrev: A\n---\n\n# Title\n\n  indented  \n";
        let out = check(&c, json!({"title": "x", "source": md, "status": null})).unwrap();
        assert_eq!(out["source"], md);
        assert!(!out.contains_key("status"));
    }

    #[test]
    fn merge_patch_follows_rfc_7386() {
        let mut doc = json!({"a": "b", "c": {"d": "e", "f": "g"}});
        merge_patch(&mut doc, &json!({"a": "z", "c": {"f": null}}));
        assert_eq!(doc, json!({"a": "z", "c": {"d": "e"}}));
    }
}
