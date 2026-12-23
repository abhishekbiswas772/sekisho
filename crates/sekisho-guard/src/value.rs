//! Walk the strings of a JSON value without trusting its depth.

use regex::Regex;
use serde_json::{Number, Value};
use std::sync::LazyLock;

/// Deeper values are refused by the policy engine; walking them could exhaust the stack.
pub const MAX_DEPTH: usize = 100;

pub fn too_deep(value: &Value) -> bool {
    let mut stack = vec![(value, 0)];
    while let Some((value, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            return true;
        }
        match value {
            Value::Array(items) => stack.extend(items.iter().map(|v| (v, depth + 1))),
            Value::Object(map) => stack.extend(map.values().map(|v| (v, depth + 1))),
            _ => {}
        }
    }
    false
}

/// True if a number lies beyond 64 bits. serde_json has then already rounded an integer to a float without a word.
pub(crate) fn out_of_range(value: &Value) -> bool {
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        match value {
            Value::Number(n) if n.is_f64() && n.as_f64().is_some_and(|f| f >= u64::MAX as f64 || f <= i64::MIN as f64) => return true,
            Value::Array(items) => stack.extend(items),
            Value::Object(map) => stack.extend(map.values()),
            _ => {}
        }
    }
    false
}

/// The digits of a whole number that could be a card, or an Aadhaar number if its key says so. One in ten ordinary
/// 12-digit ids passes the Aadhaar checksum, so the number alone is not enough.
fn digits(n: &Number, key: &str) -> Option<String> {
    static AADHAAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)aa?dh?aa?r|(^|[^a-z])uid(ai)?($|[^a-z])|आधार").expect("valid pattern"));
    let text = n.to_string();
    let text = text.trim_start_matches('-').trim_end_matches(".0");
    ((13..=19).contains(&text.len()) || text.len() == 12 && AADHAAR.is_match(key)).then_some(())?;
    (text.bytes().all(|b| b.is_ascii_digit())).then(|| text.into())
}

/// Every number in the value that could be an identifier, as its digits.
pub(crate) fn long_numbers(value: &Value) -> Vec<String> {
    let (mut out, mut stack) = (Vec::new(), vec![(value, "")]);
    while let Some((value, key)) = stack.pop() {
        match value {
            Value::Number(n) => out.extend(digits(n, key)),
            Value::Array(items) => stack.extend(items.iter().map(|v| (v, key))),
            Value::Object(map) => stack.extend(map.iter().map(|(k, v)| (v, k.as_str()))),
            _ => {}
        }
    }
    out
}

/// Apply `f` to every string value, keeping the shape. Keys are left alone.
/// Anything nested below MAX_DEPTH is replaced by a notice, never passed through unseen.
pub fn map_strings(value: &Value, f: &mut impl FnMut(&str) -> String) -> Value {
    walk(value, false, None, f, 0)
}

/// `map_strings` for long numbers as well: one that `f` changes becomes a string, any other stays a number.
pub(crate) fn map_values(value: &Value, f: &mut impl FnMut(&str) -> String) -> Value {
    walk(value, false, Some(""), f, 0)
}

/// `map_values` for keys as well. Keys that become equal get a suffix, so no value is lost.
pub(crate) fn map_all(value: &Value, f: &mut impl FnMut(&str) -> String) -> Value {
    walk(value, true, Some(""), f, 0)
}

/// `number_key` is the key above a number, or None to leave numbers alone.
fn walk(value: &Value, keys: bool, number_key: Option<&str>, f: &mut impl FnMut(&str) -> String, depth: usize) -> Value {
    if depth > MAX_DEPTH {
        return "[sekisho withheld this content: nested too deeply]".into();
    }
    match value {
        Value::String(s) => f(s).into(),
        Value::Number(n) => match number_key.and_then(|key| digits(n, key)) {
            Some(text) => Some(f(&text)).filter(|new| *new != text).map_or_else(|| value.clone(), Value::from),
            None => value.clone(),
        },
        Value::Array(items) => items.iter().map(|v| walk(v, keys, number_key, f, depth + 1)).collect(),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, item) in map {
                let below = number_key.map(|_| key.as_str());
                let mut key = if keys { f(key) } else { key.clone() };
                while out.contains_key(&key) {
                    key.push('_');
                }
                out.insert(key, walk(item, keys, below, f, depth + 1));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Every string in the value, keys included, at any depth.
pub fn strings(value: &Value) -> Vec<&str> {
    let (mut out, mut stack) = (Vec::new(), vec![value]);
    while let Some(value) = stack.pop() {
        match value {
            Value::String(s) => out.push(s.as_str()),
            Value::Array(items) => stack.extend(items.iter().rev()),
            Value::Object(map) => {
                out.extend(map.keys().map(String::as_str));
                stack.extend(map.values().rev());
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn walks_values_and_keys() {
        let v = json!({"a": ["x", {"b": "y"}], "n": 1});
        assert_eq!(map_strings(&v, &mut |s| s.to_uppercase()), json!({"a": ["X", {"b": "Y"}], "n": 1}));
        assert_eq!(strings(&v), ["a", "n", "x", "b", "y"]);
        assert_eq!(map_all(&json!({"p": 1, "q": 2}), &mut |_| "k".into()), json!({"k": 1, "k_": 2}));
    }

    #[test]
    fn deep_values_do_not_overflow_or_pass_unseen() {
        let mut v = json!("secret");
        for _ in 0..200_000 {
            v = Value::Array(vec![v]);
        }
        assert!(too_deep(&v));
        assert_eq!(strings(&v), ["secret"]);
        assert!(!map_strings(&v, &mut |s| s.into()).to_string().contains("secret"));
        std::mem::forget(v); // dropping it recurses inside serde_json
    }
}
