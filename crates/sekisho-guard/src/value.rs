//! Walk the strings of a JSON value without trusting its depth.

use serde_json::Value;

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

/// Apply `f` to every string value, keeping the shape. Keys are left alone.
/// Anything nested below MAX_DEPTH is replaced by a notice, never passed through unseen.
pub fn map_strings(value: &Value, f: &mut impl FnMut(&str) -> String) -> Value {
    walk(value, false, f, 0)
}

/// `map_strings` for keys as well. Keys that become equal get a suffix, so no value is lost.
pub(crate) fn map_all(value: &Value, f: &mut impl FnMut(&str) -> String) -> Value {
    walk(value, true, f, 0)
}

fn walk(value: &Value, keys: bool, f: &mut impl FnMut(&str) -> String, depth: usize) -> Value {
    if depth > MAX_DEPTH {
        return "[sekisho withheld this content: nested too deeply]".into();
    }
    match value {
        Value::String(s) => f(s).into(),
        Value::Array(items) => items.iter().map(|v| walk(v, keys, f, depth + 1)).collect(),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, item) in map {
                let mut key = if keys { f(key) } else { key.clone() };
                while out.contains_key(&key) {
                    key.push('_');
                }
                out.insert(key, walk(item, keys, f, depth + 1));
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
