//! RFC 8785 canonical JSON, and the ACS v0.1.0 hashing and HMAC rules built on it.

use base64::{Engine, engine::general_purpose::STANDARD};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write;

type HmacSha256 = Hmac<Sha256>;

pub fn jcs(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Number(n) => out.push_str(&number(n)),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            // RFC 8785 orders keys by UTF-16 code unit, which differs from UTF-8 order above U+FFFF.
            entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::from(key.as_str()).to_string());
                out.push(':');
                write_value(item, out);
            }
            out.push('}');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// ECMAScript Number::toString.
fn number(n: &serde_json::Number) -> String {
    const EXACT: i64 = 1 << 53;
    if let Some(i) = n.as_i64().filter(|i| (-EXACT..=EXACT).contains(i)) {
        return i.to_string();
    }
    let f = n.as_f64().unwrap_or(0.0);
    if f == 0.0 {
        return "0".into();
    }
    // `{:e}` gives the shortest digits that round-trip, as ECMAScript requires.
    let text = format!("{:e}", f.abs());
    let (mantissa, exponent) = text.split_once('e').expect("LowerExp always writes an exponent");
    let digits = mantissa.replace('.', "");
    let (len, point) = (digits.len() as i32, exponent.parse::<i32>().expect("valid exponent") + 1);
    let mut out = String::from(if f < 0.0 { "-" } else { "" });
    if len <= point && point <= 21 {
        out += &digits;
        out += &"0".repeat((point - len) as usize);
    } else if 0 < point && point <= 21 {
        out += &format!("{}.{}", &digits[..point as usize], &digits[point as usize..]);
    } else if -6 < point && point <= 0 {
        out += &format!("0.{}{digits}", "0".repeat(-point as usize));
    } else {
        out += &digits[..1];
        if len > 1 {
            out += &format!(".{}", &digits[1..]);
        }
        let _ = write!(out, "e{}{}", if point > 0 { '+' } else { '-' }, (point - 1).abs());
    }
    out
}

pub fn sha256_hex(value: &Value) -> String {
    hex::encode(Sha256::digest(jcs(value)))
}

/// HMAC-SHA256 over a domain label and the canonical value, in hex.
pub fn keyed_hash(key: &[u8], label: &str, value: &Value) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(label.as_bytes());
    mac.update(&[0]);
    mac.update(jcs(value).as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// ACS 8.2: SHA-256(JCS(entry without its two hash fields) || raw previous hash).
/// None if previous_hash is present but is not hex.
pub fn entry_hash(entry: &Map<String, Value>) -> Option<String> {
    let mut content = entry.clone();
    content.remove("entry_hash");
    let previous = match content.remove("previous_hash") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => hex::decode(s).ok()?,
        Some(_) => return None,
    };
    let mut hash = Sha256::new();
    hash.update(jcs(&Value::Object(content)));
    hash.update(previous);
    Some(hex::encode(hash.finalize()))
}

/// ACS 10: HKDF-SHA256, no salt, info = session_id, 32 bytes.
pub fn session_key(secret: &[u8], session_id: &str) -> [u8; 32] {
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(None, secret).expand(session_id.as_bytes(), &mut key).expect("32 bytes is a valid length");
    key
}

/// Base64 HMAC over the whole envelope with `<part>.signature` removed; part is params, result or error.
pub fn signature(key: &[u8], envelope: &Value, part: &str) -> String {
    let mut body = envelope.clone();
    if let Some(fields) = body.get_mut(part).and_then(Value::as_object_mut) {
        fields.remove("signature");
    }
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(jcs(&body).as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vectors(name: &str) -> Value {
        let path = format!("{}/tests/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn numbers_follow_ecmascript() {
        let cases = [
            ("1.0", "1"),
            ("1e21", "1e+21"),
            ("1e20", "100000000000000000000"),
            ("0.000001", "0.000001"),
            ("1e-7", "1e-7"),
            ("-0.0", "0"),
            ("123.456", "123.456"),
            ("-1.5e300", "-1.5e+300"),
            ("9007199254740993", "9007199254740992"),
        ];
        for (input, expected) in cases {
            assert_eq!(jcs(&serde_json::from_str(input).unwrap()), expected, "{input}");
        }
    }

    #[test]
    fn keys_sort_by_utf16() {
        assert_eq!(jcs(&json!({"\u{fb33}": 1, "\u{1f600}": 2, "a": "\u{1}\n"})), "{\"a\":\"\\u0001\\n\",\"\u{1f600}\":2,\"\u{fb33}\":1}");
    }

    #[test]
    fn acs_chain_vectors() {
        let v = vectors("chain");
        assert_eq!(jcs(&v["request_hash"]["params"]), v["request_hash"]["canonical"]);
        assert_eq!(sha256_hex(&v["request_hash"]["params"]), v["request_hash"]["hash"]);
        for case in v["chain"].as_array().unwrap() {
            let mut entry = case["entry"].as_object().unwrap().clone();
            entry.insert("previous_hash".into(), case["previous_hash"].clone());
            assert_eq!(entry_hash(&entry).unwrap(), case["entry_hash"]);
        }
    }

    #[test]
    fn acs_envelope_vectors() {
        let v = vectors("envelope");
        let key = session_key(&hex::decode(v["ikm_hex"].as_str().unwrap()).unwrap(), v["session_id"].as_str().unwrap());
        assert_eq!(hex::encode(key), v["session_key_hex"]);
        for (side, part) in [("request", "params"), ("response", "result")] {
            let signed = &v[side]["signed"];
            assert_eq!(signature(&key, signed, part), signed[part]["signature"]["value"]);
        }
    }
}
