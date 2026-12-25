//! Ed25519 signatures over JSON documents: audit exports and policies. The key stays in the state directory.

use crate::guard::{GuardError, load_secret};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sekisho_core::canon::jcs;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;

const FORMAT: &str = "sekisho-signed-1";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    format: String,
    /// What the content is, so that a signed export can never pass as a signed policy.
    kind: String,
    pub content: Value,
    public_key: String,
    /// SHA-256 of the public key.
    pub key_fingerprint: String,
    signature: String,
}

/// Signs with the key in `state_dir/signing-key`, which is made on first use.
pub fn sign(kind: &str, content: Value, state_dir: &Path) -> Result<Signed, GuardError> {
    let failed = |why: &str| GuardError::State(format!("cannot sign: {why}"));
    if !exact(&content) {
        return Err(failed("the content holds a number that canonical JSON would round"));
    }
    let key = Ed25519KeyPair::from_seed_unchecked(&load_secret(&state_dir.join("signing-key"))?).map_err(|_| failed("the signing key is not usable"))?;
    let public = key.public_key().as_ref();
    Ok(Signed {
        format: FORMAT.into(),
        kind: kind.into(),
        public_key: hex::encode(public),
        key_fingerprint: fingerprint(public),
        signature: hex::encode(key.sign(message(kind, &content).as_bytes())),
        content,
    })
}

/// Reads a signed document. Without `trusted`, only the signature is checked: it could be anyone's.
pub fn open(kind: &str, text: &str, trusted: Option<&str>) -> Result<Signed, String> {
    let signed: Signed = serde_json::from_str(text).map_err(|e| format!("not a signed file: {e}"))?;
    if signed.format != FORMAT || signed.kind != kind {
        return Err(format!("not a signed {kind}"));
    }
    let public = hex::decode(&signed.public_key).map_err(|_| "the public key is not hex")?;
    let signature = hex::decode(&signed.signature).map_err(|_| "the signature is not hex")?;
    if signed.key_fingerprint != fingerprint(&public) {
        return Err("the fingerprint does not belong to the public key".into());
    }
    if let Some(trusted) = trusted {
        let trusted = trusted.trim().to_ascii_lowercase();
        if trusted.len() != 64 || !trusted.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("the trusted key fingerprint must be 64 hex digits".into());
        }
        if trusted != signed.key_fingerprint {
            return Err(format!("signed by another key, {}", signed.key_fingerprint));
        }
    }
    let valid = exact(&signed.content) && UnparsedPublicKey::new(&ED25519, &public).verify(message(kind, &signed.content).as_bytes(), &signature).is_ok();
    if valid { Ok(signed) } else { Err("the signature is not valid: the file was changed after it was signed".into()) }
}

/// The text of a signed policy and when it was signed (empty for a file of version 0.3). `keys` holds one trusted
/// fingerprint, or several with commas between them while a key is being replaced. A policy past its last day is refused.
pub fn open_policy(text: &str, keys: &str) -> Result<(String, String), String> {
    let mut last = Err("no trusted key is given".to_string());
    for key in keys.split(',') {
        last = open("policy", text, Some(key));
        if last.is_ok() {
            break;
        }
    }
    let content = last?.content;
    if let Some(policy) = content.as_str() {
        return Ok((policy.into(), String::new()));
    }
    let (Some(policy), Some(signed_at)) = (content["policy"].as_str(), content["signed_at"].as_str()) else {
        return Err("the signed content is not a policy".into());
    };
    match &content["expires"] {
        Value::Null => {}
        // Both dates are YYYY-MM-DD, so text order is date order.
        Value::String(day) if time::OffsetDateTime::now_utc().date().to_string() <= *day => {}
        day => return Err(format!("it expired on {day}; get a newly signed one")),
    }
    Ok((policy.into(), signed_at.into()))
}

/// `expires` is the last day on which the policy loads, as YYYY-MM-DD.
pub fn sign_policy(text: &str, expires: Option<&str>, state_dir: &Path) -> Result<Signed, GuardError> {
    let mut content = json!({"policy": text, "signed_at": crate::guard::timestamp()?});
    if let Some(day) = expires {
        content["expires"] = day.into();
    }
    sign("policy", content, state_dir)
}

fn message(kind: &str, content: &Value) -> String {
    jcs(&json!({"format": FORMAT, "kind": kind, "content": content}))
}

fn fingerprint(public: &[u8]) -> String {
    hex::encode(digest(&SHA256, public))
}

/// Canonical JSON writes other numbers rounded, so two documents could share one signature.
fn exact(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.as_i64().is_some_and(|n| n.unsigned_abs() <= 1 << 53),
        Value::Array(items) => items.iter().all(exact),
        Value::Object(map) => map.values().all(exact),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Policy, State};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_policy_expires_and_keys_can_be_replaced() {
        let (old, new) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let text = |s: &Signed| serde_json::to_string(s).unwrap();
        let first = sign_policy("version: 1", None, old.path()).unwrap();
        let second = sign_policy("version: 1", Some("2999-01-01"), new.path()).unwrap();
        let both = format!("{},{}", first.key_fingerprint, second.key_fingerprint);
        for signed in [&first, &second] {
            assert_eq!(open_policy(&text(signed), &both).unwrap().0, "version: 1");
        }
        assert!(open_policy(&text(&first), &second.key_fingerprint).is_err(), "a key that is taken off the list no longer counts");
        assert!(open_policy(&text(&first), "").is_err());
        let ended = sign_policy("version: 1", Some("2020-01-01"), old.path()).unwrap();
        assert!(open_policy(&text(&ended), &both).unwrap_err().contains("expired"));
        let odd = sign("policy", json!({"policy": "version: 1", "signed_at": "x", "expires": 5}), old.path()).unwrap();
        assert!(open_policy(&text(&odd), &both).is_err(), "a date that is not text does not mean forever");
        assert_eq!(open_policy(&text(&sign("policy", json!("version: 1"), old.path()).unwrap()), &both).unwrap().0, "version: 1", "files of 0.3 still load");
    }

    #[test]
    fn only_the_signed_content_and_key_pass() {
        let (ours, theirs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let signed = sign("policy", json!("version: 1"), ours.path()).unwrap();
        assert_eq!(ours.path().join("signing-key").metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let key = signed.key_fingerprint.clone();
        assert_eq!(sign("policy", json!(1), ours.path()).unwrap().key_fingerprint, key, "the key is kept");
        let text = |s: &Signed| serde_json::to_string(s).unwrap();
        assert_eq!(open("policy", &text(&signed), Some(&key.to_uppercase())).unwrap().content, "version: 1");
        assert!(open("policy", &text(&signed), None).is_ok());
        assert!(open("audit", &text(&signed), None).is_err(), "a policy is not an export");

        let forged = sign("policy", json!("version: 1"), theirs.path()).unwrap();
        assert!(open("policy", &text(&forged), Some(&key)).is_err());
        for changed in [
            Signed { content: json!("version: 2"), ..signed.clone() },
            Signed { public_key: forged.public_key.clone(), ..signed.clone() },
            Signed { public_key: forged.public_key.clone(), key_fingerprint: forged.key_fingerprint.clone(), ..signed.clone() },
            Signed { signature: String::new(), ..signed.clone() },
        ] {
            assert!(open("policy", &text(&changed), Some(&key)).is_err() && open("policy", &text(&changed), None).is_err());
        }
        assert!(open("policy", &text(&Signed { key_fingerprint: key.clone(), ..forged }), Some(&key)).is_err(), "a claimed fingerprint is not believed");
        for bad in ["", "x", &key[..16]] {
            assert!(open("policy", &text(&signed), Some(bad)).is_err(), "{bad}");
        }
        assert!(open("policy", &text(&signed).replacen('{', "{\"note\":\"checked\",", 1), None).is_err(), "unsigned additions are refused");
        assert!(sign("audit", json!([9007199254740993u64]), ours.path()).is_err());
        assert!(sign("audit", json!(0.5), ours.path()).is_err());
    }

    #[test]
    fn signed_policies_load_only_with_the_trusted_key() {
        let dir = tempfile::tempdir().unwrap();
        let put = |name: &str, text: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            path.to_str().unwrap().to_string()
        };
        let yaml = "version: 1 # strict\nunknown_tool: deny";
        let signed = sign("policy", json!(yaml), dir.path()).unwrap();
        let (key, plain) = (signed.key_fingerprint.as_str(), put("p.yaml", yaml));
        let bundle = put("p.signed.json", &serde_json::to_string(&signed).unwrap());
        let loaded = Policy::load_with_key(&bundle, Some(key)).unwrap();
        assert_eq!(loaded.version(), Policy::load_with_key(&plain, None).unwrap().version());
        let write = json!({"path": bundle});
        assert!(loaded.evaluate("w", write.as_object().unwrap(), &State::default()).codes().contains(&"protected_path"), "the bundle is protected");

        assert!(Policy::load_with_key(&bundle, None).unwrap_err().to_string().contains("SEKISHO_POLICY_KEY"));
        for wrong in ["", "00", &"0".repeat(64)] {
            assert!(Policy::load_with_key(&bundle, Some(wrong)).is_err());
        }
        assert!(Policy::load_with_key(&plain, Some(key)).is_err(), "a key that is set rules out unsigned files");
        let swapped = put("p.signed.json", yaml);
        assert!(Policy::load_with_key(&swapped, Some(key)).is_err() && Policy::load_with_key(&swapped, None).is_err());
        assert!(Policy::load_with_key("starter", Some(key)).is_ok(), "built-in policies are part of the program");
    }
}
