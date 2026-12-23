//! Canary tokens: random markers that a person plants in private data. One in the arguments of a call means that this data is leaving.
//!
//! Only a keyed hash is stored, so the state directory does not say what to filter out. That works because a marker has a fixed
//! shape, 32 hex digits: every place in the text that has the shape is hashed and looked up. It looks like any other id.

use crate::guard::{Guard, GuardError, Result};
use sekisho_core::canon::keyed_hash;
use sekisho_core::sense::{decoded_segments, normalize};
use serde_json::json;
use std::collections::BTreeSet;

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS canaries(hash TEXT PRIMARY KEY);";

const LENGTH: usize = 32;
/// Encodings inside encodings.
const DEPTH: usize = 3;
const MAX_COPIES: usize = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Search {
    Clear,
    Found,
    /// More encoded parts than are looked at.
    Incomplete,
}

impl Guard {
    /// A new marker. It is not stored, so it can be shown only once.
    pub fn new_canary(&self) -> Result<String> {
        let mut bytes = [0u8; LENGTH / 2];
        getrandom::fill(&mut bytes).map_err(|e| GuardError::State(format!("no randomness: {e}")))?;
        let marker: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        self.db().execute("INSERT INTO canaries VALUES(?)", [self.canary_hash(&marker)])?;
        Ok(marker)
    }

    fn canary_hash(&self, marker: &str) -> String {
        keyed_hash(&self.key, "canary", &json!(marker))
    }

    /// Looks for a planted marker, also across neighbouring strings, split by punctuation, or encoded.
    pub(crate) fn find_canary(&self, texts: &[&str]) -> Result<Search> {
        let known: BTreeSet<String> = self.db().prepare("SELECT hash FROM canaries")?.query_map([], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
        if known.is_empty() {
            return Ok(Search::Clear);
        }
        if self.holds(&texts.concat(), &known) {
            return Ok(Search::Found);
        }
        let mut level: Vec<String> = texts.iter().map(|t| t.to_string()).collect();
        for _ in 0..DEPTH {
            let mut next = Vec::new();
            for text in &level {
                next.extend(decoded_segments(text).into_iter().map(|(_, t)| t));
                // The decoder leaves a single `%` escape alone, because ordinary text has those.
                if text.contains('%') {
                    next.push(url::form_urlencoded::parse(text.as_bytes()).flat_map(|(k, v)| [k, v]).collect());
                }
                if next.len() > MAX_COPIES {
                    return Ok(Search::Incomplete);
                }
            }
            if next.iter().any(|t| self.holds(t, &known)) {
                return Ok(Search::Found);
            }
            level = next;
        }
        Ok(Search::Clear)
    }

    // shortcut: one HMAC per position inside a run of hex digits, about a second for a megabyte of hex; add a checksum digit if that is too slow
    fn holds(&self, text: &str, known: &BTreeSet<String>) -> bool {
        [text, &normalize(text)].into_iter().any(|text| {
            let plain: String = text.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect();
            let mut run = 0;
            plain.bytes().enumerate().any(|(i, b)| {
                run = if b.is_ascii_hexdigit() { run + 1 } else { 0 };
                run >= LENGTH && known.contains(&self.canary_hash(&plain[i + 1 - LENGTH..=i]))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Decision, Disposition, Policy};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use sekisho_core::sense::Channel;
    use serde_json::Value;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn guard() -> (TempDir, Guard) {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let policy = json!({"version": 1, "tools": [
            {"name": "find", "side_effect": "read", "action": "allow", "output": "internal"},
            {"name": "post", "side_effect": "external_comm", "action": "allow"}]});
        let guard = Guard::open(Policy::from_value(policy, ".".into()).unwrap(), dir.path()).unwrap();
        (dir, guard)
    }

    fn act(g: &Guard, session: &str, tool: &str, args: Value) -> Decision {
        g.authorize(session, tool, args.as_object().unwrap(), true, None).unwrap()
    }

    fn hex(text: &str) -> String {
        text.bytes().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn a_canary_does_not_leave_in_any_plain_encoding() {
        let (_dir, g) = guard();
        let m = g.new_canary().unwrap();
        g.new_canary().unwrap();
        let escaped: String = m.bytes().map(|b| format!("%{b:02x}")).collect();
        let base64 = STANDARD.encode(format!("the row was: {m} and more"));
        for args in [
            json!({"body": format!("row 7, {m}, end")}),
            json!({"body": format!("cafe{m}beef")}),
            json!({"body": m.to_uppercase()}),
            json!({"list": [{"deep": m}]}),
            json!({m.as_str(): 1}),
            json!({"body": base64}),
            json!({"body": STANDARD.encode(&base64)}),
            json!({"body": hex(&m)}),
            json!({"url": format!("https://x.example/?q={escaped}")}),
            json!({"url": format!("https://x.example/?q=%{:02x}{}", m.as_bytes()[0], &m[1..])}),
            json!({"a": m[..10], "b": m[10..]}),
            json!({"body": m.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-")}),
            json!({"body": format!("{}\u{200b}{}", &m[..9], &m[9..])}),
        ] {
            for tool in ["post", "unlisted"] {
                let d = act(&g, "s", tool, args.clone());
                assert!(d.disposition == Disposition::Deny && d.codes().contains(&"canary_leak"), "{tool} {args}: {:?}", d.reasons);
            }
        }
        let log = json!(g.audit_entries(None).unwrap()).to_string();
        assert!(log.contains("canary_leak") && !log.contains(&m));
    }

    #[test]
    fn other_ids_pass_and_the_marker_is_not_stored() {
        let (dir, g) = guard();
        let other = "0123456789abcdef0123456789abcdef";
        assert!(act(&g, "s", "post", json!({"id": other})).allowed());
        let m = g.new_canary().unwrap();
        assert!(act(&g, "s", "post", json!({"id": other, "part": m[..20]})).allowed());
        for file in std::fs::read_dir(dir.path()).unwrap() {
            let data = std::fs::read(file.unwrap().path()).unwrap();
            assert!(!data.windows(m.len()).any(|w| w == m.as_bytes()));
        }
    }

    #[test]
    fn a_canary_in_content_marks_the_session_sensitive() {
        let (_dir, g) = guard();
        let m = g.new_canary().unwrap();
        let d = g.inspect("s", &json!({"rows": [format!("id {m}")]}), Channel::ToolResult, false, None).unwrap();
        assert_eq!((d.disposition, d.codes()), (Disposition::Allow, vec!["canary_seen"]));
        assert_eq!(act(&g, "s", "post", json!({})).codes(), ["lethal_trifecta"]);
        g.inspect("t", &json!("an ordinary page"), Channel::ToolResult, false, None).unwrap();
        assert!(act(&g, "t", "post", json!({})).allowed());
        // A search for it stays inside, but shows that the session holds the data.
        assert!(act(&g, "t", "find", json!({"q": m})).allowed());
        assert_eq!(act(&g, "t", "post", json!({})).codes(), ["lethal_trifecta"]);
    }

    #[test]
    fn too_many_encoded_parts_need_a_person() {
        let (_dir, g) = guard();
        let parts: Vec<String> = (0..1100).map(|i| STANDARD.encode(format!("ordinary part number {i}"))).collect();
        assert!(act(&g, "s", "post", json!({"parts": parts})).allowed(), "without a canary nothing changes");
        g.new_canary().unwrap();
        assert_eq!(act(&g, "s", "post", json!({"parts": parts})).codes(), ["incomplete"]);
    }
}
