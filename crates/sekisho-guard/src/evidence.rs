//! A signed copy of the audit log that can be checked on another machine, without the state directory.

use crate::guard::{Guard, GuardError, timestamp, verify_entry};
use crate::signed::{self, Signed};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// What a valid export says about itself.
#[derive(Debug)]
pub struct Checked {
    pub fingerprint: String,
    pub created: String,
    pub sekisho_version: String,
    pub policy_version: String,
    pub sessions: usize,
    pub entries: usize,
}

impl Guard {
    /// Signs the log of one session, or of all. A log that does not verify is refused, because a signature would hide that.
    pub fn export_audit(&self, session: Option<&str>) -> Result<Signed, GuardError> {
        let mut log = self.read_log()?;
        log.retain(|id, _| session.is_none_or(|only| only == id));
        if log.is_empty() {
            return Err(GuardError::State("there is no such session in the audit log".into()));
        }
        let problems = self.problems(&log);
        if !problems.is_empty() {
            return Err(GuardError::State(format!("the audit log does not verify, so it was not signed: {}", problems.join("; "))));
        }
        let mut sessions = Vec::new();
        for (id, (_, rows)) in log {
            let entries: Vec<Value> = rows
                .iter()
                .map(|(_, text, _)| serde_json::from_str(text))
                .collect::<Result<_, _>>()
                .map_err(|_| GuardError::State("an audit entry is damaged".into()))?;
            let head = entries.last().map_or(Value::Null, |e| e["entry_hash"].clone());
            sessions.push(json!({"session": id, "head": head, "count": entries.len(), "entries": entries}));
        }
        let content =
            json!({"created": timestamp()?, "sekisho_version": env!("CARGO_PKG_VERSION"), "policy_version": self.policy().version(), "sessions": sessions});
        signed::sign("audit", content, self.dir())
    }
}

/// Checks the signature, the key if one is given, and every chain. Needs nothing but the text.
pub fn check_export(text: &str, trusted: Option<&str>) -> Result<Checked, String> {
    let signed = signed::open("audit", text, trusted)?;
    let content = &signed.content;
    let field = |name: &str| content[name].as_str().map(String::from).ok_or_else(|| format!("{name} is missing"));
    let sessions = content["sessions"].as_array().ok_or("sessions is missing")?;
    let (mut seen, mut total) = (BTreeSet::new(), 0);
    for session in sessions {
        let (Some(id), Some(entries)) = (session["session"].as_str(), session["entries"].as_array()) else {
            return Err("a session has no name or no entries".into());
        };
        if !seen.insert(id) {
            return Err(format!("session {id} is there twice"));
        }
        let mut head = None;
        for (entry, n) in entries.iter().zip(1..) {
            let hash = verify_entry(id, n, entry, head.as_deref());
            head = Some(hash.ok_or_else(|| format!("session {id}: entry {n} was altered, removed or reordered"))?);
        }
        if session["head"].as_str() != head.as_deref() || session["count"] != entries.len() {
            return Err(format!("session {id}: the log ends early or its head was altered"));
        }
        total += entries.len();
    }
    Ok(Checked {
        created: field("created")?,
        sekisho_version: field("sekisho_version")?,
        policy_version: field("policy_version")?,
        sessions: sessions.len(),
        entries: total,
        fingerprint: signed.key_fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Policy;
    use sekisho_core::sense::Channel;
    use serde_json::Map;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn exports_verify_elsewhere_and_show_changes() {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let g = Guard::open(Policy::load_with_key("starter", None).unwrap(), dir.path()).unwrap();
        assert!(g.export_audit(None).is_err(), "nothing to export");
        let marker = "zebra-7431";
        for session in ["a", "b"] {
            g.inspect(session, &json!(marker), Channel::ToolResult, false, None).unwrap();
            g.authorize(session, "x", &Map::from_iter([("q".into(), json!(marker))]), true, None).unwrap();
        }
        let export = g.export_audit(None).unwrap();
        let text = serde_json::to_string(&export).unwrap();
        assert!(!text.contains(marker), "{text}");
        let checked = check_export(&text, Some(&export.key_fingerprint)).unwrap();
        assert_eq!((checked.sessions, checked.entries), (2, 4));
        let one = g.export_audit(Some("a")).unwrap();
        assert_eq!(check_export(&serde_json::to_string(&one).unwrap(), None).unwrap().entries, 2);
        assert!(g.export_audit(Some("c")).is_err());

        // Signed again by someone else, so that only the chain can tell.
        let other = tempfile::tempdir().unwrap();
        let edits: [fn(&mut Value); 5] = [
            |c| c["sessions"][0]["entries"][1]["x_sekisho"]["decision"] = json!("allow"),
            |c| drop(c["sessions"][0]["entries"].as_array_mut().unwrap().pop()),
            |c| c["sessions"][0]["entries"].as_array_mut().unwrap().swap(0, 1),
            |c| c["sessions"][0]["session"] = json!("b"),
            |c| c["sessions"][0]["head"] = json!("00"),
        ];
        for (i, edit) in edits.into_iter().enumerate() {
            let mut content = export.content.clone();
            edit(&mut content);
            let resigned = serde_json::to_string(&signed::sign("audit", content.clone(), other.path()).unwrap()).unwrap();
            assert!(check_export(&resigned, None).is_err(), "edit {i}");
            let mut kept = export.clone();
            kept.content = content;
            assert!(check_export(&serde_json::to_string(&kept).unwrap(), None).unwrap_err().contains("signature"), "edit {i}");
        }
        let resigned = serde_json::to_string(&signed::sign("audit", export.content.clone(), other.path()).unwrap()).unwrap();
        assert!(check_export(&resigned, None).is_ok() && check_export(&resigned, Some(&export.key_fingerprint)).is_err());

        rusqlite::Connection::open(dir.path().join("state.sqlite")).unwrap().execute("DELETE FROM audit WHERE session='a' AND n=2", []).unwrap();
        assert!(g.export_audit(None).unwrap_err().to_string().contains("does not verify"));
        assert!(g.export_audit(Some("b")).is_ok(), "the other session is intact");
    }
}
