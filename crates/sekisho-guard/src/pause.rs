//! The stop switch: all tools or some, until a person resumes or for a set time.
//!
//! Pauses add up, so a later one never shortens an earlier one. A file that is empty, damaged or unreadable pauses everything
//! until a person resumes. An empty file is also what version 0.2 wrote, and 0.2 reads any file here as a full pause.

use crate::guard::{Guard, GuardError, Result, now};
use crate::policy::glob;
use sekisho_core::canon::keyed_hash;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use uuid::Uuid;

/// `tool` None: every tool. `until` None: until a person resumes; otherwise Unix seconds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pause {
    tool: Option<String>,
    until: Option<u64>,
}

const FULL: Pause = Pause { tool: None, until: None };

impl Guard {
    pub fn pause_file(&self) -> PathBuf {
        self.dir().join("paused")
    }

    fn pauses(&self) -> Vec<Pause> {
        match std::fs::read(self.pause_file()) {
            Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
            Err(_) => vec![FULL],
            Ok(data) => self.read_pauses(&data).unwrap_or_else(|| vec![FULL]),
        }
    }

    /// None if the content is not exactly what was written: a changed digit in a time would otherwise go unnoticed.
    fn read_pauses(&self, data: &[u8]) -> Option<Vec<Pause>> {
        let file: Value = serde_json::from_slice(data).ok()?;
        (file["seal"] == keyed_hash(&self.key, "pause", &file["pauses"])).then(|| Vec::deserialize(&file["pauses"]).ok())?
    }

    /// Add a pause for the tools that match `tool`, or for all, and for `seconds`, or until a person resumes.
    /// True if everything was already paused without an end, which stays so.
    pub fn pause(&self, tool: Option<&str>, seconds: Option<u64>) -> Result<bool> {
        let lock = File::create(self.dir().join("paused.lock"))?;
        lock.lock()?;
        let too_long = || GuardError::State("the pause is too long".into());
        let until = seconds.map(|s| (now()?.ceil() as u64).checked_add(s).ok_or_else(too_long)).transpose()?;
        let mut pauses = self.pauses();
        let full = pauses.contains(&FULL);
        pauses.push(Pause { tool: tool.map(String::from), until });
        let pauses = json!(pauses);
        let text = json!({"seal": keyed_hash(&self.key, "pause", &pauses), "pauses": pauses}).to_string();
        // Renamed into place, so that a reader never sees half a file.
        let draft = self.dir().join(format!(".{}", Uuid::new_v4().simple()));
        let written = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&draft).and_then(|mut f| {
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&draft, self.pause_file())
        });
        if written.is_err() {
            let _ = std::fs::remove_file(&draft);
        }
        written?;
        Ok(full)
    }

    /// Why this tool may not run now.
    pub(crate) fn paused(&self, tool: &str) -> Result<Option<String>> {
        let pauses = self.pauses();
        if pauses.is_empty() {
            return Ok(None);
        }
        let now = now()?;
        let mut active: Vec<_> =
            pauses.iter().filter(|p| p.until.is_none_or(|until| now < until as f64) && p.tool.as_ref().is_none_or(|t| glob(t, tool))).collect();
        active.sort_by_key(|p| p.tool.is_some());
        Ok(active.first().map(|p| {
            let what = if p.tool.is_some() { "this tool" } else { "all tool calls" };
            let timed = if active.iter().all(|p| p.until.is_some()) { ", and so does the end of the set time" } else { "" };
            format!("paused: a person stopped {what}; `sekisho resume` allows them again{timed}")
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Policy;
    use serde_json::Map;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn guard() -> (TempDir, Guard) {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let tool = |name: &str| json!({"name": name, "side_effect": "read", "action": "allow"});
        let policy = json!({"version": 1, "tools": [tool("web.get"), tool("file.read")]});
        let guard = Guard::open(Policy::from_value(policy, ".".into()).unwrap(), dir.path()).unwrap();
        (dir, guard)
    }

    /// Whether web.get and file.read may run.
    fn open(g: &Guard) -> [bool; 2] {
        ["web.get", "file.read"].map(|tool| g.authorize("s", tool, &Map::new(), true, None).unwrap().allowed())
    }

    #[test]
    fn one_tool_can_be_paused() {
        let (_dir, g) = guard();
        assert!(!g.pause(Some("web.*"), None).unwrap());
        assert_eq!(open(&g), [false, true]);
        assert_eq!(g.authorize("s", "web.get", &Map::new(), true, None).unwrap().codes(), ["paused"]);
        g.pause(Some("file.read"), None).unwrap();
        assert_eq!(open(&g), [false, false]);
    }

    #[test]
    fn a_timed_pause_ends_and_never_shortens_another() {
        let (_dir, g) = guard();
        g.pause(None, Some(0)).unwrap();
        g.pause(Some("web.get"), Some(600)).unwrap();
        g.pause(Some("web.get"), Some(0)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100)); // the end is rounded up to a second
        assert_eq!(open(&g), [false, true]);
        g.pause(None, None).unwrap();
        assert!(g.pause(None, Some(0)).unwrap(), "says that the full pause stays");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(open(&g), [false, false]);
        assert!(g.pause(None, Some(u64::MAX)).is_err());
    }

    #[test]
    fn a_pause_from_0_2_is_not_shortened() {
        let (_dir, g) = guard();
        std::fs::write(g.pause_file(), "").unwrap();
        assert_eq!(open(&g), [false, false]);
        g.pause(Some("web.get"), Some(0)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(open(&g), [false, false]);
    }

    #[test]
    fn a_damaged_file_pauses_everything() {
        let (_dir, g) = guard();
        g.pause(Some("web.get"), Some(4000)).unwrap();
        assert_eq!(open(&g), [false, true]);
        let text = std::fs::read_to_string(g.pause_file()).unwrap();
        let until = text.split("\"until\":").nth(1).unwrap().split('}').next().unwrap();
        for bad in [text.replace(until, "1000000000"), text.replace("web.get", "x"), text[..text.len() - 1].into(), "{}".into(), "\u{0}".into()] {
            std::fs::write(g.pause_file(), &bad).unwrap();
            assert_eq!(open(&g), [false, false], "{bad}");
        }
        std::fs::remove_file(g.pause_file()).unwrap();
        std::fs::create_dir(g.pause_file()).unwrap();
        assert_eq!(open(&g), [false, false], "unreadable");
    }
}
