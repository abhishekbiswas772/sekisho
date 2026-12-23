//! SkillScan: static review of an agent skill package, plus the hash lockfile.
//! Nothing in a package is executed, imported or fetched.

mod behave;
mod flow;
mod package;
mod rules;
mod scan;

use sekisho_core::finding::{Finding, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::{fmt, process};
use time::{Date, OffsetDateTime, format_description::well_known::Rfc3339};
use walkdir::WalkDir;

pub use scan::scan_skill;

#[derive(Debug)]
pub struct SkillError(String);

impl fmt::Display for SkillError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SkillError {}

#[derive(Clone, Debug, Serialize)]
pub struct SkillReport {
    pub name: String,
    pub path: String,
    /// None when some of the package could not be read; such a skill cannot be locked.
    pub package_hash: Option<String>,
    pub files: BTreeMap<String, String>,
    pub capabilities: Vec<String>,
    pub hosts: Vec<String>,
    pub findings: Vec<Finding>,
    pub verdict: Verdict,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lock {
    pub version: u32,
    pub skills: BTreeMap<String, LockEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockEntry {
    pub package_hash: String,
    pub files: BTreeMap<String, String>,
    pub verdict: String,
    pub capabilities: Vec<String>,
    pub hosts: Vec<String>,
    pub locked_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_because: Option<String>,
    /// Last day of the acceptance, as YYYY-MM-DD in UTC. None means that it does not end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_until: Option<String>,
}

pub(crate) fn is_skill_md(name: &str) -> bool {
    name.eq_ignore_ascii_case("SKILL.md")
}

fn holds_skill(dir: &Path) -> std::io::Result<bool> {
    for entry in fs::read_dir(dir)? {
        if entry?.file_name().to_str().is_some_and(is_skill_md) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Skill directories under root. A skill nested inside another belongs to the outer one. A linked directory counts when it
/// is itself a skill, because agents load those, but links are not searched further. A directory that cannot be listed
/// is returned too, so that its scan reports the gap.
pub fn discover(root: &Path) -> Vec<PathBuf> {
    discover_except(root, |_| false)
}

/// `discover` without the directories that `skip` picks.
pub fn discover_except(root: &Path, skip: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut walk = WalkDir::new(root).follow_links(false).sort_by_file_name().into_iter();
    while let Some(entry) = walk.next() {
        let path = match entry {
            Ok(entry) if entry.file_type().is_dir() || entry.path_is_symlink() || entry.depth() == 0 => entry.into_path(),
            Ok(_) => continue,
            Err(e) => {
                found.push(e.path().unwrap_or(root).to_path_buf());
                continue;
            }
        };
        if path != root && path.is_dir() && skip(&path) {
            if !path.is_symlink() {
                walk.skip_current_dir();
            }
            continue;
        }
        if path.is_dir() && holds_skill(&path).unwrap_or(false) {
            if path == root {
                return vec![path];
            }
            if !path.is_symlink() {
                walk.skip_current_dir();
            }
            found.push(path);
        }
    }
    found.dedup();
    found
}

/// Returns the package hash and the file map it covers; see `package::hash_of` for the exact format.
pub fn package_hash(root: &Path) -> Result<(String, BTreeMap<String, String>), SkillError> {
    let files = package::walk(root, |_, _| {})?;
    Ok((package::hash_of(&files), files))
}

pub(crate) fn skill_name(root: &Path) -> String {
    let real = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    real.file_name().unwrap_or(real.as_os_str()).to_string_lossy().into_owned()
}

pub fn load_lock(path: &Path) -> Result<Lock, SkillError> {
    let text = fs::read_to_string(path).map_err(|e| SkillError(format!("cannot read {}: {e}", path.display())))?;
    match serde_json::from_str::<Lock>(&text) {
        Ok(lock) if lock.version == 1 => Ok(lock),
        Ok(lock) => Err(SkillError(format!("{}: unsupported lockfile version {}", path.display(), lock.version))),
        Err(e) => Err(SkillError(format!("{} is not a sekisho lockfile: {e}", path.display()))),
    }
}

/// Add clean and review-level skills. Blocked and incomplete ones need a written reason. Returns the names refused.
/// `until` is the last day of that acceptance. A skill without a package hash is refused even with a reason: there is nothing to pin.
pub fn write_lock(path: &Path, reports: &[SkillReport], accept: Option<&str>, until: Option<Date>) -> Result<Vec<String>, SkillError> {
    let accept = accept.map(str::trim).filter(|reason| !reason.is_empty());
    let mut lock = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Lock { version: 1, skills: BTreeMap::new() },
        _ => load_lock(path)?,
    };
    let mut hashes: BTreeMap<&str, &Option<String>> = BTreeMap::new();
    for r in reports {
        if hashes.insert(&r.name, &r.package_hash).is_some_and(|other| *other != r.package_hash) {
            return Err(SkillError(format!("two different skills are named {:?}, so a lock entry would be ambiguous", r.name)));
        }
    }
    let locked_at = OffsetDateTime::now_utc().format(&Rfc3339).map_err(|e| SkillError(e.to_string()))?;
    let mut refused = BTreeSet::new();
    for r in reports {
        let needs_reason = matches!(r.verdict, Verdict::Block | Verdict::Incomplete);
        let Some(package_hash) = r.package_hash.clone().filter(|_| !needs_reason || accept.is_some()) else {
            refused.insert(r.name.clone());
            continue;
        };
        lock.skills.insert(
            r.name.clone(),
            LockEntry {
                package_hash,
                files: r.files.clone(),
                verdict: r.verdict.as_str().into(),
                capabilities: r.capabilities.clone(),
                hosts: r.hosts.clone(),
                locked_at: locked_at.clone(),
                accepted_because: accept.filter(|_| needs_reason).map(str::to_string),
                accepted_until: until.filter(|_| needs_reason).map(|day| day.to_string()),
            },
        );
    }
    let json = serde_json::to_string_pretty(&lock).map_err(|e| SkillError(e.to_string()))? + "\n";
    replace(path, json.as_bytes()).map_err(|e| SkillError(format!("cannot write {}: {e}", path.display())))?;
    Ok(refused.into_iter().collect())
}

fn replace(path: &Path, data: &[u8]) -> std::io::Result<()> {
    // Renaming over a symbolic link would replace the link, not the file it names.
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut temp = path.clone().into_os_string();
    temp.push(format!(".{}.tmp", process::id()));
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
    let written = file.write_all(data).and_then(|()| file.sync_all()).and_then(|()| fs::rename(&temp, &path));
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
}

/// Why a skill does not match its lock entry, or None when it matches. Callers must treat an error as a mismatch.
pub fn verify_skill(root: &Path, lockfile: &Path) -> Result<Option<String>, SkillError> {
    let (name, lock) = (skill_name(root), load_lock(lockfile)?);
    let Some(entry) = lock.skills.get(&name) else {
        return Ok(Some(format!("{name} is not in the lockfile")));
    };
    let (hash, now) = package_hash(root)?;
    if hash == entry.package_hash {
        // Both dates are YYYY-MM-DD, so text order is date order.
        let ended = entry.accepted_until.as_ref().filter(|day| OffsetDateTime::now_utc().date().to_string() > **day);
        return Ok(ended.map(|day| format!("{name} was accepted until {day}; review it and lock it again")));
    }
    let was = &entry.files;
    let groups = [
        ("added", now.keys().filter(|k| !was.contains_key(*k)).collect::<Vec<_>>()),
        ("removed", was.keys().filter(|k| !now.contains_key(*k)).collect()),
        ("changed", now.iter().filter(|(k, v)| was.get(*k).is_some_and(|w| w != *v)).map(|(k, _)| k).collect()),
    ];
    let parts: Vec<_> = groups
        .iter()
        .filter(|(_, names)| !names.is_empty())
        .map(|(label, names)| {
            let shown: Vec<_> = names.iter().take(5).map(|n| n.as_str()).collect();
            let more = if names.len() > 5 { format!(" and {} more", names.len() - 5) } else { String::new() };
            format!("{label} {}{more}", shown.join(", "))
        })
        .collect();
    Ok(Some(format!("{name} changed since it was locked: {}", parts.join("; "))))
}
