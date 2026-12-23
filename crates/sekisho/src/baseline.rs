//! Findings that were accepted earlier. They stay visible, but only new ones count.

use anyhow::{Context, Result, ensure};
use sekisho_core::Severity;
use sekisho_core::canon::sha256_hex;
use sekisho_core::finding::{Finding, safe};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct Options {
    /// Show findings listed in this file as known; only others count for the exit code. Review changes to the file like code
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
    /// Record the current findings in this file, replacing it
    #[arg(long, value_name = "FILE", conflicts_with = "baseline")]
    write_baseline: Option<PathBuf>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Baseline {
    version: u32,
    findings: Vec<Entry>,
}

/// Only `fingerprint` and `count` are compared; the rest is for the person who reviews the file.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    fingerprint: String,
    /// How often it occurs, so that a second copy of a known problem is new.
    count: usize,
    rule: String,
    severity: Severity,
    path: String,
    text: String,
}

/// None for a finding that a baseline must not hide: something unread, or a skill that does not match its lockfile.
fn entry(root: &Path, f: &Finding) -> Option<Entry> {
    if f.incomplete || f.category == "lockfile" || f.severity == Severity::Info {
        return None;
    }
    let path = Path::new(&f.path).strip_prefix(root).unwrap_or(Path::new(&f.path));
    let path = path.strip_prefix(".").unwrap_or(path).to_string_lossy().into_owned();
    let text = if f.evidence.is_empty() { &f.message } else { &f.evidence }.split_whitespace().collect::<Vec<_>>().join(" ");
    // With the severity: the same text can become more serious.
    let fingerprint = sha256_hex(&json!([f.rule, f.severity, path, text]));
    Some(Entry { fingerprint, count: 1, rule: f.rule.into(), severity: f.severity, path: safe(&path, 300), text: safe(&text, 300) })
}

impl Options {
    /// Marks the known findings and returns the entries that no longer occur.
    pub fn apply(&self, root: &Path, findings: &mut [Finding]) -> Result<Vec<Entry>> {
        let mut left: BTreeMap<String, Entry> = BTreeMap::new();
        if let Some(path) = &self.write_baseline {
            for new in findings.iter().filter_map(|f| entry(root, f)) {
                left.entry(new.fingerprint.clone()).and_modify(|e| e.count += 1).or_insert(new);
            }
            let mut list: Vec<_> = left.values().cloned().collect();
            list.sort_by(|a, b| (&a.path, &a.rule, &a.fingerprint).cmp(&(&b.path, &b.rule, &b.fingerprint)));
            crate::write_plain(path, &(serde_json::to_string_pretty(&Baseline { version: 1, findings: list })? + "\n"))?;
            eprintln!("baseline: wrote {} entries to {}", left.len(), path.display());
        } else if let Some(path) = &self.baseline {
            let text = std::fs::read_to_string(path).with_context(|| format!("cannot read the baseline {}", path.display()))?;
            let file: Baseline = serde_json::from_str(&text).with_context(|| format!("{} is not a baseline", path.display()))?;
            ensure!(file.version == 1, "{}: unsupported baseline version {}", path.display(), file.version);
            left = file.findings.into_iter().map(|e| (e.fingerprint.clone(), e)).collect();
        } else {
            return Ok(Vec::new());
        }
        let mut known = 0;
        for f in findings.iter_mut() {
            if let Some(e) = entry(root, f).and_then(|e| left.get_mut(&e.fingerprint)).filter(|e| e.count > 0) {
                e.count -= 1;
                f.known = true;
                known += 1;
            }
        }
        let gone: Vec<_> = left.into_values().filter(|e| e.count > 0).collect();
        let skipped = findings.iter().filter(|f| f.incomplete).count();
        eprintln!("baseline: {known} known, {} no longer occur, {skipped} could not be scanned and are never known", gone.len());
        for e in &gone {
            eprintln!("  gone: {} {} {}", safe(&e.rule, 40), safe(&e.path, 300), safe(&e.text, 160));
        }
        Ok(gone)
    }
}
