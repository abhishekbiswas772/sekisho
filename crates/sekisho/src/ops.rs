//! Day-to-day commands: `status`, `policy pull`, `policy rollback`, and the audit log in the formats of other systems.

use anyhow::{Context, Result, ensure};
use sekisho_core::finding::safe;
use sekisho_guard::{Guard, Policy, signed};
use sekisho_p2x::{Skips, left_out};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub fn status(guard: &Guard) -> Result<i32> {
    println!("sekisho {}  state {}", env!("CARGO_PKG_VERSION"), guard.dir().display());
    println!("paused: {}", if guard.pause_file().exists() { "a pause is set; `sekisho resume` ends it" } else { "no" });
    let pending = guard.pending()?;
    println!("waiting approvals: {}", pending.len());
    let mut sessions: BTreeMap<String, (usize, BTreeMap<String, usize>, String)> = BTreeMap::new();
    for entry in guard.audit_entries(None)? {
        let one = sessions.entry(entry["x_session"].as_str().unwrap_or_default().into()).or_default();
        one.0 += 1;
        if let Some(decision) = entry["x_sekisho"]["decision"].as_str() {
            *one.1.entry(decision.into()).or_default() += 1;
        }
        one.2 = entry["timestamp"].as_str().unwrap_or_default().into();
    }
    println!("sessions: {}", sessions.len());
    let mut latest: Vec<_> = sessions.into_iter().collect();
    latest.sort_by(|a, b| b.1.2.cmp(&a.1.2));
    for (id, (entries, decisions, last)) in latest.into_iter().take(10) {
        let decisions: Vec<_> = decisions.into_iter().map(|(name, n)| format!("{n} {}", safe(&name, 40))).collect();
        println!("  {}  {}  {entries} entries  {}", safe(&last, 40), safe(&id, 60), decisions.join(", "));
    }
    let problems = guard.verify_audit()?;
    println!("audit log: {}", if problems.is_empty() { "intact".into() } else { format!("{} problems; run `sekisho audit verify`", problems.len()) });
    Ok(i32::from(!problems.is_empty()))
}

/// Size and time of every file that a scan reads by default.
fn state_of(root: &Path) -> Vec<(PathBuf, u64, Option<std::time::SystemTime>)> {
    let entries = walkdir::WalkDir::new(root).sort_by_file_name().into_iter();
    let entries = entries.filter_entry(|e| e.depth() == 0 || e.file_name() != ".git" && !(e.file_type().is_dir() && left_out(e.path(), Skips::Default)));
    let files = entries.flatten().filter(|e| e.file_type().is_file());
    files.filter_map(|e| e.metadata().ok().map(|m| (e.path().to_path_buf(), m.len(), m.modified().ok()))).collect()
}

/// shortcut: looks at the whole tree every two seconds, use file events if that is too slow for a large project
pub fn watch(root: &Path) -> Result<i32> {
    ensure!(root.is_dir(), "{} is not a folder", root.display());
    let exe = std::env::current_exe()?;
    let mut seen = None;
    loop {
        let now = state_of(root);
        if seen.as_ref() != Some(&now) {
            // --no-report, because a report in the project would be the next change.
            std::process::Command::new(&exe).args(["scan", "all", "--no-report", "--"]).arg(root).status()?;
            println!("watching {}", root.display());
            seen = Some(now);
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn previous(file: &Path) -> PathBuf {
    PathBuf::from(format!("{}.previous", file.display()))
}

/// Downloads a signed policy, checks it, and replaces the file. The key is never taken from the download.
pub fn pull(url: &str, output: &Path) -> Result<i32> {
    ensure!(url.starts_with("https://"), "the address must start with https://");
    let config = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(60))).https_only(true).build();
    let mut answer = ureq::Agent::new_with_config(config).get(url).call().context("cannot download the policy")?;
    let text = answer.body_mut().with_config().limit(5_000_000).read_to_string().context("cannot download the policy")?;
    replace(&text, output, &trusted()?)
}

fn trusted() -> Result<String> {
    std::env::var("SEKISHO_POLICY_KEY").context("set SEKISHO_POLICY_KEY to the fingerprint of the key you trust")
}

fn replace(text: &str, output: &Path, keys: &str) -> Result<i32> {
    ensure!(output.to_string_lossy().ends_with(".signed.json"), "name the output FILE.signed.json, so that it is never read as an unsigned policy");
    let (policy, signed_at) = signed::open_policy(text, keys).map_err(anyhow::Error::msg)?;
    let version = Policy::from_yaml(&policy, output.parent().unwrap_or(Path::new(".")))?.version().to_string();
    if output.exists() {
        let old = std::fs::read_to_string(output)?;
        if old == text {
            println!("no change, version {version}");
            return Ok(0);
        }
        // Whoever controls the server could otherwise bring back a weaker policy that was once signed.
        let known = serde_json::from_str::<Value>(&old).ok().and_then(|v| v["content"]["signed_at"].as_str().map(String::from)).unwrap_or_default();
        ensure!(signed_at > known, "the downloaded policy is not newer than the one here; nothing was changed");
        write(&previous(output), &old)?;
    }
    write(output, text)?;
    println!("policy version {version}: {}", output.display());
    Ok(0)
}

/// Swaps the policy with the one before it, so a second call goes forward again. The older one must still be valid.
pub fn rollback(output: &Path) -> Result<i32> {
    let before = previous(output);
    let old = std::fs::read_to_string(&before).with_context(|| format!("there is no earlier policy at {}", before.display()))?;
    let (policy, _) = signed::open_policy(&old, &trusted()?).map_err(anyhow::Error::msg)?;
    let version = Policy::from_yaml(&policy, output.parent().unwrap_or(Path::new(".")))?.version().to_string();
    let now = std::fs::read_to_string(output)?;
    write(output, &old)?;
    write(&before, &now)?;
    println!("back to policy version {version}");
    Ok(0)
}

/// In one step, so that a guard never reads half a file.
fn write(path: &Path, text: &str) -> Result<()> {
    let folder = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(folder).with_context(|| format!("cannot write to {}", folder.display()))?;
    std::io::Write::write_all(&mut file, text.as_bytes())?;
    file.persist(path).with_context(|| format!("cannot replace {}", path.display()))?;
    Ok(())
}

fn milliseconds(entry: &Value) -> i64 {
    let time = entry["timestamp"].as_str().and_then(|t| time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok());
    time.map_or(0, |t| (t.unix_timestamp_nanos() / 1_000_000) as i64)
}

fn severity(entry: &Value) -> (u8, u8, &'static str) {
    match entry["x_sekisho"]["decision"].as_str() {
        Some("deny" | "rejected") => (3, 13, "WARN"),
        Some("ask" | "modify") => (2, 10, "INFO2"),
        _ => (1, 9, "INFO"),
    }
}

/// OpenTelemetry logs as OTLP JSON, in one document. The entries hold codes and hashes, never content.
pub fn otel(entries: &[Value]) -> Value {
    let text = |v: &Value| json!({"stringValue": v.as_str().map_or_else(|| v.to_string(), String::from)});
    let records: Vec<_> = entries
        .iter()
        .map(|e| {
            let (_, number, name) = severity(e);
            let mut attributes =
                vec![json!({"key": "session.id", "value": text(&e["x_session"])}), json!({"key": "sekisho.entry_hash", "value": text(&e["entry_hash"])})];
            attributes.extend(e["x_sekisho"].as_object().into_iter().flatten().map(|(k, v)| json!({"key": format!("sekisho.{k}"), "value": text(v)})));
            json!({"timeUnixNano": (milliseconds(e) * 1_000_000).to_string(), "severityNumber": number, "severityText": name,
                "body": text(&e["step_type"]), "attributes": attributes})
        })
        .collect();
    let resource = json!({"attributes": [{"key": "service.name", "value": {"stringValue": "sekisho"}}]});
    let scope = json!({"name": "sekisho.audit", "version": env!("CARGO_PKG_VERSION")});
    json!({"resourceLogs": [{"resource": resource, "scopeLogs": [{"scope": scope, "logRecords": records}]}]})
}

/// One OCSF API Activity event (class 6003).
pub fn ocsf(entry: &Value) -> Value {
    let facts = &entry["x_sekisho"];
    let denied = matches!(facts["decision"].as_str(), Some("deny" | "ask" | "rejected"));
    json!({
        "class_uid": 6003, "category_uid": 6, "activity_id": 99, "activity_name": "Tool call decision", "type_uid": 600_399,
        "time": milliseconds(entry), "severity_id": severity(entry).0, "status_id": if denied { 2 } else { 1 }, "status_detail": facts["decision"],
        "metadata": {"version": "1.3.0", "uid": entry["step_id"], "product": {"name": "sekisho", "vendor_name": "sekisho", "version": env!("CARGO_PKG_VERSION")}},
        "actor": {"session": {"uid": entry["x_session"]}},
        "api": {"operation": facts["tool"].as_str().or(entry["step_type"].as_str()).unwrap_or("unknown")},
        "src_endpoint": {"name": "localhost"},
        "unmapped": {"entry_hash": entry["entry_hash"], "sekisho": facts},
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pulled_policy_must_be_signed_newer_and_can_be_undone() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("p.signed.json");
        let sign = |text: &str| {
            std::thread::sleep(Duration::from_millis(3)); // the time of signing has milliseconds
            signed::sign_policy(text, None, dir.path()).unwrap()
        };
        let (one, two) = (sign("version: 1"), sign("version: 1\ntrifecta: deny"));
        let key = one.key_fingerprint.clone();
        let text = |s: &signed::Signed| serde_json::to_string(s).unwrap();
        replace(&text(&one), &file, &key).unwrap();
        replace(&text(&two), &file, &key).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text(&two));
        assert_eq!(std::fs::read_to_string(previous(&file)).unwrap(), text(&one));
        assert!(replace(&text(&one), &file, &key).unwrap_err().to_string().contains("not newer"));
        assert!(replace(&text(&sign("version: 1")), &file, &"0".repeat(64)).is_err(), "another key");
        assert!(replace(&text(&sign("version: 9")), &file, &key).is_err(), "signed, but not a policy that loads");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text(&two), "a refusal changes nothing");
        assert!(pull("http://example.com/p", &file).is_err());
    }

    #[test]
    fn audit_entries_become_otel_and_ocsf() {
        let entry = json!({"entry_hash": "ab", "step_id": "i", "step_type": "steps/toolCallRequest", "timestamp": "2026-12-25T04:33:56.192Z", "x_session": "s",
            "x_sekisho": {"decision": "deny", "tool": "Bash", "codes": ["denied"]}});
        let record = otel(std::slice::from_ref(&entry))["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0].clone();
        assert_eq!((record["timeUnixNano"].as_str(), &record["severityText"]), (Some("1798173236192000000"), &json!("WARN")));
        let event = ocsf(&entry);
        assert_eq!((&event["time"], &event["status_id"], &event["api"]["operation"]), (&json!(1_798_173_236_192_i64), &json!(2), &json!("Bash")));
    }
}
