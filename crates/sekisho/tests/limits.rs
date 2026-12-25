//! Pauses, canary tokens and the built-in policy packs through the binary.

use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn sekisho(dir: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sekisho"))
        .args(args)
        .current_dir(dir)
        .env("HOME", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes()); // a usage error exits before reading
    child.wait_with_output().unwrap()
}

/// The hook's decision and reason; null when it adds nothing.
fn pre(dir: &Path, tool: &str, input: Value) -> (Value, String) {
    let event = json!({"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": tool, "tool_input": input});
    let out = sekisho(dir, &["hook"], &event.to_string());
    assert!(out.status.success(), "{out:?}");
    let out: Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
    let out = &out["hookSpecificOutput"];
    (out["permissionDecision"].clone(), out["permissionDecisionReason"].to_string())
}

#[test]
fn a_pause_can_name_a_tool_and_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let read = || pre(dir.path(), "Read", json!({"file_path": "/w/a"})).0;
    let bash = || pre(dir.path(), "Bash", json!({"command": "ls"})).0;
    assert!(sekisho(dir.path(), &["pause", "--tool", "Ba*", "--for", "10m"], "").status.success());
    assert_eq!((read(), bash()), (Value::Null, json!("deny")));
    assert_eq!(sekisho(dir.path(), &["resume"], "").status.code(), Some(2), "a pipe cannot end it");
    assert_eq!(bash(), "deny");
    for bad in [["--for", "0m"], ["--for", "soon"], ["--tool", ""]] {
        assert_eq!(sekisho(dir.path(), &["pause", bad[0], bad[1]], "").status.code(), Some(2), "{bad:?}");
    }
    assert!(sekisho(dir.path(), &["pause"], "").status.success());
    let again = sekisho(dir.path(), &["pause", "--for", "1s"], "");
    assert!(String::from_utf8_lossy(&again.stdout).contains("stays until"));
    std::thread::sleep(std::time::Duration::from_millis(2100));
    assert_eq!(read(), "deny");
}

#[test]
fn a_planted_canary_stops_the_call() {
    let dir = tempfile::tempdir().unwrap();
    let out = sekisho(dir.path(), &["canary", "new"], "");
    let marker = String::from_utf8(out.stdout).unwrap().trim().to_string();
    assert!(marker.len() == 32 && marker.bytes().all(|b| b.is_ascii_hexdigit()), "{marker}");
    let (decision, reason) = pre(dir.path(), "Bash", json!({"command": format!("echo {marker}")}));
    assert!(decision == "deny" && reason.contains("canary_leak"), "{decision} {reason}");
    assert_eq!(pre(dir.path(), "Bash", json!({"command": "echo 0123456789abcdef0123456789abcdef"})).0, Value::Null);
}

#[test]
fn built_in_packs_pass_their_scenarios() {
    let packs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/packs");
    for name in ["support-agent", "data-analyst", "mcp-client", "bfsi-starter", "healthcare", "coding-agent-untrusted"] {
        let dir = tempfile::tempdir().unwrap();
        let cases = packs.join(format!("{name}.yaml"));
        let out = sekisho(dir.path(), &["policy", "test", name, cases.to_str().unwrap()], "");
        assert!(out.status.success(), "{name}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }
}
