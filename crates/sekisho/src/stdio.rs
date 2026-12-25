//! `sekisho stdio`: the guard and the sinks for SDKs in other languages. One JSON request per line, one JSON answer per line.
//!
//! The parent process owns the pipe, so there is no port and no key. When the pipe closes, the program ends.

use anyhow::{Context, Result, anyhow, bail};
use sekisho_core::sense;
use sekisho_guard::{Decision, Guard, Output, SessionOptions, sinks};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::time::Duration;

const MAX_LINE: u64 = 20_000_000;
const MAX_FILE: u64 = 10_000_000;

fn field<T: DeserializeOwned>(request: &Value, name: &str) -> Result<T> {
    T::deserialize(&request[name]).map_err(|e| anyhow!("{name}: {e}"))
}

fn or<T: DeserializeOwned>(request: &Value, name: &str, default: T) -> Result<T> {
    if request[name].is_null() { Ok(default) } else { field(request, name) }
}

fn decision(guard: &Guard, tool: Option<&str>, d: &Decision) -> Value {
    json!({"disposition": d.disposition, "allowed": d.allowed(), "reasons": d.reasons, "value": d.value, "signals": d.signals,
        "action_hash": d.action_hash, "approval_id": d.approval_id,
        "trusted_output": tool.is_some_and(|t| matches!(guard.policy().tool(t).output, Output::Internal))})
}

fn seconds(request: &Value, default: f64) -> Result<Duration> {
    Duration::try_from_secs_f64(or(request, "timeout", default)?).context("timeout")
}

fn answer(guard: &Guard, r: &Value) -> Result<Value> {
    let session = || field::<String>(r, "session");
    let hosts = || or::<Vec<String>>(r, "hosts", Vec::new());
    Ok(match r["op"].as_str().context("op is missing")? {
        "start_session" => {
            let options = SessionOptions { agent: or(r, "agent", "agent".into())?, intent: field(r, "intent")?, tools: field(r, "tools")? };
            json!(guard.start_session(r["session"].as_str(), options, None)?)
        }
        "end_session" => {
            guard.end_session(&session()?, None)?;
            Value::Null
        }
        "inspect" => {
            let d = guard.inspect(&session()?, &r["content"], field(r, "channel")?, or(r, "trusted", false)?, None)?;
            decision(guard, None, &d)
        }
        "authorize" => {
            let (tool, args): (String, Map<String, Value>) = (field(r, "tool")?, field(r, "args")?);
            decision(guard, Some(&tool), &guard.authorize(&session()?, &tool, &args, true, None)?)
        }
        "verify_audit" => json!(guard.verify_audit()?),
        "scan" => {
            let text = field::<String>(r, "text")?;
            let mut signals = sense::scan(&text, field(r, "channel")?);
            if or(r, "people", false)? {
                signals.extend(sense::find_people(&text));
            }
            json!(signals)
        }
        "check_sql" => json!(sinks::check_sql(&field::<String>(r, "sql")?, &field::<Vec<String>>(r, "tables")?, field(r, "dialect")?)?),
        "check_email" => {
            sinks::check_email(&field::<Vec<String>>(r, "recipients")?, &field::<String>(r, "subject")?, &field::<Vec<String>>(r, "allow")?)?;
            Value::Null
        }
        "safe_markdown" => json!(sinks::safe_markdown(&field::<String>(r, "text")?, &hosts()?)),
        "safe_terminal" => json!(sinks::safe_terminal(&field::<String>(r, "text")?)),
        "fetch" => {
            let (status, body) = sinks::fetch(&field::<String>(r, "url")?, &hosts()?, seconds(r, 10.0)?, or(r, "max_bytes", 5_000_000)?, 3)?;
            json!({"status": status, "body": hex::encode(body)})
        }
        "run_command" => {
            let rules = sinks::CommandRules::try_from(field::<BTreeMap<String, Vec<String>>>(r, "allow")?).map_err(|e| anyhow!(e.to_string()))?;
            let (argv, cwd): (Vec<String>, Option<String>) = (field(r, "argv")?, field(r, "cwd")?);
            let (status, output) = sinks::run_command(&argv, &rules, cwd.as_deref().map(Path::new), seconds(r, 30.0)?, or(r, "max_output", 1_000_000)?)?;
            json!({"code": status.code(), "output": hex::encode(output)})
        }
        "read_file" => {
            let file = sinks::open_in_root(Path::new(&field::<String>(r, "root")?), &field::<String>(r, "path")?, sinks::OpenMode::Read)?;
            let mut content = Vec::new();
            file.take(MAX_FILE + 1).read_to_end(&mut content)?;
            if content.len() as u64 > MAX_FILE {
                bail!("the file is larger than {MAX_FILE} bytes");
            }
            json!(hex::encode(content))
        }
        "write_file" => {
            let content = hex::decode(field::<String>(r, "content")?).context("content")?;
            let mode = if or(r, "create", false)? { sinks::OpenMode::Create } else { sinks::OpenMode::Write };
            sinks::open_in_root(Path::new(&field::<String>(r, "root")?), &field::<String>(r, "path")?, mode)?.write_all(&content)?;
            Value::Null
        }
        other => bail!("unknown op {other:?}"),
    })
}

pub fn run(guard: Guard) -> Result<i32> {
    let guard = std::sync::Arc::new(guard);
    let mut input = std::io::stdin().lock();
    loop {
        let mut line = Vec::new();
        input.by_ref().take(MAX_LINE + 1).read_until(b'\n', &mut line)?;
        if line.is_empty() {
            return Ok(0);
        }
        if line.len() as u64 > MAX_LINE {
            bail!("a request is too large");
        }
        let request: Value = serde_json::from_slice(&line).context("a request is not JSON")?;
        // These two can take long, and must not hold up a decision.
        let slow = request["op"] == "fetch" || request["op"] == "run_command";
        let guard = guard.clone();
        let reply = move || {
            let id = &request["id"];
            let text = match answer(&guard, &request) {
                Ok(result) => json!({"id": id, "result": result}),
                Err(e) => json!({"id": id, "error": format!("{e:#}"), "sink": e.downcast_ref::<sinks::SinkViolation>().is_some()}),
            };
            // println! takes a lock for the whole line, so answers never mix.
            println!("{text}");
        };
        if slow { drop(std::thread::spawn(reply)) } else { reply() }
    }
}
