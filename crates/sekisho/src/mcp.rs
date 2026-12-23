//! MCP: a static config scan, and a stdio proxy that pins tool definitions and enforces policy.
//!
//! The proxy is the only path between client and server, so if it stops, traffic stops.

use anyhow::{Context, Result, ensure};
use regex::Regex;
use sekisho_core::canon::sha256_hex;
use sekisho_core::finding::Finding;
use sekisho_core::sense::{Channel, Entity, find_entities, scan};
use sekisho_core::{Severity, finding::safe};
use sekisho_guard::{Disposition, Guard, Output, SessionOptions, strings};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

const ENV_KEEP: [&str; 8] = ["PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "USER", "SHELL", "SystemRoot"];
const MAX_LINE: u64 = 20_000_000;

/// Read an mcp.json style file. Nothing is started and nothing is fetched.
pub fn scan_config(path: &Path) -> Vec<Finding> {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r".(?:@|==)v?\d+\.\d+\.\d+").expect("valid pattern"));
    static DIGEST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"@sha256:[0-9a-f]{64}$").expect("valid pattern"));
    static LOOPBACK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^http://(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)").expect("valid pattern"));

    let file = path.display().to_string();
    let unread = |why: String| vec![Finding::new("SEK-MCP-900", "incomplete", Severity::High, file.clone(), 0, why).incomplete()];
    let data: Value = match std::fs::read(path).map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string())) {
        Ok(data) => data,
        Err(e) => return unread(format!("cannot read MCP config: {e}")),
    };
    let Some(servers) = data.get("mcpServers").or(data.get("servers")).and_then(Value::as_object) else {
        return unread("no mcpServers object".into());
    };
    let mut out = Vec::new();
    for (name, server) in servers {
        let mut add =
            |rule, severity, message: &str, fix| out.push(Finding::new(rule, "mcp_config", severity, file.clone(), 0, format!("{name}: {message}")).fix(fix));
        let command = server["command"].as_str().unwrap_or_default();
        let base = Path::new(command).file_stem().and_then(|s| s.to_str()).unwrap_or_default();
        let args: Vec<_> = server["args"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if matches!(base, "sh" | "bash" | "zsh" | "cmd" | "powershell" | "pwsh") {
            add("SEK-MCP-004", Severity::High, "server starts through a shell", "Call the server executable directly.");
        }
        if matches!(base, "npx" | "bunx" | "uvx" | "pipx" | "pnpm" | "yarn" | "docker" | "podman") {
            let container = matches!(base, "docker" | "podman");
            let pinned = args.iter().any(|a| if container { DIGEST.is_match(a) } else { VERSION.is_match(a) });
            if !pinned {
                add(
                    "SEK-MCP-001",
                    Severity::Medium,
                    "the package has no exact version",
                    "Pin an exact version or digest so an update cannot change the server silently.",
                );
            }
        }
        let url = server["url"].as_str().or(server["serverUrl"].as_str()).unwrap_or_default();
        if url.starts_with("http://") && !LOOPBACK.is_match(url) {
            add("SEK-MCP-003", Severity::High, "remote server uses plain HTTP", "Use https.");
        }
        // `"API_KEY": "value"` is only recognisable with its name, so scan the serialised entry as well.
        let whole = server.to_string();
        let secret = strings(server).into_iter().chain([whole.as_str()]).any(|t| find_entities(t).iter().any(|s| s.entity == Some(Entity::Secret)));
        if secret {
            add("SEK-MCP-002", Severity::High, "a credential is written in the config", "Move it to a secret store and rotate it.");
        }
    }
    out
}

/// Tool metadata is instructions to the model, so screen all of it, schema included.
pub fn tool_problem(tool: &Value) -> Option<String> {
    strings(tool)
        .into_iter()
        .flat_map(|text| scan(text, Channel::ToolResult))
        .find(|s| s.is_threat() && s.severity >= Severity::Medium)
        .map(|s| format!("{}: {}", s.rule, s.message))
}

/// At most one message for each side.
#[derive(Default)]
pub struct Routed {
    pub to_server: Option<Value>,
    pub to_client: Option<Value>,
}

impl Routed {
    fn server(m: Value) -> Self {
        Self { to_server: Some(m), to_client: None }
    }

    fn client(m: Value) -> Self {
        Self { to_server: None, to_client: Some(m) }
    }
}

#[derive(Default)]
struct State {
    pins: BTreeMap<String, String>,
    usable: HashSet<String>,
    /// request id -> (method, tool name)
    waiting: HashMap<String, (String, Option<String>)>,
}

/// Message logic, kept apart from process plumbing so it can be tested directly.
pub struct Proxy {
    guard: Guard,
    name: String,
    session: String,
    pins_path: PathBuf,
    pin: bool,
    state: Mutex<State>,
}

fn log(message: &str) {
    eprintln!("sekisho: {}", safe(message, 500));
}

fn error(id: &Value, text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": format!("Sekisho: {text}")}})
}

fn refuse(id: &Value, text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": {"isError": true, "content": [{"type": "text", "text": format!("Sekisho: {text}")}]}})
}

impl Proxy {
    pub fn new(guard: Guard, name: &str, pins_path: &Path, pin: bool) -> Result<Self> {
        let pins = match std::fs::read(pins_path) {
            Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("{} is not a pin file", pins_path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", pins_path.display())),
        };
        let options = SessionOptions { agent: format!("mcp:{name}"), ..Default::default() };
        let session = guard.start_session(None, options, None)?;
        Ok(Self { guard, name: name.into(), session, pins_path: pins_path.into(), pin, state: Mutex::new(State { pins, ..Default::default() }) })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn qualified(&self, tool: &str) -> String {
        format!("mcp.{}.{tool}", self.name)
    }

    pub fn on_client(&self, mut message: Value) -> Result<Routed> {
        if !message.is_object() {
            return Ok(Routed::client(error(&Value::Null, "JSON-RPC batches are not supported")));
        }
        let id = message["id"].clone();
        let method = message["method"].as_str().map(String::from);
        let mut called = None;
        if method.as_deref() == Some("tools/call") {
            let params = &message["params"];
            let args = match &params["arguments"] {
                Value::Null => Map::new(),
                Value::Object(args) => args.clone(),
                _ => return Ok(Routed::client(error(&id, "arguments must be an object"))),
            };
            let (Some(tool), false) = (params["name"].as_str().map(String::from), id.is_null()) else {
                return Ok(Routed::client(error(&id, "malformed tools/call")));
            };
            if !self.state().usable.contains(&tool) {
                return Ok(Routed::client(refuse(&id, &format!("tool {tool:?} is not pinned; list tools and review them first"))));
            }
            let d = self.guard.authorize(&self.session, &self.qualified(&tool), &args, true, None)?;
            let reasons = d.reasons.join("; ");
            if d.disposition == Disposition::Ask {
                let id_text = d.approval_id.unwrap_or_default();
                let text = format!("a person must approve this call: sekisho approvals resolve {id_text}. Then repeat the identical call. {reasons}");
                return Ok(Routed::client(refuse(&id, &text)));
            }
            if !d.allowed() {
                return Ok(Routed::client(refuse(&id, &format!("blocked. {reasons}"))));
            }
            message["params"]["arguments"] = d.value;
            called = Some(tool);
        }
        if let (Some(method), false) = (method, id.is_null()) {
            self.state().waiting.insert(id.to_string(), (method, called));
        }
        Ok(Routed::server(message))
    }

    pub fn on_server(&self, message: Value) -> Result<Routed> {
        if !message.is_object() {
            log("dropped a message that is not an object");
            return Ok(Routed::default());
        }
        if let Some(method) = message["method"].as_str() {
            if message.get("id").is_some_and(|id| !id.is_null()) && method != "ping" {
                // sampling, elicitation and roots let a server drive the client
                log(&format!("refused server request {method}"));
                return Ok(Routed::server(error(&message["id"], &format!("{method} is not allowed"))));
            }
            return Ok(Routed::client(self.screen(message, true)?));
        }
        let Some((method, tool)) = self.state().waiting.remove(&message["id"].to_string()) else {
            log("dropped a response to a request that was never sent");
            return Ok(Routed::default());
        };
        if method == "tools/list" && message["result"].is_object() {
            return Ok(Routed::client(self.list(message)?));
        }
        let internal = tool.is_some_and(|t| matches!(self.guard.policy().tool(&self.qualified(&t)).output, Output::Internal));
        Ok(Routed::client(self.screen(message, internal || method == "initialize")?))
    }

    fn screen(&self, mut message: Value, trusted: bool) -> Result<Value> {
        // Base64 image and audio data is set aside: it is not text, and redaction would corrupt it.
        let mut media = Vec::new();
        for (i, block) in message["result"]["content"].as_array_mut().into_iter().flatten().enumerate() {
            if matches!(block["type"].as_str(), Some("image" | "audio")) && block["data"].is_string() {
                media.push((i, block["data"].take()));
            }
        }
        if !media.is_empty() {
            log(&format!("{} media blocks were not inspected", media.len()));
        }
        let mut body = message.clone();
        if let Some(fields) = body.as_object_mut() {
            fields.retain(|k, _| !matches!(k.as_str(), "jsonrpc" | "id" | "method"));
        }
        let d = self.guard.inspect(&self.session, &body, Channel::ToolResult, trusted, None)?;
        if d.disposition != Disposition::Allow {
            log(&format!("{}: {}", d.disposition.as_str(), d.reasons.join("; ")));
        }
        if let (Some(fields), Value::Object(screened)) = (message.as_object_mut(), d.value) {
            fields.extend(screened);
        }
        for (i, data) in media {
            message["result"]["content"][i]["data"] = data;
        }
        Ok(message)
    }

    fn list(&self, mut message: Value) -> Result<Value> {
        let mut state = self.state();
        let (mut kept, mut added) = (Vec::new(), false);
        for tool in message["result"]["tools"].as_array().into_iter().flatten() {
            let Some(name) = tool["name"].as_str() else { continue };
            let digest = sha256_hex(tool);
            let known = state.pins.get(name);
            let problem = if let Some(problem) = tool_problem(tool) {
                Some(problem)
            } else if known.is_none() && !self.pin {
                Some("not pinned; review it, then run once with --pin".into())
            } else if known.is_some_and(|k| *k != digest) {
                Some("its definition changed since it was pinned; delete its pin to accept it".into())
            } else {
                None
            };
            if let Some(problem) = problem {
                log(&format!("removed tool {name}: {problem}"));
                state.usable.remove(name);
                continue;
            }
            added |= known.is_none();
            state.pins.insert(name.into(), digest);
            state.usable.insert(name.into());
            kept.push(tool.clone());
        }
        if added {
            std::fs::write(&self.pins_path, serde_json::to_string_pretty(&state.pins)? + "\n").context("cannot save pins")?;
        }
        message["result"]["tools"] = kept.into();
        Ok(message)
    }
}

/// One JSON message per line, written whole.
fn send(stream: &Mutex<impl Write>, message: Option<Value>) -> Result<()> {
    if let Some(message) = message {
        let mut stream = stream.lock().unwrap_or_else(PoisonError::into_inner);
        stream.write_all((message.to_string() + "\n").as_bytes())?;
        stream.flush()?;
    }
    Ok(())
}

fn pump(source: impl Read, mut each: impl FnMut(Value) -> Result<()>) -> Result<()> {
    let mut source = BufReader::new(source);
    let mut line = Vec::new();
    loop {
        line.clear();
        if source.by_ref().take(MAX_LINE + 1).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        ensure!(line.len() as u64 <= MAX_LINE, "message too large");
        if line.trim_ascii().is_empty() {
            continue;
        }
        match serde_json::from_slice(&line) {
            Ok(message) => each(message)?,
            Err(_) => log("dropped a line that is not JSON"),
        }
    }
}

pub fn run_proxy(proxy: Proxy, command: &[String], env_names: &[String]) -> Result<i32> {
    let (program, args) = command.split_first().context("give the server command after --")?;
    let keep = ENV_KEEP.iter().copied().chain(env_names.iter().map(String::as_str));
    let env: Vec<_> = keep.filter_map(|k| Some((k, std::env::var_os(k)?))).collect();
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot start {program}"))?;
    let output = child.stdout.take().context("server has no stdout")?;
    let (proxy, input) = (Arc::new(proxy), Arc::new(Mutex::new(child.stdin.take())));
    let client = Arc::new(Mutex::new(std::io::stdout()));

    let to_server = |input: &Mutex<Option<std::process::ChildStdin>>, message: Option<Value>| -> Result<()> {
        let mut input = input.lock().unwrap_or_else(PoisonError::into_inner);
        match (input.as_mut(), message) {
            (Some(stream), Some(message)) => Ok(stream.write_all((message.to_string() + "\n").as_bytes()).and_then(|()| stream.flush())?),
            _ => Ok(()),
        }
    };
    {
        let (proxy, input, client) = (proxy.clone(), input.clone(), client.clone());
        std::thread::spawn(move || {
            let result = pump(std::io::stdin(), |message| {
                let routed = proxy.on_client(message)?;
                to_server(&input, routed.to_server)?;
                send(&client, routed.to_client)
            });
            if let Err(e) = result {
                log(&format!("client side stopped: {e:#}"));
            }
            input.lock().unwrap_or_else(PoisonError::into_inner).take(); // closing stdin tells the server to exit
        });
    }
    let result = pump(output, |message| {
        let routed = proxy.on_server(message)?;
        to_server(&input, routed.to_server)?;
        send(&client, routed.to_client)
    });
    if result.is_err() {
        let _ = child.kill(); // an unscreened stream must not continue
    }
    let status = child.wait()?;
    result?;
    Ok(status.code().unwrap_or(1))
}
