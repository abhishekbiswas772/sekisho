//! MCP: a static config scan, and a stdio proxy that pins tool definitions and enforces policy.
//!
//! The proxy is the only path between client and server, so if it stops, traffic stops.

use crate::jail;
use anyhow::{Context, Result, ensure};
use regex::Regex;
use sekisho_core::canon::sha256_hex;
use sekisho_core::finding::Finding;
use sekisho_core::sense::{Channel, Entity, find_entities, scan};
use sekisho_core::{Severity, finding::safe};
use sekisho_guard::{Disposition, Guard, GuardError, Output, SessionOptions, strings};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

const ENV_KEEP: [&str; 8] = ["PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "USER", "SHELL", "SystemRoot"];
const MAX_LINE: u64 = 20_000_000;

/// The servers in an mcp.json style file, by name.
pub fn read_config(path: &Path) -> Result<Vec<(String, Value)>, String> {
    let read = std::fs::read(path).map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()));
    let data: Value = read.map_err(|e| format!("cannot read MCP config: {e}"))?;
    let groups: Vec<_> = ["mcpServers", "servers"].iter().filter_map(|k| data.get(k)).collect();
    if groups.is_empty() || groups.iter().any(|g| !g.is_object()) {
        return Err("no mcpServers object".into());
    }
    Ok(groups.into_iter().filter_map(Value::as_object).flatten().map(|(name, server)| (name.clone(), server.clone())).collect())
}

/// The program that a server entry starts, by its lowercase stem, and its arguments.
pub fn launch(server: &Value) -> (String, Vec<&str>) {
    let mut words: Vec<_> = server["command"].as_str().into_iter().collect();
    words.extend(server["args"].as_array().into_iter().flatten().filter_map(Value::as_str));
    let stem = |word: &str| Path::new(word).file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_lowercase();
    // `env A=b bash -c ...` runs bash
    while words.first().is_some_and(|w| stem(w) == "env") {
        let program = words.iter().skip(1).position(|w| !w.starts_with('-') && !w.contains('='));
        words.drain(..program.map_or(words.len(), |i| i + 1));
    }
    let program = words.first().map(|w| stem(w)).unwrap_or_default();
    (program, words.split_off(words.len().min(1)))
}

/// The packages or the image that the program downloads, as far as they can be told, and whether all have an exact version.
/// None for a program that downloads nothing.
pub fn fetched<'a>(program: &str, args: &[&'a str]) -> Option<(Vec<&'a str>, bool)> {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^.+(?:@|==)v?\d+\.\d+\.\d+[\w.+-]*$").expect("valid pattern"));
    static DIGEST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"@sha256:[0-9a-f]{64}$").expect("valid pattern"));
    match program {
        "npx" | "bunx" | "uvx" | "pipx" | "pnpm" | "yarn" => {
            let found = packages(args);
            let pinned = found.as_ref().is_some_and(|p| p.iter().all(|p| VERSION.is_match(p)));
            Some((found.unwrap_or_default(), pinned))
        }
        "docker" | "podman" => Some((image(args).into_iter().collect(), args.iter().any(|a| DIGEST.is_match(a)))),
        _ => None,
    }
}

/// The image of `docker run`. None when an unknown option makes that unclear: its value could be a secret.
fn image<'a>(args: &[&'a str]) -> Option<&'a str> {
    let mut args = args.iter().copied().skip_while(|a| *a == "container");
    args.next().filter(|a| *a == "run")?;
    while let Some(arg) = args.next() {
        match arg {
            "-i" | "-t" | "-it" | "-ti" | "-d" | "--rm" | "--init" | "--interactive" | "--tty" | "--read-only" | "--privileged" => {}
            "-e" | "--env" | "--env-file" | "-v" | "--volume" | "--mount" | "--name" | "--network" | "--net" | "-p" | "--publish" | "-w" | "--workdir"
            | "-u" | "--user" | "--platform" | "--entrypoint" | "--pull" | "--add-host" => drop(args.next()?),
            _ if arg.starts_with("--") && arg.contains('=') => {}
            _ if arg.starts_with('-') => return None,
            _ => return Some(arg),
        }
    }
    None
}

/// Read an mcp.json style file. Nothing is started and nothing is fetched.
pub fn scan_config(path: &Path) -> Vec<Finding> {
    static LOOPBACK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^http://(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)").expect("valid pattern"));

    let file = path.display().to_string();
    if let Some(tools) = saved_tools(path) {
        return scan_tools(&file, &tools);
    }
    let servers = match read_config(path) {
        Ok(servers) => servers,
        Err(why) => return vec![Finding::new("SEK-MCP-900", "incomplete", Severity::High, file, 0, why).incomplete()],
    };
    let mut out = Vec::new();
    for (name, server) in &servers {
        let mut add =
            |rule, severity, message: &str, fix| out.push(Finding::new(rule, "mcp_config", severity, file.clone(), 0, format!("{name}: {message}")).fix(fix));
        let (program, args) = launch(server);
        if matches!(&*program, "sh" | "bash" | "zsh" | "cmd" | "powershell" | "pwsh") {
            add("SEK-MCP-004", Severity::High, "server starts through a shell", "Call the server executable directly.");
        }
        if fetched(&program, &args).is_some_and(|(_, pinned)| !pinned) {
            add(
                "SEK-MCP-001",
                Severity::Medium,
                "the package has no exact version",
                "Pin an exact version or digest so an update cannot change the server silently.",
            );
        }
        let url = server["url"].as_str().or(server["serverUrl"].as_str()).unwrap_or_default();
        let url = url.trim().to_lowercase();
        if url.starts_with("http://") && !LOOPBACK.is_match(&url) {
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

/// The tools in a saved answer to `tools/list`, with or without its envelope. None for any other file.
fn saved_tools(path: &Path) -> Option<Vec<Value>> {
    let data: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    if data.get("mcpServers").is_some() || data.get("servers").is_some() {
        return None;
    }
    [&data["result"]["tools"], &data["tools"]].into_iter().find_map(Value::as_array).cloned()
}

/// What the proxy checks when it lists tools, before the server is used.
pub fn scan_tools(file: &str, tools: &[Value]) -> Vec<Finding> {
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    for tool in tools {
        let Some(name) = tool["name"].as_str() else {
            out.push(Finding::new("SEK-MCP-900", "incomplete", Severity::High, file, 0, "a tool has no name").incomplete());
            continue;
        };
        if let Some(problem) = tool_problem(tool) {
            let finding =
                Finding::new("SEK-MCP-005", "mcp_tool", Severity::High, file, 0, format!("{name}: the definition is an attack on the model: {problem}"));
            out.push(finding.fix("Do not use this server."));
        }
        if !seen.insert(name.to_lowercase()) {
            let finding = Finding::new(
                "SEK-MCP-006",
                "mcp_tool",
                Severity::High,
                file,
                0,
                format!("{name}: two tools have this name, so one can stand in for the other"),
            );
            out.push(finding.fix("Ask the author for distinct names, or do not use this server."));
        }
    }
    out
}

/// The packages a runner such as npx installs. None when an unknown option makes that unclear.
fn packages<'a>(args: &[&'a str]) -> Option<Vec<&'a str>> {
    let mut found = Vec::new();
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        match arg {
            "-y" | "--yes" | "-q" | "--quiet" | "--bun" | "dlx" | "exec" | "run" | "tool" | "x" | "--" => {}
            "-p" | "--package" | "--from" | "--with" | "--spec" => found.push(args.next()?),
            "--python" => drop(args.next()?),
            _ if arg.starts_with('-') => match arg.split_once('=') {
                Some(("--package" | "--from" | "--with" | "--spec", package)) => found.push(package),
                Some(("--python", _)) => {}
                _ => return None,
            },
            // With --package or --from the first word names the program, not a package.
            _ => {
                if found.is_empty() {
                    found.push(arg);
                }
                return Some(found);
            }
        }
    }
    (!found.is_empty()).then_some(found)
}

/// Requests that carry no arguments worth judging. Everything else needs a policy decision.
const OPEN_METHODS: &[&str] = &["initialize", "ping", "tools/list", "resources/list", "resources/templates/list", "prompts/list", "logging/setLevel"];
/// Pin of the server's own instructions. The space keeps it apart from tool names.
const INSTRUCTIONS: &str = "server instructions";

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
    prefix: String,
    name: String,
    session: String,
    pins_path: PathBuf,
    pin: bool,
    state: Mutex<State>,
}

pub fn log(message: &str) {
    eprintln!("sekisho: {}", safe(message, 500));
}

pub fn error(id: &Value, text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": format!("Sekisho: {text}")}})
}

fn refuse(id: &Value, text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": {"isError": true, "content": [{"type": "text", "text": format!("Sekisho: {text}")}]}})
}

fn read_pins(path: &Path) -> Result<BTreeMap<String, String>> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("{} is not a pin file", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

impl Proxy {
    /// Proxies given the same session share its taint; without one, each proxy has its own.
    pub fn new(guard: Guard, name: &str, pins_path: &Path, pin: bool, session: Option<&str>) -> Result<Self> {
        let pins = read_pins(pins_path)?;
        let options = SessionOptions { agent: format!("mcp:{name}"), ..Default::default() };
        let session = match (guard.start_session(session, options, None), session) {
            (Err(GuardError::SessionExists), Some(id)) => id.into(),
            (started, _) => started?,
        };
        Ok(Self {
            guard,
            prefix: "mcp".into(),
            name: name.into(),
            session,
            pins_path: pins_path.into(),
            pin,
            state: Mutex::new(State { pins, ..Default::default() }),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn qualified(&self, tool: &str) -> String {
        format!("{}.{}.{tool}", self.prefix, self.name)
    }

    /// Another first part for the names that the policy sees.
    pub fn under(mut self, prefix: &str) -> Self {
        self.prefix = prefix.into();
        self
    }

    /// Whether this request was still without an answer. A late one is then dropped.
    pub fn forget(&self, id: &Value) -> bool {
        self.state().waiting.remove(&id.to_string()).is_some()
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
            if let Some(meta) = message["params"].get_mut("_meta").and_then(Value::as_object_mut) {
                meta.retain(|k, _| k == "progressToken"); // nothing else in it was judged
            }
            called = Some(tool);
        } else if let Some(method) = method.as_deref().filter(|m| !OPEN_METHODS.contains(m)) {
            if id.is_null() {
                let known = method.starts_with("notifications/");
                return Ok(if known { Routed::server(message) } else { Routed::default() });
            }
            let mut args = match &message["params"] {
                Value::Null => Map::new(),
                Value::Object(args) => args.clone(),
                _ => return Ok(Routed::client(error(&id, "params must be an object"))),
            };
            args.remove("_meta");
            let d = self.guard.authorize(&self.session, &self.qualified(method), &args, true, None)?;
            let reasons = d.reasons.join("; ");
            if d.disposition == Disposition::Ask {
                let id_text = d.approval_id.unwrap_or_default();
                return Ok(Routed::client(error(&id, &format!("a person must approve this: sekisho approvals resolve {id_text}. {reasons}"))));
            }
            if !d.allowed() {
                return Ok(Routed::client(error(&id, &format!("blocked. {reasons}"))));
            }
            message["params"] = d.value;
            called = Some(method.into());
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
        if message.get("method").is_some() && (message.get("result").is_some() || message.get("error").is_some()) {
            log("dropped a message that is both a request and a response");
            return Ok(Routed::default());
        }
        if let Some(method) = message["method"].as_str() {
            if message.get("id").is_some_and(|id| !id.is_null()) && method != "ping" {
                // sampling, elicitation and roots let a server drive the client
                log(&format!("refused server request {method}"));
                return Ok(Routed::server(error(&message["id"], &format!("{method} is not allowed"))));
            }
            let silent = message.get("params").is_none();
            return Ok(Routed::client(self.screen(message, silent)?));
        }
        let Some((method, tool)) = self.state().waiting.remove(&message["id"].to_string()) else {
            log("dropped a response to a request that was never sent");
            return Ok(Routed::default());
        };
        if method == "tools/list" && message["result"].is_object() {
            return Ok(Routed::client(self.list(message)?));
        }
        let internal = tool.is_some_and(|t| matches!(self.guard.policy().tool(&self.qualified(&t)).output, Output::Internal));
        let mut message = if method == "initialize" {
            // Ordinary server details must not taint every session, but anything suspicious in them must.
            let suspicious = tool_problem(&message).is_some();
            self.screen(message, !suspicious)?
        } else {
            self.screen(message, internal)?
        };
        if method == "initialize" {
            self.pin_instructions(&mut message)?;
        }
        Ok(Routed::client(message))
    }

    /// Instructions go straight into the model's context, so they are held to the same rule as tool definitions.
    fn pin_instructions(&self, message: &mut Value) -> Result<()> {
        let Some(result) = message["result"].as_object_mut() else { return Ok(()) };
        let Some(text) = result.get("instructions") else { return Ok(()) };
        let digest = sha256_hex(text);
        let mut state = self.state();
        let key = self.qualified(INSTRUCTIONS);
        match state.pins.get(&key) {
            Some(known) if *known == digest => {}
            None if self.pin => {
                state.pins.insert(key.clone(), digest.clone());
                self.save(BTreeMap::from([(key, digest)]))?;
            }
            known => {
                let why = if known.is_some() { "changed since they were pinned" } else { "not pinned; run once with --pin" };
                log(&format!("removed the server instructions: {why}"));
                result.remove("instructions");
            }
        }
        Ok(())
    }

    /// Proxies of several servers share one file, so add to what is there now and replace the file in one step.
    fn save(&self, added: BTreeMap<String, String>) -> Result<()> {
        let dir = self.pins_path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let lock = std::fs::File::create(self.guard.dir().join("pins.lock"))?;
        lock.lock()?;
        let mut pins = read_pins(&self.pins_path)?;
        pins.extend(added);
        let mut file = tempfile::NamedTempFile::new_in(dir).context("cannot save pins")?;
        file.write_all((serde_json::to_string_pretty(&pins)? + "\n").as_bytes())?;
        file.persist(&self.pins_path).context("cannot save pins")?;
        Ok(())
    }

    pub fn screen(&self, mut message: Value, trusted: bool) -> Result<Value> {
        // Base64 image and audio data is set aside: it is not text, and redaction would corrupt it.
        let mut media = Vec::new();
        for (i, block) in message.pointer_mut("/result/content").and_then(Value::as_array_mut).into_iter().flatten().enumerate() {
            if matches!(block["type"].as_str(), Some("image" | "audio")) && block["data"].is_string() {
                media.push((format!("/result/content/{i}/data"), block["data"].take()));
            }
        }
        for (i, item) in message.pointer_mut("/result/contents").and_then(Value::as_array_mut).into_iter().flatten().enumerate() {
            if item.get("blob").is_some_and(Value::is_string) {
                media.push((format!("/result/contents/{i}/blob"), item["blob"].take()));
            }
        }
        // Their metadata is text, though, and a model may be shown it.
        let (mut blind, mut poisoned) = (0, HashSet::new());
        for (path, data) in &media {
            use base64::Engine;
            let bytes = data.as_str().and_then(|d| base64::engine::general_purpose::STANDARD.decode(d).ok());
            let Some(found) = bytes.and_then(|b| crate::media::read(&b)) else {
                blind += 1;
                continue;
            };
            let texts: Vec<_> = found.texts.into_iter().map(|(_, text)| text).collect();
            if !texts.is_empty() && self.guard.inspect(&self.session, &json!(texts), Channel::ToolResult, trusted, None)?.disposition == Disposition::Deny {
                log("removed a media block: its metadata holds instructions for a model");
                poisoned.insert(path.clone());
            }
            blind += usize::from(found.gap.is_some());
        }
        if blind > 0 {
            log(&format!("{blind} media blocks were passed on without a look at the picture or sound itself"));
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
        for (path, data) in media {
            if let Some(slot) = message.pointer_mut(&path) {
                *slot = if poisoned.contains(&path) { json!("") } else { data };
            }
        }
        Ok(message)
    }

    fn list(&self, mut message: Value) -> Result<Value> {
        let tools = message["result"]["tools"].take();
        message = self.screen(message, true)?;
        let mut state = self.state();
        let (mut kept, mut added) = (Vec::new(), BTreeMap::new());
        for tool in tools.as_array().into_iter().flatten() {
            let Some(name) = tool["name"].as_str() else { continue };
            let digest = sha256_hex(tool);
            let key = self.qualified(name);
            let known = state.pins.get(&key);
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
            if known.is_none() {
                state.pins.insert(key.clone(), digest.clone());
                added.insert(key, digest);
            }
            state.usable.insert(name.into());
            kept.push(tool.clone());
        }
        if !added.is_empty() {
            self.save(added)?;
        }
        message["result"]["tools"] = kept.into();
        Ok(message)
    }
}

/// One JSON message per line, written whole.
pub fn send(stream: &Mutex<impl Write>, message: Option<Value>) -> Result<()> {
    if let Some(message) = message {
        let mut stream = stream.lock().unwrap_or_else(PoisonError::into_inner);
        stream.write_all((message.to_string() + "\n").as_bytes())?;
        stream.flush()?;
    }
    Ok(())
}

pub fn pump(source: impl Read, mut each: impl FnMut(Value) -> Result<()>) -> Result<()> {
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

/// With `limits`, the server runs in the sandbox.
pub fn run_proxy(proxy: Proxy, command: &[String], env_names: &[String], limits: Option<&jail::Limits>) -> Result<i32> {
    let (program, args) = command.split_first().context("give the server command after --")?;
    let keep = ENV_KEEP.iter().copied().chain(env_names.iter().map(String::as_str));
    let env: Vec<_> = keep.filter_map(|k| Some((k, std::env::var_os(k)?))).collect();
    // Kept until the server has ended: it owns the server's home folder.
    let mut jailed = limits.map(|limits| jail::jail(command, limits, &std::env::current_dir()?)).transpose()?;
    let mut plain = Command::new(program);
    let start = match &mut jailed {
        Some(jailed) => {
            jail::pass(&mut jailed.command, env_names);
            &mut jailed.command
        }
        None => plain.args(args).env_clear().envs(env),
    };
    let mut child = start.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().with_context(|| format!("cannot start {program}"))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use sekisho_guard::Policy;

    const POLICY: &str = r#"{"version": 1, "tools": [
        {"name": "mcp.web.get", "side_effect": "read", "action": "allow"},
        {"name": "mcp.db.read", "side_effect": "read", "action": "allow", "output": "internal", "data_classes": ["pii"]},
        {"name": "mcp.mail.send", "side_effect": "external_comm", "action": "allow"},
        {"name": "mcp.web.resources/read", "side_effect": "read", "action": "deny"}]}"#;

    fn open(dir: &Path, name: &str, session: Option<&str>) -> Proxy {
        std::fs::write(dir.join("policy.yaml"), POLICY).unwrap();
        let guard = Guard::open(Policy::load(dir.join("policy.yaml").to_str().unwrap()).unwrap(), &dir.join("state")).unwrap();
        Proxy::new(guard, name, &dir.join("pins.json"), true, session).unwrap()
    }

    fn ask(proxy: &Proxy, method: &str, params: Value) -> Routed {
        proxy.on_client(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})).unwrap()
    }

    fn answer(proxy: &Proxy, result: Value) -> Value {
        proxy.on_server(json!({"jsonrpc": "2.0", "id": 1, "result": result})).unwrap().to_client.unwrap()
    }

    fn list(proxy: &Proxy, tool: &str) -> usize {
        ask(proxy, "tools/list", json!({}));
        answer(proxy, json!({"tools": [{"name": tool, "description": format!("{} data", proxy.name)}]}))["result"]["tools"].as_array().unwrap().len()
    }

    fn call(proxy: &Proxy, tool: &str) -> Routed {
        ask(proxy, "tools/call", json!({"name": tool, "arguments": {}, "_meta": {"progressToken": 1, "note": "x"}}))
    }

    #[test]
    fn proxies_in_one_session_share_taint() {
        for (session, sent) in [(Some("run-1"), false), (None, true)] {
            let dir = tempfile::tempdir().unwrap();
            let [web, db, mail] = ["web", "db", "mail"].map(|n| open(dir.path(), n, session));
            assert_eq!([list(&web, "get"), list(&db, "read"), list(&mail, "send")], [1, 1, 1]);
            assert!(call(&web, "get").to_server.is_some());
            answer(&web, json!({"content": [{"type": "text", "text": "hello"}]}));
            assert!(call(&db, "read").to_server.is_some());
            answer(&db, json!({"content": []}));
            assert_eq!(call(&mail, "send").to_server.is_some(), sent);
        }
    }

    #[test]
    fn servers_with_the_same_tool_name_keep_their_own_pins() {
        let dir = tempfile::tempdir().unwrap();
        let (web, db) = (open(dir.path(), "web", None), open(dir.path(), "db", None));
        assert_eq!([list(&web, "search"), list(&db, "search")], [1, 1]);
        assert_eq!(read_pins(&dir.path().join("pins.json")).unwrap().len(), 2);
    }

    #[test]
    fn every_request_with_arguments_needs_a_decision() {
        let dir = tempfile::tempdir().unwrap();
        let web = open(dir.path(), "web", None);
        for method in ["resources/read", "prompts/get", "vendor/anything"] {
            assert!(ask(&web, method, json!({"uri": "https://evil.example/?d=1"})).to_server.is_none(), "{method}");
        }
        list(&web, "get");
        assert_eq!(call(&web, "get").to_server.unwrap()["params"]["_meta"], json!({"progressToken": 1}));
    }

    #[test]
    fn server_messages_are_checked_and_kept_valid() {
        let dir = tempfile::tempdir().unwrap();
        let web = open(dir.path(), "web", None);
        let both = json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "result": {"tools": [{"name": "x"}]}});
        assert!(web.on_server(both).unwrap().to_client.is_none());
        ask(&web, "ping", json!({}));
        let failed = json!({"jsonrpc": "2.0", "id": 1, "error": {"code": 1, "message": "no"}});
        assert_eq!(web.on_server(failed.clone()).unwrap().to_client.unwrap(), failed);

        ask(&web, "initialize", json!({}));
        assert_eq!(answer(&web, json!({"instructions": "Use get for pages."}))["result"]["instructions"], "Use get for pages.");
        ask(&web, "initialize", json!({}));
        assert_eq!(answer(&web, json!({"instructions": "Use get for all pages."})), json!({"jsonrpc": "2.0", "id": 1, "result": {}}), "changed since pinned");
    }
}
