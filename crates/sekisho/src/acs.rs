//! Local Guardian speaking the OWASP Agent Control Standard (ACS) v0.1.0 wire format:
//! JSON-RPC 2.0 over loopback HTTP, HMAC-SHA256 signed in both directions.

use sekisho_core::Severity;
use sekisho_core::canon::{session_key, sha256_hex, signature};
use sekisho_core::sense::{Channel, scan};
use sekisho_guard::{Decision, Disposition, Guard, GuardError, Output, SessionOptions, Step};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

const VERSION: &str = "0.1.0";
const KEY_ID: &str = "local";
const MAX_BODY: u64 = 5_000_000;
const SKEW_MS: i128 = 300_000;
// shortcut: a stalled local client holds a worker, tiny_http has no read timeout; change the server if this must resist local abuse
const WORKERS: usize = 64;

const METHODS: [&str; 20] = [
    "steps/sessionStart",
    "steps/turnStart",
    "steps/turnEnd",
    "steps/agentTrigger",
    "steps/userMessage",
    "steps/agentResponse",
    "steps/knowledgeRetrieval",
    "steps/memoryContextRetrieval",
    "steps/memoryStore",
    "steps/toolCallRequest",
    "steps/toolCallResult",
    "steps/skillRegister",
    "steps/skillLoad",
    "steps/skillUnload",
    "steps/subagentStart",
    "steps/subagentStop",
    "steps/preCompact",
    "steps/postCompact",
    "steps/sessionEnd",
    "system/ping",
];

struct RpcError {
    code: i32,
    message: String,
    data: Value,
}

impl RpcError {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), data: json!({}) }
    }

    fn with(mut self, data: Value) -> Self {
        self.data = data;
        self
    }
}

/// An internal fault reaches the client as "no decision", which an ACS client must deny.
impl From<GuardError> for RpcError {
    fn from(_: GuardError) -> Self {
        Self::new(-32603, "internal error")
    }
}

fn invalid(message: impl Into<String>) -> RpcError {
    RpcError::new(-32602, message)
}

pub fn now() -> String {
    OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default()
}

/// Decision plus the disposition-specific fields to add to the result.
type Answer = (Decision, Map<String, Value>);

pub struct Guardian {
    guard: Guard,
    secret: [u8; 32],
    negotiated: Mutex<HashSet<String>>,
}

impl Guardian {
    pub fn new(guard: Guard, secret: [u8; 32]) -> Self {
        Self { guard, secret, negotiated: Mutex::default() }
    }

    pub fn handle(&self, body: &[u8]) -> Value {
        let Ok(request) = serde_json::from_slice::<Value>(body) else {
            return envelope(&Value::Null, Err(RpcError::new(-32700, "parse error")));
        };
        let id = &request["id"];
        if request["jsonrpc"] != "2.0" || !request["method"].is_string() || !request["params"].is_object() || !(id.is_string() || id.is_number()) {
            return envelope(&Value::Null, Err(RpcError::new(-32600, "invalid request; batches are not supported")));
        }
        if request["method"] == "system/ping" {
            return envelope(id, Ok(ping(&request["params"])));
        }
        let key = match self.authenticate(&request) {
            Ok(key) => key,
            Err(e) => return envelope(id, Err(e)),
        };
        let mut response = envelope(id, self.dispatch(&request));
        let part = if response["error"].is_null() { "result" } else { "error" };
        let value = signature(&key, &response, part);
        let signed = json!({"algorithm": "HMAC-SHA256", "key_id": KEY_ID, "value": value});
        if let Some(fields) = response[part].as_object_mut() {
            fields.insert("signature".into(), signed);
        }
        response
    }

    fn authenticate(&self, request: &Value) -> Result<[u8; 32], RpcError> {
        let (meta, sig) = (&request["params"]["metadata"], &request["params"]["signature"]);
        let session = meta["session_id"].as_str().filter(|s| Uuid::parse_str(s).is_ok());
        let (Some(session), true) = (session, meta["agent_id"].is_string()) else {
            return Err(invalid("metadata needs agent_id and a UUID session_id"));
        };
        let refused = || RpcError::new(-32004, "SIGNATURE_INVALID");
        if sig["key_id"] != KEY_ID || sig["algorithm"] != "HMAC-SHA256" {
            return Err(refused());
        }
        let key = session_key(&self.secret, session);
        let expected = signature(&key, request, "params");
        let given = sig["value"].as_str().ok_or_else(refused)?;
        if bool::from(expected.as_bytes().ct_eq(given.as_bytes())) { Ok(key) } else { Err(refused()) }
    }

    fn check_fresh(&self, session: &str, params: &Value) -> Result<String, RpcError> {
        let request_id = params["request_id"].as_str().filter(|s| Uuid::parse_str(s).is_ok()).ok_or_else(|| invalid("request_id must be a UUID"))?;
        if !params["payload"].is_object() {
            return Err(invalid("payload must be an object"));
        }
        if !params["acs_version"].as_str().is_some_and(|v| v.starts_with("0.1.")) {
            return Err(RpcError::new(-32001, "UNSUPPORTED_VERSION").with(json!({"supported_versions": [VERSION]})));
        }
        let sent = params["timestamp"].as_str().and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok());
        let sent = sent.ok_or_else(|| invalid("timestamp must be ISO 8601 with a zone"))?;
        if (OffsetDateTime::now_utc() - sent).whole_milliseconds().abs() > SKEW_MS {
            return Err(RpcError::new(-32006, "TIMESTAMP_OUT_OF_WINDOW").with(json!({"skew_window_ms": SKEW_MS as i64})));
        }
        if !self.guard.first_use(session, request_id)? {
            return Err(RpcError::new(-32005, "REPLAY_DETECTED"));
        }
        Ok(request_id.to_string())
    }

    fn dispatch(&self, request: &Value) -> Result<Value, RpcError> {
        let (method, params) = (request["method"].as_str().unwrap_or_default(), &request["params"]);
        let session = params["metadata"]["session_id"].as_str().unwrap_or_default();
        let request_id = self.check_fresh(session, params)?;
        let mut negotiated = self.negotiated.lock().map_err(|_| RpcError::new(-32603, "internal error"))?;
        if method == "handshake/hello" {
            let hello = hello(&params["payload"])?;
            negotiated.insert(session.to_string());
            return Ok(hello);
        }
        if !negotiated.contains(session) {
            return Err(RpcError::new(-32003, "CAPABILITY_NOT_NEGOTIATED").with(json!({"method": "handshake/hello"})));
        }
        drop(negotiated);
        if !METHODS.contains(&method) {
            return Err(RpcError::new(-32601, format!("method not found: {method}")));
        }
        let mut unsigned = params.clone();
        if let Some(fields) = unsigned.as_object_mut() {
            fields.remove("signature");
        }
        let step = Step { method: method.to_string(), step_id: Some(request_id.clone()), request_hash: Some(sha256_hex(&unsigned)) };
        let (decision, extra) = self.decide(method, session, params, step)?;
        let reasoning = if decision.reasons.is_empty() { "policy allows this step".into() } else { decision.reasons.join("; ") };
        let mut result = json!({
            "type": "final", "acs_version": VERSION, "request_id": request_id, "decision": decision.disposition,
            "reasoning": reasoning, "reason_codes": decision.codes(),
            "policy_references": [{"policy_id": "sekisho", "policy_version": self.guard.policy().version()}],
            "chain_hash": self.guard.head(session)?,
            "metadata": {"evaluator": "deterministic", "evaluator_version": env!("CARGO_PKG_VERSION")},
        });
        if let Some(id) = &decision.approval_id {
            result["policy_data"] = json!({"sekisho": {"approval_id": id, "action_hash": decision.action_hash}});
        }
        if decision.disposition == Disposition::Ask {
            let id = decision.approval_id.as_deref().unwrap_or_default();
            result["ask_details"] = json!({
                "approver": {"type": "human", "id": "local-operator"}, "timeout_disposition": "deny",
                "timeout_seconds": self.guard.policy().approval_ttl(),
                "question": format!("Approve with `sekisho approvals resolve {id}`, then resend the identical action."),
            });
        }
        if let Some(fields) = result.as_object_mut() {
            fields.extend(extra);
        }
        Ok(result)
    }

    fn decide(&self, method: &str, session: &str, params: &Value, step: Step) -> Result<Answer, RpcError> {
        let payload = &params["payload"];
        let plain = |d| Ok((d, Map::new()));
        match method {
            "steps/sessionStart" => {
                let intent = &payload["intent"];
                if !intent["parsed"].is_null() && !intent["parsed"].is_array() {
                    return Err(invalid("intent.parsed must be an array")); // ignoring it would drop the tool ceiling
                }
                let tools = intent["parsed"].as_array().map(|list| list.iter().filter_map(|p| p["tool"].as_str().map(String::from)).collect());
                let options = SessionOptions {
                    agent: params["metadata"]["agent_id"].as_str().unwrap_or("agent").into(),
                    intent: intent["raw"].as_str().map(String::from),
                    tools,
                };
                self.guard.start_session(Some(session), options, Some(step)).map_err(|_| RpcError::new(-32000, "SESSION_REFUSED"))?;
                plain(Decision::new(Value::Null))
            }
            "steps/sessionEnd" => {
                self.guard.end_session(session, Some(step))?;
                plain(Decision::new(Value::Null))
            }
            "steps/toolCallRequest" => self.tool_call(session, payload, step),
            "steps/userMessage" => self.content(session, payload, Channel::UserMessage, "content", step),
            "steps/agentResponse" => self.content(session, payload, Channel::ModelOutput, "content", step),
            "steps/toolCallResult" => self.content(session, payload, Channel::ToolResult, "outputs", step),
            "steps/knowledgeRetrieval" => self.content(session, payload, Channel::Retrieval, "results", step),
            "steps/memoryContextRetrieval" => self.content(session, payload, Channel::Memory, "results", step),
            "steps/memoryStore" => self.memory_store(session, payload, step),
            "steps/skillRegister" | "steps/skillLoad" => plain(self.skill(session, payload, step)?),
            "steps/subagentStart" => plain(self.guard.authorize(session, "subagent.start", &Map::new(), true, Some(step))?),
            "steps/turnStart" => {
                text_field(payload, "turn_id")?;
                one_of(payload, "triggered_by", &["user_message", "auto_continuation", "agent_loop", "subagent_return", "scheduled", "external_event"])?;
                plain(self.note(session, step)?)
            }
            "steps/preCompact" => {
                step_ids(payload, "entries_to_compact")?;
                one_of(payload, "triggered_by", &["size_threshold", "manual", "agent_initiated", "framework_initiated"])?;
                plain(self.note(session, step)?)
            }
            "steps/skillUnload" => {
                text_field(payload, "skill_id")?;
                one_of(payload, "reason", &["session_end", "explicit_unload", "replaced", "error"])?;
                plain(self.note(session, step)?)
            }
            "steps/turnEnd" => {
                text_field(payload, "turn_id")?;
                one_of(payload, "outcome", &["completed", "deferred", "error", "interrupted", "denied_at_start"])?;
                plain(self.guard.observe(session, &payload["summary"]["value"], Channel::ModelOutput, Disposition::Allow, step)?)
            }
            "steps/subagentStop" => {
                let child = payload["subagent_session_id"].as_str().filter(|s| Uuid::parse_str(s).is_ok());
                let child = child.ok_or_else(|| invalid("subagent_session_id must be a UUID"))?;
                one_of(payload, "outcome", &["completed", "failed", "cancelled", "timeout", "denied_at_spawn"])?;
                if payload["outcome"] != "denied_at_spawn" {
                    self.guard.absorb(session, child)?;
                }
                plain(self.guard.observe(session, &payload["summary"]["value"], Channel::AgentMessage, Disposition::Allow, step)?)
            }
            "steps/postCompact" => self.compacted(session, payload, step),
            _ => plain(self.trigger(session, payload, step)?),
        }
    }

    /// A step that carries nothing to judge. It only belongs in the audit chain.
    fn note(&self, session: &str, step: Step) -> Result<Decision, RpcError> {
        let d = Decision::new(Value::Null);
        self.guard.record(session, &d, step)?;
        Ok(d)
    }

    /// ACS forbids a refusal here, so a summary that would be withheld is replaced instead. Taint belongs to the session, which goes on,
    /// so a summary cannot wash it off.
    fn compacted(&self, session: &str, payload: &Value, step: Step) -> Result<Answer, RpcError> {
        step_ids(payload, "entries_compacted")?;
        for field in ["pre_compact_chain_hash", "post_compact_chain_hash"] {
            let hash = payload[field].as_str().unwrap_or_default();
            if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(invalid(format!("{field} must be a SHA-256 hash in lowercase hex")));
            }
        }
        let summary = &payload["summary"]["value"];
        if !summary.is_string() || !payload["summary"]["provenance"].is_object() {
            return Err(invalid("summary needs a value and its provenance"));
        }
        let decision = self.guard.observe(session, summary, Channel::AgentMessage, Disposition::Modify, step)?;
        let mut extra = Map::new();
        if decision.disposition == Disposition::Modify {
            extra.insert("modifications".into(), json!({"redactions": [{"path": "/summary/value", "replacement": decision.value}]}));
        }
        Ok((decision, extra))
    }

    /// The content is screened first, so that a person is shown, and approves, what would really be stored.
    fn memory_store(&self, session: &str, payload: &Value, step: Step) -> Result<Answer, RpcError> {
        let (screened, extra) = self.content(session, payload, Channel::Memory, "content", step.clone())?;
        if screened.disposition == Disposition::Deny || !self.guard.policy().guards_memory() {
            return Ok((screened, extra));
        }
        let mut entry = payload.clone();
        for edit in extra.get("modifications").and_then(|m| m["redactions"].as_array()).into_iter().flatten() {
            if let Some(slot) = edit["path"].as_str().and_then(|path| entry.pointer_mut(path)) {
                *slot = edit["replacement"].clone();
            }
        }
        let args = entry.as_object().ok_or_else(|| invalid("payload must be an object"))?;
        let decision = self.guard.authorize_memory(session, args, Some(step))?;
        Ok(if decision.allowed() { (screened, extra) } else { (decision, Map::new()) })
    }

    fn tool_call(&self, session: &str, payload: &Value, step: Step) -> Result<Answer, RpcError> {
        let name = payload["tool"]["name"].as_str().ok_or_else(|| invalid("tool.name is required"))?;
        let given = payload["arguments"].as_object().ok_or_else(|| invalid("arguments must be an object"))?;
        let mut args = Map::new();
        for (key, argument) in given {
            args.insert(key.clone(), argument.get("value").ok_or_else(|| invalid("each argument needs a value"))?.clone());
        }
        // A command string that differs from the arguments is one more thing to judge, not a comment.
        if let Some(raw) = payload.get("raw_command")
            && !args.values().any(|v| v == raw)
        {
            args.insert("raw_command".into(), raw.clone());
        }
        let decision = self.guard.authorize(session, name, &args, true, Some(step))?;
        let mut extra = Map::new();
        if decision.disposition == Disposition::Modify {
            let checked = decision.value.as_object().cloned().unwrap_or_default();
            let changed: Map<_, _> = checked.into_iter().filter(|(k, v)| args.get(k) != Some(v)).collect();
            extra.insert("modifications".into(), json!({"parameter_overrides": changed}));
        }
        Ok((decision, extra))
    }

    fn content(&self, session: &str, payload: &Value, channel: Channel, field: &str, step: Step) -> Result<Answer, RpcError> {
        let mut leaves = BTreeMap::new();
        match &payload[field] {
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    let value = item.get("value").ok_or_else(|| invalid(format!("/{field}/{i} needs a value")))?;
                    collect(value, format!("/{field}/{i}/value"), &mut leaves);
                }
            }
            Value::Object(item) if item.contains_key("value") => collect(&item["value"], format!("/{field}/value"), &mut leaves),
            _ => return Err(invalid(format!("payload is missing {field}"))),
        }
        // Keys and the fields beside `value` reach the model too, but ACS has no way to edit them.
        let mut beside = Vec::new();
        texts_beside(payload, "", &leaves, &mut beside);
        let threat = beside.iter().flat_map(|t| scan(t, channel)).find(|s| s.is_threat() && s.severity >= Severity::High);
        if let Some(signal) = threat.filter(|_| channel != Channel::UserMessage) {
            let mut d = Decision::new(Value::Null);
            d.tighten(Disposition::Deny, format!("{}: {}", signal.rule, signal.message));
            self.guard.record(session, &d, step)?;
            return Ok((d, Map::new()));
        }
        // What the agent stores comes from this session, so it brings in nothing new.
        let trusted = step.method == "steps/memoryStore"
            || channel == Channel::ToolResult
                && payload["tool"]["name"].as_str().is_some_and(|name| matches!(self.guard.policy().tool(name).output, Output::Internal));
        // Screened as a list so that pointer strings are never mistaken for content.
        let texts: Value = leaves.values().cloned().collect();
        let decision = self.guard.inspect(session, &texts, channel, trusted, Some(step))?;
        let mut extra = Map::new();
        if decision.disposition == Disposition::Modify {
            let screened = decision.value.as_array().cloned().unwrap_or_default();
            let redactions: Vec<_> = leaves
                .iter()
                .zip(screened)
                .filter(|((_, before), after)| *before != after)
                .map(|((path, _), after)| json!({"path": path, "replacement": after}))
                .collect();
            extra.insert("modifications".into(), json!({"redactions": redactions}));
        }
        Ok((decision, extra))
    }

    fn trigger(&self, session: &str, payload: &Value, step: Step) -> Result<Decision, RpcError> {
        if !payload["intent"].is_null() {
            let mut d = Decision::new(Value::Null);
            d.tighten(Disposition::Deny, "intent_immutable: set intent in steps/sessionStart");
            self.guard.record(session, &d, step)?;
            return Ok(d);
        }
        let outside = matches!(payload["trigger_type"].as_str(), Some("external_event" | "a2a_inbound"));
        let mut d = self.guard.inspect(session, &payload["trigger_source"], Channel::AgentMessage, !outside, Some(step))?;
        if d.disposition == Disposition::Modify {
            // ACS defines no edit path for a trigger, so an edit has to become a refusal.
            d.tighten(Disposition::Deny, "modify_unsupported: the trigger holds data that policy would remove");
        }
        Ok(d)
    }

    fn skill(&self, session: &str, payload: &Value, step: Step) -> Result<Decision, RpcError> {
        let digest = payload.get("digest").unwrap_or(&payload["definition"]["digest"]);
        if !digest.is_object() {
            return Err(invalid("digest is required"));
        }
        let lock = match self.guard.policy().skills_lockfile() {
            Some(path) => Some(sekisho_skills::load_lock(path).map_err(|_| RpcError::new(-32603, "cannot read the skill lockfile"))?),
            None => None,
        };
        let entry = lock.as_ref().and_then(|l| l.skills.get(payload["skill_id"].as_str()?));
        let mut d = Decision::new(Value::Null);
        match entry {
            None => d.tighten(Disposition::Deny, "skill_not_locked: no approved entry for this skill in the lockfile"),
            Some(e) if digest["algorithm"] != "sha-256" || digest["value"] != *e.package_hash => {
                d.tighten(Disposition::Deny, "skill_changed: the package differs from the approved version");
            }
            Some(_) => {}
        }
        self.guard.record(session, &d, step)?;
        Ok(d)
    }
}

fn text_field(payload: &Value, field: &str) -> Result<(), RpcError> {
    if payload[field].is_string() { Ok(()) } else { Err(invalid(format!("{field} must be a string"))) }
}

fn one_of(payload: &Value, field: &str, values: &[&str]) -> Result<(), RpcError> {
    let known = payload[field].as_str().is_some_and(|v| values.contains(&v));
    if known { Ok(()) } else { Err(invalid(format!("{field} must be one of {}", values.join(", ")))) }
}

fn step_ids(payload: &Value, field: &str) -> Result<(), RpcError> {
    let ids = payload[field].as_array().is_some_and(|ids| !ids.is_empty() && ids.iter().all(Value::is_string));
    if ids { Ok(()) } else { Err(invalid(format!("{field} must list at least one step"))) }
}

/// Object keys, and strings that are not among the inspected leaves.
fn texts_beside<'a>(value: &'a Value, pointer: &str, leaves: &BTreeMap<String, Value>, out: &mut Vec<&'a str>) {
    match value {
        Value::String(text) if !leaves.contains_key(pointer) => out.push(text),
        Value::Array(items) => items.iter().enumerate().for_each(|(i, v)| texts_beside(v, &format!("{pointer}/{i}"), leaves, out)),
        Value::Object(map) => map.iter().for_each(|(k, v)| {
            out.push(k);
            texts_beside(v, &format!("{pointer}/{}", k.replace('~', "~0").replace('/', "~1")), leaves, out);
        }),
        _ => {}
    }
}

/// Every string and number below value, keyed by JSON pointer.
fn collect(value: &Value, pointer: String, out: &mut BTreeMap<String, Value>) {
    match value {
        Value::String(_) | Value::Number(_) => {
            out.insert(pointer, value.clone());
        }
        Value::Array(items) => items.iter().enumerate().for_each(|(i, v)| collect(v, format!("{pointer}/{i}"), out)),
        Value::Object(map) => map.iter().for_each(|(k, v)| collect(v, format!("{pointer}/{}", k.replace('~', "~0").replace('/', "~1")), out)),
        _ => {}
    }
}

fn hello(payload: &Value) -> Result<Value, RpcError> {
    let (Some(versions), Some(implemented)) = (payload["acs_versions_supported"].as_array(), payload["methods_implemented"].as_array()) else {
        return Err(invalid("malformed ClientHello"));
    };
    if !versions.iter().any(|v| v == VERSION) {
        return Err(RpcError::new(-32001, "UNSUPPORTED_VERSION").with(json!({"supported_versions": [VERSION]})));
    }
    let evaluated: Vec<_> = METHODS.iter().filter(|m| implemented.iter().any(|i| i == *m)).collect();
    Ok(json!({
        "negotiated_version": VERSION, "methods_evaluated": evaluated, "selected_transport": "http",
        "signature_algorithms_supported": ["HMAC-SHA256"], "timeout_config": {"default_ms": 5000}, "skew_window_ms": SKEW_MS as i64,
        "on_decision_failure": "deny", "approver_types_supported": ["human"], "policy_requires_provenance": false,
    }))
}

/// Unsigned and unauthenticated by specification, so it says nothing about state.
fn ping(params: &Value) -> Value {
    let request_id = params["request_id"].as_str().filter(|s| Uuid::parse_str(s).is_ok()).map_or_else(|| Uuid::new_v4().to_string(), String::from);
    let echo: String = params["payload"]["echo"].as_str().unwrap_or_default().chars().take(256).collect();
    json!({"type": "final", "acs_version": VERSION, "request_id": request_id, "decision": "allow",
           "payload": {"status": "ok", "echo": echo, "server_timestamp": now()}})
}

fn envelope(id: &Value, outcome: Result<Value, RpcError>) -> Value {
    match outcome {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(e) => {
            let mut data = json!({"reason": e.message, "message": e.message});
            if let (Some(data), Value::Object(more)) = (data.as_object_mut(), e.data) {
                data.extend(more);
            }
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": e.code, "message": e.message, "data": data}})
        }
    }
}

pub fn bind(port: u16) -> std::io::Result<tiny_http::Server> {
    tiny_http::Server::http(("127.0.0.1", port)).map_err(std::io::Error::other)
}

pub fn serve(server: tiny_http::Server, guardian: Guardian) {
    let (server, guardian) = (Arc::new(server), Arc::new(guardian));
    let workers: Vec<_> = (0..WORKERS)
        .map(|_| {
            let (server, guardian) = (server.clone(), guardian.clone());
            std::thread::spawn(move || {
                while let Ok(request) = server.recv() {
                    respond(request, &guardian);
                }
            })
        })
        .collect();
    for worker in workers {
        let _ = worker.join();
    }
}

fn respond(mut request: tiny_http::Request, guardian: &Guardian) {
    let mut body = Vec::new();
    let status = if *request.method() != tiny_http::Method::Post {
        405
    } else {
        match request.as_reader().take(MAX_BODY + 1).read_to_end(&mut body) {
            Ok(n) if n as u64 > MAX_BODY => 413,
            Ok(_) => 200,
            Err(_) => 400,
        }
    };
    let text = if status == 200 { guardian.handle(&body).to_string() } else { String::new() };
    let mut response = tiny_http::Response::from_string(text).with_status_code(status);
    if let Ok(header) = tiny_http::Header::from_bytes("Content-Type", "application/json") {
        response.add_header(header);
    }
    let _ = request.respond(response); // the client has gone; nothing to do
}
