//! Hook adapters for other coding agents. Each one turns the agent's event into the Claude Code event that `hook` decides on,
//! and the answer back. An `ask` that the agent cannot show becomes a deny that names the approval to give; never an allow.

use crate::hook;
use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use sekisho_guard::{Guard, Policy};
use serde_json::{Map, Value, json};
use std::path::Path;

const PLUGIN: &str = include_str!("../../../examples/opencode-plugin.js");
const PLUGIN_COMMAND: &str = r#"["sekisho", "hook", "--agent", "opencode", "--policy", "coding-agent"]"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Agent {
    Claude,
    Codex,
    Cursor,
    Gemini,
    Opencode,
}

impl Agent {
    fn name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Gemini => "gemini",
            Self::Opencode => "opencode",
        }
    }

    /// The agent's events, each with the Claude Code event it stands for.
    fn events(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Claude | Self::Codex | Self::Opencode => {
                &[("PreToolUse", "PreToolUse"), ("PostToolUse", "PostToolUse"), ("UserPromptSubmit", "UserPromptSubmit")]
            }
            Self::Gemini => &[("BeforeTool", "PreToolUse"), ("AfterTool", "PostToolUse"), ("BeforeAgent", "UserPromptSubmit")],
            Self::Cursor => &[
                ("beforeShellExecution", "PreToolUse"),
                ("beforeMCPExecution", "PreToolUse"),
                ("beforeReadFile", "PreToolUse"),
                ("preToolUse", "PreToolUse"),
                ("postToolUse", "PostToolUse"),
                ("postToolUseFailure", "PostToolUseFailure"),
            ],
        }
    }

    fn meaning(self, event: &str) -> Option<&'static str> {
        self.events().iter().find(|(name, _)| *name == event).map(|(_, meaning)| *meaning)
    }

    /// Whether this event reports a tool that has already run, so that its output has to be withheld if it cannot be inspected.
    pub fn is_output(self, event: &str) -> bool {
        self.meaning(event) == Some("PostToolUse")
    }
}

pub fn decide(agent: Agent, guard: &Guard, event: &Value) -> Result<Option<Value>> {
    if agent == Agent::Claude {
        return hook::decide(guard, event, false);
    }
    let name = event["hook_event_name"].as_str().context("hook_event_name is missing")?;
    let meaning = agent.meaning(name).with_context(|| format!("unsupported hook event {name}"))?;
    let can_ask = matches!(name, "beforeShellExecution" | "beforeMCPExecution");
    let answer = match translate(agent, name, meaning, event)? {
        Some(event) => hook::decide(guard, &event, !can_ask)?,
        None => None,
    };
    Ok(render(agent, name, event, answer))
}

/// The answer when a tool result could not be inspected.
pub fn withhold(agent: Agent, guard: Option<&Guard>, input: &[u8], event: &str, problem: &str) -> Value {
    let answer = hook::withhold(guard, input, problem);
    if agent == Agent::Claude { answer } else { render(agent, event, &Value::Null, Some(answer)).unwrap_or_default() }
}

/// None: another event of the same call decides.
fn translate(agent: Agent, name: &str, meaning: &str, event: &Value) -> Result<Option<Value>> {
    // Cursor reports a refusal by this hook as a failure of the tool. Cursor sets the type, so a tool cannot get its own text past the check.
    if name == "postToolUseFailure" && event["failure_type"] == "permission_denied" && event["error_message"].as_str().is_some_and(|m| m.contains("Sekisho: "))
    {
        return Ok(None);
    }
    let session = event[if agent == Agent::Cursor { "conversation_id" } else { "session_id" }].as_str().context("the session ID is missing")?;
    let mut out = json!({"hook_event_name": meaning, "session_id": session, "cwd": event["cwd"]});
    if meaning == "UserPromptSubmit" {
        out["prompt"] = event["prompt"].as_str().context("prompt is missing")?.into();
        return Ok(Some(out));
    }
    let (tool, args) = match name {
        "beforeShellExecution" => call(agent, "Shell", event, event)?,
        "beforeReadFile" => call(agent, "Read", event, event)?,
        "beforeMCPExecution" => {
            let part = |key: &str| event[key].as_str().filter(|v| !v.is_empty()).with_context(|| format!("{key} is missing"));
            let args = hook::parse(part("tool_input")?.as_bytes()).context("tool_input is not JSON")?;
            (format!("mcp__{}__{}", part("mcp_server_name")?, part("tool_name")?), object(&args))
        }
        _ => {
            let tool = event["tool_name"].as_str().context("tool_name is missing")?;
            // Cursor also sends its own events for these, with the server name and, for a command, with a way to ask.
            if name == "preToolUse" && (matches!(tool, "Shell" | "Read") || tool.starts_with("MCP:")) {
                return Ok(None);
            }
            if meaning == "PreToolUse" {
                call(agent, tool, event.get("tool_input").context("tool_input is missing")?, event)?
            } else {
                (known(agent, tool, event).map_or_else(|| format!("{}.{tool}", agent.name()), String::from), Map::new())
            }
        }
    };
    out["tool_name"] = tool.into();
    out["tool_input"] = args.into();
    match name {
        "postToolUse" => {
            let text = event["tool_output"].as_str().context("tool_output is missing")?;
            out["tool_response"] = hook::parse(text.as_bytes()).unwrap_or_else(|_| text.into());
        }
        "postToolUseFailure" => out["error"] = event["error_message"].as_str().context("error_message is missing")?.into(),
        _ if meaning == "PostToolUse" => out["tool_response"] = event.get("tool_response").context("tool_response is missing")?.clone(),
        _ => {}
    }
    Ok(Some(out))
}

/// The name that the `coding-agent` policy uses for a tool of this agent.
fn known(agent: Agent, tool: &str, event: &Value) -> Option<String> {
    // Asked first, so that a server cannot name a tool like a built-in one.
    if let (Some(server), Some(tool)) = (event["mcp_context"]["server_name"].as_str(), event["mcp_context"]["tool_name"].as_str()) {
        return Some(format!("mcp__{server}__{tool}"));
    }
    let name = match (agent, tool) {
        (Agent::Codex, name) if name.starts_with("mcp__") => name,
        (Agent::Codex, "Bash") | (Agent::Cursor, "Shell") | (Agent::Gemini, "run_shell_command") | (Agent::Opencode, "shell") => "Bash",
        (Agent::Codex, "view_image") | (Agent::Cursor, "Read") | (Agent::Gemini, "read_file" | "read_many_files") | (Agent::Opencode, "read") => "Read",
        (Agent::Codex, "apply_patch") | (Agent::Gemini, "replace") | (Agent::Opencode, "edit" | "patch") => "Edit",
        // The policy has no name for a deletion; it is held to the rules for a write.
        (Agent::Cursor, "Write" | "Delete") | (Agent::Gemini, "write_file") | (Agent::Opencode, "write") => "Write",
        (Agent::Cursor, "Grep") | (Agent::Gemini, "grep_search" | "search_file_content") | (Agent::Opencode, "grep") => "Grep",
        (Agent::Cursor, "Glob") | (Agent::Gemini, "glob" | "list_directory") | (Agent::Opencode, "glob") => "Glob",
        // A Code Mode script can fetch by itself. The tools it calls get events of their own.
        (Agent::Cursor, "WebFetch") | (Agent::Gemini, "web_fetch") | (Agent::Opencode, "webfetch" | "execute") => "WebFetch",
        (Agent::Cursor, "WebSearch") | (Agent::Gemini, "google_web_search") | (Agent::Opencode, "websearch") => "WebSearch",
        (Agent::Codex, "update_plan") | (Agent::Cursor, "TodoWrite") | (Agent::Gemini, "write_todos" | "update_topic") | (Agent::Opencode, "todowrite") => {
            "TodoWrite"
        }
        (Agent::Codex, "spawn_agent" | "Agent") | (Agent::Cursor, "Task") | (Agent::Opencode, "subagent") => "Agent",
        (Agent::Codex, "send_input" | "send_message" | "followup_task" | "resume_agent" | "wait_agent" | "list_agents")
        | (Agent::Codex, "close_agent" | "stop_agent" | "interrupt_agent")
        | (Agent::Gemini, "complete_task") => "Task",
        (Agent::Codex, "tool_search") => "ToolSearch",
        (Agent::Codex, "request_user_input") | (Agent::Gemini, "ask_user") | (Agent::Opencode, "question") => "AskUserQuestion",
        (Agent::Gemini, "activate_skill") | (Agent::Opencode, "skill") => "Skill",
        (Agent::Gemini, "enter_plan_mode") => "EnterPlanMode",
        (Agent::Gemini, "exit_plan_mode") => "ExitPlanMode",
        _ => return None,
    };
    Some(name.into())
}

/// The call in the terms of the policy. A tool nobody mapped gets the agent's name in front, so that it cannot match a rule by accident.
fn call(agent: Agent, tool: &str, input: &Value, event: &Value) -> Result<(String, Map<String, Value>)> {
    let Some(name) = known(agent, tool, event) else { return Ok((format!("{}.{tool}", agent.name()), object(input))) };
    let cwd = event["cwd"].as_str().unwrap_or_default();
    // The hook may run in another folder than the tool.
    let absolute = |path: &str| if path.starts_with('~') { path.to_string() } else { Path::new(cwd).join(path).to_string_lossy().into_owned() };
    let mut args = object(input);
    let path = ["file_path", "path"].into_iter().find_map(|key| args.get(key)?.as_str()).map(absolute);
    match name.as_str() {
        "Bash" => {
            // Without the description, which the model words differently each time: an approval holds for the exact action.
            let command = input["command"].as_str().context("the command is missing")?;
            args = Map::from_iter([("command".into(), command.into())]);
            if let Some(dir) = ["workdir", "dir_path"].iter().find_map(|key| input[key].as_str()) {
                args.insert("workdir".into(), dir.into());
            }
        }
        "Read" => {
            let path = match (tool, input["include"].as_array()) {
                ("read_many_files", Some(all)) => all.iter().filter_map(Value::as_str).map(absolute).collect(),
                _ => Value::from(path.context("the file path is missing")?),
            };
            args = Map::from_iter([("file_path".into(), path)]);
        }
        "Edit" if matches!(tool, "apply_patch" | "patch") => {
            let patch = input["command"].as_str().or(input["patchText"].as_str()).context("the patch is missing")?;
            let markers = ["*** Add File:", "*** Update File:", "*** Delete File:", "*** Move to:"];
            let files: Vec<_> = patch.lines().filter_map(|line| markers.iter().find_map(|m| line.trim().strip_prefix(m))).map(|p| absolute(p.trim())).collect();
            let files = match files.as_slice() {
                [] => bail!("the patch names no file"),
                [one] => one.as_str().into(),
                all => json!(all),
            };
            args = Map::from_iter([("file_path".into(), files), ("content".into(), patch.into())]);
        }
        "Edit" | "Write" => {
            for (from, to) in [("oldString", "old_string"), ("newString", "new_string"), ("contents", "content"), ("instruction", "text")] {
                if let Some(value) = args.remove(from) {
                    args.insert(to.into(), value);
                }
            }
            match path {
                Some(path) => {
                    args.remove("path");
                    args.insert("file_path".into(), path.into());
                }
                // Cursor does not document this input. Every argument is then compared with the protected files.
                None if agent == Agent::Cursor => {}
                None => bail!("the file path is missing"),
            }
        }
        "Skill" => {
            let skill = ["skill", "id", "name"].iter().find_map(|key| input[key].as_str()).context("the skill name is missing")?;
            args = Map::from_iter([("skill".into(), skill.into())]);
        }
        _ => {}
    }
    Ok((name, args))
}

fn object(value: &Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_else(|| Map::from_iter([("input".into(), value.clone())]))
}

/// Puts the answer of `hook` in the agent's format. None: print nothing.
fn render(agent: Agent, name: &str, event: &Value, answer: Option<Value>) -> Option<Value> {
    let meaning = agent.meaning(name).unwrap_or("PostToolUse");
    let Some(answer) = answer else {
        // With failClosed, Cursor takes silence for a failure.
        return (agent == Agent::Cursor).then(|| if meaning == "PreToolUse" { json!({"permission": "allow"}) } else { json!({}) });
    };
    let mut out = answer["hookSpecificOutput"].clone();
    let context = out["additionalContext"].as_str().unwrap_or_default().to_string();
    if meaning == "PreToolUse" {
        let can_ask = matches!(name, "beforeShellExecution" | "beforeMCPExecution") && out.get("updatedInput").is_none();
        let decision = if can_ask && out["permissionDecision"] == "ask" { "ask" } else { "deny" };
        let reason = &out["permissionDecisionReason"];
        return Some(match agent {
            Agent::Cursor => json!({"permission": decision, "user_message": reason, "agent_message": reason}),
            Agent::Gemini => json!({"decision": decision, "reason": reason}),
            _ => json!({"hookSpecificOutput": {"hookEventName": name, "permissionDecision": decision, "permissionDecisionReason": reason}}),
        });
    }
    let output = out.get("updatedToolOutput").cloned();
    Some(match (agent, output) {
        (Agent::Codex | Agent::Gemini, Some(output)) => {
            let shown = output.get("llmContent").unwrap_or(&output);
            let text = shown.as_str().map_or_else(|| shown.to_string(), String::from);
            json!({"decision": if agent == Agent::Codex { "block" } else { "deny" }, "reason": format!("{context}\n\n{text}")})
        }
        (Agent::Cursor, Some(output)) if event.is_null() || event["tool_name"].as_str().is_some_and(|t| t.starts_with("MCP:")) => {
            let output = if output.is_object() { output } else { json!({"output": output}) };
            json!({"updated_mcp_tool_output": output, "additional_context": context})
        }
        (Agent::Cursor, output) => {
            let context =
                if output.is_some() { context.replacen("changed this tool output", "cannot change this tool output, which has a problem", 1) } else { context };
            json!({"additional_context": context})
        }
        _ => {
            out["hookEventName"] = name.into();
            json!({"hookSpecificOutput": out})
        }
    })
}

/// What to add to the agent's settings, or the plugin file for OpenCode.
pub fn settings(agent: Agent, executable: &str, policy: &str, state: &str) -> Result<String> {
    if agent == Agent::Claude {
        return Ok(serde_json::to_string_pretty(&hook::settings(executable, policy))?);
    }
    // The hook may start in another folder.
    let fixed = |path: &str| if path.starts_with("~/") { Ok(path.to_string()) } else { std::path::absolute(path).map(|p| p.display().to_string()) };
    let policy = if Policy::is_built_in(policy) { policy.to_string() } else { fixed(policy)? };
    let mut command: Vec<String> = [executable, "hook", "--agent", agent.name(), "--policy", &policy].map(String::from).into();
    if state != "~/.sekisho" {
        command.extend(["--state".into(), fixed(state)?]);
    }
    if agent == Agent::Opencode {
        return Ok(PLUGIN.replacen(PLUGIN_COMMAND, &json!(command).to_string(), 1));
    }
    let quoted = command.iter().map(|word| format!("'{}'", word.replace('\'', r"'\''"))).collect::<Vec<_>>().join(" ");
    let entry = |event: &str| {
        let command = format!("{quoted} --event {event}");
        match agent {
            Agent::Cursor => json!([{"command": command, "timeout": 30, "failClosed": true}]),
            Agent::Gemini => json!([{"matcher": "*", "hooks": [{"type": "command", "name": "sekisho", "command": command, "timeout": 30_000}]}]),
            _ => json!([{"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": 30, "onFailure": "block"}]}]),
        }
    };
    let hooks: Map<_, _> = agent.events().iter().map(|(event, _)| (event.to_string(), entry(event))).collect();
    let block = if agent == Agent::Cursor { json!({"version": 1, "hooks": hooks}) } else { json!({"hooks": hooks}) };
    Ok(serde_json::to_string_pretty(&block)?)
}
