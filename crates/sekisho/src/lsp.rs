//! `sekisho lsp`: findings as diagnostics in an editor. Files are judged when they are opened and saved.

use anyhow::{Context, Result, ensure};
use sekisho_core::Severity;
use sekisho_core::finding::Finding;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

const MAX_MESSAGE: usize = 50_000_000;

fn read(source: &mut impl BufRead) -> Result<Option<Value>> {
    let mut length = None;
    loop {
        let mut line = String::new();
        if source.by_ref().take(10_000).read_line(&mut line)? == 0 {
            return Ok(None);
        }
        if line.trim().is_empty() {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().ok();
        }
    }
    let length: usize = length.context("a message has no Content-Length")?;
    ensure!(length <= MAX_MESSAGE, "message too large");
    let mut body = vec![0; length];
    source.read_exact(&mut body)?;
    Ok(Some(serde_json::from_slice(&body)?))
}

fn write(out: &mut impl Write, message: &Value) -> Result<()> {
    let text = message.to_string();
    write!(out, "Content-Length: {}\r\n\r\n{text}", text.len())?;
    Ok(out.flush()?)
}

/// The text comes from the editor. Skills and configs are read from the disk, because their other files count too.
fn findings(path: &Path, text: &str) -> Vec<Finding> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let shown = path.display().to_string();
    let sources = || BTreeMap::from([(shown.clone(), text.to_string())]);
    if name == "SKILL.md" {
        let folder = path.parent().unwrap_or(Path::new("."));
        let mut found = sekisho_skills::scan_skill(folder).findings;
        // A finding in another file of the skill is shown at the top of SKILL.md, with the name of that file.
        for f in &mut found {
            if Path::new(&f.path) != path && !f.path.ends_with("SKILL.md") {
                f.message = format!("{}:{}: {}", f.path, f.line, f.message);
                f.line = 0;
            }
        }
        return found;
    }
    if crate::MCP_CONFIGS.contains(&&*name.to_lowercase()) {
        return crate::mcp::scan_config(path);
    }
    match path.extension().and_then(|e| e.to_str()) {
        Some("py") => sekisho_p2x::scan_sources(&sources()),
        Some("js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts") => sekisho_p2x_js::scan_sources(&sources()),
        _ => Vec::new(),
    }
}

fn diagnostic(f: &Finding) -> Value {
    let line = f.line.saturating_sub(1);
    let severity = match f.severity {
        Severity::Critical | Severity::High => 1,
        Severity::Medium => 2,
        _ => 3,
    };
    let message = if f.remediation.is_empty() { f.message.clone() } else { format!("{}\n{}", f.message, f.remediation) };
    json!({"range": {"start": {"line": line, "character": 0}, "end": {"line": line, "character": 1000}},
        "severity": severity, "source": "sekisho", "code": f.rule, "message": message})
}

pub fn run(mut source: impl BufRead, mut out: impl Write) -> Result<i32> {
    let mut stopping = false;
    while let Some(message) = read(&mut source)? {
        let params = &message["params"];
        let document = &params["textDocument"];
        match message["method"].as_str().unwrap_or_default() {
            "initialize" => {
                let can = json!({"textDocumentSync": {"openClose": true, "change": 0, "save": {"includeText": true}}});
                let result = json!({"capabilities": can, "serverInfo": {"name": "sekisho", "version": env!("CARGO_PKG_VERSION")}});
                write(&mut out, &json!({"jsonrpc": "2.0", "id": message["id"], "result": result}))?;
            }
            "shutdown" => {
                stopping = true;
                write(&mut out, &json!({"jsonrpc": "2.0", "id": message["id"], "result": null}))?;
            }
            "exit" => return Ok(i32::from(!stopping)),
            kind @ ("textDocument/didOpen" | "textDocument/didSave" | "textDocument/didClose") => {
                let uri = document["uri"].as_str().unwrap_or_default();
                let Some(path) = url::Url::parse(uri).ok().and_then(|u| u.to_file_path().ok()) else { continue };
                let found = if kind == "textDocument/didClose" { Vec::new() } else { judge(&path, params) };
                let list: Vec<_> = found.iter().filter(|f| f.severity >= Severity::Low).map(diagnostic).collect();
                write(&mut out, &json!({"jsonrpc": "2.0", "method": "textDocument/publishDiagnostics", "params": {"uri": uri, "diagnostics": list}}))?;
            }
            _ if !message["id"].is_null() && message["method"].is_string() => {
                write(&mut out, &json!({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "not supported"}}))?;
            }
            _ => {}
        }
    }
    Ok(0)
}

fn judge(path: &PathBuf, params: &Value) -> Vec<Finding> {
    let given = params["text"].as_str().or(params["textDocument"]["text"].as_str());
    match given.map(String::from).map_or_else(|| std::fs::read_to_string(path), Ok) {
        Ok(text) => findings(path, &text),
        Err(_) => Vec::new(), // the editor shows its own message for a file that cannot be read
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_follow_the_text_in_the_editor() {
        let dir = tempfile::tempdir().unwrap();
        let place = |name: &str| url::Url::from_file_path(dir.path().join(name)).unwrap().to_string();
        std::fs::write(dir.path().join(".mcp.json"), r#"{"mcpServers": {"a": {"command": "npx", "args": ["thing"]}}}"#).unwrap();
        let bad = "import os\nfrom openai import OpenAI\n\ndef go(q):\n    os.system(OpenAI().responses.create(model='m', input=q).output_text)\n";
        let mut input = Vec::new();
        for m in [
            json!({"id": 1, "method": "initialize", "params": {}}),
            json!({"method": "textDocument/didOpen", "params": {"textDocument": {"uri": place("a.py"), "text": bad}}}),
            json!({"method": "textDocument/didSave", "params": {"textDocument": {"uri": place("a.py")}, "text": "x = 1\n"}}),
            json!({"method": "textDocument/didOpen", "params": {"textDocument": {"uri": place(".mcp.json"), "text": ""}}}),
            json!({"id": 2, "method": "textDocument/hover", "params": {}}),
            json!({"id": 3, "method": "shutdown"}),
            json!({"method": "exit"}),
        ] {
            write(&mut input, &m).unwrap();
        }
        let mut out = Vec::new();
        assert_eq!(run(&input[..], &mut out).unwrap(), 0);
        let (mut out, mut all) = (&out[..], Vec::new());
        while let Some(m) = read(&mut out).unwrap() {
            all.push(m);
        }
        assert_eq!(all.len(), 6, "{all:?}");
        let first = &all[1]["params"]["diagnostics"];
        assert!(first[0]["code"].as_str().unwrap().starts_with("SEK-P2X-CMD") && first[0]["range"]["start"]["line"] == 4, "{first}");
        assert_eq!(all[2]["params"]["diagnostics"], json!([]), "the saved text is clean");
        assert_eq!(all[3]["params"]["diagnostics"][0]["code"], "SEK-MCP-001");
        assert_eq!(all[4]["error"]["code"], -32601);
    }
}
