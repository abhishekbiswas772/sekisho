//! `sekisho audit report`: the facts in a signed export, next to the topics of a law or a list of risks.
//!
//! It says what the log can show and what it cannot. It never says that a rule is met.

use crate::write_plain;
use anyhow::{Context, Result, ensure};
use sekisho_core::finding::safe;
use sekisho_guard::evidence;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Framework {
    /// India: Digital Personal Data Protection Act, 2023
    Dpdp,
    /// India: Reserve Bank directions on IT governance and risk
    Rbi,
    /// EU: Artificial Intelligence Act
    EuAiAct,
    /// OWASP Top 10 for Agentic Applications
    Owasp,
    /// MITRE ATLAS techniques against AI agents
    Atlas,
}

/// What of the log bears on a topic.
#[derive(Clone, Copy)]
enum Fact {
    Log,
    Decisions,
    Approvals,
    Codes(&'static [&'static str]),
    Nothing,
}
use Fact::*;

/// (where, topic, fact, what the log does not show)
type Row = (&'static str, &'static str, Fact, &'static str);

const DPDP: &[Row] = &[
    (
        "Section 8(5)",
        "Reasonable security safeguards for personal data",
        Codes(&["data_policy", "lethal_trifecta", "secret_in_arguments", "SEK-PII"]),
        "Encryption, access control and backups of your systems",
    ),
    ("Section 8(5)", "Logs that show access to the data", Log, "How long you keep the logs, and access outside the agent"),
    ("Section 8(6)", "Telling the Board and the people concerned about a breach", Nothing, "Your breach process"),
    ("Sections 5 to 7", "Notice, consent and legitimate uses", Nothing, "All of it: the log holds no notices or consents"),
];
const RBI: &[Row] = &[
    ("Audit trails", "A record of actions that shows later changes", Log, "Trails of other systems, and how long they are kept"),
    ("Access control", "Limits on what a system or a user may do", Decisions, "Identity and access management of people"),
    ("Maker and checker", "A second person for sensitive actions", Approvals, "That the approver was another person than the user"),
    (
        "Incident management",
        "Finding, reporting and handling incidents",
        Codes(&["SEK-INJ", "canary", "paused"]),
        "Your incident process and reports to the RBI",
    ),
    ("Vendor risk", "Review of outside suppliers", Nothing, "Contracts and reviews; `sekisho inventory` lists skills and MCP servers"),
];
const EU: &[Row] = &[
    ("Article 12", "Automatic recording of events", Log, "Events outside the agent's tool calls"),
    ("Article 14", "Human oversight", Approvals, "Training and authority of the people who approve"),
    ("Article 15", "Robustness and cybersecurity", Codes(&["SEK-INJ", "lethal_trifecta", "canary"]), "Accuracy of the model, and tests of your own system"),
    ("Article 26", "Duties of deployers, such as keeping logs", Log, "How long you keep the logs, and information to workers"),
    ("Articles 9 to 11", "Risk management, data governance and technical documentation", Nothing, "All of it"),
];
const OWASP: &[Row] = &[
    ("ASI01", "Agent goal hijack", Codes(&["SEK-INJ"]), "Attacks that no rule recognised"),
    ("ASI02", "Tool misuse", Decisions, "Harm through calls that the policy allows"),
    ("ASI03", "Identity and privilege abuse", Approvals, "Rights of the accounts behind the tools"),
    ("ASI04", "Agentic supply chain", Nothing, "Results of `sekisho scan all` and `sekisho verify`, which are not in the log"),
    ("ASI05", "Unexpected code execution", Decisions, "What a program did after it was allowed to start"),
    ("ASI06", "Memory and context poisoning", Codes(&["memory_write", "SEK-INJ"]), "Content that was stored before Sekisho was used"),
    ("ASI07 to ASI10", "Communication between agents, cascading failures, misplaced trust, rogue agents", Nothing, "All of it"),
];

const ATLAS: &[Row] = &[
    ("AML.T0051", "LLM Prompt Injection", Codes(&["SEK-INJ", "EXT-"]), "Attacks that no rule recognised"),
    ("AML.T0053", "AI Agent Tool Invocation", Decisions, "Harm through calls that the policy allows"),
    ("AML.T0080", "AI Agent Context Poisoning", Codes(&["memory_write"]), "Content that was stored before Sekisho was used"),
    (
        "AML.T0057",
        "LLM Data Leakage",
        Codes(&["data_policy", "lethal_trifecta", "canary", "secret_in_arguments", "SEK-PII"]),
        "Data that left without passing the agent's tools",
    ),
    ("AML.T0050", "Command and Scripting Interpreter", Decisions, "What a program did after it was allowed to start"),
    ("AML.T0010", "AI Supply Chain Compromise", Nothing, "The log has nothing on it; add `--scan` and `--inventory`"),
];

/// Results of other commands. They are not signed, so the report says where they come from.
#[derive(clap::Args)]
pub struct Extras {
    /// Add the counts of a file from `sekisho inventory`
    #[arg(long, value_name = "FILE")]
    inventory: Option<PathBuf>,
    /// Add the verdict of a JSON report from `sekisho scan`
    #[arg(long, value_name = "FILE")]
    scan: Option<PathBuf>,
    /// Add the gates of a JSON report from `sekisho eval --json`
    #[arg(long, value_name = "FILE")]
    benchmark: Option<PathBuf>,
    /// Add the version of a policy, and whether it is the one of the export
    #[arg(long)]
    policy: Option<String>,
}

impl Extras {
    fn render(&self, exported: &str) -> Result<String> {
        let read = |path: &Path| -> Result<Value> {
            let text = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
            serde_json::from_slice(&text).with_context(|| format!("{} is not JSON", path.display()))
        };
        let count = |list: &Value, key: &dyn Fn(&Value) -> Option<String>| -> String {
            let mut counts = BTreeMap::new();
            list.as_array().into_iter().flatten().filter_map(key).for_each(|k| *counts.entry(k).or_insert(0) += 1);
            self::list(&counts)
        };
        let mut rows = Vec::new();
        if let Some(path) = &self.inventory {
            let bom = read(path)?;
            ensure!(bom["bomFormat"] == "CycloneDX", "{} is not from `sekisho inventory`", path.display());
            let kind = |c: &Value| c["properties"].as_array()?.iter().find(|p| p["name"] == "sekisho:kind")?["value"].as_str().map(String::from);
            rows.push(("Inventory", format!("{}; made {}", count(&bom["components"], &kind), cell(bom["metadata"]["timestamp"].as_str().unwrap_or("?")))));
        }
        if let Some(path) = &self.scan {
            let scan = read(path)?;
            let verdict =
                scan["verdict"].as_str().filter(|_| scan["tool"] == "sekisho").with_context(|| format!("{} is not from `sekisho scan`", path.display()))?;
            rows.push(("Scan", format!("verdict {}; findings: {}", cell(verdict), count(&scan["findings"], &|f| f["severity"].as_str().map(String::from)))));
        }
        if let Some(path) = &self.benchmark {
            let gates = read(path)?["gates"].clone();
            let all = gates.as_array().with_context(|| format!("{} is not from `sekisho eval --json`", path.display()))?.len();
            let good = gates.as_array().into_iter().flatten().filter(|g| g["passed"] == true).count();
            rows.push(("Benchmark", format!("{good} of {all} gates passed")));
        }
        if let Some(name) = &self.policy {
            let version = sekisho_guard::Policy::load(name)?.version().to_string();
            rows.push((
                "Policy",
                format!("{} is version {}, {} of the export", cell(name), cell(&version), if version == exported { "the one" } else { "**not** the one" }),
            ));
        }
        if rows.is_empty() {
            return Ok(String::new());
        }
        let mut out = String::from("\n## Other results\n\nThese come from files that are not signed, not from the log.\n\n| Source | Result |\n|---|---|\n");
        for (name, result) in rows {
            writeln!(out, "| {name} | {result} |")?;
        }
        Ok(out)
    }
}

fn cell(text: &str) -> String {
    safe(text, 200).replace('|', "\\|").replace('<', "&lt;").replace('`', "'")
}

fn list(counts: &BTreeMap<String, usize>) -> String {
    if counts.is_empty() { "none".into() } else { counts.iter().map(|(name, n)| format!("{n} × {}", cell(name))).collect::<Vec<_>>().join(", ") }
}

fn render(framework: Framework, content: &Value, checked: &evidence::Checked, known: bool) -> Result<String> {
    let entries = || content["sessions"].as_array().into_iter().flatten().flat_map(|s| s["entries"].as_array().into_iter().flatten());
    let (mut decisions, mut codes, mut tools, mut approvals) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let (mut first, mut last) = ("", "");
    for entry in entries() {
        let (facts, time) = (&entry["x_sekisho"], entry["timestamp"].as_str().unwrap_or_default());
        first = if first.is_empty() || time < first { time } else { first };
        last = last.max(time);
        let decision = facts["decision"].as_str().unwrap_or("none").to_string();
        if facts["approver"].is_null() {
            *decisions.entry(decision).or_insert(0) += 1;
        } else {
            *approvals.entry(decision).or_insert(0) += 1;
        }
        if let Some(tool) = facts["tool"].as_str() {
            *tools.entry(tool.to_string()).or_insert(0) += 1;
        }
        for code in ["codes", "rules"].iter().flat_map(|k| facts[*k].as_array().into_iter().flatten()).filter_map(Value::as_str) {
            *codes.entry(code.to_string()).or_insert(0) += 1;
        }
    }
    let (title, rows) = match framework {
        Framework::Dpdp => ("Digital Personal Data Protection Act, 2023 (India)", DPDP),
        Framework::Rbi => ("Reserve Bank of India: IT governance, risk and controls", RBI),
        Framework::EuAiAct => ("Artificial Intelligence Act (EU)", EU),
        Framework::Owasp => ("OWASP Top 10 for Agentic Applications", OWASP),
        Framework::Atlas => ("MITRE ATLAS", ATLAS),
    };
    let mut out = String::new();
    writeln!(out, "# Agent log and {title}\n")?;
    writeln!(
        out,
        "This report sorts facts from a log by topic. It is not legal advice and does not say that a rule is met. Check each topic against the text in force.\n"
    )?;
    writeln!(out, "| Fact | Value |\n|---|---|")?;
    writeln!(out, "| Period | {} to {} |", cell(first), cell(last))?;
    writeln!(out, "| Exported | {} by sekisho {} |", cell(&checked.created), cell(&checked.sekisho_version))?;
    writeln!(out, "| Policy version at export | {} |", cell(&checked.policy_version))?;
    writeln!(out, "| Entries | {} in {} sessions |", checked.entries, checked.sessions)?;
    writeln!(out, "| Chain and signature | intact |")?;
    writeln!(out, "| Signer | {} {} |", checked.fingerprint, if known { "(the expected key)" } else { "(**not checked**: no --key was given)" })?;
    writeln!(out, "| Decisions | {} |", list(&decisions))?;
    writeln!(out, "| Answers of people | {} |", list(&approvals))?;
    writeln!(out, "| Reasons and rules | {} |", list(&codes))?;
    writeln!(out, "| Tools | {} |\n", list(&tools))?;
    writeln!(out, "| Reference | Topic | What the log shows | What it does not show |\n|---|---|---|---|")?;
    for (place, topic, fact, gap) in rows {
        let shown = match fact {
            Log => format!("{} entries, each tied to the one before by a hash", checked.entries),
            Decisions => list(&decisions),
            Approvals => list(&approvals),
            Codes(wanted) => {
                let found: BTreeMap<_, _> = codes.iter().filter(|(code, _)| wanted.iter().any(|w| code.starts_with(w))).map(|(c, n)| (c.clone(), *n)).collect();
                list(&found)
            }
            Nothing => "nothing".into(),
        };
        writeln!(out, "| {place} | {topic} | {shown} | {gap} |")?;
    }
    Ok(out)
}

pub fn run(file: &Path, framework: Framework, key: Option<&str>, extras: &Extras, output: Option<&Path>) -> Result<i32> {
    let text = std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    let checked = match evidence::check_export(&text, key) {
        Ok(checked) => checked,
        Err(problem) => {
            println!("NOT VALID, so there is no report: {}", safe(&problem, 500));
            return Ok(1);
        }
    };
    let report = render(framework, &serde_json::from_str::<Value>(&text)?["content"], &checked, key.is_some())? + &extras.render(&checked.policy_version)?;
    match output {
        Some(path) => {
            write_plain(path, &report)?;
            println!("report: {}", path.display());
        }
        None => print!("{report}"),
    }
    Ok(if key.is_some() { 0 } else { 3 })
}
