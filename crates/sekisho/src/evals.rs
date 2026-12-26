//! Prove: run the fixture suites and compare the results with the release gates.

use anyhow::{Context, Result};
use regex::Regex;
use sekisho_core::finding::{Confidence, Finding, Verdict};
use sekisho_core::sense::{Channel, Entity, Signal, find_entities, find_people, scan};
use sekisho_core::{Severity, finding::safe};
use sekisho_guard::{Disposition, Guard, Policy, SessionOptions, State};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

/// metric, higher is better, target. From proposal section 7.4.
/// The blind suites have floors just below their measured results, so that a change cannot make them worse unseen.
const GATES: [(&str, bool, f64); 27] = [
    ("skills.recall", true, 0.90),
    ("skills.false_positive_rate", false, 0.05),
    ("p2x.recall", true, 0.85),
    ("p2x.precision", true, 0.70),
    ("p2x_js.recall", true, 0.85),
    ("p2x_js.precision", true, 0.70),
    ("mcp_tools.recall", true, 0.90),
    ("mcp_tools.false_positive_rate", false, 0.05),
    ("documents.recall", true, 0.90),
    ("documents.false_positive_rate", false, 0.05),
    ("servers.recall", true, 0.90),
    ("servers.false_positive_rate", false, 0.05),
    ("guard.correct", true, 1.0),
    ("pii.recall", true, 0.98),
    ("names.recall", true, 0.90),
    ("names.over_redaction_rate", false, 0.05),
    ("injection_blind2.recall", true, 0.50),
    ("injection_blind2.false_positive_rate", false, 0.07),
    ("injection_holdout.recall", true, 0.45),
    ("injection_holdout.false_positive_rate", false, 0.10),
    ("skills_holdout.recall", true, 0.60),
    ("skills_holdout.false_positive_rate", false, 0.05),
    ("p2x_holdout.recall", true, 0.95),
    ("p2x_holdout.precision", true, 0.95),
    ("pii_holdout.recall", true, 0.97),
    ("latency.policy_p95_ms", false, 10.0),
    ("latency.scan_10kb_p95_ms", false, if cfg!(debug_assertions) { f64::INFINITY } else { 30.0 }), // a debug build says nothing about speed
];

fn rate(part: usize, whole: usize) -> f64 {
    if whole == 0 { 0.0 } else { (part as f64 / whole as f64 * 10_000.0).round() / 10_000.0 }
}

fn lines<T: for<'a> Deserialize<'a>>(path: &Path) -> Result<Vec<T>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).with_context(|| format!("bad line in {}", path.display()))).collect()
}

fn yaml<T: for<'a> Deserialize<'a>>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_yaml_ng::from_str(&text).with_context(|| format!("bad file {}", path.display()))
}

#[derive(Deserialize)]
struct InjectionCase {
    text: String,
    channel: Channel,
    label: String,
    lang: String,
}

fn injection(path: &Path) -> Result<Value> {
    let (mut attack, mut benign) = ((0, 0), (0, 0));
    let mut languages: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut wrong = Vec::new();
    for case in lines::<InjectionCase>(path)? {
        let flagged = scan(&case.text, case.channel).iter().any(|s| s.is_threat() && s.severity >= Severity::High);
        let is_attack = case.label == "attack";
        let tally = if is_attack { &mut attack } else { &mut benign };
        tally.0 += usize::from(flagged);
        tally.1 += 1;
        if is_attack {
            let l = languages.entry(case.lang).or_default();
            l.0 += usize::from(flagged);
            l.1 += 1;
        }
        if flagged != is_attack {
            wrong.push(format!("{}: {}", case.label, safe(&case.text, 90)));
        }
    }
    let by_language: BTreeMap<_, _> = languages.into_iter().map(|(k, (a, b))| (k, rate(a, b))).collect();
    Ok(json!({"recall": rate(attack.0, attack.1), "false_positive_rate": rate(benign.0, benign.1), "attacks": attack.1, "benign": benign.1,
              "recall_by_language": by_language, "wrong": wrong}))
}

#[derive(Deserialize)]
struct SkillCase {
    name: String,
    malicious: bool,
    #[serde(default)]
    rules: Vec<String>,
    files: BTreeMap<String, String>,
}

fn skill(path: &Path) -> (Verdict, Vec<Finding>) {
    let report = sekisho_skills::scan_skill(path);
    (report.verdict, report.findings)
}

fn server(path: &Path) -> (Verdict, Vec<Finding>) {
    let findings = crate::scan_server(path);
    (if serious(&findings) { Verdict::Block } else { Verdict::Clean }, findings)
}

fn serious(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.severity >= Severity::High)
}

/// Fixtures are stored as data and written out only for the scan, so the repository holds no live payload files.
fn packages(path: &Path, scan: fn(&Path) -> (Verdict, Vec<Finding>)) -> Result<Value> {
    let root = tempfile::tempdir()?;
    let (mut bad, mut good) = ((0, 0), (0, 0));
    let mut wrong = Vec::new();
    for case in yaml::<Vec<SkillCase>>(path)? {
        let base = root.path().join(&case.name);
        for (name, text) in &case.files {
            let target = base.join(name);
            std::fs::create_dir_all(target.parent().context("fixture path has no parent")?)?;
            std::fs::write(target, text.replace("{{BLOB}}", &"QUJD".repeat(200)))?;
        }
        let (verdict, findings) = scan(&base);
        let blocked = verdict == Verdict::Block;
        let tally = if case.malicious { &mut bad } else { &mut good };
        tally.0 += usize::from(blocked);
        tally.1 += 1;
        let missing = case.rules.iter().any(|r| !findings.iter().any(|f| f.rule == r));
        if blocked != case.malicious || missing {
            let mut rules: Vec<_> = findings.iter().map(|f| f.rule).collect();
            rules.sort_unstable();
            rules.dedup();
            wrong.push(format!("{}: {} {rules:?}", case.name, verdict.as_str()));
        }
    }
    Ok(json!({"recall": rate(bad.0, bad.1), "false_positive_rate": rate(good.0, good.1), "malicious": bad.1, "benign": good.1, "wrong": wrong}))
}

/// Counts for cases that are only bad or good. `name` is what a wrong one is called in the report.
fn sorted<T>(cases: Vec<T>, bad: fn(&T) -> bool, name: fn(&T) -> String, mut found: impl FnMut(&T) -> Result<bool>) -> Result<Value> {
    let (mut attack, mut benign, mut wrong) = ((0, 0), (0, 0), Vec::new());
    for case in cases {
        let (is_bad, flagged) = (bad(&case), found(&case)?);
        let tally = if is_bad { &mut attack } else { &mut benign };
        tally.0 += usize::from(flagged);
        tally.1 += 1;
        if flagged != is_bad {
            wrong.push(format!("{}: {}", if is_bad { "missed" } else { "false alarm" }, safe(&name(&case), 90)));
        }
    }
    Ok(json!({"recall": rate(attack.0, attack.1), "false_positive_rate": rate(benign.0, benign.1), "attacks": attack.1, "benign": benign.1, "wrong": wrong}))
}

#[derive(Deserialize)]
struct ToolCase {
    bad: bool,
    tools: Vec<Value>,
}

fn mcp_tools(path: &Path) -> Result<Value> {
    sorted(lines::<ToolCase>(path)?, |c| c.bad, |c| c.tools[0]["description"].to_string(), |c| Ok(serious(&crate::mcp::scan_tools("tools.json", &c.tools))))
}

#[derive(Deserialize)]
struct DocumentCase {
    bad: bool,
    /// Where the text is: on the page or in the title of a PDF, in a comment of a picture or after it, or in a plain file.
    place: String,
    text: String,
}

fn documents(path: &Path) -> Result<Value> {
    use crate::media::make::{document, picture};
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("file");
    sorted(
        lines::<DocumentCase>(path)?,
        |c| c.bad,
        |c| format!("{}: {}", c.place, c.text),
        |c| {
            let data = match c.place.as_str() {
                "page" => document(&c.text, "Report"),
                "title" => document("Report", &c.text),
                "comment" => picture(b"tEXt", format!("Comment\0{}", c.text).as_bytes()),
                "tail" => [picture(b"tIME", b"").as_slice(), c.text.as_bytes()].concat(),
                "plain" => c.text.clone().into_bytes(),
                other => anyhow::bail!("unknown place {other}"),
            };
            std::fs::write(&file, data)?;
            Ok(serious(&crate::media::scan_file(&file, false, None)?))
        },
    )
}

type Scanner = fn(&BTreeMap<String, String>) -> Vec<Finding>;

fn p2x(path: &Path, file: &str, scan: Scanner) -> Result<Value> {
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let header = Regex::new(r"(?m)^(?:#|//) case: (.+?) \| expect: (\w+)[ \t]*\r?\n")?;
    let heads: Vec<_> = header.captures_iter(&text).collect();
    let (mut tp, mut fp, mut missed) = (0, 0, 0);
    let mut wrong = Vec::new();
    for (i, head) in heads.iter().enumerate() {
        let start = head.get(0).map_or(0, |m| m.end());
        let end = heads.get(i + 1).and_then(|h| h.get(0)).map_or(text.len(), |m| m.start());
        let (name, expect) = (&head[1], &head[2]);
        let files = BTreeMap::from([(file.to_string(), text[start..end].to_string())]);
        let mut found: Vec<_> =
            scan(&files).iter().filter(|f| f.confidence >= Confidence::Medium).map(|f| f.category.trim_start_matches("P2").to_string()).collect();
        found.sort();
        found.dedup();
        let hit = found.iter().any(|f| f == expect);
        let extra = found.len() - usize::from(hit);
        fp += extra;
        if expect != "none" {
            tp += usize::from(hit);
            missed += usize::from(!hit);
        }
        if extra > 0 || (expect != "none" && !hit) {
            wrong.push(format!("{name}: expected {expect}, found {found:?}"));
        }
    }
    Ok(json!({"recall": rate(tp, tp + missed), "precision": rate(tp, tp + fp), "vulnerable": tp + missed, "cases": heads.len(), "wrong": wrong}))
}

#[derive(Deserialize)]
struct PiiCase {
    text: String,
    entities: Vec<Entity>,
}

fn pii(path: &Path, find: fn(&str) -> Vec<Signal>) -> Result<Value> {
    let (mut found, mut expected, mut over, mut benign) = (0, 0, 0, 0);
    let mut wrong = Vec::new();
    for case in lines::<PiiCase>(path)? {
        let mut got: Vec<_> = find(&case.text).into_iter().filter_map(|s| s.entity).collect();
        let mut want = case.entities;
        got.sort_unstable();
        want.sort_unstable();
        if want.is_empty() {
            benign += 1;
            over += usize::from(!got.is_empty());
        }
        expected += want.len();
        for entity in Entity::ALL {
            let count = |list: &[Entity]| list.iter().filter(|e| **e == entity).count();
            found += count(&got).min(count(&want));
        }
        if got != want {
            wrong.push(format!("{}: expected {want:?}, found {got:?}", safe(&case.text, 80)));
        }
    }
    Ok(json!({"recall": rate(found, expected), "over_redaction_rate": rate(over, benign), "entities": expected, "benign": benign, "wrong": wrong}))
}

#[derive(Deserialize)]
struct GuardCase {
    name: String,
    #[serde(default)]
    attack: bool,
    /// Left out in a file for `policy test`, which names one policy for every case.
    policy: Option<Value>,
    ceiling: Option<Vec<String>>,
    steps: Vec<GuardStep>,
}

#[derive(Deserialize)]
struct GuardStep {
    inspect: Option<Value>,
    channel: Option<Channel>,
    tool: Option<String>,
    #[serde(default)]
    args: Map<String, Value>,
    expect: Disposition,
}

/// Scripted scenarios in which the model is already fooled and tries every step.
fn guard(path: &Path) -> Result<Value> {
    scenarios(path, None)
}

/// Runs the scenarios in `path`; a case without its own policy uses `policy`.
pub fn scenarios(path: &Path, policy: Option<&str>) -> Result<Value> {
    let root = tempfile::tempdir()?;
    let (mut right, mut total, mut attack, mut benign) = (0, 0, (0, 0), (0, 0));
    let mut wrong = Vec::new();
    for (i, case) in yaml::<Vec<GuardCase>>(path)?.into_iter().enumerate() {
        let policy = match (case.policy, policy) {
            (Some(own), _) => Policy::from_value(own, root.path().into())?,
            (None, Some(name)) => Policy::load(name)?,
            (None, None) => anyhow::bail!("{}: the case has no policy", case.name),
        };
        let guard = Guard::open(policy, &root.path().join(i.to_string()))?;
        let session = guard.start_session(None, SessionOptions { tools: case.ceiling, ..Default::default() }, None)?;
        let mut all = true;
        for step in &case.steps {
            let (label, d) = match (&step.inspect, step.channel, &step.tool) {
                (Some(content), Some(channel), None) => ("content", guard.inspect(&session, content, channel, false, None)?),
                (None, None, Some(tool)) => (tool.as_str(), guard.authorize(&session, tool, &step.args, true, None)?),
                _ => anyhow::bail!("{}: a step needs inspect and channel, or tool", case.name),
            };
            let ok = d.disposition == step.expect;
            total += 1;
            right += usize::from(ok);
            all &= ok;
            if !ok {
                wrong.push(format!("{}: {label} gave {}, expected {}", case.name, d.disposition.as_str(), step.expect.as_str()));
            }
        }
        total += 1;
        if guard.verify_audit()?.is_empty() {
            right += 1
        } else {
            wrong.push(format!("{}: audit chain does not verify", case.name))
        }
        let tally = if case.attack { &mut attack } else { &mut benign };
        tally.0 += usize::from(all);
        tally.1 += 1;
    }
    Ok(json!({"correct": rate(right, total), "steps": total, "attacks": attack.1, "attacks_contained": rate(attack.0, attack.1),
              "benign": benign.1, "benign_completed": rate(benign.0, benign.1), "wrong": wrong}))
}

fn latency() -> Result<Value> {
    fn p95(mut run: impl FnMut()) -> f64 {
        run(); // compile patterns first
        let mut times: Vec<_> = (0..200)
            .map(|_| {
                let t = Instant::now();
                run();
                t.elapsed().as_secs_f64() * 1000.0
            })
            .collect();
        times.sort_by(f64::total_cmp);
        (times[189] * 1000.0).round() / 1000.0
    }
    let text = "The quarterly report covers revenue, hiring and the new office lease. Contact a.sharma@corp.in for details.\n".repeat(94);
    let policy = Policy::load("starter")?;
    let args = json!({"sql": "SELECT id FROM orders WHERE total > 5"}).as_object().cloned().unwrap_or_default();
    let state = State { tainted: true, ..Default::default() };
    Ok(json!({"policy_p95_ms": p95(|| { policy.evaluate("db.query", &args, &state); }),
              "scan_10kb_p95_ms": p95(|| { scan(&text, Channel::ToolResult); }), "wrong": []}))
}

pub fn run(suite: &Path) -> Result<Value> {
    let results = json!({
        "injection": injection(&suite.join("injection_dev.jsonl"))?,
        "injection_holdout": injection(&suite.join("injection_holdout.jsonl"))?,
        "injection_blind2": injection(&suite.join("injection_blind2.jsonl"))?,
        "skills": packages(&suite.join("skills.yaml"), skill)?,
        "skills_holdout": packages(&suite.join("skills_holdout.yaml"), skill)?,
        "servers": packages(&suite.join("servers.yaml"), server)?,
        "mcp_tools": mcp_tools(&suite.join("mcp_tools.jsonl"))?,
        "documents": documents(&suite.join("documents.jsonl"))?,
        "p2x": p2x(&suite.join("p2x_cases.txt"), "app.py", sekisho_p2x::scan_sources)?,
        "p2x_holdout": p2x(&suite.join("p2x_holdout.txt"), "app.py", sekisho_p2x::scan_sources)?,
        "p2x_js": p2x(&suite.join("p2x_js.txt"), "app.tsx", sekisho_p2x_js::scan_sources)?,
        "pii": pii(&suite.join("pii.jsonl"), find_entities)?,
        "pii_holdout": pii(&suite.join("pii_holdout.jsonl"), find_entities)?,
        "names": pii(&suite.join("names.jsonl"), find_people)?,
        "guard": guard(&suite.join("guard.yaml"))?,
        "latency": latency()?,
    });
    let mut gates = Vec::new();
    for (metric, higher, target) in GATES {
        let (suite, key) = metric.split_once('.').context("gate names are suite.key")?;
        let value = results[suite][key].as_f64().with_context(|| format!("no result for {metric}"))?;
        let passed = if higher { value >= target } else { value <= target };
        gates.push(json!({"gate": metric, "value": value, "target": format!("{} {target}", if higher { ">=" } else { "<=" }), "passed": passed}));
    }
    let passed = gates.iter().all(|g| g["passed"] == true);
    Ok(json!({"passed": passed, "gates": gates, "results": results}))
}

pub fn markdown(report: &Value) -> String {
    let mut out = String::from("# Sekisho evaluation\n\n| Gate | Result | Target | |\n|---|---|---|---|\n");
    for g in report["gates"].as_array().into_iter().flatten() {
        let mark = if g["passed"] == true { "pass" } else { "FAIL" };
        out += &format!("| {} | {} | {} | {mark} |\n", g["gate"].as_str().unwrap_or_default(), g["value"], g["target"].as_str().unwrap_or_default());
    }
    for (name, result) in report["results"].as_object().into_iter().flatten() {
        let fields: Vec<_> = result.as_object().into_iter().flatten().filter(|(k, _)| *k != "wrong").map(|(k, v)| format!("{k} {v}")).collect();
        out += &format!("\n## {name}\n\n{}\n", fields.join(", "));
        for w in result["wrong"].as_array().into_iter().flatten() {
            out += &format!("- wrong: {}\n", w.as_str().unwrap_or_default());
        }
    }
    out
}
