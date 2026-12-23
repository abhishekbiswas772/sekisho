//! Review-queue order for scan findings, with TypeSafe Jev as an optional outside opinion.
//!
//! Jev may move a finding up among findings of the same severity. It never sees paths, code or evidence, and its answer
//! cannot reach a verdict, a severity or the guard. Until it beats the local order on labelled findings, it runs in shadow:
//! answers are logged and the order stays local.

use anyhow::{Context, Result, bail, ensure};
use sekisho_core::Severity;
use sekisho_core::finding::{Confidence, safe};
use sekisho_core::sense::{find_entities, redact, strip_control, strip_hidden};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

pub const ENDPOINT: &str = "https://api.typesafe.ai/v1/systemone";
/// Pinned. An alias such as jev-latest can change underneath a passed exit test.
const MODEL: &str = "jev-1.16.0";
/// Change this whenever the question or the fields sent change; it invalidates earlier exit tests.
const QUESTION_VERSION: u32 = 1;
const QUESTION: &str = "Is this static-analysis finding likely to be a real, exploitable security problem that a person should review first?";
const RAISE_AT: f64 = 0.7;
const MAX_REQUESTS: usize = 50;
const MIN_LABELLED: usize = 50;
const MIN_EACH: usize = 10;
const RESAMPLES: usize = 2000;

#[derive(Clone, Deserialize, Serialize)]
pub struct Item {
    rule: String,
    category: String,
    severity: Severity,
    confidence: Confidence,
    path: String,
    line: usize,
    message: String,
    /// Set by a person in a labelled file: was this a real problem?
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirmed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jev: Option<f64>,
}

impl Item {
    /// Local rules are sure about the rest, so only these are worth a second opinion.
    fn ambiguous(&self) -> bool {
        self.severity == Severity::Medium || (self.severity == Severity::High && self.confidence < Confidence::High)
    }

    /// Everything that leaves the machine for one finding.
    fn outbound(&self) -> Value {
        let clean = strip_control(&strip_hidden(&self.message));
        let message = redact(&clean, &find_entities(&clean));
        json!({"rule": self.rule, "category": self.category, "severity": self.severity, "confidence": self.confidence, "message": safe(&message, 300)})
    }

    fn raised(&self) -> bool {
        self.ambiguous() && self.jev.is_some_and(|p| p >= RAISE_AT)
    }
}

/// Indexes in review order: severity, then Jev's raise if it counts, then confidence. Ties keep the report's order.
fn order(items: &[Item], use_jev: bool) -> Vec<usize> {
    let mut out: Vec<_> = (0..items.len()).collect();
    out.sort_by_key(|&i| std::cmp::Reverse((items[i].severity, use_jev && items[i].raised(), items[i].confidence)));
    out
}

fn load(path: &Path) -> Result<Vec<Item>> {
    let text = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let report: Value = serde_json::from_slice(&text).with_context(|| format!("{} is not JSON", path.display()))?;
    serde_json::from_value(report["findings"].clone()).with_context(|| format!("{} is not a `sekisho scan --format json` report", path.display()))
}

/// One finding per request, so text in one finding cannot steer the answer about another.
fn ask(agent: &ureq::Agent, endpoint: &str, key: &str, item: &Item) -> Result<(f64, Value)> {
    let body = json!({"model": MODEL, "state": item.outbound(), "questions": {"review": {"type": "noul", "instructions": QUESTION}}});
    let started = Instant::now();
    let answer: Value = agent.post(endpoint).header("Authorization", &format!("Bearer {key}")).send_json(&body)?.body_mut().read_json()?;
    ensure!(answer["model"] == MODEL, "the service answered with a different model than {MODEL}");
    let p = answer["answers"]["review"]["noul"].as_f64().filter(|p| (0.0..=1.0).contains(p)).context("the answer holds no probability")?;
    let log = json!({"time": crate::acs::now(), "model": MODEL, "question_version": QUESTION_VERSION, "rule": item.rule, "probability": p,
                     "latency_ms": started.elapsed().as_millis() as u64, "input_tokens": answer["usage"]["input_tokens"]});
    Ok((p, log))
}

/// Fill in `jev` for ambiguous findings. The first failure stops all further requests.
fn consult(items: &mut [Item], endpoint: &str, key: &str, limit: usize, log: &Path) -> Result<usize> {
    let config = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(10))).max_redirects(0).build();
    let agent = ureq::Agent::new_with_config(config);
    let mut log = std::fs::OpenOptions::new().create(true).append(true).open(log).with_context(|| format!("cannot open {}", log.display()))?;
    let mut asked = 0;
    for item in items.iter_mut().filter(|i| i.ambiguous()).take(limit) {
        let (p, entry) = ask(&agent, endpoint, key, item)?;
        writeln!(log, "{entry}")?;
        item.jev = Some(p);
        asked += 1;
    }
    Ok(asked)
}

pub struct Options<'a> {
    pub endpoint: &'a str,
    /// None keeps everything on this machine.
    pub key: Option<&'a str>,
    pub state: &'a Path,
}

fn passed_file(state: &Path) -> std::path::PathBuf {
    state.join("jev-exit-test.json")
}

/// A pass counts only for the exact model and question it was measured with.
fn passed(state: &Path) -> bool {
    let record = std::fs::read(passed_file(state)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).unwrap_or_default();
    record["passed"] == true && record["model"] == MODEL && record["question_version"] == QUESTION_VERSION
}

pub fn run(report: &Path, options: &Options) -> Result<String> {
    let mut items = load(report)?;
    let mut note = "local order; nothing was sent".to_string();
    let mut use_jev = false;
    if let Some(key) = options.key {
        // A failed service leaves the local order in place. Triage must never stop a pipeline.
        match consult(&mut items, options.endpoint, key, MAX_REQUESTS, &options.state.join("jev-log.jsonl")) {
            Ok(asked) => {
                use_jev = passed(options.state);
                let mode = if use_jev { "may raise findings within a severity" } else { "shadow: answers logged, order unchanged" };
                note = format!("{MODEL} asked about {asked} findings; {mode}");
            }
            Err(e) => note = format!("Jev unavailable, local order used: {}", safe(&format!("{e:#}"), 200)),
        }
    }
    let mut out = format!("Review queue ({note})\n\n");
    for (n, i) in order(&items, use_jev).into_iter().enumerate() {
        let f = &items[i];
        let raised = if use_jev && f.raised() { "  [raised]" } else { "" };
        out +=
            &format!("{:>3}. {:<8} {}  {}:{}  {}{raised}\n", n + 1, f.severity.as_str(), safe(&f.rule, 40), safe(&f.path, 200), f.line, safe(&f.message, 200));
    }
    Ok(out)
}

/// Average precision of an order over labelled findings: 1.0 when every real problem comes first.
fn average_precision(items: &[Item], use_jev: bool) -> f64 {
    let (mut hits, mut sum) = (0.0, 0.0);
    for (n, i) in order(items, use_jev).into_iter().enumerate() {
        if items[i].confirmed == Some(true) {
            hits += 1.0;
            sum += hits / (n + 1) as f64;
        }
    }
    if hits == 0.0 { 0.0 } else { sum / hits }
}

/// 95% bootstrap interval for (Jev order - local order). Seeded, so a result can be repeated.
fn gain_interval(items: &[Item]) -> (f64, f64) {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |bound: usize| {
        // splitmix64
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % bound as u64) as usize
    };
    let mut gains: Vec<f64> = (0..RESAMPLES)
        .map(|_| {
            let sample: Vec<_> = (0..items.len()).map(|_| items[next(items.len())].clone()).collect();
            average_precision(&sample, true) - average_precision(&sample, false)
        })
        .collect();
    gains.sort_by(f64::total_cmp);
    (gains[RESAMPLES / 40], gains[RESAMPLES - RESAMPLES / 40 - 1])
}

/// The exit test: does Jev order labelled findings better than the local rules, beyond chance?
pub fn evaluate(labelled: &Path, options: &Options) -> Result<bool> {
    let mut items = load(labelled)?;
    let mut counts = BTreeMap::from([(true, 0), (false, 0)]);
    for item in &items {
        let label = item.confirmed.with_context(|| format!("{}:{} has no `confirmed` label", item.path, item.line))?;
        *counts.entry(label).or_default() += 1;
    }
    ensure!(
        items.len() >= MIN_LABELLED && counts.values().all(|&n| n >= MIN_EACH),
        "need {MIN_LABELLED} labelled findings with at least {MIN_EACH} real and {MIN_EACH} false"
    );
    let Some(key) = options.key else { bail!("the exit test needs --send-to-typesafe") };
    let everything = items.len();
    let asked = consult(&mut items, options.endpoint, key, everything, &options.state.join("jev-log.jsonl"))?;
    let (local, jev, (low, high)) = (average_precision(&items, false), average_precision(&items, true), gain_interval(&items));
    let ok = low > 0.0;
    let record = json!({"passed": ok, "model": MODEL, "question_version": QUESTION_VERSION, "findings": everything, "asked": asked,
                        "local_average_precision": local, "jev_average_precision": jev, "gain_95": [low, high], "time": crate::acs::now()});
    std::fs::write(passed_file(options.state), serde_json::to_string_pretty(&record)?)?;
    println!("local {local:.3}  with Jev {jev:.3}  gain 95% interval [{low:.3}, {high:.3}]");
    println!("{}", if ok { "passed: Jev may now raise findings" } else { "not passed: Jev stays in shadow" });
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(rule: &str, severity: Severity, confirmed: bool) -> Item {
        Item {
            rule: rule.into(),
            category: "c".into(),
            severity,
            confidence: Confidence::Medium,
            path: "secret/path.py".into(),
            line: 1,
            message: "contact a.sharma@corp.in".into(),
            confirmed: Some(confirmed),
            jev: None,
        }
    }

    /// Answers every request with the probability `reply` picks from the request body. Returns the URL and the bodies seen.
    fn service(model: &'static str, reply: fn(&str) -> &'static str) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let bodies = seen.clone();
        std::thread::spawn(move || {
            for mut request in server.incoming_requests() {
                let mut body = String::new();
                request.as_reader().read_to_string(&mut body).unwrap();
                let answer = format!(
                    r#"{{"model":"{model}","answers":{{"review":{{"type":"noul","noul":{}}}}},"usage":{{"input_tokens":9,"output_tokens":1}}}}"#,
                    reply(&body)
                );
                bodies.lock().unwrap().push(body);
                request.respond(tiny_http::Response::from_string(answer)).unwrap();
            }
        });
        (url, seen)
    }

    fn write(dir: &Path, items: &[Item]) -> std::path::PathBuf {
        let path = dir.join("report.json");
        std::fs::write(&path, json!({"findings": items}).to_string()).unwrap();
        path
    }

    fn by_rule(body: &str) -> &'static str {
        if body.contains("REAL") { "0.95" } else { "0.05" }
    }

    fn labelled() -> Vec<Item> {
        (0..60).map(|i| if i % 3 == 2 { item("REAL", Severity::Medium, true) } else { item("NOISE", Severity::Medium, false) }).collect()
    }

    #[test]
    fn sends_nothing_without_a_key_and_only_redacted_fields_with_one() {
        let dir = tempfile::tempdir().unwrap();
        let (url, seen) = service(MODEL, by_rule);
        let report = write(dir.path(), &[item("A", Severity::Medium, true), item("B", Severity::Critical, true)]);
        run(&report, &Options { endpoint: &url, key: None, state: dir.path() }).unwrap();
        assert!(seen.lock().unwrap().is_empty());
        run(&report, &Options { endpoint: &url, key: Some("k"), state: dir.path() }).unwrap();
        let bodies = seen.lock().unwrap();
        assert_eq!(bodies.len(), 1, "only the ambiguous finding is sent");
        assert!(!bodies[0].contains("sharma") && !bodies[0].contains("path.py") && bodies[0].contains("REDACTED_EMAIL"));
        let state: Value = serde_json::from_str(&bodies[0]).unwrap();
        let mut fields: Vec<_> = state["state"].as_object().unwrap().keys().collect();
        fields.sort();
        assert_eq!(fields, ["category", "confidence", "message", "rule", "severity"]);
    }

    #[test]
    fn shadow_until_the_exit_test_passes_then_raises_within_a_severity_only() {
        let dir = tempfile::tempdir().unwrap();
        let (url, _) = service(MODEL, by_rule);
        let options = Options { endpoint: &url, key: Some("k"), state: dir.path() };
        let queue = [item("NOISE", Severity::Medium, false), item("REAL", Severity::Medium, true), item("TOP", Severity::Critical, true)];
        let positions = |text: &str| ["TOP", "REAL", "NOISE"].map(|r| text.find(r).unwrap());

        let shadow = run(&write(dir.path(), &queue), &options).unwrap();
        let [top, real, noise] = positions(&shadow);
        assert!(top < noise && noise < real && shadow.contains("shadow"));

        assert!(evaluate(&write(dir.path(), &labelled()), &options).unwrap());
        let [top, real, noise] = positions(&run(&write(dir.path(), &queue), &options).unwrap());
        assert!(top < real && real < noise);
    }

    #[test]
    fn a_useless_opinion_does_not_pass() {
        let dir = tempfile::tempdir().unwrap();
        for reply in [(|_| "0.99") as fn(&str) -> &'static str, |b| if b.contains("REAL") { "0.1" } else { "0.9" }] {
            let (url, _) = service(MODEL, reply);
            assert!(!evaluate(&write(dir.path(), &labelled()), &Options { endpoint: &url, key: Some("k"), state: dir.path() }).unwrap());
            assert!(!passed(dir.path()));
        }
        let few = write(dir.path(), &labelled()[..20]);
        assert!(evaluate(&few, &Options { endpoint: "http://127.0.0.1:1", key: Some("k"), state: dir.path() }).is_err());
    }

    #[test]
    fn bad_answers_fall_back_to_the_local_order() {
        let dir = tempfile::tempdir().unwrap();
        let report = write(dir.path(), &[item("A", Severity::Medium, true)]);
        let mut urls = vec!["http://127.0.0.1:1".to_string(), service("jev-1.14.0", |_| "0.9").0];
        urls.extend([(|_| "7") as fn(&str) -> &'static str, |_| "\"high\"", |_| "null"].map(|r| service(MODEL, r).0));
        for url in urls {
            let out = run(&report, &Options { endpoint: &url, key: Some("k"), state: dir.path() }).unwrap();
            assert!(out.contains("Jev unavailable") && out.contains("  1. medium"), "{out}");
        }
    }
}
