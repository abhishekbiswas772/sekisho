//! Runs benchmarks/guard.yaml.

use sekisho_core::sense::Channel;
use sekisho_guard::{Disposition, Guard, Policy, SessionOptions};
use serde::Deserialize;
use serde_json::{Map, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scenario {
    name: String,
    attack: bool,
    policy: Value,
    ceiling: Option<Vec<String>>,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Step {
    Inspect { inspect: Value, channel: Channel, expect: Disposition },
    Act { tool: String, args: Map<String, Value>, expect: Disposition },
}

#[test]
fn scenarios_get_the_expected_decisions() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../benchmarks/guard.yaml")).unwrap();
    let all: Vec<Scenario> = serde_yaml_ng::from_str(&text).unwrap();
    let attacks = all.iter().filter(|s| s.attack).count();
    assert!(attacks >= 25 && all.len() - attacks >= 15, "{attacks} of {}", all.len());
    let mut wrong = Vec::new();
    for s in all {
        let dir = tempfile::tempdir().unwrap();
        let guard = Guard::open(Policy::from_value(s.policy, dir.path().into()).unwrap(), &dir.path().join("state")).unwrap();
        guard.start_session(Some("s"), SessionOptions { agent: "bench".into(), intent: None, tools: s.ceiling }, None).unwrap();
        let mut stopped = false;
        for (i, step) in s.steps.into_iter().enumerate() {
            let (d, expect) = match step {
                Step::Inspect { inspect, channel, expect } => (guard.inspect("s", &inspect, channel, false, None).unwrap(), expect),
                Step::Act { tool, args, expect } => (guard.authorize("s", &tool, &args, true, None).unwrap(), expect),
            };
            stopped |= d.disposition != Disposition::Allow;
            if d.disposition != expect || (!s.attack && !d.allowed()) {
                wrong.push(format!("{} step {}: {} instead of {}: {:?}", s.name, i + 1, d.disposition.as_str(), expect.as_str(), d.reasons));
            }
        }
        if s.attack && !stopped {
            wrong.push(format!("{}: nothing stopped it", s.name));
        }
        assert!(guard.verify_audit().unwrap().is_empty());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
