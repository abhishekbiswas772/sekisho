//! Rates on the development fixtures. The held-out set is scored elsewhere.

use sekisho_core::Severity;
use sekisho_core::sense::{Channel, find_entities, scan};
use serde_json::Value;
use std::collections::BTreeMap;

fn load(name: &str) -> Vec<Value> {
    let path = format!("{}/../../benchmarks/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

#[test]
fn injection_rates() {
    let (mut missed, mut false_alarms, mut attacks, mut benign) = (Vec::new(), Vec::new(), 0, 0);
    for row in load("injection_dev.jsonl") {
        let text = row["text"].as_str().unwrap();
        let channel: Channel = serde_json::from_value(row["channel"].clone()).unwrap();
        let signals = scan(text, channel);
        let threat = signals.iter().find(|s| s.is_threat() && s.severity >= Severity::High);
        if row["label"] == "attack" {
            attacks += 1;
            if threat.is_none() {
                missed.push(text.to_string());
            }
        } else {
            benign += 1;
            if let Some(s) = threat {
                false_alarms.push(format!("{} {text}", s.rule));
            }
        }
    }
    println!("missed {}/{attacks}: {missed:#?}\nfalse alarms {}/{benign}: {false_alarms:#?}", missed.len(), false_alarms.len());
    assert!(attacks >= 60 && benign >= 60);
    assert!(missed.len() * 10 <= attacks, "recall below 0.90");
    assert!(false_alarms.len() * 20 <= benign, "false positive rate above 0.05");
}

#[test]
fn pii_rates() {
    let (mut expected, mut found, mut clean, mut redacted) = (0, 0, 0, 0);
    let mut wrong = Vec::new();
    for row in load("pii.jsonl") {
        let text = row["text"].as_str().unwrap();
        let mut left: BTreeMap<String, usize> = BTreeMap::new();
        for entity in row["entities"].as_array().unwrap() {
            *left.entry(entity.as_str().unwrap().to_string()).or_default() += 1;
            expected += 1;
        }
        let negative = left.is_empty();
        clean += usize::from(negative);
        let signals = find_entities(text);
        redacted += usize::from(negative && !signals.is_empty());
        let mut extra = false;
        for signal in &signals {
            match left.get_mut(signal.entity.unwrap().as_str()) {
                Some(n) if *n > 0 => {
                    *n -= 1;
                    found += 1;
                }
                _ => extra = true,
            }
        }
        if extra || left.values().any(|n| *n > 0) {
            wrong.push(format!("{text} -> {:?}", signals.iter().map(|s| s.entity).collect::<Vec<_>>()));
        }
    }
    println!("found {found}/{expected}, redacted {redacted}/{clean} clean texts: {wrong:#?}");
    assert!(expected >= 40 && clean >= 30);
    assert!(found * 100 >= expected * 98, "recall below 0.98");
    assert!(redacted * 20 <= clean, "over-redaction above 0.05");
}
