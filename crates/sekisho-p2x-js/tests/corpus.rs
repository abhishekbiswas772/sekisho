//! Recall and precision over benchmarks/p2x_js.txt, counting medium and high confidence. The cases were written with the rules.

use sekisho_core::finding::Confidence;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn recall_and_precision_on_the_development_cases() {
    let corpus = include_str!("../../../benchmarks/p2x_js.txt");
    let (mut hits, mut missed, mut wrong, mut good, mut bad) = (0u32, Vec::new(), Vec::new(), 0, 0);
    for case in corpus.split("// case: ").skip(1) {
        let (header, source) = case.split_once('\n').expect("a case has a body");
        let (name, family) = header.split_once(" | expect: ").expect("a case has a label");
        let findings = sekisho_p2x_js::scan_sources(&BTreeMap::from([("app/main.tsx".to_string(), source.to_string())]));
        assert!(findings.iter().all(|f| !f.incomplete), "{name}: {findings:?}");
        let found: BTreeSet<_> = findings.iter().filter(|f| f.confidence >= Confidence::Medium).map(|f| f.category.trim_start_matches("P2")).collect();
        if family == "none" {
            good += 1;
        } else {
            bad += 1;
            if found.contains(family) { hits += 1 } else { missed.push(name) }
        }
        wrong.extend(found.iter().filter(|f| **f != family).map(|f| format!("{name}: {f}")));
    }
    assert!(bad >= 40 && good >= 40, "{bad} vulnerable, {good} benign");
    let recall = f64::from(hits) / f64::from(bad);
    let precision = f64::from(hits) / (f64::from(hits) + wrong.len() as f64);
    println!("{bad} vulnerable, {good} benign, recall {recall:.3}, precision {precision:.3}\nmissed {missed:?}\nwrong {wrong:?}");
    assert!(recall >= 0.9 && precision >= 0.9, "recall {recall:.3}, precision {precision:.3}, missed {missed:?}, wrong {wrong:?}");
}
