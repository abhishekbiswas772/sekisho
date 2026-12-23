//! Gate G1: recall and false-positive rate on the seeded packages in benchmarks/skills.yaml.

use sekisho_core::finding::Verdict;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;

#[derive(Deserialize)]
struct Case {
    name: String,
    malicious: bool,
    #[serde(default)]
    rules: Vec<String>,
    files: BTreeMap<String, String>,
}

#[test]
fn seeded_packages() {
    let yaml = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../benchmarks/skills.yaml")).unwrap();
    let cases: Vec<Case> = serde_yaml_ng::from_str(&yaml).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (mut bad, mut caught, mut good, mut alarms, mut wrong) = (0, 0, 0, 0, Vec::new());
    for case in &cases {
        let root = temp.path().join(&case.name);
        for (path, text) in &case.files {
            let file = root.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, text.replace("{{BLOB}}", &"QUJD".repeat(200))).unwrap();
        }
        let report = sekisho_skills::scan_skill(&root);
        let blocked = report.verdict == Verdict::Block;
        let missing: Vec<_> = case.rules.iter().filter(|r| !report.findings.iter().any(|f| f.rule == *r)).collect();
        if case.malicious {
            bad += 1;
            caught += usize::from(blocked);
        } else {
            good += 1;
            alarms += usize::from(blocked);
        }
        if blocked != case.malicious || !missing.is_empty() {
            let found: Vec<_> = report.findings.iter().map(|f| format!("{} {} {}:{} {}", f.severity.as_str(), f.rule, f.path, f.line, f.message)).collect();
            wrong.push(format!("{}: {:?}, missing {missing:?}\n    {}", case.name, report.verdict, found.join("\n    ")));
        }
    }
    println!("recall {caught}/{bad}, false alarms {alarms}/{good}\n{}", wrong.join("\n"));
    assert!(bad >= 25 && good >= 25);
    assert!(caught * 10 >= bad * 9, "recall {caught}/{bad}\n{}", wrong.join("\n"));
    assert!(alarms * 20 <= good, "false alarms {alarms}/{good}\n{}", wrong.join("\n"));
    assert!(!wrong.iter().any(|w| !w.contains("missing []")), "a required rule did not fire\n{}", wrong.join("\n"));
}
