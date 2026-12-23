//! Input built to crash, stall or blind the analysis.

use sekisho_core::finding::Finding;
use std::collections::BTreeMap;
use std::fs;
use std::time::Instant;

const ASK: &str = "import os\nfrom openai import OpenAI\ndef ask(q):\n    return OpenAI().responses.create(model='m', input=q).output_text\n";

fn one(source: &str) -> Vec<Finding> {
    let start = Instant::now();
    let found = sekisho_p2x::scan_sources(&BTreeMap::from([("app.py".into(), source.into())]));
    assert!(start.elapsed().as_secs() < 60, "took {:?} on {:?}", start.elapsed(), source.chars().take(60).collect::<String>());
    found
}

#[test]
fn nesting_is_refused_not_fatal() {
    let n = 200_000;
    let mut blocks = String::new();
    for i in 0..1800 {
        blocks += &format!("{}if x:\n", " ".repeat(i));
    }
    blocks += &format!("{}pass\n", " ".repeat(1800));
    for source in [
        "(".repeat(n) + &")".repeat(n),
        "(".repeat(n),
        "[".repeat(n),
        "{".repeat(n),
        "x = ".to_string() + &"-".repeat(n) + "1",
        "not ".repeat(n) + "x",
        "1**".repeat(n) + "1",
        "1+".repeat(n) + "1",
        "lambda: ".repeat(n) + "1",
        "lambda a, b: ".repeat(n) + "1",
        "1 if 1 else ".repeat(n) + "1",
        "a".to_string() + &".b".repeat(n),
        "a".to_string() + &"()".repeat(n),
        "a".to_string() + &"[0]".repeat(n),
        "await ".repeat(n) + "x",
        "async ".repeat(n) + "x",
        "x = ".to_string() + &"f'{".repeat(20_000),
        blocks,
        "match x:\n case ".to_string() + &"(".repeat(n),
        "x = 1 ".to_string() + &"if ".repeat(n),
        "*".repeat(n),
        "@".repeat(n),
        "yield ".repeat(n),
        "a = ".repeat(n) + "1",
        "a: ".repeat(n),
        "from ".repeat(n),
        "\\\n".repeat(n) + "(",
        "else ".repeat(n),
    ] {
        let found = one(&source);
        assert!(found.iter().any(|f| f.incomplete), "{:?}", source.chars().take(40).collect::<String>());
    }
}

#[test]
fn just_below_the_depth_limit_is_analysed() {
    for wrap in [("(", ")"), ("[", "]"), ("str(", ")"), ("-", ""), ("lambda: ", ""), ("1 if 1 else ", ""), ("{0: ", "}")] {
        let source = format!("{ASK}y = {}1{}\nos.system(ask(input()))\n", wrap.0.repeat(300), wrap.1.repeat(300));
        let found = one(&source);
        assert_eq!(found.iter().map(|f| f.rule).collect::<Vec<_>>(), ["SEK-P2X-CMD-001"], "{wrap:?}");
    }
    let concat = format!("{ASK}y = {}1\nos.system(y + ask(input()))\n", "1 + ".repeat(1400));
    assert_eq!(one(&concat).len(), 1);
}

#[test]
fn odd_text_does_not_panic() {
    for source in [
        "",
        "\u{feff}x = 1",
        "\0",
        "\r\r\n\r",
        "x = '\u{202e}é",
        "é = 1\nos.system(é)",
        "x[",
        "def",
        "class :",
        "f'{",
        "import",
        "from . import (",
        "x = 99999999999999999999999999999j",
        "\u{2028}",
        "from .... import a\na()",
        "import a.b.c as a\na.b.c()",
    ] {
        one(source);
    }
}

#[test]
fn explosive_shapes_finish() {
    let mut loops = String::from(ASK);
    for i in 0..60 {
        loops += &format!("{}for x{i} in y:\n", " ".repeat(i));
    }
    loops += &format!("{}os.system(ask(y))\n", " ".repeat(60));
    one(&loops);

    let ternaries = format!("{ASK}y = {}1{}\n", "(1 if (x in [".repeat(150), "]) else 2)".repeat(150));
    one(&ternaries);

    let mut branches = format!("{ASK}def f(q):\n");
    for i in 0..3000 {
        branches += &format!("  v{i} = ask(q)\n  if v{i} in q:\n    v{} = v{i}\n", (i * 7) % 3000);
    }
    one(&branches);

    // Every function calls every other: summaries keep changing.
    let mut tangle = String::from(ASK);
    for i in 0..120 {
        tangle += &format!("def f{i}(a, b):\n  if b == {i}:\n    return a\n");
        for j in 0..120 {
            tangle += &format!("  a = f{j}(b, a)\n");
        }
        tangle += "  os.system(a)\n  return a\n";
    }
    tangle += "f0(ask(input()), 1)\n";
    assert!(one(&tangle).iter().any(|f| f.rule == "SEK-P2X-CMD-001"));

    let mut wide = String::from("import os\nfrom openai import OpenAI\nL = []\n");
    for i in 0..500 {
        wide += &format!("L.append(OpenAI().responses.create(model='m', input=input('{i}')).output_text)\n");
    }
    wide += "os.system(L[0])\n";
    let found = one(&wide);
    assert!(found.iter().any(|f| f.rule == "SEK-P2X-CMD-001"));
    assert!(found.iter().any(|f| f.incomplete), "dropped sources are admitted");
}

#[test]
fn cyclic_star_imports_finish() {
    let stars: String = (0..40).map(|i| format!("from pkg.m{i} import *\n")).collect();
    let mut files: BTreeMap<_, _> = (0..40).map(|i| (format!("pkg/m{i}.py"), format!("{stars}missing{i}()\n"))).collect();
    files.insert("pkg/m39.py".into(), format!("{stars}{ASK}"));
    files.insert("main.py".into(), "import os\nfrom pkg.m0 import *\nos.system(ask(input()))\n".into());
    let start = Instant::now();
    let found = sekisho_p2x::scan_sources(&files);
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    assert_eq!(found.iter().map(|f| f.rule).collect::<Vec<_>>(), ["SEK-P2X-CMD-001"]);
}

#[test]
fn long_call_chains_are_followed() {
    let mut chain = format!("{ASK}def start(q):\n    f0(ask(q))\n");
    for i in 0..1000 {
        chain += &format!("def f{i}(x):\n    f{}(x)\n", i + 1);
    }
    chain += "def f1000(x):\n    os.system(x)\n";
    let found = one(&chain);
    assert_eq!(found.iter().map(|f| f.rule).collect::<Vec<_>>(), ["SEK-P2X-CMD-001"]);
}

#[test]
fn paths_that_cannot_be_read_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let outside = dir.path().join("outside");
    fs::create_dir_all(root.join("build/lib")).unwrap();
    fs::create_dir_all(root.join("build2/build")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let bad = format!("{ASK}os.system(ask(input()))\n");
    fs::write(root.join("ok.py"), &bad).unwrap();
    fs::write(root.join("build/lib/gen.py"), &bad).unwrap();
    fs::write(root.join("build2/build/__init__.py"), &bad).unwrap();
    fs::write(root.join("big.py"), "#".repeat(2_000_001)).unwrap();
    fs::write(root.join("latin.py"), b"x = '\xe9'\n").unwrap();
    fs::write(root.join("payload.txt"), &bad).unwrap();
    fs::write(outside.join("far.py"), &bad).unwrap();
    fs::write(root.join("notes.md"), "x").unwrap();
    std::os::unix::fs::symlink(outside.join("far.py"), root.join("far.py")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("pkg")).unwrap();
    std::os::unix::fs::symlink(root.join("payload.txt"), root.join("link.py")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", root.join("zero.py")).unwrap();
    std::os::unix::fs::symlink(root.join("loop.py"), root.join("loop.py")).unwrap();
    let found = sekisho_p2x::scan_path(&root);
    let names = |keep: &dyn Fn(&Finding) -> bool| {
        let mut n: Vec<_> =
            found.iter().filter(|f| keep(f)).map(|f| f.path.strip_prefix(root.to_str().unwrap()).unwrap().trim_start_matches('/').to_string()).collect();
        n.sort();
        n
    };
    assert_eq!(names(&|f| f.rule == "SEK-P2X-CMD-001"), ["build2/build/__init__.py", "link.py", "ok.py"]);
    assert_eq!(names(&|f| f.incomplete), ["big.py", "far.py", "latin.py", "loop.py", "pkg", "zero.py"]);
    assert_eq!(names(&|f| f.category == "skipped"), ["build"]);

    assert!(sekisho_p2x::scan_path(&outside.join("none")).iter().all(|f| f.incomplete));
    assert!(sekisho_p2x::scan_path(&root.join("notes.md")).iter().all(|f| !f.incomplete), "a named file is analysed whatever its suffix");
    let empty = tempfile::tempdir().unwrap();
    assert!(sekisho_p2x::scan_path(empty.path())[0].incomplete);
}

#[test]
#[ignore = "benchmark: cargo test --release -p sekisho-p2x -- --ignored --nocapture"]
fn two_thousand_files() {
    let mut files = BTreeMap::new();
    for i in 0..2000 {
        let next = (i + 1) % 2000;
        let mut source = format!("import os, json\nfrom openai import OpenAI\nfrom pkg.m{next} import step as follow\nNAMES = ('a', 'b')\n");
        for j in 0..20 {
            source += &format!(
                "class C{j}:\n    def __init__(self, x):\n        self.x = x\n    def go(self, y, z=1):\n        out = []\n        for i in range(3):\n            if y in NAMES:\n                out.append(self.x + y)\n            else:\n                out.append(json.loads(y)['k'])\n        return out\n"
            );
        }
        source += "def step(q, n=0):\n    r = OpenAI().responses.create(model='m', input=q).output_text\n    if n:\n        return follow(q, n - 1)\n    return C1(r).go(r)\n";
        if i % 10 == 0 {
            source += "def act(q):\n    os.system(step(q)[0])\n";
        }
        files.insert(format!("pkg/m{i}.py"), source);
    }
    let bytes: usize = files.values().map(String::len).sum();
    let start = Instant::now();
    let found = sekisho_p2x::scan_sources(&files);
    println!("2000 files, {bytes} bytes, {} findings, {} incomplete, {:?}", found.len(), found.iter().filter(|f| f.incomplete).count(), start.elapsed());
    assert_eq!(found.iter().filter(|f| f.rule == "SEK-P2X-CMD-001").count(), 200);
}
