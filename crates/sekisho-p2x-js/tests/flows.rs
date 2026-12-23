//! Near misses, hostile input and what the walk leaves out.

use sekisho_core::finding::{Confidence, Finding};
use sekisho_p2x::Skips;
use sekisho_p2x_js::{scan_path, scan_path_with, scan_sources};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const ASK: &str = "import OpenAI from 'openai';\nimport { exec, execFile } from 'child_process';\nconst openai = new OpenAI();\nasync function ask(q) {\n  const r = await openai.responses.create({ model: 'm', input: q });\n  return r.output_text;\n}\n";

fn scan(files: &[(&str, String)]) -> Vec<Finding> {
    scan_sources(&files.iter().map(|(path, text)| (path.to_string(), text.clone())).collect::<BTreeMap<_, _>>())
}

/// Rules found with at least medium confidence in `body`, which may call `ask`.
fn rules(body: &str) -> Vec<&'static str> {
    let found = scan(&[("a.ts", format!("{ASK}{body}"))]);
    assert!(found.iter().all(|f| !f.incomplete), "{body}: {found:?}");
    found.iter().filter(|f| f.confidence >= Confidence::Medium).map(|f| f.rule).collect()
}

fn incomplete(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.incomplete)
}

#[test]
fn checks_that_do_not_check_are_reported() {
    let cmd = "SEK-P2X-CMD-101";
    for (body, rule) in [
        // The check looks at another value.
        ("async function f(q, other) { const c = await ask(q); if (!['ls'].includes(other)) return; exec(c); }", cmd),
        // The check does not leave.
        ("async function f(q) { const c = await ask(q); if (!['ls'].includes(c)) console.warn('bad'); exec(c); }", cmd),
        // The wrong branch.
        ("async function f(q) { const c = await ask(q); if (['ls'].includes(c)) return; exec(c); }", cmd),
        // The value changes after the check.
        ("async function f(q) { let c = await ask(q); if (!['ls'].includes(c)) return; c = await ask(q); exec(c); }", cmd),
        // A pattern without an end lets anything follow.
        ("async function f(q) { const c = await ask(q); if (!/^[a-z]+/.test(c)) return; exec(c); }", cmd),
        // One of two alternatives is enough to pass.
        ("async function f(q, admin) { const c = await ask(q); if (['ls'].includes(c) || admin) exec(c); }", cmd),
        // Escaping for HTML does not help a shell.
        ("import he from 'he'; async function f(q) { exec(he.encode(await ask(q))); }", cmd),
        ("async function f(q) { execFile('sh', ['-c', await ask(q)]); }", cmd),
        // The host is not fixed until a slash ends it.
        ("async function f(q) { return fetch(`https://api.example.com${await ask(q)}`); }", "SEK-P2X-URL-101"),
        // The path is checked before its `..` is resolved.
        (
            "import fs from 'fs'; async function f(q) { const p = '/srv/' + await ask(q); if (!p.startsWith('/srv/')) return; fs.writeFileSync(p, ''); }",
            "SEK-P2X-FILE-101",
        ),
    ] {
        assert_eq!(rules(body), [rule], "{body}");
    }
}

#[test]
fn ordinary_code_stays_quiet() {
    for body in [
        "async function f(q) { const c = await ask(q); execFile('git', ['log', '--', c]); }",
        "async function f(q) { const c = await ask(q); if (!['ls'].includes(c)) return; exec(c); }",
        "async function f(q) { return fetch(`https://api.example.com/v1/${await ask(q)}`); }",
        "async function f(q) { const list = []; list.push(await ask(q)); return list.map((x) => x.length); }",
    ] {
        assert_eq!(rules(body), [""; 0], "{body}");
    }
}

#[test]
fn a_flow_through_a_relative_import_is_followed() {
    let lib = "import { exec } from 'child_process';\nexport function launch(c) { exec(c); }\n".to_string();
    let main = format!("import {{ launch }} from './lib';\n{ASK}export async function f(q) {{ launch(await ask(q)); }}\n");
    let found = scan(&[("src/lib.ts", lib.clone()), ("src/main.ts", main)]);
    assert_eq!(found.iter().map(|f| f.rule).collect::<Vec<_>>(), ["SEK-P2X-CMD-101"], "{found:?}");
    let quiet = format!("import {{ launch }} from './lib';\n{ASK}export async function f(q) {{ await ask(q); launch('ls'); }}\n");
    assert!(scan(&[("src/lib.ts", lib), ("src/main.ts", quiet)]).is_empty());
}

#[test]
fn an_ignore_comment_needs_an_owner_and_a_date() {
    let body = |comment: &str| format!("async function f(q) {{\n  exec(await ask(q)); {comment}\n}}");
    let soon = (time::OffsetDateTime::now_utc().date() + time::Duration::days(30)).to_string();
    let high = |comment: &str| scan(&[("a.ts", format!("{ASK}{}", body(comment)))]).iter().any(|f| f.severity >= sekisho_core::Severity::High);
    assert!(!high(&format!("// sekisho: ignore[SEK-P2X-CMD-101] owner=team until={soon}")));
    assert!(high("// sekisho: ignore[SEK-P2X-CMD-101]"));
    assert!(high("// sekisho: ignore[SEK-P2X-CMD-101] owner=team until=2001-01-01"));
}

#[test]
fn hostile_nesting_ends_in_a_finding() {
    let n = 100_000;
    let deep = [
        format!("{}1{}", "(".repeat(n), ")".repeat(n)),
        format!("x = {}1{}", "[".repeat(n), "]".repeat(n)),
        "{".repeat(n),
        format!("x = {}1", "!".repeat(n)),
        format!("x = a{}", ".b".repeat(n)),
        format!("x = {}1", "a => ".repeat(n)),
        format!("x = {}1", "a ? b : ".repeat(n)),
        "if (a) ".repeat(n),
        format!("x = {}", "<a>".repeat(n)),
        format!("x = {}", "`${".repeat(n)),
        format!("type T = {}", "A<".repeat(n)),
    ];
    for code in deep {
        let start = Instant::now();
        let found = scan(&[("a.tsx", format!("{ASK}{code}"))]);
        assert!(incomplete(&found), "{}", &code[..20]);
        assert!(start.elapsed() < Duration::from_secs(30), "{} took {:?}", &code[..20], start.elapsed());
    }
}

#[test]
fn the_most_nesting_that_is_parsed_fits_on_the_stack() {
    // Repeats of each shape stay just below the limit on pieces of syntax, which is 500,000.
    for (shape, pieces) in [
        ("!", 1),
        ("- ", 1),
        ("typeof ", 1),
        ("a => ", 2),
        ("a ? b : ", 4),
        ("async a => ", 3),
        ("a = ", 2),
        ("a ** ", 3),
        ("new ", 1),
        ("await ", 1),
        ("<a>", 2),
    ] {
        let found = scan(&[("a.tsx", format!("{ASK}x = {}1", shape.repeat(495_000 / pieces)))]);
        assert!(incomplete(&found), "{shape}: {found:?}");
    }
    for (shape, pieces) in [("if (a) ", 3), ("a: ", 2), ("while (a) ", 3), ("if (a) ; else ", 4), ("for (;;) ", 2)] {
        let found = scan(&[("a.tsx", format!("{ASK}{};", shape.repeat(495_000 / pieces)))]);
        assert!(incomplete(&found), "{shape}: {found:?}");
    }
}

#[test]
fn a_long_sum_is_followed_to_its_end() {
    let found = scan(&[("a.ts", format!("{ASK}async function f(q) {{ exec('a'{} + await ask(q)); }}", " + 'a'".repeat(20_000)))]);
    assert!(found.iter().any(|f| f.rule == "SEK-P2X-CMD-101") && !incomplete(&found), "{found:?}");
}

#[test]
fn a_bad_file_does_not_hide_the_others() {
    let good = format!("{ASK}async function f(q) {{ exec(await ask(q)); }}");
    let found = scan(&[("a.ts", "((((".repeat(9000)), ("b.ts", "const = ;".into()), ("c.ts", good), ("d.ts", " ".repeat(20 << 20))]);
    assert!(found.iter().any(|f| f.rule == "SEK-P2X-CMD-101" && f.path == "c.ts"), "{found:?}");
    for path in ["a.ts", "b.ts", "d.ts"] {
        assert!(found.iter().any(|f| f.incomplete && f.path == path), "{path}: {found:?}");
    }
}

#[test]
fn many_variables_in_a_cycle_end() {
    let mut body = String::from("async function f(q) { let v0 = await ask(q);");
    (1..1500).for_each(|i| body += &format!(" let v{i} = v{};", i - 1));
    body += " while (q) {";
    (1..1500).for_each(|i| body += &format!(" v{} = v{i} + v0;", i - 1));
    body += " } exec(v7); }";
    let start = Instant::now();
    let found = scan(&[("a.ts", format!("{ASK}{body}"))]);
    assert!(found.iter().any(|f| f.rule == "SEK-P2X-CMD-101" || f.incomplete), "{found:?}");
    assert!(start.elapsed() < Duration::from_secs(60), "{:?}", start.elapsed());
}

#[test]
fn minified_files_are_named_and_read_on_request() {
    let dir = tempfile::tempdir().unwrap();
    let attack = format!("{}async function f(q){{exec(await ask(q))}};{}", ASK.replace('\n', " "), "a=1;".repeat(3000));
    std::fs::write(dir.path().join("app.min.js"), attack).unwrap();
    std::fs::write(dir.path().join("ok.js"), "console.log(1)\n").unwrap();
    let found = scan_path(dir.path());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].message.contains("minified") && !found[0].incomplete, "{found:?}");
    assert!(scan_path_with(dir.path(), Skips::None).iter().any(|f| f.rule == "SEK-P2X-CMD-101"));
}

#[test]
fn a_tree_without_scripts_says_so() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.py"), "x = 1\n").unwrap();
    let found = scan_path(dir.path());
    assert_eq!(found[0].message, sekisho_p2x_js::NO_JS);
}

#[test]
#[cfg(unix)]
fn a_link_out_of_the_tree_is_not_followed() {
    let (dir, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    std::fs::write(outside.path().join("x.js"), format!("{ASK}ask('').then((c) => exec(c));")).unwrap();
    std::os::unix::fs::symlink(outside.path().join("x.js"), dir.path().join("x.js")).unwrap();
    std::fs::write(dir.path().join("ok.js"), "console.log(1)\n").unwrap();
    let found = scan_path(dir.path());
    assert!(incomplete(&found) && !found.iter().any(|f| f.rule == "SEK-P2X-CMD-101"), "{found:?}");
}
