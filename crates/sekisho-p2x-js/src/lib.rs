//! Taint analysis from model output to dangerous sinks in JavaScript and TypeScript source.
//!
//! Scanned code is parsed, never imported or run.

mod calls;
mod catalog;
mod checks;
mod ir;
mod solve;
mod value;
mod walk;

use oxc_allocator::Allocator;
use oxc_parser::{ParseOptions, Parser};
use oxc_span::SourceType;
use sekisho_core::finding::Finding;
use sekisho_p2x::files::{Lang, collect, head, left_out as python_left_out, suffix};
use sekisho_p2x::report::{Rules, report};
use sekisho_p2x::{MAX_FILE, MAX_TOTAL, Skips, incomplete};
use solve::Project;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::thread;
use std::time::Duration;
use time::OffsetDateTime;

/// The parser recurses once per nested piece of syntax and has no limit of its own. The worst shapes need under 2 KB for each piece in
/// `pieces`, so this many fit on the stack.
const MAX_PIECES: usize = 500_000;
const STACK: usize = 1 << 30;
/// Brackets inside brackets. Real code stays far below it.
const MAX_NESTING: usize = 1500;
/// The longest that one file may keep the parser busy.
const MAX_PARSE: Duration = Duration::from_secs(20);
/// Message of the only finding when a tree holds no JavaScript or TypeScript at all.
pub const NO_JS: &str = "no JavaScript or TypeScript files found";

const LANG: Lang = Lang { wanted: |path| Ok(is_js(path)), unreadable: |_| None, generated, left_out, nothing: NO_JS };

fn is_js(path: &Path) -> bool {
    suffix(path, &["js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts"])
}

/// `scan_path_with` and the default skips.
pub fn scan_path(root: &Path) -> Vec<Finding> {
    scan_path_with(root, Skips::Default)
}

/// Scans a file or a directory tree. Symlinks that lead out of the tree are reported, not followed.
pub fn scan_path_with(root: &Path, skips: Skips) -> Vec<Finding> {
    let (mut files, _) = collect(root, skips, &LANG);
    // A file in a skipped place is read when scanned code imports it by its path.
    let mut todo: Vec<String> = files.sources.keys().cloned().collect();
    while let Some(from) = todo.pop() {
        let Some(text) = files.sources.get(&from) else { continue };
        let named: Vec<String> = catalog::RELATIVE.captures_iter(text).map(|c| c[1].to_string()).collect();
        for name in named {
            let Some(target) = solve::candidates(&from, &name).into_iter().find(|c| Path::new(c).is_file()) else { continue };
            let known = files.sources.contains_key(&target) || files.findings.iter().any(|f| f.incomplete && f.path == target);
            if known || !is_js(Path::new(&target)) {
                continue;
            }
            if files.inside(Path::new(&target)) {
                files.read(Path::new(&target));
                files.findings.retain(|f| f.incomplete || f.path != target);
                todo.push(target);
            } else {
                files.gap(Path::new(&target), "outside the scanned tree, not followed");
            }
        }
    }
    files.findings.extend(scan_sources(&files.sources));
    files.findings
}

/// `left_out`, and the caches and build output of JavaScript tools.
pub fn left_out(dir: &Path, skips: Skips) -> bool {
    let holds = |names: &[&str]| skips == Skips::Default && names.iter().any(|n| dir.join(n).exists());
    python_left_out(dir, skips)
        || match dir.file_name().and_then(|n| n.to_str()) {
            Some(".next") => holds(&["BUILD_ID", "build-manifest.json", "trace"]),
            Some(".nuxt") => holds(&["nuxt.d.ts", "dev", "dist"]),
            Some(".svelte-kit") => holds(&["generated", "ambient.d.ts"]),
            Some(".yarn") => holds(&["releases", "cache", "unplugged", "install-state.gz"]),
            Some("coverage") => holds(&["lcov.info", "lcov-report", "coverage-final.json"]),
            _ => false,
        }
}

/// Minified and bundled code repeats sources that are elsewhere, and people do not write it. The look can be faked, so gates read it.
fn generated(path: &Path, skips: Skips) -> Option<&'static str> {
    const LONG_LINE: usize = 500;
    if skips == Skips::None {
        return None;
    }
    let start = head(path, 64 << 10).ok()?;
    let text = String::from_utf8_lossy(&start);
    let size = std::fs::metadata(path).ok()?.len();
    if text.trim_start_matches('\u{feff}').trim_start().starts_with("<?xml") {
        return Some("XML, not TypeScript, not analysed");
    }
    // Licence comments at the top have short lines, so the later half decides.
    let later = &start[start.len() / 2..];
    let lines = later.iter().filter(|b| **b == b'\n').count() + 1;
    let minified = start.len() > 4096 && later.len() / lines > LONG_LINE;
    let bundled = size > 256 << 10 && catalog::BUNDLE.is_match(&text);
    let pnp = path.file_name().is_some_and(|n| n == ".pnp.cjs");
    (minified || bundled || pnp).then_some("minified or bundled, not analysed (--no-skip reads it)")
}

/// Scans sources by path. Files may import one another.
pub fn scan_sources(files: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    // Without a word that names a source there is no model output to follow.
    if !files.values().any(|text| catalog::RELEVANT.is_match(text)) {
        return findings;
    }
    let mut total = 0;
    let mut wanted = Vec::new();
    for (path, text) in files {
        if text.len() > MAX_FILE || total + text.len() > MAX_TOTAL {
            findings.push(incomplete(path, 0, "file or project too large, not analysed"));
        } else if pieces(text) > MAX_PIECES || nesting(text) > MAX_NESTING {
            findings.push(incomplete(path, 0, "code nested too deeply, not analysed"));
        } else {
            total += text.len();
            wanted.push((path.clone(), text.clone()));
        }
    }
    let mut project = Project::default();
    parse_all(wanted, &mut project, &mut findings);
    project.link();
    let today = OffsetDateTime::now_utc().date();
    // Tree walks and drops recurse, so they get a stack that the depth limit cannot exhaust.
    let analysed = thread::scope(|scope| {
        let run = move || {
            let state = solve::solve(&project);
            let mut out = state.gaps(&project);
            out.extend(report(state.routes(), &state.sources, &project, &RULES, today));
            out
        };
        match thread::Builder::new().stack_size(STACK).spawn_scoped(scope, run) {
            Ok(handle) => handle.join().unwrap_or_else(|_| vec![incomplete("", 0, "analysis failed, nothing analysed")]),
            Err(_) => vec![incomplete("", 0, "no memory for the analysis stack, nothing analysed")],
        }
    });
    findings.extend(analysed);
    findings
}

/// Parses on another thread, so that a file on which the parser hangs or fails costs the rest at most.
fn parse_all(files: Vec<(String, String)>, project: &mut Project, findings: &mut Vec<Finding>) {
    let names: Vec<_> = files.iter().map(|(path, _)| path.clone()).collect();
    let (send, receive) = channel();
    let work = move || {
        for (path, text) in files {
            // The parser is not ours: a panic in it costs one file, not the scan.
            let parsed = catch_unwind(AssertUnwindSafe(|| parse(&path, &text))).unwrap_or(Err("parser failed, not analysed"));
            if send.send((path, text, parsed)).is_err() {
                return;
            }
        }
    };
    if thread::Builder::new().stack_size(STACK).spawn(work).is_err() {
        findings.push(incomplete("", 0, "no memory for the parser stack, nothing analysed"));
        return;
    }
    for (done, name) in names.iter().enumerate() {
        match receive.recv_timeout(MAX_PARSE) {
            Ok((path, text, Ok((module, error)))) => {
                if let Some(at) = error {
                    let line = text.as_bytes().iter().take(at).filter(|b| **b == b'\n').count() + 1;
                    findings.push(incomplete(&path, line, "file does not parse, only partly analysed"));
                }
                if module.cut {
                    findings.push(incomplete(&path, 0, "code nested too deeply, only partly analysed"));
                }
                project.add(path, text, module);
            }
            Ok((path, _, Err(why))) => findings.push(incomplete(&path, 0, why)),
            Err(stopped) => {
                let why = if stopped == RecvTimeoutError::Timeout { "parser takes too long, not analysed" } else { "parser stopped, not analysed" };
                findings.push(incomplete(name, 0, why));
                findings.extend(names[done + 1..].iter().map(|n| incomplete(n, 0, "not analysed, the parser stopped at an earlier file")));
                return;
            }
        }
    }
}

/// The module, and the offset of the first syntax error if there is one.
fn parse(path: &str, text: &str) -> Result<(ir::Module, Option<usize>), &'static str> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let own = SourceType::from_path(path).unwrap_or_else(|_| SourceType::tsx());
    // Plain JavaScript may hold JSX, Flow types that read as TypeScript, or code that only a script may contain.
    let kinds = if own.is_typescript() { vec![own] } else { vec![own.with_jsx(true), SourceType::cjs().with_jsx(true), SourceType::tsx()] };
    let mut first = None;
    for kind in kinds {
        let allocator = Allocator::default();
        let options = ParseOptions { allow_return_outside_function: true, ..ParseOptions::default() };
        let parsed = Parser::new(&allocator, text, kind).with_options(options).parse();
        let error = parsed.diagnostics.first().map(|d| d.labels.first().map_or(0, |l| l.offset() as usize));
        if error.is_none() || first.is_none() {
            let module = ir::lower(&parsed.program, &solve::line_starts(text));
            if error.is_none() {
                return Ok((module, None));
            }
            first = Some((module, error));
        }
    }
    first.ok_or("not a module")
}

/// Upper bound on how deep the parser can recurse: words, and characters that can open or continue a nested piece of syntax.
fn pieces(text: &str) -> usize {
    let mut word = false;
    let mut count = 0;
    for b in text.bytes() {
        let inner = b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80;
        count += usize::from(
            inner && !word || matches!(b, b'(' | b'[' | b'{' | b'<' | b'!' | b'~' | b'-' | b'+' | b'=' | b'?' | b':' | b'*' | b'|' | b'&' | b'@' | b'`' | b'.'),
        );
        word = inner;
    }
    count
}

/// Brackets open at once, roughly: strings and comments are not told apart.
fn nesting(text: &str) -> usize {
    let (mut open, mut deepest) = (0usize, 0);
    for b in text.bytes() {
        match b {
            b'(' | b'[' | b'{' => open += 1,
            b')' | b']' | b'}' => open = open.saturating_sub(1),
            _ => {}
        }
        deepest = deepest.max(open);
    }
    deepest
}

const RULES: Rules = [
    ("SEK-P2X-CMD-101", "P2CMD", "Offer typed tools, or run a fixed program with execFile or spawn, an argument array and no shell."),
    (
        "SEK-P2X-CODE-101",
        "P2CODE",
        "Never evaluate model output in this process. Parse data with JSON.parse and a schema; run code only in an isolated sandbox.",
    ),
    ("SEK-P2X-SQL-101", "P2SQL", "Use fixed queries with bound parameters, table names from an allowlist and a read-only role."),
    ("SEK-P2X-FILE-101", "P2FILE", "Resolve the path with path.resolve and refuse it unless it starts with your root directory, or use path.basename."),
    ("SEK-P2X-URL-101", "P2URL", "Parse the address with new URL and check its hostname against an allowlist before the request."),
    ("SEK-P2X-WEB-101", "P2WEB", "Set textContent, let the framework escape it, or sanitize the HTML with DOMPurify."),
    ("SEK-P2X-MAIL-101", "P2MAIL", "Check recipients against an allowlist and use a fixed template."),
];
