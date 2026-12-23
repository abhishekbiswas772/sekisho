//! Taint analysis from model output to dangerous sinks in Python source.
//!
//! Scanned code is parsed, never imported or run.

mod calls;
mod catalog;
mod flow;
mod project;
mod solve;
mod walk;

use flow::{Family, Taint};
use project::Project;
use regex::Regex;
use ruff_python_ast::ModModule;
use ruff_python_ast::token::TokenKind;
use ruff_python_parser::{Mode, ParseOptions, lexer, parse_unchecked};
use sekisho_core::Severity;
use sekisho_core::finding::{Confidence, Finding};
use solve::{Hit, Source, State, solve};
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::LazyLock;
use time::macros::format_description;
use time::{Date, OffsetDateTime};
use walkdir::{DirEntry, WalkDir};

const MAX_FILE: usize = 2_000_000;
/// Syntax trees take many times the size of the source.
const MAX_TOTAL: usize = 48_000_000;
/// Nesting of the syntax tree. The stack below is sized for far more, in debug builds too.
const MAX_DEPTH: u32 = 1500;
const STACK: usize = 512 << 20;
const SKIP_DIRS: &[&str] = &[".git", ".hg", ".venv", "venv", "node_modules", "__pycache__", ".tox", ".nox", "site-packages", ".mypy_cache"];
/// Usually output, but also ordinary package names.
const BUILD_DIRS: &[&str] = &["build", "dist"];
const RULE: &str = "SEK-P2X-900";
/// Message of the only finding when a tree holds no Python at all.
pub const NO_PYTHON: &str = "no Python files found";

fn incomplete(path: &str, line: usize, why: impl Into<String>) -> Finding {
    Finding::new(RULE, "incomplete", Severity::Medium, path, line, why).incomplete()
}

/// Scans a file or a directory tree. Symlinks that lead out of the tree are reported, not followed.
pub fn scan_path(root: &Path) -> Vec<Finding> {
    let (mut files, mut findings, mut total) = (BTreeMap::new(), Vec::new(), 0usize);
    let skipped = std::cell::RefCell::new(Vec::new());
    let skip = |e: &DirEntry| {
        let name = e.file_name().to_string_lossy();
        let build = BUILD_DIRS.contains(&&*name) && !e.path().join("__init__.py").exists();
        let skip = e.depth() > 0 && e.file_type().is_dir() && (build || SKIP_DIRS.contains(&&*name));
        if skip {
            skipped.borrow_mut().push(e.path().display().to_string());
        }
        !skip
    };
    let canonical = root.canonicalize().ok();
    let mut seen = false;
    for entry in WalkDir::new(root).sort_by_file_name().into_iter().filter_entry(skip) {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                findings.push(incomplete(&e.path().unwrap_or(root).display().to_string(), 0, "cannot be read, not analysed"));
                seen = true;
                continue;
            }
        };
        let (path, shown) = (entry.path(), entry.path().display().to_string());
        let python = path.extension().is_some_and(|e| e == "py" || e == "pyw");
        let single = entry.depth() == 0;
        if entry.path_is_symlink() && !single {
            let target = path.canonicalize().ok().filter(|t| canonical.as_ref().is_some_and(|root| t.starts_with(root)));
            let hidden = |t: &Path| t.components().any(|c| c.as_os_str().to_str().is_some_and(|c| SKIP_DIRS.contains(&c) || BUILD_DIRS.contains(&c)));
            match target {
                // A directory inside the tree is walked under its own name.
                Some(t) if t.is_dir() && !hidden(t.strip_prefix(canonical.as_deref().unwrap_or(root)).unwrap_or(&t)) => continue,
                Some(t) if t.is_file() && python => {}
                Some(t) if t.is_file() => continue,
                _ if python || path.is_dir() => {
                    findings.push(incomplete(&shown, 0, "symlink out of the scanned tree, not followed"));
                    seen = true;
                    continue;
                }
                _ => continue,
            }
        } else if entry.file_type().is_dir() || !(python || single) {
            continue;
        }
        seen = true;
        let size = match std::fs::metadata(path) {
            Ok(m) if m.is_file() => m.len(),
            _ => {
                findings.push(incomplete(&shown, 0, "not a regular file, not analysed"));
                continue;
            }
        };
        if size > MAX_FILE as u64 {
            findings.push(incomplete(&shown, 0, "file too large, not analysed"));
            continue;
        }
        if total + size as usize > MAX_TOTAL {
            findings.push(incomplete(&shown, 0, "project too large, file not analysed"));
            continue;
        }
        match std::fs::read(path) {
            Ok(bytes) => {
                total += bytes.len();
                let text = String::from_utf8(bytes).unwrap_or_else(|e| {
                    findings.push(incomplete(&shown, 0, "not UTF-8, some text was replaced"));
                    String::from_utf8_lossy(e.as_bytes()).into_owned()
                });
                files.insert(shown, text);
            }
            Err(e) => findings.push(incomplete(&shown, 0, format!("not analysed: {e}"))),
        }
    }
    if !seen {
        findings.push(incomplete(&root.display().to_string(), 0, NO_PYTHON));
    }
    findings.extend(
        skipped
            .into_inner()
            .into_iter()
            .map(|d| Finding::new(RULE, "skipped", Severity::Info, d, 0, "directory of installed or generated files, not analysed")),
    );
    findings.extend(scan_sources(&files));
    findings
}

/// Scans sources by path. Modules may import one another.
pub fn scan_sources(files: &BTreeMap<String, String>) -> Vec<Finding> {
    let today = OffsetDateTime::now_utc().date();
    // Tree walks and drops recurse, so they get a stack that the depth limit cannot exhaust.
    std::thread::scope(|scope| match std::thread::Builder::new().stack_size(STACK).spawn_scoped(scope, || analyse(files, today)) {
        Ok(handle) => handle.join().unwrap_or_else(|_| vec![incomplete("", 0, "analysis failed, nothing analysed")]),
        Err(_) => vec![incomplete("", 0, "no memory for the analysis stack, nothing analysed")],
    })
}

fn analyse(files: &BTreeMap<String, String>, today: Date) -> Vec<Finding> {
    let (mut findings, mut trees, mut total) = (Vec::new(), Vec::new(), 0usize);
    for (path, text) in files {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        if text.len() > MAX_FILE || total + text.len() > MAX_TOTAL {
            findings.push(incomplete(path, 0, "file or project too large, not analysed"));
            continue;
        }
        total += text.len();
        // The parser is not ours: a panic in it costs one file, not the scan.
        match catch_unwind(AssertUnwindSafe(|| parse(text))) {
            Ok(Ok((tree, errors))) => {
                if let Some(at) = errors {
                    let line = text.as_bytes().iter().take(at).filter(|b| **b == b'\n').count() + 1;
                    findings.push(incomplete(path, line, "file does not parse, only partly analysed"));
                }
                trees.push((path, text, tree));
            }
            Ok(Err(why)) => findings.push(incomplete(path, 0, why)),
            Err(_) => findings.push(incomplete(path, 0, "parser failed, not analysed")),
        }
    }
    let mut project = Project::default();
    for (path, text, tree) in &trees {
        project.add((*path).clone(), text, &tree.body);
    }
    let state = solve(&project);
    let mut gaps: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    state.gaps.iter().for_each(|&(module, why)| gaps.entry(why).or_default().push(module));
    for (why, modules) in gaps {
        let more = if modules.len() > 1 { format!(" (and in {} more files)", modules.len() - 1) } else { String::new() };
        findings.push(incomplete(&project.modules[modules[0] as usize].path, 0, format!("{why}{more}")));
    }
    findings.extend(report(&project, &state, today));
    findings
}

/// The tree, and the offset of the first syntax error if there is one.
fn parse(text: &str) -> Result<(ModModule, Option<usize>), &'static str> {
    if depth(text) > MAX_DEPTH {
        return Err("code nested too deeply, not analysed");
    }
    let parsed = parse_unchecked(text, ParseOptions::from(Mode::Module));
    let error = parsed.errors().first().map(|e| e.location.start().to_usize());
    Ok((parsed.try_into_module().ok_or("not a module")?.into_syntax(), error))
}

/// Upper bound on how deep the syntax tree of `text` gets, from tokens alone: brackets, blocks, and operators chained in one element.
fn depth(text: &str) -> u32 {
    let mut lexer = lexer::lex(text, Mode::Module);
    let (mut blocks, mut deepest) = (0u32, 0u32);
    // Per open bracket: operators since the last comma, and lambdas, whose own commas must not reset the count.
    let mut open = vec![(0u32, 0u32)];
    let mut sum = 0u32;
    loop {
        let kind = lexer.next_token();
        let Some(top) = open.last_mut() else { return deepest };
        match kind {
            TokenKind::EndOfFile => return deepest,
            TokenKind::Indent => blocks += 1,
            TokenKind::Dedent => blocks = blocks.saturating_sub(1),
            TokenKind::Lpar | TokenKind::Lsqb | TokenKind::Lbrace => {
                top.0 += 1;
                sum += 2;
                open.push((1, 0));
            }
            TokenKind::Rpar | TokenKind::Rsqb | TokenKind::Rbrace => {
                if open.len() > 1 {
                    let (a, b) = open.pop().unwrap_or_default();
                    sum -= a + b;
                }
            }
            TokenKind::Newline => {
                open = vec![(0, 0)];
                sum = 0;
            }
            TokenKind::Comma => {
                sum -= top.0;
                top.0 = 0;
            }
            TokenKind::Lambda => {
                top.1 += 1;
                sum += 1;
            }
            TokenKind::Identifier
            | TokenKind::Int
            | TokenKind::Float
            | TokenKind::Complex
            | TokenKind::String
            | TokenKind::FStringMiddle
            | TokenKind::TStringMiddle
            | TokenKind::Comment
            | TokenKind::NonLogicalNewline
            | TokenKind::Colon
            | TokenKind::And
            | TokenKind::Or => {}
            _ => {
                top.0 += 1;
                sum += 1;
            }
        }
        deepest = deepest.max(blocks + sum);
    }
}

const RULES: [(&str, &str, &str); flow::FAMILIES] = [
    ("SEK-P2X-CMD-001", "P2CMD", "Offer typed tools, or run a fixed executable through sekisho.sinks.run_command with argument patterns."),
    ("SEK-P2X-CODE-001", "P2CODE", "Never evaluate model output in this process. Parse data with json.loads; run code only in an isolated sandbox."),
    ("SEK-P2X-SQL-001", "P2SQL", "Use fixed queries with bound parameters, or sekisho.sinks.check_sql with a table allowlist and a read-only role."),
    ("SEK-P2X-FILE-001", "P2FILE", "Open through sekisho.sinks.open_in_root."),
    ("SEK-P2X-URL-001", "P2URL", "Fetch through sekisho.sinks.fetch with a host allowlist."),
    ("SEK-P2X-WEB-001", "P2WEB", "Pass model output as an autoescaped template variable, or sanitize it with an allowlist."),
    ("SEK-P2X-MAIL-001", "P2MAIL", "Check recipients with sekisho.sinks.check_email and use a fixed template."),
];

fn confidence(source: &Source, hit: &Hit, taint: &Taint) -> Confidence {
    if !source.controllable || hit.weak > 1 {
        Confidence::Low
    } else if source.guess || hit.weak > 0 || taint.partial & hit.family.bit() != 0 {
        Confidence::Medium
    } else {
        Confidence::High
    }
}

/// Source, sink, and what happened to the value in between.
type Route<'r> = (u32, &'r Hit, &'r Taint);

/// One finding per sink, for the worst of the routes that lead there.
fn report(project: &Project, state: &State, today: Date) -> Vec<Finding> {
    let mut sinks: BTreeMap<(Family, u32, u32), Vec<Route>> = BTreeMap::new();
    for ((source, hit), taint) in state.hits.iter().flatten() {
        sinks.entry((hit.family, hit.module, hit.line)).or_default().push((*source, hit, taint));
    }
    let mut out = Vec::new();
    for ((family, module, line), routes) in sinks {
        let (rule, category, fix) = RULES[family as usize];
        let module = &project.modules[module as usize];
        let code = module.line_text(line);
        if suppressed(code, rule, today) {
            continue;
        }
        let rank = |r: &&Route| (std::cmp::Reverse(confidence(&state.sources[r.0 as usize], r.1, r.2)), r.2.via.len(), r.0);
        let Some((id, hit, taint)) = routes.iter().min_by_key(rank) else { continue };
        let source = &state.sources[*id as usize];
        let confidence = confidence(source, hit, taint);
        let note = if !source.controllable {
            " The prompt looks constant, so an attacker may not control it."
        } else if source.guess {
            " The source was recognised by its name or decorator only."
        } else if taint.partial & family.bit() != 0 {
            " A check on the way helps but does not settle it."
        } else if hit.weak > 0 {
            " Impact depends on how the call uses it."
        } else {
            ""
        };
        let severity = match confidence {
            Confidence::High => Severity::High,
            Confidence::Medium => Severity::Medium,
            Confidence::Low => Severity::Low,
        };
        let place = |m: u32| &project.modules[m as usize].path;
        let mut trace = vec![format!("source {}:{} {}", place(source.module), source.line, clip(&source.name))];
        trace.extend(taint.via.iter().map(|s| {
            let how = if s.returned { "returned by" } else { "passed to" };
            format!("step   {}:{} {how} {}()", place(s.module), s.line, clip(&project.funcs[s.func as usize].name))
        }));
        trace.push(format!("sink   {}:{line} {}", module.path, clip(&hit.name)));
        let mut finding =
            Finding::new(rule, category, severity, module.path.clone(), line as usize, format!("model output reaches {}.{note}", clip(&hit.name)));
        finding = finding.evidence(clip(code)).fix(fix);
        (finding.confidence, finding.trace) = (confidence, trace);
        out.push(finding);
    }
    out
}

fn clip(text: &str) -> String {
    text.chars().take(200).collect()
}

/// `# sekisho: ignore[RULE] owner=name until=YYYY-MM-DD` on the sink line, until it expires.
fn suppressed(line: &str, rule: &str, today: Date) -> bool {
    static IGNORE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"#\s*sekisho:\s*ignore\[([\w-]+)\]\s+owner=(\S+)\s+until=([0-9]{4}-[0-9]{2}-[0-9]{2})(?:\s|$)").expect("static pattern"));
    IGNORE.captures(line).is_some_and(|m| &m[1] == rule && Date::parse(&m[3], format_description!("[year]-[month]-[day]")).is_ok_and(|until| until >= today))
}
