//! Taint analysis from model output to dangerous sinks in Python source.
//!
//! Scanned code is parsed, never imported or run.

mod calls;
pub mod catalog;
pub mod files;
pub mod flow;
mod imports;
mod notebook;
mod project;
pub mod report;
mod solve;
mod walk;

pub use files::{Skips, left_out};
pub use imports::{Imports, sdk_imports};
use project::Project;
use regex::Regex;
use report::{Quotes, Rules, clip, report};
use ruff_python_ast::ModModule;
use ruff_python_ast::token::TokenKind;
use ruff_python_parser::{Mode, ParseOptions, lexer, parse_unchecked};
use sekisho_core::Severity;
use sekisho_core::finding::Finding;
use solve::solve;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::LazyLock;
use time::{Date, OffsetDateTime};

pub const MAX_FILE: usize = 2_000_000;
/// Syntax trees take many times the size of the source.
pub const MAX_TOTAL: usize = 48_000_000;
/// Nesting of the syntax tree. The stack below is sized for far more, in debug builds too.
const MAX_DEPTH: u32 = 1500;
const STACK: usize = 512 << 20;
pub const RULE: &str = "SEK-P2X-900";
/// Message of the only finding when a tree holds no Python at all.
pub const NO_PYTHON: &str = "no Python files found";

pub fn incomplete(path: &str, line: usize, why: impl Into<String>) -> Finding {
    Finding::new(RULE, "incomplete", Severity::Medium, path, line, why).incomplete()
}

/// `scan_path_with` and the default skips.
pub fn scan_path(root: &Path) -> Vec<Finding> {
    scan_path_with(root, Skips::Default)
}

/// Scans a file or a directory tree. Symlinks that lead out of the tree are reported, not followed.
pub fn scan_path_with(root: &Path, skips: Skips) -> Vec<Finding> {
    let (mut files, unwalked) = files::collect(root, skips, &files::PYTHON);
    files.follow(unwalked);
    files.findings.extend(scan_sources(&files.sources));
    files.findings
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
        if text.contains('\0') {
            findings.push(incomplete(path, 0, "holds null bytes, Python may read it differently"));
        }
        if let Some(name) = foreign_encoding(text) {
            findings.push(incomplete(path, 0, format!("declares the encoding {}, so Python runs other code than was analysed", clip(name))));
        }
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
    let routes = state.hits.iter().flatten().map(|((source, hit), taint)| (*source, hit, taint));
    findings.extend(report(routes, &state.sources, &project, &RULES, today));
    findings
}

/// The encoding of a PEP 263 comment, unless it leaves ASCII text as it is written.
fn foreign_encoding(text: &str) -> Option<&str> {
    static COOKIE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[ \t\x0c]*#.*?coding[:=][ \t]*([-\w.]+)").expect("static pattern"));
    static BLANK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[ \t\x0c]*(?:#|$)").expect("static pattern"));
    const SAME: &[&str] = &[
        "utf-8",
        "utf8",
        "u8",
        "utf",
        "cp65001",
        "ascii",
        "us-ascii",
        "646",
        "latin-1",
        "latin1",
        "latin",
        "l1",
        "iso-8859-1",
        "iso8859-1",
        "8859",
        "cp819",
        "iso-latin-1",
    ];
    let mut lines = text.split('\n').flat_map(|l| l.strip_suffix('\r').unwrap_or(l).split('\r'));
    let (first, second) = (lines.next()?, lines.next().unwrap_or(""));
    let cookie = COOKIE.captures(first).or_else(|| BLANK.is_match(first).then(|| COOKIE.captures(second)).flatten())?;
    let name = cookie.get(1)?.as_str();
    let plain = name.to_ascii_lowercase().replace('_', "-");
    // CPython reads any `utf-8-...` as UTF-8, and likewise for Latin-1.
    let same = SAME.contains(&&*plain) || ["utf-8-", "latin-1-", "iso-8859-1-", "iso-latin-1-"].iter().any(|p| plain.starts_with(p));
    (!same).then_some(name)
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

impl Quotes for Project<'_> {
    fn path(&self, module: u32) -> &str {
        &self.modules[module as usize].path
    }

    fn line_text(&self, module: u32, line: u32) -> &str {
        self.modules[module as usize].line_text(line)
    }

    fn func(&self, func: u32) -> &str {
        &self.funcs[func as usize].name
    }
}

const RULES: Rules = [
    ("SEK-P2X-CMD-001", "P2CMD", "Offer typed tools, or run a fixed executable through sekisho.sinks.run_command with argument patterns."),
    ("SEK-P2X-CODE-001", "P2CODE", "Never evaluate model output in this process. Parse data with json.loads; run code only in an isolated sandbox."),
    ("SEK-P2X-SQL-001", "P2SQL", "Use fixed queries with bound parameters, or sekisho.sinks.check_sql with a table allowlist and a read-only role."),
    ("SEK-P2X-FILE-001", "P2FILE", "Open through sekisho.sinks.open_in_root."),
    ("SEK-P2X-URL-001", "P2URL", "Fetch through sekisho.sinks.fetch with a host allowlist."),
    ("SEK-P2X-WEB-001", "P2WEB", "Pass model output as an autoescaped template variable, or sanitize it with an allowlist."),
    ("SEK-P2X-MAIL-001", "P2MAIL", "Check recipients with sekisho.sinks.check_email and use a fixed template."),
];
