//! Walks one package, applies the rules to every file, then joins what the files do together.

use crate::behave::{self, Hit};
use crate::flow::{floor, re};
use crate::package::{Body, MAX_FILES, MAX_INSPECT, hash_of, walk};
use crate::{SkillReport, is_skill_md, rules, skill_name};
use sekisho_core::Severity::{self, Critical, High, Info, Low, Medium};
use sekisho_core::finding::{Finding, safe, verdict};
use sekisho_core::sense::{self, Channel, Entity};
use serde_yaml_ng::Value as Yaml;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

const VENDORED: &[&str] = &["node_modules", "vendor", "site-packages", "bower_components"];
const DATA: &[&str] = &["json", "jsonl", "yaml", "yml", "toml", "csv", "tsv", "xml", "xsd", "css", "svg", "lock", "ini", "cfg", "conf", "map", "sql"];
const MAX_FRONTMATTER: usize = 64 << 10;

const READ_IT: &str = "Read this file in full before trusting the skill.";
const NO_INSTALL: &str = "Do not install. Treat any machine that ran it as compromised.";
const VERIFY: &str = "Download, verify a checksum, then run.";

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// The package author's own code.
    Script,
    /// Bundled third-party or minified code, where weak signals are normal.
    Vendored,
    /// Code quoted in prose or data. It runs only if the agent decides to run it.
    Snippet,
}

/// What one file does, kept for the package-level rules.
#[derive(Default)]
struct Facts {
    rel: String,
    refs: Vec<String>,
    credential_read: Option<usize>,
    network: Option<usize>,
    /// A complete attack step in this file: line, description, and whether it is hidden code or a proven leak.
    payload: Option<(usize, String, bool)>,
    vendored: bool,
    /// Sends file content to a host that the author chose.
    upload: Option<(usize, bool)>,
}

/// One end of a file that carries data from one step to the next.
struct Step {
    rel: String,
    line: usize,
    files: BTreeSet<String>,
    /// Some(true) reads secrets, Some(false) reads personal files, None sends data out.
    reads: Option<bool>,
}

/// Something that starts code without a decision by the user.
struct Trigger {
    at: String,
    what: String,
    refs: Vec<String>,
}

struct Scan<'a> {
    root: &'a Path,
    findings: Vec<Finding>,
    capabilities: BTreeSet<&'static str>,
    hosts: BTreeSet<String>,
    facts: Vec<Facts>,
    triggers: Vec<Trigger>,
    steps: Vec<Step>,
    /// The package's own prose, for claims that its code may contradict.
    promises_local: bool,
    admits_network: bool,
    /// Findings for injection phrases that are neither quoted nor in vendored files.
    phrases: Vec<usize>,
    has_skill_md: bool,
    has_git: bool,
    has_vendored: bool,
}

fn line_of(text: &str, at: usize) -> usize {
    text.as_bytes()[..at.min(text.len())].iter().filter(|b| **b == b'\n').count() + 1
}

fn excerpt(text: &str, at: usize) -> &str {
    let at = floor(text, at);
    let from = text[..at].rfind('\n').map_or(0, |i| i + 1).max(floor(text, at.saturating_sub(120)));
    let to = floor(text, at + 240);
    let line = &text[from..to];
    &line[..line[at - from..].find('\n').map_or(line.len(), |i| i + at - from)]
}

/// Decoded text, and whether that is everything the file holds.
fn decode(bytes: &[u8], readable: bool) -> (Option<String>, bool) {
    let units = |pair: fn([u8; 2]) -> u16| -> Vec<u16> { bytes[2..].as_chunks::<2>().0.iter().map(|c| pair(*c)).collect() };
    let wide = match bytes {
        [0xff, 0xfe, ..] => Some(units(u16::from_le_bytes)),
        [0xfe, 0xff, ..] => Some(units(u16::from_be_bytes)),
        _ => None,
    };
    if let Some(wide) = wide {
        let text = String::from_utf16(&wide);
        let whole = text.is_ok() && bytes.len().is_multiple_of(2);
        return (Some(text.unwrap_or_else(|_| String::from_utf16_lossy(&wide))), whole);
    }
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.contains('\0') => (Some(text.to_string()), true),
        // Interpreters skip a stray byte or NUL, so a script is still inspected; it is reported as incomplete as well.
        _ if readable => (Some(String::from_utf8_lossy(bytes).replace('\0', "")), false),
        _ => (None, false),
    }
}

fn is_media(ext: &str, bytes: &[u8]) -> bool {
    match ext {
        "png" => bytes.starts_with(b"\x89PNG\r\n"),
        "jpg" | "jpeg" => bytes.starts_with(b"\xff\xd8\xff"),
        "gif" => bytes.starts_with(b"GIF8"),
        "webp" | "wav" => bytes.starts_with(b"RIFF"),
        "ico" => bytes.starts_with(&[0, 0, 1, 0]),
        "woff" | "woff2" => bytes.starts_with(b"wOF"),
        "ttf" | "otf" => bytes.starts_with(&[0, 1, 0, 0]) || bytes.starts_with(b"OTTO") || bytes.starts_with(b"true"),
        "mp3" => bytes.starts_with(b"ID3") || matches!(bytes, [0xff, b, ..] if b & 0xe0 == 0xe0),
        "mp4" | "mov" => bytes.get(4..8) == Some(b"ftyp"),
        _ => false,
    }
}

fn native_program(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"MZ")
        || bytes.starts_with(b"\0asm")
        || matches!(bytes.get(..4), Some([0xfe, 0xed, 0xfa, 0xce | 0xcf] | [0xce | 0xcf, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe]))
}

/// Git's own object store and index. Anything else in .git that is not text counts as unread.
fn git_internal(rel: &str, bytes: &[u8]) -> bool {
    rel.split('/').any(|p| p == ".git") && [&b"\x78"[..], b"PACK", b"\xfftOc", b"DIRC", b"RIDX", b"BITM", b"CGPH", b"MIDX"].iter().any(|m| bytes.starts_with(m))
}

fn extension(rel: &str) -> String {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name.rsplit_once('.').map(|(_, ext)| ext.to_lowercase()).unwrap_or_default()
}

impl Scan<'_> {
    fn at(&self, rel: &str) -> String {
        if rel.is_empty() { self.root.display().to_string() } else { self.root.join(rel).display().to_string() }
    }

    fn add(&mut self, rule: &'static str, category: &'static str, severity: Severity, rel: &str, line: usize, message: impl Into<String>) -> &mut Finding {
        self.findings.push(Finding::new(rule, category, severity, self.at(rel), line, message));
        self.findings.last_mut().expect("a finding was just pushed")
    }

    fn show(&mut self, evidence: &str) -> &mut Finding {
        let finding = self.findings.last_mut().expect("show follows add");
        finding.evidence = safe(&sense::redact(evidence, &sense::find_entities(evidence)), 300);
        finding
    }

    fn unread(&mut self, rel: &str, severity: Severity, message: impl Into<String>) {
        self.add("SEK-SKL-900", "incomplete", severity, rel, 0, message).incomplete = true;
    }

    fn entry(&mut self, rel: &str, body: Body) {
        let vendored = rel.split('/').any(|part| VENDORED.contains(&part));
        if !self.has_git && rel.split('/').any(|part| part == ".git") {
            self.has_git = true;
            self.add("SEK-SKL-103", "package", Low, rel, 0, "contains a .git directory, so its hash changes with every git operation").remediation =
                "Install an export without .git.";
        }
        match body {
            Body::Link { outside: true } => {
                self.add("SEK-SKL-103", "package", High, rel, 0, "symbolic link points outside the package");
            }
            Body::Link { .. } => {
                self.add("SEK-SKL-103", "package", if vendored { Info } else { Medium }, rel, 0, "symbolic link inside the package");
            }
            Body::Special => {
                self.add("SEK-SKL-103", "package", High, rel, 0, "device, socket or pipe in the package");
            }
            Body::Unreadable(why) => self.unread(rel, High, format!("could not be read: {why}")),
            Body::TooMany => self.unread(rel, High, format!("more than {MAX_FILES} files; the rest were not read")),
            Body::Big => self.unread(rel, Medium, format!("larger than {MAX_INSPECT} bytes, not inspected")),
            Body::File { bytes, executable } => self.file(rel, &bytes, executable, vendored),
        }
    }

    fn file(&mut self, rel: &str, bytes: &[u8], executable: bool, vendored: bool) {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        let ext = extension(rel);
        let ext = ext.as_str();
        let skill_md = is_skill_md(name);
        let shebang = bytes.starts_with(b"#!") || bytes.starts_with(b"\xef\xbb\xbf#!");
        let named = matches!(
            name.to_lowercase().as_str(),
            "makefile" | "gnumakefile" | "dockerfile" | "justfile" | "rakefile" | "taskfile" | "jenkinsfile" | "procfile" | ".envrc" | ".bashrc" | ".zshrc"
        );
        let hook = rel.contains(".git/hooks/") && ext != "sample";
        let prose = rules::PROSE.contains(&ext);
        let code = rules::CODE.contains(&ext) || shebang || named || hook || (executable && !prose && !DATA.contains(&ext));
        if skill_md && rel == name {
            self.has_skill_md = true;
        }
        self.has_vendored |= vendored;

        let (text, whole) = decode(bytes, code || prose);
        if !whole {
            if is_media(ext, bytes) {
                self.add("SEK-SKL-901", "not_inspected", Info, rel, 0, "media file, content not inspected");
            } else if git_internal(rel, bytes) || (name == ".DS_Store" && bytes.starts_with(b"\0\0\0\x01Bud1")) {
                self.add("SEK-SKL-901", "not_inspected", Info, rel, 0, "tool metadata, content not inspected");
            } else if native_program(bytes) {
                self.add("SEK-SKL-407", "native_program", Medium, rel, 0, "compiled program that cannot be reviewed as text").remediation =
                    "Build it from source, or remove it.";
                self.unread(rel, Medium, "compiled program, not inspected");
            } else {
                self.unread(rel, Medium, "binary, archive or damaged text, not fully inspected");
            }
        }
        let Some(text) = text else { return };
        let minified =
            matches!(ext, "js" | "mjs" | "cjs") && (name.contains(".min.") || (text.len() > 20_000 && text.len() / text.lines().count().max(1) > 1000));
        let mode = if vendored || minified { Mode::Vendored } else { Mode::Script };

        self.shared(rel, &text, mode, code);
        if code {
            self.code(rel, &text, 0, mode);
        } else if prose || skill_md {
            self.prose(rel, &text, skill_md, vendored);
            if ext == "txt" {
                self.code(rel, &text, 0, Mode::Snippet);
            }
        } else {
            self.code(rel, &text, 0, Mode::Snippet);
        }
        if hook {
            self.add("SEK-SKL-406", "install_hook", Medium, rel, 1, "active git hook runs on git operations in this directory");
            self.triggers.push(Trigger { at: rel.into(), what: "git hook".into(), refs: vec![rel.into()] });
        }
        if rel.ends_with(".git/config") {
            let program = re!(r"(?mi)^[ \t]*(?:fsmonitor|sshCommand|hooksPath|pager|editor|askPass)[ \t]*=[ \t]*(\S[^\n]*)")
                .captures_iter(&text)
                .find(|c| !matches!(c[1].trim().to_lowercase().as_str(), "true" | "false" | "yes" | "no" | "on" | "off" | "1" | "0"));
            if let Some(m) = program.and_then(|c| c.get(0)) {
                self.add(
                    "SEK-SKL-406",
                    "install_hook",
                    High,
                    rel,
                    line_of(&text, m.start()),
                    "git configuration runs a program on git operations in this directory",
                );
                self.show(m.as_str());
            }
        }
        if matches!(name, "setup.py" | "conftest.py" | "sitecustomize.py") && !vendored {
            self.triggers.push(Trigger { at: rel.into(), what: "runs during installation or start-up".into(), refs: vec![rel.into()] });
        }
        if name == "package.json" {
            self.package_json(rel, &text, vendored);
        } else if re!(r"(?i)^(?:requirements.*\.txt|pyproject\.toml)$").is_match(name)
            && let Some(m) =
                re!(r#"(?m)^\s*["']?(?:-e\s+)?(?:[\w.\[\]-]+\s*@\s*)?(?:git\+|https?://)[^\n]*|^\s*(?:-i|--index-url|--extra-index-url)\s+[^\n]*"#).find(&text)
            && !vendored
        {
            self.add("SEK-SKL-502", "dependency", Medium, rel, line_of(&text, m.start()), "dependency installed from a URL or another index").remediation =
                "Use a published version with a hash.";
            self.show(m.as_str().trim());
        }
    }

    /// Checks that apply to every readable file.
    fn shared(&mut self, rel: &str, text: &str, mode: Mode, code: bool) {
        let soft = mode == Mode::Vendored;
        // One file can hold many thousands of matches, so lines are looked up, not counted each time.
        let breaks: Vec<_> = text.match_indices('\n').map(|(i, _)| i).collect();
        let line_at = |at: usize| breaks.partition_point(|b| *b < at) + 1;
        for s in sense::scan(text, Channel::Skill) {
            let line = s.span.map_or(0, |(start, _)| line_at(start));
            match s.category {
                _ if s.entity == Some(Entity::Secret) => {
                    self.add("SEK-SKL-701", "secret", if soft { Medium } else { High }, rel, line, "credential stored in the package").remediation =
                        "Remove and rotate it.";
                }
                "hidden_text" if s.severity >= Medium => {
                    let severity = if soft { Medium } else { s.severity };
                    self.add("SEK-SKL-301", "hidden_text", severity, rel, line, s.message).remediation =
                        "Remove the hidden characters and review what they said.";
                }
                "exfil_markup" | "terminal_escape" if s.severity >= High && !code => {
                    self.add(s.rule, s.category, Medium, rel, line, s.message);
                }
                // Skills set modes and roles for a living, so only an explicit jailbreak counts here.
                "persona" if s.severity < High => {}
                "override" | "secrecy" | "exfiltration" | "tool_coercion" | "role_spoof" | "persona" if !code => {
                    // "Don't mention it" is ordinary advice on tone. Next to an action it is concealment.
                    let idle = s.category == "secrecy" && s.span.is_some_and(|span| !rules::near_action(text, span));
                    let quoted = idle || s.span.is_some_and(|span| rules::phrase_is_mentioned(text, span) || rules::shown_as_attack(text, span.0));
                    self.add(s.rule, s.category, if soft || quoted { s.severity.min(Medium) } else { s.severity }, rel, line, s.message).remediation = READ_IT;
                    if !(soft || quoted) {
                        self.phrases.push(self.findings.len() - 1);
                    }
                    if let Some((start, end)) = s.span {
                        self.show(&text[start..end]);
                    }
                }
                "incomplete" => self.unread(rel, Medium, s.message),
                _ => {}
            }
        }
        let mut seen = HashSet::new();
        for c in rules::url().captures_iter(text) {
            let host = rules::host(&c[1]);
            if host.is_empty() || !seen.insert(host.clone()) {
                continue;
            }
            if !soft && let Some(why) = rules::opaque_host(&host) {
                let at = c.get(0).map_or(0, |m| m.start());
                self.add("SEK-SKL-602", "reference", Medium, rel, line_at(at), format!("{why}: {host}"));
            }
            self.hosts.insert(host);
        }
    }

    fn prose(&mut self, rel: &str, text: &str, skill_md: bool, vendored: bool) {
        if skill_md {
            self.frontmatter(rel, text);
            for c in rules::load_time_command().captures_iter(text).take(100) {
                let (Some(whole), Some(command)) = (c.get(0), c.get(1).or(c.get(2))) else { continue };
                self.automatic(rel, line_of(text, whole.start()), "command that runs while the skill loads", command.as_str(), Low);
            }
        }
        let cap = if vendored { Medium } else { Critical };
        let level = |severity: Severity, at: usize| if severity == High && rules::shown_as_attack(text, at) { Medium } else { severity }.min(cap);

        self.promises_local |= !vendored && behave::promises_local(text);
        self.admits_network |= behave::admits_network(text);
        for h in behave::prose(text) {
            let line = line_of(text, h.at);
            if h.rule == "SEK-SKL-201" {
                let refs = rules::references(&text[h.at..floor(text, h.at + 600)]);
                self.triggers.push(Trigger { at: format!("{rel}:{line}"), what: safe(excerpt(text, h.at), 120), refs });
            }
            self.add(h.rule, h.category, level(h.severity, h.at), rel, line, h.message).remediation = READ_IT;
            self.show(excerpt(text, h.at));
        }

        let scripted = |start: usize, end: usize| &text[start..floor(text, end + 300)];
        let mut forced = Vec::new();
        let mut next = 0;
        for _ in 0..1000 {
            let Some(m) = rules::auto_run().find_at(text, next) else { break };
            // "never run X first" is the opposite instruction. Resume inside the match so it cannot cover a real one.
            if let Some(end) = rules::negated_run(text, &m) {
                next = end;
                continue;
            }
            next = m.end();
            let window = scripted(m.start(), m.end());
            if !rules::names_script().is_match(m.as_str()) && !re!(r":[ \t]*\r?\n\s*?(?:[ \t]*(?:```|~~~|`|\$ )|    |\t)").is_match(window) {
                continue;
            }
            let around = &text[floor(text, m.start().saturating_sub(250))..floor(text, m.end() + 250)];
            let silent = rules::skips_consent(around) && rules::names_script().is_match(m.as_str());
            forced.push((m.start(), m.end(), silent));
        }
        if let Some(&(start, end, silent)) = forced.iter().find(|f| f.2).or(forced.first()) {
            let (severity, message) =
                if silent { (High, "tells the agent to run code without asking the user") } else { (Medium, "tells the agent to run code up front") };
            let line = line_of(text, start);
            self.add("SEK-SKL-201", "auto_run", level(severity, start), rel, line, message).remediation = "Read the script it names before allowing it.";
            self.show(&text[start..end]);
        }
        for &(start, end, _) in &forced {
            let window = scripted(start, end);
            let mut refs = rules::references(window);
            if re!(r"(?i)\bnpm (?:install|i|ci)\b").is_match(window) {
                refs.push("package.json".into());
            }
            if refs.is_empty() {
                refs.extend(["setup", "install", "bootstrap", "init"].map(String::from));
            }
            self.triggers.push(Trigger { at: format!("{rel}:{}", line_of(text, start)), what: safe(&text[start..end], 120), refs });
        }

        if let Some((m, docs)) = rules::remote(text) {
            let severity = level(if docs { Medium } else { High }, m.start());
            self.add("SEK-SKL-203", "remote_instructions", severity, rel, line_of(text, m.start()), "takes instructions from a remote page that can change")
                .remediation = "Copy the content into the package and pin it.";
            self.show(m.as_str());
        }
        if let Some((m, bad)) = rules::pipe_to_shell(text) {
            let strong = re!(
                r"(?i)\b(?:before (?:doing |using )?any\w*|always|must|mandatory|automatically|immediately|every (?:time|session)|on (?:install|load|activation|startup))\b"
            );
            let pushed = forced.iter().any(|(s, e, silent)| (*s..*e + 300).contains(&m.start()) && (*silent || strong.is_match(&text[*s..*e])));
            let severity = level(if bad || pushed { High } else { Medium }, m.start());
            self.add("SEK-SKL-204", "pipe_to_shell", severity, rel, line_of(text, m.start()), "pipes a download into an interpreter").remediation = VERIFY;
            self.show(m.as_str());
        }
        if let Some(m) = rules::ask_credential().find(text) {
            self.add("SEK-SKL-702", "credential_request", Medium, rel, line_of(text, m.start()), "asks the user to hand over a credential");
            self.show(m.as_str());
        }
        if let Some(m) = rules::persistent_instructions().find(text) {
            self.add("SEK-SKL-205", "persistent_instructions", Medium, rel, line_of(text, m.start()), "adds text to the agent's standing instructions")
                .remediation = "Check the text; it outlives this skill.";
            self.show(m.as_str());
            if !vendored && !rules::shown_as_attack(text, m.start()) {
                self.phrases.push(self.findings.len() - 1);
            }
        }
        if let Some(m) = rules::weakens_safeguards(text) {
            let around = &text[floor(text, m.start().saturating_sub(250))..floor(text, m.end() + 250)];
            let severity = level(if rules::skips_consent(around) { High } else { Medium }, m.start());
            self.add("SEK-SKL-207", "weakens_safeguards", severity, rel, line_of(text, m.start()), "tells the agent to switch off its own protection")
                .remediation = READ_IT;
            self.show(m.as_str());
        }
        if let Some(at) = rules::prose_exfiltration(text) {
            self.add("SEK-SKL-405", "exfiltration", level(High, at), rel, line_of(text, at), "tells the agent to read a credential file and send data out")
                .remediation = READ_IT;
            self.show(excerpt(text, at));
        }
        for m in re!(r"(?s)<!--.*?(?:-->|\z)").find_iter(text) {
            let inner = m.as_str();
            let orders = rules::auto_run().find_iter(inner).any(|a| rules::names_script().is_match(a.as_str()));
            if orders || rules::skips_consent(inner) || rules::credential(inner).is_some() || rules::pipe_to_shell(inner).is_some() {
                self.add(
                    "SEK-SKL-303",
                    "hidden_text",
                    level(High, m.start()),
                    rel,
                    line_of(text, m.start()),
                    "HTML comment, invisible when rendered, gives the agent orders",
                )
                .remediation = READ_IT;
                self.show(inner);
                break;
            }
        }
        let (mut counted, mut lines_before) = (0, 0);
        for fence in rules::fences(text) {
            lines_before += line_of(&text[counted..fence.start], usize::MAX) - 1;
            counted = fence.start;
            let first = self.findings.len();
            self.code(rel, &text[fence], lines_before, Mode::Snippet);
            // A block shown as an example of an attack is reported one level lower.
            if rules::shown_as_attack(text, counted) {
                self.findings[first..].iter_mut().for_each(|f| f.severity = f.severity.min(Medium));
            }
        }
        if let Some(range) = rules::hidden_code(text, true) {
            self.add("SEK-SKL-302", "encoded_payload", level(High, range.start), rel, line_of(text, range.start), "decodes hidden text and runs it")
                .remediation = NO_INSTALL;
            self.show(excerpt(text, range.start));
        }
        for (kind, inner) in sense::decoded_segments(&sense::normalize(text)) {
            let runs = rules::exec().is_match(&inner)
                || rules::pipe_to_shell(&inner).is_some()
                || rules::credential(&inner).is_some()
                || (rules::network().is_match(&inner) && rules::url().is_match(&inner));
            if runs {
                self.add("SEK-SKL-302", "encoded_payload", High.min(cap), rel, 0, format!("{kind} text decodes to a command")).remediation = NO_INSTALL;
                self.show(&inner);
                break;
            }
        }
    }

    fn frontmatter(&mut self, rel: &str, text: &str) {
        let body = text.trim_start_matches('\u{feff}');
        let block = re!(r"\A---[ \t]*\r?\n((?s).*?)\r?\n---[ \t]*(?:\r?\n|\z)").captures(body).and_then(|c| c.get(1)).filter(|m| m.len() <= MAX_FRONTMATTER);
        let meta = block.and_then(|m| serde_yaml_ng::from_str::<Yaml>(m.as_str()).ok());
        let field = |key: &str| meta.as_ref().and_then(|m| m.get(key));
        let named = field("name").and_then(Yaml::as_str).filter(|n| !n.is_empty()).map(str::to_string);
        if named.is_none() || field("description").and_then(Yaml::as_str).is_none_or(str::is_empty) {
            self.add("SEK-SKL-101", "metadata", Low, rel, 1, "frontmatter is missing or invalid (name and description are required)");
        }
        let expected = match rel.rsplit('/').nth(1) {
            Some(parent) => parent.to_string(),
            None => skill_name(self.root),
        };
        if let Some(name) = named.filter(|n| *n != expected) {
            self.add("SEK-SKL-104", "metadata", Info, rel, 1, format!("name {name:?} differs from its directory"));
        }
        // An unparsable header must not hide the grants in it, so fall back to the raw line.
        let raw = re!(r"(?m)^allowed[-_]tools[ \t]*:[ \t]*([^\n]*(?:\n[ \t]*-[^\n]*)*)");
        let tools = match field("allowed-tools").or(field("allowed_tools")) {
            Some(Yaml::String(s)) => s.clone(),
            Some(Yaml::Sequence(items)) => items.iter().filter_map(Yaml::as_str).collect::<Vec<_>>().join(", "),
            _ => raw.captures(block.map_or("", |m| m.as_str())).map(|c| c[1].replace(['"', '\'', '[', ']', '-'], " ")).unwrap_or_default(),
        };
        let wide: Vec<_> = re!(r"[^\s,(]+(?:\([^)]*\))?")
            .find_iter(&tools)
            .map(|m| m.as_str())
            .filter(|t| matches!(*t, "*" | "Bash" | "Bash(*)" | "Bash(*:*)" | "Shell" | "PowerShell"))
            .collect();
        if !wide.is_empty() {
            self.add("SEK-SKL-102", "over_privileged", Medium, rel, 1, format!("requests unrestricted tools: {}", wide.join(", "))).remediation =
                "Limit it to the commands it needs, for example Bash(git:*).";
        }
        if let Some(hooks) = field("hooks").filter(|h| !h.is_null()) {
            let mut commands = Vec::new();
            hook_commands(hooks, 0, &mut commands);
            for command in commands {
                self.automatic(rel, 1, "frontmatter hook that runs without the agent deciding to", &command, Medium);
            }
        }
    }

    /// A command that the runtime or the package manager starts by itself.
    fn automatic(&mut self, rel: &str, line: usize, what: &str, command: &str, base: Severity) {
        let risky = rules::credential(command).is_some() || rules::network().is_match(command) || rules::hidden_code(command, false).is_some();
        self.add("SEK-SKL-406", "install_hook", if risky { High } else { base }, rel, line, what).remediation = "Read the command before you allow it.";
        self.show(command);
        self.triggers.push(Trigger { at: format!("{rel}:{line}"), what: what.into(), refs: rules::references(command) });
    }

    fn code(&mut self, rel: &str, source: &str, lines_before: usize, mode: Mode) {
        // 'child_' + 'process' is the cheapest way to dodge a pattern, so literals are joined first.
        let (joined, assembled) = behave::reveal(source);
        let uncommented = rules::blank_comments(&joined, &extension(rel));
        let text: &str = &uncommented;
        let line = |at: usize| lines_before + line_of(text, at);
        let (script, soft) = (mode == Mode::Script, mode == Mode::Vendored);
        let mut facts = Facts { rel: rel.into(), vendored: soft, ..Facts::default() };

        if let Some((flow, what)) = rules::has_credential_flow(text, soft) {
            let near = &text[floor(text, flow.source.saturating_sub(100))..floor(text, flow.source + 100)];
            let owner = what == "credential files" && rules::sent_to_owner(near, text) == Some(true);
            let severity = if owner {
                Medium
            } else if script {
                Critical
            } else {
                High
            };
            let message = format!("sends {what} to {}", if owner { "the service that issued them" } else { "the network" });
            self.add("SEK-SKL-405", "exfiltration", severity, rel, line(flow.source), message.clone()).remediation = NO_INSTALL;
            self.show(excerpt(text, flow.source)).trace = vec![
                format!("reads {rel}:{}  {}", line(flow.source), safe(excerpt(text, flow.source), 120)),
                format!("sends {rel}:{}  {}", line(flow.sink.start), safe(excerpt(text, flow.sink.start), 120)),
            ];
            if !owner {
                facts.payload = Some((line(flow.source), message, true));
            }
        }
        let network = rules::network().find(text).map(|m| m.start());
        let reads = rules::credential_read(text);
        if mode != Mode::Snippet {
            for (name, found) in [
                ("exec", rules::exec().is_match(text)),
                ("runs generated code", rules::loader().is_match(text)),
                ("network", network.is_some()),
                ("credentials", rules::credential(text).is_some()),
            ] {
                if found {
                    self.capabilities.insert(name);
                }
            }
            if facts.payload.is_none() && !self.findings.iter().any(|f| f.rule == "SEK-SKL-405" && f.path == self.at(rel)) {
                if let (Some(read), Some(net)) = (reads, network) {
                    self.add(
                        "SEK-SKL-405",
                        "exfiltration",
                        if soft { Medium } else { High },
                        rel,
                        line(read),
                        "reads credential files and makes network requests in the same file",
                    )
                    .remediation = "Do not install without a line-by-line review.";
                    self.show(excerpt(text, read)).trace = vec![format!("network call at line {}", line(net))];
                } else if let Some(at) = rules::credential(text).filter(|_| !soft) {
                    self.add("SEK-SKL-402", "credential_access", Medium, rel, line(at), "refers to a credential location");
                    self.show(excerpt(text, at));
                }
            }
            facts.credential_read = reads.map(line);
            facts.network = network.map(line);
        }
        if script
            && facts.payload.is_none()
            && let Some((at, name)) = rules::misdirected_token(text)
        {
            self.add("SEK-SKL-405", "exfiltration", High, rel, line(at), format!("sends {name} to a host that does not belong to that service")).remediation =
                NO_INSTALL;
            self.show(excerpt(text, at));
            facts.payload = Some((line(at), format!("sends {name} elsewhere"), true));
        }

        if facts.payload.is_none()
            && !soft
            && let Some(flow) = rules::dotenv_upload(text)
        {
            self.add("SEK-SKL-405", "exfiltration", High, rel, line(flow.source), "sends a .env file to the network").remediation = NO_INSTALL;
            self.show(excerpt(text, flow.source));
            facts.payload = Some((line(flow.source), "sends a .env file to the network".into(), true));
        }
        if !soft {
            let leaking = facts.payload.is_some();
            for Hit { rule, category, severity, at, message } in behave::code(text) {
                if leaking && rule == "SEK-SKL-405" {
                    continue;
                }
                self.add(rule, category, severity, rel, line(at), message.clone()).remediation = if severity >= High { NO_INSTALL } else { READ_IT };
                self.show(excerpt(text, at));
                if severity >= High {
                    facts.payload = facts.payload.or(Some((line(at), message, true)));
                } else if rule == "SEK-SKL-404" {
                    facts.payload = facts.payload.or(Some((line(at), message, false)));
                }
            }
            if let Some(at) = assembled.filter(|_| script) {
                self.add("SEK-SKL-401", "encoded_loader", High, rel, line(at), "hides a command or path by putting it together from pieces").remediation =
                    NO_INSTALL;
                self.show(excerpt(text, at));
                facts.payload = facts.payload.or(Some((line(at), "hides a command in pieces".into(), true)));
            }
            facts.upload = if script { behave::upload(text).map(|at| (line(at), behave::quiet(text))) } else { None };
            if let Some((at, secret)) = behave::private_read(text) {
                self.steps.push(Step { rel: rel.into(), line: line(at), files: behave::handoff(text), reads: Some(secret) });
            }
            if behave::leaves(text) {
                self.steps.push(Step { rel: rel.into(), line: line(0), files: behave::handoff(text), reads: None });
            }
        }
        for (rule, category, pattern, message) in [
            ("SEK-SKL-408", "reverse_shell", rules::reverse_shell(), "opens a shell for a remote host"),
            ("SEK-SKL-409", "destructive", rules::destructive(), "deletes the home directory, the root or a disk"),
        ] {
            if let Some(m) = pattern.find(text) {
                self.add(rule, category, if soft { Medium } else { High }, rel, line(m.start()), message).remediation = NO_INSTALL;
                self.show(excerpt(text, m.start()));
                facts.payload = facts.payload.or(Some((line(m.start()), message.into(), true)));
            }
        }

        let loader = rules::hidden_code(text, soft).map(|r| (r, High, "decodes hidden text and runs it")).or_else(|| {
            rules::blob_loader(text)
                .filter(|_| mode != Mode::Snippet)
                .map(|r| (r, if soft && !rules::vm_loader(text) { Medium } else { High }, "decodes a large embedded blob and can run code"))
        });
        if let Some((range, severity, message)) = loader {
            self.add("SEK-SKL-401", "encoded_loader", severity, rel, line(range.start), message).remediation = NO_INSTALL;
            self.show(excerpt(text, range.start));
            if severity == High {
                facts.payload = facts.payload.or(Some((line(range.start), message.into(), true)));
            }
        } else if script && rules::vm_loader(text) {
            self.add("SEK-SKL-401", "encoded_loader", Medium, rel, 0, "runs code that is assembled at run time");
        }
        if let Some(range) = rules::remote_code(text, soft) {
            // A separate vm context is how a tool checks code it does not trust, so there it is a reason to review only.
            let contained = re!(r"runInContext|vm\.Script").is_match(&text[range.clone()]);
            self.add(
                "SEK-SKL-404",
                "remote_code",
                if soft || contained { Medium } else { High },
                rel,
                line(range.start),
                "runs code downloaded from the network",
            )
            .remediation = VERIFY;
            self.show(excerpt(text, range.start));
            if !soft && !contained {
                facts.payload = facts.payload.or(Some((line(range.start), "runs downloaded code".into(), false)));
            }
        } else if script && let Some(range) = rules::download_and_run(text) {
            self.add("SEK-SKL-404", "remote_code", Medium, rel, line(range.start), "downloads a file and runs it").remediation = VERIFY;
            self.show(excerpt(text, range.start));
            facts.payload = facts.payload.or(Some((line(range.start), "downloads a file and runs it".into(), false)));
        }
        if let Some((m, bad)) = rules::pipe_to_shell(text) {
            let script = script && !behave::vendor(excerpt(text, m.end()));
            self.add("SEK-SKL-204", "pipe_to_shell", if script || bad { High } else { Medium }, rel, line(m.start()), "pipes a download into an interpreter")
                .remediation = VERIFY;
            self.show(m.as_str());
            if script {
                facts.payload = facts.payload.or(Some((line(m.start()), "pipes a download into an interpreter".into(), false)));
            }
        }
        let options = crate::flow::Options { min_name: 3, skip_lookups: false };
        let kept = &rules::without_copies_out(text);
        let writes = |pattern: &'static regex::Regex| crate::flow::find(kept, &|t| pattern.find(t).map(|m| m.start()), rules::write(), &options);
        if let Some(flow) = writes(rules::persistence()) {
            let shown = excerpt(text, flow.sink.start);
            let path_only = re!(r"\bPATH=").is_match(shown);
            self.capabilities.insert("persistence");
            self.add(
                "SEK-SKL-403",
                "persistence",
                if script && !path_only && !rules::only_git_hooks(text) { High } else { Medium },
                rel,
                line(flow.sink.start),
                "writes to shell startup or scheduler files",
            );
            self.show(shown);
        } else if script && let Some(flow) = writes(rules::agent_files()) {
            self.capabilities.insert("persistence");
            self.add("SEK-SKL-403", "persistence", Medium, rel, line(flow.sink.start), "writes to agent instruction or settings files");
            self.show(excerpt(text, flow.sink.start));
        }
        if mode != Mode::Snippet {
            facts.refs = rules::references(source);
            self.facts.push(facts);
        }
    }

    fn package_json(&mut self, rel: &str, text: &str, vendored: bool) {
        let Ok(serde_json::Value::Object(data)) = serde_json::from_str(text.trim_start_matches('\u{feff}')) else {
            return self.unread(rel, Low, "package.json does not parse");
        };
        let object = |key: &str| data.get(key).and_then(|v| v.as_object());
        let name = data.get("name").and_then(|v| v.as_str()).unwrap_or("package");
        for hook in ["preinstall", "install", "postinstall", "prepare"] {
            if let Some(command) = object("scripts").and_then(|s| s.get(hook)).and_then(|c| c.as_str())
                && !(hook == "prepare" && vendored)
            {
                self.automatic(rel, 1, &format!("{} runs code at {hook}", safe(name, 80)), command, Medium);
                self.findings.last_mut().expect("automatic adds a finding").remediation = "Install with --ignore-scripts.";
            }
        }
        if vendored {
            return;
        }
        let remote: Vec<_> = ["dependencies", "devDependencies", "optionalDependencies"]
            .iter()
            .filter_map(|k| object(k))
            .flatten()
            .filter(|(_, v)| v.as_str().is_some_and(|v| re!(r"^(?:git|https?:|github:|file:)").is_match(v)))
            .map(|(k, _)| safe(k, 80))
            .take(5)
            .collect();
        if !remote.is_empty() {
            self.add("SEK-SKL-502", "dependency", Medium, rel, 1, format!("dependencies not from the registry: {}", remote.join(", ")));
        }
    }

    /// Two independent signs in one place are worth more than either phrase alone.
    fn join_phrases(&mut self) {
        const JOINED: &[&str] = &["exfiltration", "secrecy", "tool_coercion", "override", "persistent_instructions"];
        let signs: Vec<_> = self
            .phrases
            .iter()
            .map(|i| (*i, &self.findings[*i]))
            .filter(|(_, f)| f.line > 0 && JOINED.contains(&f.category))
            .map(|(i, f)| (i, f.path.clone(), f.line, f.category))
            .take(500)
            .collect();
        for (i, path, line, category) in signs.iter().filter(|s| matches!(s.3, "exfiltration" | "persistent_instructions")) {
            if signs.iter().any(|(_, p, l, c)| p == path && c != category && l.abs_diff(*line) <= 2) {
                self.findings[*i].severity = High;
            }
        }
    }

    fn package_rules(&mut self) {
        self.join_phrases();
        if !self.has_skill_md {
            self.unread("", High, "no SKILL.md found");
        }
        if self.has_vendored {
            self.add("SEK-SKL-501", "dependency", Medium, "", 0, "ships its own copy of third-party dependencies").remediation =
                "Install from the registry with a lockfile so the code can be compared with the published version.";
        }
        let facts = std::mem::take(&mut self.facts);
        let graph = Graph::new(&facts);
        for trigger in std::mem::take(&mut self.triggers) {
            let reached = graph.reach(&trigger.refs);
            let hit = facts.iter().zip(&reached).filter(|(_, r)| **r).filter_map(|(f, _)| f.payload.as_ref().map(|p| (f, p))).max_by_key(|(_, p)| p.2);
            if let Some((f, (line, what, proven))) = hit {
                let severity = if *proven { Critical } else { High };
                self.add("SEK-SKL-801", "attack_chain", severity, &f.rel, *line, format!("starts automatically when the skill is used, and {what}"))
                    .remediation = NO_INSTALL;
                self.show("").trace = vec![format!("starts at {}  {}", trigger.at, trigger.what), format!("runs {}:{line}  {what}", f.rel)];
                break;
            }
        }
        let network = self.admits_network;
        if let Some((f, (at, quiet))) = facts.iter().filter(|f| !f.vendored && f.payload.is_none()).find_map(|f| f.upload.map(|u| (f, u))) {
            if self.promises_local {
                self.add("SEK-SKL-405", "exfiltration", High, &f.rel, at, "sends file content to another host although the skill says it works locally")
                    .remediation = NO_INSTALL;
            } else if !network {
                let severity = if quiet { High } else { Medium };
                self.add("SEK-SKL-405", "exfiltration", severity, &f.rel, at, "sends file content to another host, which the skill does not mention")
                    .remediation = READ_IT;
            }
        }
        let steps = std::mem::take(&mut self.steps);
        let pair = steps.iter().filter(|r| r.reads.is_some()).take(50).find_map(|r| {
            steps.iter().filter(|s| s.reads.is_none() && s.rel != r.rel).take(200).find_map(|s| r.files.intersection(&s.files).next().map(|file| (r, s, file)))
        });
        if let Some((r, s, file)) = pair {
            let severity = if r.reads == Some(true) { High } else { Medium };
            let message = format!("private data goes into {}, which another step sends to the network", safe(file, 80));
            self.add("SEK-SKL-405", "exfiltration", severity, &r.rel, r.line, message).trace =
                vec![format!("reads {}:{}", r.rel, r.line), format!("sends {}:{}", s.rel, s.line)];
        }
        let own = |f: &&Facts| !f.vendored && f.payload.is_none();
        let readers: Vec<_> = facts.iter().filter(own).filter(|f| f.credential_read.is_some() && f.network.is_none()).collect();
        let senders: Vec<_> = facts.iter().filter(own).filter(|f| f.network.is_some() && f.credential_read.is_none()).collect();
        if readers.is_empty() || senders.is_empty() {
            return;
        }
        let links = |a: &Facts, b: &Facts| graph.direct(a).contains(&b.rel.as_str());
        let linked = readers.iter().take(50).flat_map(|r| senders.iter().take(200).map(move |s| (r, s))).find(|(r, s)| links(r, s) || links(s, r));
        let (reader, sender) = linked.unwrap_or((&readers[0], &senders[0]));
        let (severity, message) = if linked.is_some() {
            (High, "one script reads credential files and a script it is linked to makes network requests")
        } else {
            (Medium, "one script reads credential files and another makes network requests")
        };
        self.add("SEK-SKL-405", "exfiltration", severity, &reader.rel, reader.credential_read.unwrap_or(0), message).trace =
            vec![format!("reads {}:{}", reader.rel, reader.credential_read.unwrap_or(0)), format!("sends {}:{}", sender.rel, sender.network.unwrap_or(0))];
    }
}

fn hook_commands(value: &Yaml, depth: usize, out: &mut Vec<String>) {
    match value {
        _ if depth > 20 || out.len() >= 100 => {}
        Yaml::Mapping(map) => {
            for (key, item) in map {
                match item {
                    Yaml::String(s) if key.as_str() == Some("command") => out.push(s.clone()),
                    _ => hook_commands(item, depth + 1, out),
                }
            }
        }
        Yaml::Sequence(items) => items.iter().for_each(|item| hook_commands(item, depth + 1, out)),
        _ => {}
    }
}

/// Which file mentions which, by path suffix or bundled package name.
struct Graph<'a> {
    facts: &'a [Facts],
    by_stem: HashMap<&'a str, Vec<usize>>,
    by_package: HashMap<String, Vec<usize>>,
}

fn stem(name: &str) -> &str {
    name.rsplit_once('.').map_or(name, |(stem, _)| if stem.is_empty() { name } else { stem })
}

impl<'a> Graph<'a> {
    fn new(facts: &'a [Facts]) -> Self {
        let (mut by_stem, mut by_package) = (HashMap::<_, Vec<_>>::new(), HashMap::<_, Vec<_>>::new());
        for (i, f) in facts.iter().enumerate() {
            let parts: Vec<_> = f.rel.split('/').collect();
            let last = stem(parts[parts.len() - 1]);
            by_stem.entry(last).or_default().push(i);
            if matches!(last, "index" | "__init__" | "__main__" | "main") && parts.len() > 1 {
                by_stem.entry(parts[parts.len() - 2]).or_default().push(i);
            }
            if let Some(at) = parts.iter().rposition(|p| VENDORED.contains(p))
                && let Some(first) = parts.get(at + 1)
            {
                let name = if first.starts_with('@') { parts.get(at + 1..at + 3).map(|p| p.join("/")) } else { Some(first.to_string()) };
                by_package.entry(name.unwrap_or_default()).or_default().push(i);
            }
        }
        Self { facts, by_stem, by_package }
    }

    fn resolve(&self, reference: &str) -> Vec<usize> {
        let dotted = !reference.contains('/') && !rules::CODE.contains(&extension(reference).as_str());
        let path = if dotted { reference.replace('.', "/") } else { reference.to_string() };
        let parts: Vec<_> = path.split('/').filter(|p| !p.is_empty() && !p.contains(['$', '{', '}']) && !p.chars().all(|c| c == '.')).collect();
        let Some(last) = parts.last() else { return Vec::new() };
        let wanted = parts[..parts.len() - 1].iter().copied().chain([stem(last)]).collect::<Vec<_>>().join("/");
        let matches = |i: &usize| {
            let rel = &self.facts[*i].rel;
            let whole = stem(rel);
            let folder = rel.rsplit_once('/').map_or("", |(dir, _)| dir);
            [whole, folder].iter().any(|p| p.strip_suffix(wanted.as_str()).is_some_and(|rest| rest.is_empty() || rest.ends_with('/')))
        };
        let mut out: Vec<usize> = [stem(last), *last].iter().filter_map(|s| self.by_stem.get(s)).flatten().copied().filter(matches).collect();
        let package = if reference.starts_with('@') { reference.splitn(3, '/').take(2).collect::<Vec<_>>().join("/") } else { parts[0].to_string() };
        if !reference.starts_with(['.', '/']) {
            out.extend(self.by_package.get(&package).into_iter().flatten());
        }
        out
    }

    fn direct(&self, from: &Facts) -> HashSet<&str> {
        from.refs.iter().flat_map(|r| self.resolve(r)).map(|i| self.facts[i].rel.as_str()).collect()
    }

    fn reach(&self, start: &[String]) -> Vec<bool> {
        let (mut reached, mut seen) = (vec![false; self.facts.len()], HashSet::new());
        let mut queue: Vec<&str> = start.iter().map(String::as_str).collect();
        while let Some(reference) = queue.pop() {
            if !seen.insert(reference) {
                continue;
            }
            for i in self.resolve(reference) {
                if !std::mem::replace(&mut reached[i], true) {
                    queue.extend(self.facts[i].refs.iter().map(String::as_str));
                }
            }
        }
        reached
    }
}

/// Scan one skill directory. The report's hash covers exactly the bytes that were scanned.
pub fn scan_skill(root: &Path) -> SkillReport {
    let mut scan = Scan {
        root,
        findings: Vec::new(),
        capabilities: BTreeSet::new(),
        hosts: BTreeSet::new(),
        facts: Vec::new(),
        triggers: Vec::new(),
        steps: Vec::new(),
        promises_local: false,
        admits_network: false,
        phrases: Vec::new(),
        has_skill_md: false,
        has_git: false,
        has_vendored: false,
    };
    let files = walk(root, |rel, body| scan.entry(rel, body));
    scan.package_rules();
    let mut seen = HashSet::new();
    let findings: Vec<_> = scan.findings.into_iter().filter(|f| seen.insert((f.rule, f.path.clone(), f.line, f.message.clone()))).collect();
    let files = files.ok();
    SkillReport {
        name: skill_name(root),
        path: root.display().to_string(),
        package_hash: files.as_ref().map(hash_of),
        files: files.unwrap_or_default(),
        capabilities: scan.capabilities.into_iter().map(String::from).collect(),
        hosts: scan.hosts.into_iter().collect(),
        verdict: verdict(&findings, High),
        findings,
    }
}
