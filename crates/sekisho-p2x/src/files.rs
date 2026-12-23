//! Which files of a tree are source code that has to be read, and which directories may be left out.

use crate::{MAX_FILE, MAX_TOTAL, NO_PYTHON, RULE, incomplete};
use regex::Regex;
use sekisho_core::Severity;
use sekisho_core::finding::Finding;
use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use walkdir::WalkDir;

const MAX_NOTEBOOK: u64 = 50_000_000;

/// Which directories a scan may leave out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Skips {
    /// Directories that look like an installed environment or build output. Each is reported as Info, and files in it that scanned code
    /// names are read anyway. Whoever writes the tree can fake the look, so this is for a developer's own checkout.
    #[default]
    Default,
    /// Only `.git`, which git itself refuses to track. For gates that scan somebody else's changes.
    None,
}

/// A directory the walk did not enter: left out as generated, or a symlink to a directory inside the tree.
pub struct Unwalked {
    dir: PathBuf,
    /// Files already read from here, so that symlink cycles end.
    read: HashSet<PathBuf>,
}

pub struct Files {
    canonical: Option<PathBuf>,
    pub sources: BTreeMap<String, String>,
    pub findings: Vec<Finding>,
    total: usize,
}

/// How to tell the files of one language.
pub struct Lang {
    pub wanted: fn(&Path) -> std::io::Result<bool>,
    /// Why a file holds code that cannot be read, if it does.
    pub unreadable: fn(&Path) -> Option<&'static str>,
    /// Why a file is generated and may be left out, if it is.
    pub generated: fn(&Path, Skips) -> Option<&'static str>,
    pub left_out: fn(&Path, Skips) -> bool,
    /// Message when there is no file at all.
    pub nothing: &'static str,
}

pub const PYTHON: Lang = Lang { wanted: is_python, unreadable: unreadable_kind, generated: |_, _| None, left_out, nothing: NO_PYTHON };

pub fn collect(root: &Path, skips: Skips, lang: &Lang) -> (Files, Vec<Unwalked>) {
    let mut files = Files { canonical: root.canonicalize().ok(), sources: BTreeMap::new(), findings: Vec::new(), total: 0 };
    let mut unwalked = Vec::new();
    let mut seen = false;
    let mut walk = WalkDir::new(root).sort_by_file_name().into_iter();
    while let Some(entry) = walk.next() {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                files.gap(e.path().unwrap_or(root), "cannot be read, not analysed");
                seen = true;
                continue;
            }
        };
        let (path, single) = (entry.path(), entry.depth() == 0);
        if !single && path.is_dir() {
            if (lang.left_out)(path, skips) {
                let why = "directory of installed or generated files, not analysed";
                files.findings.push(Finding::new(RULE, "skipped", Severity::Info, path.display().to_string(), 0, why));
                if entry.file_type().is_dir() {
                    walk.skip_current_dir();
                }
            } else if !entry.path_is_symlink() {
                continue;
            } else if !files.inside(path) {
                files.gap(path, "symlink out of the scanned tree, not followed");
                seen = true;
                continue;
            }
            if entry.file_name() != ".git" {
                unwalked.push(Unwalked { dir: path.to_path_buf(), read: HashSet::new() });
            }
            continue;
        }
        if entry.file_type().is_dir() {
            continue;
        }
        if let Some(why) = (lang.unreadable)(path) {
            files.gap(path, why);
            seen = true;
            continue;
        }
        match if single { Ok(true) } else { (lang.wanted)(path) } {
            Ok(false) => continue,
            Ok(true) if !single && let Some(why) = (lang.generated)(path, skips) => {
                files.findings.push(Finding::new(RULE, "skipped", Severity::Info, path.display().to_string(), 0, why));
            }
            Ok(true) if single || !entry.path_is_symlink() || files.inside(path) => files.read(path),
            Ok(true) => files.gap(path, "symlink out of the scanned tree, not followed"),
            Err(e) => files.gap(path, format!("not analysed: {e}")),
        }
        seen = true;
    }
    if !seen {
        files.gap(root, lang.nothing);
    }
    (files, unwalked)
}

impl Files {
    pub fn gap(&mut self, path: &Path, why: impl Into<String>) {
        self.findings.push(incomplete(&path.display().to_string(), 0, why));
    }

    pub fn inside(&self, path: &Path) -> bool {
        path.canonicalize().is_ok_and(|t| self.canonical.as_ref().is_some_and(|root| t.starts_with(root)))
    }

    pub fn read(&mut self, path: &Path) {
        let shown = path.display().to_string();
        let size = match std::fs::metadata(path) {
            Ok(m) if m.is_file() => m.len(),
            _ => return self.gap(path, "not a regular file, not analysed"),
        };
        // Saved output such as images makes notebooks large; only their code counts below.
        let notebook = suffix(path, &["ipynb"]);
        if size > if notebook { MAX_NOTEBOOK } else { MAX_FILE as u64 } {
            return self.gap(path, "file too large, not analysed");
        }
        if !notebook && self.total + size as usize > MAX_TOTAL {
            return self.gap(path, "project too large, file not analysed");
        }
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) => return self.gap(path, format!("not analysed: {e}")),
        };
        let mut text = String::from_utf8(bytes).unwrap_or_else(|e| {
            self.gap(path, "not UTF-8, some text was replaced");
            String::from_utf8_lossy(e.as_bytes()).into_owned()
        });
        if notebook {
            text = match crate::notebook::code(&text) {
                Ok(Some(code)) => code,
                Ok(None) => {
                    self.findings.push(Finding::new(RULE, "skipped", Severity::Info, shown, 0, "notebook in another language, not analysed"));
                    return;
                }
                Err(why) => return self.gap(path, why),
            };
            if text.len() > MAX_FILE || self.total + text.len() > MAX_TOTAL {
                return self.gap(path, "too much code, notebook not analysed");
            }
        }
        self.total += text.len();
        // Names that are not UTF-8 can be shown alike.
        if self.sources.insert(shown, text).is_some() {
            self.gap(path, "another file has the same printed name, only one was analysed");
        }
    }

    /// Reads the files of unwalked directories that read files name, whether in an import, a string or a path.
    pub fn follow(&mut self, mut unwalked: Vec<Unwalked>) {
        if unwalked.is_empty() {
            return;
        }
        let mut todo: Vec<String> = self.sources.keys().cloned().collect();
        while let Some(from) = todo.pop() {
            for place in &mut unwalked {
                let name = place.dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
                let own = Path::new(&from).strip_prefix(&place.dir).ok().and_then(Path::parent).map(Path::to_path_buf);
                let Some(text) = self.sources.get(&from) else { continue };
                if own.is_none() && !words(&name).all(|w| text.contains(w)) {
                    continue;
                }
                let mut named: HashSet<&str> = words(text).collect();
                if own.is_none() && !words(&name).all(|w| named.contains(w)) {
                    continue;
                }
                let own = own.unwrap_or_default().to_string_lossy().into_owned();
                named.extend(words(&own).chain(["__init__", "__main__"]));
                let mut found = Vec::new();
                let (mut dirs, mut entered) = (vec![place.dir.clone()], HashSet::new());
                while let Some(dir) = dirs.pop() {
                    let Ok(real) = dir.canonicalize() else { continue };
                    if !entered.insert(real) {
                        continue;
                    }
                    for path in std::fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.path()) {
                        let is_dir = path.is_dir();
                        let part = if is_dir { path.file_name() } else { path.file_stem() }.unwrap_or_default().to_string_lossy().into_owned();
                        if !words(&part).all(|w| named.contains(w)) || part == "site-packages" {
                            continue;
                        }
                        if is_dir {
                            dirs.push(path);
                        } else if is_python(&path).unwrap_or(true) && path.canonicalize().is_ok_and(|real| place.read.insert(real)) {
                            found.push(path);
                        }
                    }
                }
                found.sort();
                for path in found {
                    let shown = path.display().to_string();
                    if self.sources.contains_key(&shown) {
                        continue;
                    }
                    if self.inside(&path) {
                        self.read(&path);
                        todo.push(shown);
                    } else {
                        self.gap(&path, "symlink out of the scanned tree, not followed");
                    }
                }
            }
        }
    }
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\w+").expect("static pattern"));
    WORD.find_iter(text).map(|m| m.as_str())
}

/// True for a directory that holds what an installer or a build leaves there. The name alone proves nothing.
pub fn left_out(dir: &Path, skips: Skips) -> bool {
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    let list = || -> Vec<String> { std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect() };
    let holds = |names: &[&str]| names.iter().any(|n| dir.join(n).exists());
    if name == ".git" {
        return holds(&["HEAD"]);
    }
    if skips == Skips::None {
        return false;
    }
    let runs = dir.parent().and_then(Path::file_name).is_some_and(|p| p == ".tox" || p == ".nox");
    let generated = match &*name {
        ".hg" => holds(&["requires", "store"]),
        "site-packages" => return list().iter().any(|n| n.ends_with(".dist-info") || n.ends_with(".egg-info")),
        "node_modules" => holds(&[".package-lock.json", ".yarn-integrity", ".yarn-state.yml", ".modules.yaml", ".bin", ".bun"]),
        "build" => list().iter().any(|n| n == "lib" || n == "CMakeCache.txt" || ["lib.", "temp.", "bdist."].iter().any(|p| n.starts_with(p))),
        "dist" => list().iter().any(|n| [".whl", ".tar.gz", ".egg", ".zip"].iter().any(|s| n.ends_with(s))),
        ".venv" | "venv" => holds(&["pyvenv.cfg", "conda-meta"]),
        _ => runs && holds(&["pyvenv.cfg", "conda-meta"]),
    };
    // No tool puts Python straight into these.
    generated && !list().iter().any(|n| suffix(Path::new(n), &["py", "pyw"]))
}

pub fn suffix(path: &Path, any: &[&str]) -> bool {
    path.extension().is_some_and(|e| any.iter().any(|a| e.eq_ignore_ascii_case(a)))
}

/// Python or a notebook by its suffix, or Python by its `#!` line if it has no suffix.
fn is_python(path: &Path) -> std::io::Result<bool> {
    if suffix(path, &["py", "pyw", "ipynb"]) {
        return Ok(true);
    }
    if path.extension().is_some() || !path.is_file() {
        return Ok(false);
    }
    let start = head(path, 256)?;
    let line = String::from_utf8_lossy(start.split(|b| *b == b'\n').next().unwrap_or_default()).into_owned();
    Ok(line.starts_with("#!") && ["python", "pypy", "uv run"].iter().any(|p| line.contains(p)))
}

pub fn head(path: &Path, bytes: u64) -> std::io::Result<Vec<u8>> {
    let mut start = Vec::new();
    std::fs::File::open(path)?.take(bytes).read_to_end(&mut start)?;
    Ok(start)
}

/// Why a file holds Python that this analysis cannot read, if it does.
fn unreadable_kind(path: &Path) -> Option<&'static str> {
    if suffix(path, &["pyz", "pyzw"]) {
        return Some("zipped Python program, not analysed");
    }
    if !suffix(path, &["pyc"]) || !path.is_file() {
        return None;
    }
    if path.parent().and_then(Path::file_name).is_some_and(|p| p == "__pycache__") {
        // PEP 552: flags 1 means "run this without comparing it to the source".
        let unchecked = head(path, 8).is_ok_and(|h| h.get(4..8) == Some(&[1, 0, 0, 0]));
        return unchecked.then_some("compiled Python that runs in place of its source, not analysed");
    }
    (!path.with_extension("py").exists()).then_some("compiled Python without its source, not analysed")
}
