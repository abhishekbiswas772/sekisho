//! Helpers to put existing skills and MCP servers under Sekisho: `scan installed`, `skill install` and `mcp wrap`.

use crate::mcp;
use anyhow::{Context, Result, bail, ensure};
use sekisho_core::finding::{Verdict, safe, table};
use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Folders below the home directory where agents keep skills and plugins.
const SKILL_HOMES: &[&str] = &[
    ".claude/skills",
    ".claude/plugins",
    ".codex/skills",
    ".codex/plugins",
    ".cursor/skills",
    ".cursor/skills-cursor",
    ".cursor/plugins",
    ".gemini/skills",
    ".gemini/extensions",
    ".agents/skills",
    ".config/opencode/skill",
    ".config/opencode/skills",
];
const CONFIG_HOMES: &[&str] = &[
    ".claude.json",
    ".cursor/mcp.json",
    ".gemini/settings.json",
    ".mcp.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
    ".config/Claude/claude_desktop_config.json",
];

/// The skills and the MCP configs that agents load for this user, whatever the project.
pub fn installed(home: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let skills = SKILL_HOMES.iter().map(|p| home.join(p)).filter(|p| p.is_dir()).flat_map(|p| sekisho_skills::discover(&p)).collect();
    // These files also hold other settings, so one without servers is not a gap.
    let holds_servers = |path: &PathBuf| {
        let Ok(bytes) = std::fs::read(path) else { return path.symlink_metadata().is_ok() };
        serde_json::from_slice::<Value>(&bytes).map_or(true, |v| v["mcpServers"].as_object().is_some_and(|s| !s.is_empty()))
    };
    (skills, CONFIG_HOMES.iter().map(|p| home.join(p)).filter(holds_servers).collect())
}

/// Fetches or copies a package, scans it, and only then puts it where the agent finds it. The lockfile gets its hash.
pub fn install(source: &str, name: Option<&str>, to: &Path, lock: &Path) -> Result<i32> {
    let staging = tempfile::tempdir()?;
    let origin = if source.contains("://") || source.starts_with("git@") {
        ensure!(source.starts_with("https://"), "only https:// addresses and local folders can be installed");
        let place = staging.path().join("source");
        fetch(source, &place)?;
        place
    } else {
        PathBuf::from(source)
    };
    ensure!(origin.is_dir(), "{} is not a folder", origin.display());
    let mut found = sekisho_skills::discover(&origin);
    let label = |p: &Path| if p == origin { repository_name(source) } else { p.file_name().unwrap_or_default().to_string_lossy().into_owned() };
    if let Some(name) = name {
        found.retain(|p| label(p) == name);
    }
    let skill = match found.as_slice() {
        [] => bail!("no such skill in {}", safe(source, 300)),
        [one] => one,
        many => {
            let names: Vec<_> = many.iter().map(|p| safe(&label(p), 100)).collect();
            bail!("there are {} skills; choose one with --skill: {}", names.len(), names.join(", "))
        }
    };
    let name = label(skill);
    let plain = !name.is_empty() && !name.starts_with('.') && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    ensure!(plain, "{:?} is not a plain skill name", safe(&name, 100));
    let target = to.join(&name);
    ensure!(target.symlink_metadata().is_err(), "{} exists; remove it first", target.display());

    // The copy is what gets scanned and moved into place, so nothing can change in between.
    std::fs::create_dir_all(to).with_context(|| format!("cannot create {}", to.display()))?;
    let hold = tempfile::Builder::new().prefix(".sekisho-").tempdir_in(to)?;
    let copy = hold.path().join(&name);
    copy_package(skill, &copy)?;
    let report = sekisho_skills::scan_skill(&copy);
    println!("{}", table(&report.findings, false));
    let can = if report.capabilities.is_empty() { "nothing detected".into() } else { report.capabilities.join(", ") };
    println!("{}  {}  can: {can}", report.verdict.as_str(), safe(&name, 100));
    match report.verdict {
        Verdict::Block => bail!("not installed: the scan blocked it"),
        Verdict::Incomplete => bail!("not installed: it could not be scanned in full"),
        Verdict::Clean | Verdict::Review => {}
    }
    let refused = sekisho_skills::write_lock(lock, &[report], None, None)?;
    ensure!(refused.is_empty(), "not installed: it could not be locked");
    std::fs::rename(&copy, &target).with_context(|| format!("cannot move the skill to {}", target.display()))?;
    println!("installed {}, locked in {}", target.display(), lock.display());
    Ok(0)
}

fn repository_name(source: &str) -> String {
    source.trim_end_matches('/').rsplit('/').next().unwrap_or_default().trim_end_matches(".git").to_string()
}

fn fetch(url: &str, place: &Path) -> Result<()> {
    // No hooks, no submodules, no links and no password question. The code is only copied, never run.
    let out = Command::new("git")
        .args(["-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "core.fsmonitor=false"])
        .args(["clone", "--quiet", "--depth", "1", "--no-recurse-submodules", "--template=", "--"])
        .arg(url)
        .arg(place)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .stdin(Stdio::null())
        .output()
        .context("cannot run git")?;
    ensure!(out.status.success(), "git could not fetch it: {}", safe(&String::from_utf8_lossy(&out.stderr), 500));
    Ok(())
}

/// Plain files only: a link could point at another file by the time the agent reads it.
pub fn copy_package(from: &Path, to: &Path) -> Result<()> {
    let entries = walkdir::WalkDir::new(from).follow_links(false).into_iter().filter_entry(|e| e.depth() == 0 || e.file_name() != ".git");
    for entry in entries {
        let entry = entry?;
        let place = to.join(entry.path().strip_prefix(from)?);
        if entry.file_type().is_dir() {
            std::fs::create_dir(&place)?;
        } else if entry.file_type().is_file() {
            std::fs::write(&place, std::fs::read(entry.path())?)?;
            let run = std::fs::metadata(entry.path())?.permissions().mode() & 0o111 != 0;
            std::fs::set_permissions(&place, std::fs::Permissions::from_mode(if run { 0o755 } else { 0o644 }))?;
        } else {
            bail!("not installed: {} is a link or a special file", safe(&entry.path().display().to_string(), 300));
        }
    }
    Ok(())
}

pub struct Wrap<'a> {
    pub policy: &'a str,
    pub state: &'a str,
    pub pins: &'a Path,
    pub pin: bool,
    pub write: bool,
}

/// Puts `sekisho proxy` in front of every local server of a config. Prints the result, or replaces the file and keeps the old one.
pub fn wrap(path: &Path, options: &Wrap) -> Result<i32> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut config: Value = serde_json::from_slice(&bytes).with_context(|| format!("{} is not JSON", path.display()))?;
    mcp::read_config(path).map_err(anyhow::Error::msg)?;
    let exe = std::env::current_exe()?.display().to_string();
    let fixed = |p: &Path| -> Result<String> { Ok(if p.starts_with("~") { p.display().to_string() } else { std::path::absolute(p)?.display().to_string() }) };
    let policy = if sekisho_guard::Policy::is_built_in(options.policy) { options.policy.to_string() } else { fixed(Path::new(options.policy))? };
    let (state, pins) = (fixed(Path::new(options.state))?, fixed(options.pins)?);
    let mut changed = 0;
    for group in ["mcpServers", "servers"] {
        for (name, server) in config[group].as_object_mut().into_iter().flatten() {
            let shown = safe(name, 100);
            let Some(program) = server["command"].as_str().map(String::from) else {
                eprintln!("left as it is: {shown}: a remote server, which the proxy cannot start");
                continue;
            };
            let args: Vec<String> = match &server["args"] {
                Value::Null => Vec::new(),
                args => serde_json::from_value(args.clone()).with_context(|| format!("{shown}: args is not a list of text"))?,
            };
            if Path::new(&program).file_stem().is_some_and(|s| s == "sekisho") && args.first().is_some_and(|a| a == "proxy") {
                eprintln!("left as it is: {shown}: already behind the proxy");
                continue;
            }
            let mut new: Vec<String> = ["proxy", "--name", name, "--policy", &policy, "--state", &state, "--pins", &pins].map(String::from).into();
            if options.pin {
                new.push("--pin".into());
            }
            // The proxy passes on only what is named.
            for key in server["env"].as_object().into_iter().flat_map(|env| env.keys()) {
                new.push(format!("--env={key}"));
            }
            new.extend(["--".into(), program]);
            new.extend(args);
            server["command"] = json!(exe);
            server["args"] = json!(new);
            changed += 1;
        }
    }
    // Reading a missing group above adds it as null.
    if let Some(all) = config.as_object_mut() {
        all.retain(|k, v| !(v.is_null() && ["mcpServers", "servers"].contains(&k.as_str())));
    }
    let text = serde_json::to_string_pretty(&config)? + "\n";
    if !options.write {
        print!("{text}");
        eprintln!("{changed} servers would go behind the proxy. Nothing was written; add --write to change the file.");
        return Ok(0);
    }
    if changed == 0 {
        println!("nothing to change");
        return Ok(0);
    }
    let real = std::fs::canonicalize(path)?;
    let backup = PathBuf::from(format!("{}.before-sekisho", real.display()));
    let mode = std::fs::metadata(&real)?.permissions();
    let mut old =
        std::fs::OpenOptions::new().write(true).create_new(true).open(&backup).with_context(|| format!("cannot keep a copy as {}", backup.display()))?;
    old.set_permissions(mode.clone())?;
    old.write_all(&bytes)?;
    let mut new = tempfile::NamedTempFile::new_in(real.parent().context("no parent folder")?)?;
    new.write_all(text.as_bytes())?;
    new.as_file().set_permissions(mode)?;
    new.persist(&real)?;
    println!("{changed} servers now start through the proxy. The old file: {}", backup.display());
    if !options.pin {
        println!("Their tools are refused until they are pinned. After you have reviewed a server, start it once with --pin.");
    }
    Ok(0)
}
