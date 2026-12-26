//! `sekisho init`: looks at the current project and adds the files that are missing. It never replaces a file and never
//! edits an agent's settings.

use crate::agents::{self, Agent};
use anyhow::{Context, Result, ensure};
use sekisho_p2x::Skips;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

// Links to files elsewhere in the repository: a package holds only what is in the folder of its crate.
const POLICY: &str = include_str!("../embedded/coding-agent.yaml");
const WORKFLOW: &str = include_str!("../embedded/github-workflow.yml");
const PRE_PUSH: &str = include_str!("../embedded/pre-push");

pub fn run(agent: Agent, dry_run: bool) -> Result<i32> {
    let root = Path::new(".");
    let skills = sekisho_skills::discover_except(root, |dir| sekisho_p2x::left_out(dir, Skips::Default)).len();
    let files = || walkdir::WalkDir::new(root).into_iter().filter_entry(|e| !e.file_type().is_dir() || !sekisho_p2x::left_out(e.path(), Skips::Default));
    let python = files().flatten().any(|e| e.path().extension().is_some_and(|x| x == "py" || x == "ipynb"));
    let configs = crate::mcp_configs(root).len();
    let git = Path::new(".git").symlink_metadata();
    let found = |yes: bool| if yes { "yes" } else { "no" };
    println!("found: {skills} skills, {configs} MCP configs, Python: {}, git: {}\n", found(python), found(git.is_ok()));

    write("sekisho.yaml", POLICY, 0o644, dry_run)?;
    if git.is_ok() {
        write(".github/workflows/sekisho.yml", WORKFLOW, 0o644, dry_run)?;
    }
    if git.is_ok_and(|m| m.is_dir()) {
        write(".git/hooks/pre-push", PRE_PUSH, 0o755, dry_run)?;
        if std::fs::read_to_string(".git/config").unwrap_or_default().to_lowercase().contains("hookspath") {
            println!("       note: git uses another folder for hooks here, so call this one from there");
        }
    } else {
        println!("skip   .git/hooks/pre-push: this folder is not the main folder of a git repository");
    }

    // Someone else's policy could allow anything, so it is not put into the settings unread.
    let ours = std::fs::read_to_string("sekisho.yaml").map_or(dry_run && Path::new("sekisho.yaml").symlink_metadata().is_err(), |text| text == POLICY);
    let policy = if ours { std::path::absolute("sekisho.yaml")?.display().to_string() } else { "coding-agent".into() };
    let place = match agent {
        Agent::Claude => "~/.claude/settings.json",
        Agent::Codex => "~/.codex/hooks.json, then trust the hooks with /hooks",
        Agent::Cursor => "~/.cursor/hooks.json",
        Agent::Gemini => "~/.gemini/settings.json",
        Agent::Opencode => "~/.config/opencode/plugins/sekisho.js",
    };
    println!("\nAdd this to {place}:\n");
    println!("{}", agents::settings(agent, &std::env::current_exe()?.display().to_string(), &policy, "~/.sekisho")?.trim_end());
    if !ours {
        println!("\nsekisho.yaml was here before or was changed, so the block above uses the built-in policy. Read the file, then name it with --policy.");
    }
    println!("\nNext: `sekisho scan all`. To start from the findings of today: `sekisho scan all --write-baseline sekisho-baseline.json`.");
    if skills > 0 && !Path::new("sekisho.lock.json").exists() {
        println!("After you have reviewed the skills: `sekisho scan skills . --lock sekisho.lock.json`.");
    }
    Ok(0)
}

fn write(path: &str, text: &str, mode: u32, dry_run: bool) -> Result<()> {
    let path = Path::new(path);
    if path.symlink_metadata().is_ok() {
        println!("keep   {}: it exists", path.display());
        return Ok(());
    }
    let parent = path.parent().context("no parent folder")?;
    // A cloned project could link the folder to a place outside.
    for dir in parent.ancestors().filter(|d| !d.as_os_str().is_empty()) {
        ensure!(!dir.is_symlink(), "{} is a link, so nothing is written there", dir.display());
    }
    if dry_run {
        println!("would write {}", path.display());
        return Ok(());
    }
    let written = std::fs::create_dir_all(Path::new(".").join(parent))
        .and_then(|()| std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(path)) // create_new never replaces a file or follows a link
        .and_then(|mut file| file.write_all(text.as_bytes()));
    written.with_context(|| format!("cannot write {}", path.display()))?;
    println!("wrote  {}", path.display());
    Ok(())
}
