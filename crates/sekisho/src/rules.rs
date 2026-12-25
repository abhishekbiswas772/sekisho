//! Signed rule bundles: extra text patterns that arrive without a new version of the program. They can only add findings.

use crate::state_dir;
use anyhow::{Context, Result, ensure};
use regex::RegexBuilder;
use sekisho_core::Severity;
use sekisho_core::finding::safe;
use sekisho_core::sense::{ExtraRule, add_rules};
use sekisho_guard::signed;
use serde::Deserialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

const KIND: &str = "rules";
const MAX_RULES: usize = 500;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    version: u64,
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: String,
    pattern: String,
    severity: Severity,
    message: String,
    /// Texts that the pattern must match, and harmless ones that it must not.
    finds: Vec<String>,
    passes: Vec<String>,
}

fn compile(content: &Value) -> Result<(u64, Vec<ExtraRule>)> {
    let bundle: Bundle = serde_json::from_value(content.clone()).context("not a rule bundle")?;
    ensure!(bundle.rules.len() <= MAX_RULES, "more than {MAX_RULES} rules");
    let mut out = Vec::new();
    for rule in bundle.rules {
        let id = safe(&rule.id, 60);
        let plain = rule.id.len() <= 40 && rule.id.starts_with("EXT-") && rule.id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-');
        ensure!(plain, "{id}: an id is EXT- and then capitals, digits and dashes");
        let pattern = RegexBuilder::new(&rule.pattern).case_insensitive(true).size_limit(1 << 20).build().with_context(|| format!("{id}: bad pattern"))?;
        ensure!(!rule.finds.is_empty() && !rule.passes.is_empty(), "{id}: give at least one text in `finds` and one harmless text in `passes`");
        ensure!(rule.finds.iter().all(|t| pattern.is_match(t)), "{id}: a text in `finds` is not found");
        ensure!(!rule.passes.iter().any(|t| pattern.is_match(t)), "{id}: a text in `passes` is found");
        // The rest of the program keeps rule names for its whole run, and a bundle is loaded once.
        out.push(ExtraRule { id: Box::leak(rule.id.into_boxed_str()), pattern, severity: rule.severity, message: safe(&rule.message, 300) });
    }
    Ok((bundle.version, out))
}

/// The bundle and, next to it, the fingerprint that a person gave when it was first installed.
fn places() -> Result<(PathBuf, PathBuf)> {
    let dir = state_dir("~/.sekisho")?;
    Ok((dir.join("rules.signed.json"), dir.join("rules.key")))
}

fn read() -> Result<Option<(u64, Vec<ExtraRule>, String)>> {
    let Ok((bundle, key)) = places() else { return Ok(None) }; // no home folder, so nothing was installed
    let text = match std::fs::read_to_string(&bundle) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        text => text.with_context(|| format!("cannot read {}", bundle.display()))?,
    };
    let key = std::fs::read_to_string(&key).with_context(|| format!("cannot read {}", key.display()))?.trim().to_string();
    let content = signed::open(KIND, &text, Some(&key)).map_err(anyhow::Error::msg)?.content;
    let (version, rules) = compile(&content)?;
    Ok(Some((version, rules, key)))
}

/// Every command starts with this. A damaged bundle stops the program, because rules would be missing without a word.
pub fn load() -> Result<()> {
    if let Some((_, rules, _)) = read().context("the extra rules cannot be used; install them again or run `sekisho rules remove`")? {
        add_rules(rules);
    }
    Ok(())
}

pub fn sign(file: &Path, output: &Path, state: &Path) -> Result<i32> {
    let text = std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    let content = serde_json::from_str(&text).context("the file is not JSON")?;
    let (version, rules) = compile(&content)?;
    let signed = signed::sign(KIND, content, state)?;
    crate::write_plain(output, &(serde_json::to_string_pretty(&signed)? + "\n"))?;
    println!("signed version {version} with {} rules: {}\nkey fingerprint: {}", rules.len(), output.display(), signed.key_fingerprint);
    Ok(0)
}

pub fn install(source: &str, key: Option<&str>) -> Result<i32> {
    let text = if source.contains("://") {
        ensure!(source.starts_with("https://"), "the address must start with https://");
        let config = ureq::Agent::config_builder().timeout_global(Some(std::time::Duration::from_secs(60))).https_only(true).build();
        let mut answer = ureq::Agent::new_with_config(config).get(source).call().context("cannot download the rules")?;
        answer.body_mut().with_config().limit(5_000_000).read_to_string().context("cannot download the rules")?
    } else {
        std::fs::read_to_string(source).with_context(|| format!("cannot read {}", safe(source, 300)))?
    };
    let (bundle, key_file) = places()?;
    let known = std::fs::read_to_string(&key_file).ok();
    let key = key.or(known.as_deref()).context("pass --key with the fingerprint of the publisher; get it another way than the file")?.trim();
    let (version, rules) = compile(&signed::open(KIND, &text, Some(key)).map_err(anyhow::Error::msg)?.content)?;
    if known.as_deref().is_some_and(|k| k.trim() != key) {
        // Otherwise an agent could sign an empty bundle with a key of its own and so take the rules away.
        crate::need_terminal("another publisher needs")?;
    }
    // Someone who controls the server could otherwise bring back an old bundle with fewer rules.
    if let Ok(Some((old, ..))) = read() {
        ensure!(version >= old, "version {version} is older than the installed version {old}");
    }
    let dir = bundle.parent().context("no folder")?;
    drop(crate::open("starter", &dir.to_string_lossy())?); // makes the folder with the right access
    for (path, text) in [(&key_file, key), (&bundle, &text)] {
        let mut draft = tempfile::NamedTempFile::new_in(dir)?;
        std::io::Write::write_all(&mut draft, text.as_bytes())?;
        draft.persist(path)?;
    }
    println!("installed version {version} with {} rules", rules.len());
    Ok(0)
}

pub fn list() -> Result<i32> {
    match read()? {
        None => println!("no extra rules"),
        Some((version, rules, key)) => {
            println!("version {version}, signed by {key}");
            for rule in rules {
                println!("{:<9} {}  {}", rule.severity.as_str(), rule.id, rule.message);
            }
        }
    }
    Ok(0)
}

pub fn remove() -> Result<i32> {
    crate::need_terminal("removing rules needs")?;
    let (bundle, key) = places()?;
    for path in [bundle, key] {
        if path.exists() {
            std::fs::remove_file(path)?;
        }
    }
    println!("the extra rules are gone");
    Ok(0)
}
