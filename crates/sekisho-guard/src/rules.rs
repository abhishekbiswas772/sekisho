//! Signed rule bundles: extra text patterns that arrive without a new version of the program. They can only add findings.

use crate::signed;
use regex::RegexBuilder;
use sekisho_core::Severity;
use sekisho_core::finding::safe;
use sekisho_core::sense::{ExtraRule, add_rules};
use serde::Deserialize;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const KIND: &str = "rules";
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

pub fn compile(content: &Value) -> Result<(u64, Vec<ExtraRule>), String> {
    let bundle: Bundle = serde_json::from_value(content.clone()).map_err(|e| format!("not a rule bundle: {e}"))?;
    if bundle.rules.len() > MAX_RULES {
        return Err(format!("more than {MAX_RULES} rules"));
    }
    let mut out = Vec::new();
    for rule in bundle.rules {
        let id = safe(&rule.id, 60);
        let need = |good: bool, why: &str| if good { Ok(()) } else { Err(format!("{id}: {why}")) };
        let plain = rule.id.len() <= 40 && rule.id.starts_with("EXT-") && rule.id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-');
        need(plain, "an id is EXT- and then capitals, digits and dashes")?;
        let pattern = RegexBuilder::new(&rule.pattern).case_insensitive(true).size_limit(1 << 20).build().map_err(|e| format!("{id}: bad pattern: {e}"))?;
        need(!rule.finds.is_empty() && !rule.passes.is_empty(), "give at least one text in `finds` and one harmless text in `passes`")?;
        need(rule.finds.iter().all(|t| pattern.is_match(t)), "a text in `finds` is not found")?;
        need(!rule.passes.iter().any(|t| pattern.is_match(t)), "a text in `passes` is found")?;
        // The rest of the program keeps rule names for its whole run, and a bundle is loaded once.
        out.push(ExtraRule { id: Box::leak(rule.id.into_boxed_str()), pattern, severity: rule.severity, message: safe(&rule.message, 300) });
    }
    Ok((bundle.version, out))
}

/// The bundle and, next to it, the fingerprint that a person gave when it was first installed. None without a home folder.
pub fn places() -> Option<(PathBuf, PathBuf)> {
    let dir = std::env::home_dir()?.join(".sekisho");
    Some((dir.join("rules.signed.json"), dir.join("rules.key")))
}

/// Version, rules and the fingerprint of the publisher, if a bundle is installed.
pub fn read() -> Result<Option<(u64, Vec<ExtraRule>, String)>, String> {
    let Some((bundle, key)) = places() else { return Ok(None) };
    let load = |path: &Path| std::fs::read_to_string(path).map_err(|e| (e.kind(), format!("cannot read {}: {e}", path.display())));
    let text = match load(&bundle) {
        Err((std::io::ErrorKind::NotFound, _)) => return Ok(None),
        text => text.map_err(|(_, why)| why)?,
    };
    let key = load(&key).map_err(|(_, why)| why)?.trim().to_string();
    let (version, rules) = compile(&signed::open(KIND, &text, Some(&key))?.content)?;
    Ok(Some((version, rules, key)))
}

/// Every program calls this before it scans. A damaged bundle is an error, because rules would be missing without a word.
pub fn load() -> Result<(), String> {
    static LOADED: OnceLock<Result<(), String>> = OnceLock::new();
    let install = || {
        let bundle = read().map_err(|e| format!("the extra rules cannot be used; install them again or run `sekisho rules remove`: {e}"))?;
        if let Some((_, rules, _)) = bundle {
            add_rules(rules);
        }
        Ok(())
    };
    LOADED.get_or_init(install).clone()
}
