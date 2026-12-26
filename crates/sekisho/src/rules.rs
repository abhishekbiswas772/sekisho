//! `sekisho rules`: signs, installs and lists the bundles that `sekisho_guard::rules` loads.

use anyhow::{Context, Result, ensure};
use sekisho_core::finding::safe;
use sekisho_guard::{rules, signed};
use std::path::Path;

pub fn sign(file: &Path, output: &Path, state: &Path) -> Result<i32> {
    let text = std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    let content = serde_json::from_str(&text).context("the file is not JSON")?;
    let (version, list) = rules::compile(&content).map_err(anyhow::Error::msg)?;
    let signed = signed::sign(rules::KIND, content, state)?;
    crate::write_plain(output, &(serde_json::to_string_pretty(&signed)? + "\n"))?;
    println!("signed version {version} with {} rules: {}\nkey fingerprint: {}", list.len(), output.display(), signed.key_fingerprint);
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
    let (bundle, key_file) = rules::places().context("no home directory")?;
    let known = std::fs::read_to_string(&key_file).ok();
    let key = key.or(known.as_deref()).context("pass --key with the fingerprint of the publisher; get it another way than the file")?.trim();
    let (version, added) = signed::open(rules::KIND, &text, Some(key)).and_then(|s| rules::compile(&s.content)).map_err(anyhow::Error::msg)?;
    if known.as_deref().is_some_and(|k| k.trim() != key) {
        // Otherwise an agent could sign an empty bundle with a key of its own and so take the rules away.
        crate::need_terminal("another publisher needs")?;
    }
    // Someone who controls the server could otherwise bring back an old bundle with fewer rules.
    if let Ok(Some((old, ..))) = rules::read() {
        ensure!(version >= old, "version {version} is older than the installed version {old}");
    }
    let dir = bundle.parent().context("no folder")?;
    drop(crate::open("starter", &dir.to_string_lossy())?); // makes the folder with the right access
    for (path, text) in [(&key_file, key), (&bundle, &text)] {
        let mut draft = tempfile::NamedTempFile::new_in(dir)?;
        std::io::Write::write_all(&mut draft, text.as_bytes())?;
        draft.persist(path)?;
    }
    println!("installed version {version} with {} rules", added.len());
    Ok(0)
}

pub fn list() -> Result<i32> {
    match rules::read().map_err(anyhow::Error::msg)? {
        None => println!("no extra rules"),
        Some((version, list, key)) => {
            println!("version {version}, signed by {key}");
            for rule in list {
                println!("{:<9} {}  {}", rule.severity.as_str(), rule.id, rule.message);
            }
        }
    }
    Ok(0)
}

pub fn remove() -> Result<i32> {
    crate::need_terminal("removing rules needs")?;
    let (bundle, key) = rules::places().context("no home directory")?;
    for path in [bundle, key] {
        if path.exists() {
            std::fs::remove_file(path)?;
        }
    }
    println!("the extra rules are gone");
    Ok(0)
}
