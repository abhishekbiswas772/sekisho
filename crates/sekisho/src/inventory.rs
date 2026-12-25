//! `sekisho inventory`: agent skills, MCP servers and LLM SDKs of a project as CycloneDX 1.6 JSON.
//!
//! Nothing is started, imported or fetched. A config can hold secrets in any argument, so only recognised parts are copied out of it.

use crate::{mcp, mcp_configs, write_plain};
use anyhow::{Context, Result, ensure};
use regex::Regex;
use sekisho_core::finding::safe;
use sekisho_core::sense::{Entity, find_entities, redact};
use sekisho_p2x::{Skips, left_out, sdk_imports};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub fn run(roots: &[PathBuf], installed: bool, output: Option<&Path>) -> Result<i32> {
    let (mut components, mut gaps) = (Vec::new(), Vec::new());
    for root in roots {
        ensure!(root.is_dir(), "{} is not a directory", root.display());
        // With several projects, the folder name says which one a path belongs to.
        let name = root.canonicalize()?.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let label = if roots.len() > 1 || installed { format!("{name}/") } else { String::new() };
        let skills = sekisho_skills::discover_except(root, |dir| left_out(dir, Skips::Default));
        let configs: Vec<_> = mcp_configs(root).into_iter().map(walkdir::DirEntry::into_path).collect();
        collect(root, &label, &skills, &configs, &mut components, &mut gaps);
        let imports = sdk_imports(root, Skips::Default);
        gaps.extend(imports.gaps.into_iter().map(|f| format!("{}: {}", f.path, f.message)));
        for (sdk, files) in imports.sdks {
            let facts: Vec<_> = files.iter().map(|f| ("sekisho:imported_by", place(root, &label, f))).collect();
            components.push(component("library", "python-llm-sdk", &format!("{label}{sdk}"), &sdk, &facts));
        }
    }
    if installed {
        let home = std::env::home_dir().context("no home directory")?;
        let (skills, configs) = crate::adopt::installed(&home);
        collect(&home, "~/", &skills, &configs, &mut components, &mut gaps);
    }
    // Two projects can have the same folder name, and references must be unique.
    let mut seen = std::collections::HashMap::new();
    for one in &mut components {
        let reference = one["bom-ref"].as_str().unwrap_or_default().to_string();
        let n = seen.entry(reference.clone()).and_modify(|n| *n += 1).or_insert(1);
        if *n > 1 {
            one["bom-ref"] = format!("{reference}#{n}").into();
        }
    }

    let found = components.len();
    let bom = json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "metadata": {"timestamp": crate::acs::now(), "tools": {"components": [{"type": "application", "name": "sekisho", "version": env!("CARGO_PKG_VERSION")}]}},
        "components": components,
        // A static search cannot promise that it found everything.
        "compositions": [{"aggregate": if gaps.is_empty() { "unknown" } else { "incomplete" }}],
    });
    let text = serde_json::to_string_pretty(&bom)?;
    match output {
        Some(path) => {
            write_plain(path, &(text + "\n"))?;
            println!("{found} components: {}", path.display());
        }
        None => println!("{text}"),
    }
    for gap in &gaps {
        eprintln!("not read: {}", safe(gap, 300));
    }
    Ok(if gaps.is_empty() { 0 } else { 3 })
}

/// Relative, because the file is made to be passed on and the full path names a person.
fn place(root: &Path, label: &str, path: &str) -> String {
    match Path::new(path).strip_prefix(root) {
        Ok(inside) if inside.as_os_str().is_empty() => if label.is_empty() { "." } else { label.trim_end_matches('/') }.to_string(),
        Ok(inside) => format!("{label}{}", inside.display()),
        Err(_) => path.to_string(),
    }
}

fn collect(root: &Path, label: &str, skills: &[PathBuf], configs: &[PathBuf], components: &mut Vec<Value>, gaps: &mut Vec<String>) {
    for dir in skills {
        let skill = sekisho_skills::scan_skill(dir);
        let path = place(root, label, &skill.path);
        let mut facts = vec![("sekisho:path", path.clone())];
        facts.extend(skill.capabilities.iter().map(|c| ("sekisho:capability", c.clone())));
        facts.extend(skill.hosts.iter().map(|h| ("sekisho:host", h.clone())));
        match &skill.package_hash {
            Some(hash) => facts.push(("sekisho:package_hash", hash.clone())),
            None => gaps.push(format!("{path}: the skill could not be read in full")),
        }
        components.push(component("application", "agent-skill", &path, &skill.name, &facts));
    }
    for config in configs {
        let path = place(root, label, &config.display().to_string());
        match mcp::read_config(config) {
            Ok(servers) => components.extend(servers.iter().map(|(name, server)| {
                let mut facts = vec![("sekisho:path", path.clone())];
                facts.extend(server_facts(server));
                component("application", "mcp-server", &format!("{path}#{name}"), name, &facts)
            })),
            Err(why) => gaps.push(format!("{path}: {why}")),
        }
    }
}

fn component(kind: &str, what: &str, place: &str, name: &str, facts: &[(&str, String)]) -> Value {
    let mut properties = vec![json!({"name": "sekisho:kind", "value": what})];
    properties.extend(facts.iter().map(|(name, value)| json!({"name": name, "value": shown(value)})));
    json!({"type": kind, "bom-ref": format!("{what}:{}", shown(place)), "name": shown(name), "properties": properties})
}

/// Names and paths come from the scanned project: one printable line, without known secret formats.
fn shown(text: &str) -> String {
    let mut secrets = find_entities(text);
    secrets.retain(|s| s.entity == Some(Entity::Secret));
    safe(&redact(text, &secrets), 1000)
}

fn server_facts(server: &Value) -> Vec<(&'static str, String)> {
    static ADDRESS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^(https?://)(?:[^/?#\\]*@)?([a-z0-9.-]+|\[[0-9a-f:.]+\])(:\d+)?(?:[/?#]|$)").expect("valid pattern"));
    static PACKAGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[@A-Za-z0-9][\w@/.+\[\],=~^<>!:-]*$").expect("valid pattern"));
    let url = server["url"].as_str().or(server["serverUrl"].as_str());
    let given = server["type"].as_str().filter(|t| ["stdio", "sse", "http", "streamable-http"].contains(t));
    let transport = given.unwrap_or(if url.is_some() { "http" } else { "stdio" });
    let mut facts = vec![("sekisho:transport", transport.to_string())];
    if let Some(url) = url {
        // A path or a query often carries a token.
        let host = ADDRESS.captures(url.trim()).map(|c| format!("{}{}{}", &c[1], &c[2], c.get(3).map_or("", |p| p.as_str())));
        facts.push(("sekisho:address", host.unwrap_or_else(|| "(not a plain address)".into())));
    }
    let (program, args) = mcp::launch(server);
    if !program.is_empty() {
        facts.push(("sekisho:program", program.clone()));
    }
    if let Some((packages, pinned)) = mcp::fetched(&program, &args) {
        facts.push(("sekisho:pinned", pinned.to_string()));
        if packages.is_empty() {
            facts.push(("sekisho:package", "(not recognised)".into()));
        }
        facts.extend(packages.into_iter().map(|p| {
            // `user:token@host` and URLs may hold credentials.
            let login = p.split_once(':').is_some_and(|(_, rest)| rest.contains('@') && !rest.contains("@sha256:"));
            let plain = PACKAGE.is_match(p) && !p.contains("://") && !login;
            ("sekisho:package", if plain { p.to_string() } else { "(not a plain package name)".into() })
        }));
    }
    facts
}
