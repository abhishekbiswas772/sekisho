//! `sekisho update`: replace this binary with a GitHub release, the latest unless one is named. Runs only when asked; nothing checks in the background.
//!
//! The checksum file comes from the same release as the archive, so it catches a damaged download, not a replaced release.
//! If the GitHub CLI is installed and signed in, it also checks that this repository's release workflow built the archive.

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub const RELEASES: &str = "https://github.com/abhishekbiswas772/sekisho/releases";
const REPOSITORY: &str = "abhishekbiswas772/sekisho";
const MAX_DOWNLOAD: u64 = 200_000_000;

type Version = [u64; 3];

fn version(text: &str) -> Option<Version> {
    let parts: Vec<u64> = text.split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    parts.try_into().ok()
}

fn target() -> Result<String> {
    let os = match std::env::consts::OS {
        "macos" => "apple-darwin",
        "linux" => "unknown-linux-musl",
        other => bail!("there is no release for {other}; build from source"),
    };
    Ok(format!("{}-{os}", std::env::consts::ARCH))
}

/// The version and checksum of this platform's archive in a SHA256SUMS file.
fn pick(sums: &str, target: &str) -> Option<(Version, String)> {
    sums.lines().find_map(|line| {
        let (hash, name) = line.split_once(char::is_whitespace)?;
        let name = name.trim_start_matches([' ', '*']).trim_start_matches("./");
        let found = name.strip_prefix("sekisho-v")?.strip_suffix(&format!("-{target}.tar.gz"))?;
        Some((version(found)?, hash.to_string()))
    })
}

fn get(url: &str) -> Result<Vec<u8>> {
    let config = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(300))).https_only(!cfg!(test)).build();
    let mut answer = ureq::Agent::new_with_config(config).get(url).call().with_context(|| format!("cannot download {url}"))?;
    answer.body_mut().with_config().limit(MAX_DOWNLOAD).read_to_vec().with_context(|| format!("cannot download {url}"))
}

/// Whether the build attestation was checked. False means that `gh` cannot be used here; a failed check is an error.
fn attested(archive: &Path, new: &str) -> Result<bool> {
    let gh = |args: &[&str]| Command::new("gh").args(args).env("GH_HOST", "github.com").output();
    if !gh(&["auth", "status", "--hostname", "github.com"]).is_ok_and(|o| o.status.success()) {
        return Ok(false);
    }
    let archive = archive.to_str().context("the folder name is not UTF-8")?;
    let workflow = format!("{REPOSITORY}/.github/workflows/release.yml");
    let tag = format!("refs/tags/v{new}");
    let out = gh(&["attestation", "verify", archive, "--repo", REPOSITORY, "--signer-workflow", &workflow, "--source-ref", &tag])?;
    let why = String::from_utf8_lossy(&out.stderr).trim().to_string();
    ensure!(out.status.success(), "the build attestation could not be verified; nothing was changed: {why}");
    Ok(true)
}

fn previous(exe: &Path) -> PathBuf {
    PathBuf::from(format!("{}.previous", exe.display()))
}

/// Swaps the binary with the one before the last update, so a second call goes forward again.
pub fn rollback(exe: &Path) -> Result<String> {
    let exe = exe.canonicalize().context("cannot find the installed binary")?;
    let old = previous(&exe);
    let out = Command::new(&old).arg("--version").output().with_context(|| format!("there is no earlier binary that starts at {}", old.display()))?;
    ensure!(out.status.success() && out.stdout.starts_with(b"sekisho "), "{} is not a sekisho binary; nothing was changed", old.display());
    let hold = PathBuf::from(format!("{}.swap", exe.display()));
    std::fs::hard_link(&exe, &hold).with_context(|| format!("cannot write next to {}", exe.display()))?;
    std::fs::rename(&old, &exe)?;
    std::fs::rename(&hold, &old)?;
    Ok(format!("back to {}", String::from_utf8_lossy(out.stdout.trim_ascii())))
}

/// The changelog of the latest release, from the version after this one.
pub fn changelog() -> Result<String> {
    let sums = String::from_utf8(get(&format!("{RELEASES}/latest/download/SHA256SUMS"))?).context("SHA256SUMS is not text")?;
    let (latest, _) = pick(&sums, &target()?).context("the latest release has no binary for this platform")?;
    let tag = latest.map(|n| n.to_string()).join(".");
    let text = String::from_utf8(get(&format!("https://raw.githubusercontent.com/{REPOSITORY}/v{tag}/CHANGELOG.md"))?).context("the changelog is not text")?;
    let new = newer(&sekisho_core::sense::strip_control(&text), version(env!("CARGO_PKG_VERSION")).unwrap_or_default());
    Ok(if new.is_empty() { format!("sekisho {} is up to date", env!("CARGO_PKG_VERSION")) } else { new })
}

fn newer(changelog: &str, than: Version) -> String {
    let mut keep = false;
    let lines = changelog.lines().filter(|line| {
        if let Some(title) = line.strip_prefix("## ") {
            keep = title.split_whitespace().next().and_then(version).is_some_and(|v| v > than);
        }
        keep
    });
    lines.collect::<Vec<_>>().join("\n").trim_end().to_string()
}

/// Update `exe` from `releases`. The old binary stays in place until the new one has passed every check, and is then kept
/// next to it. A `wanted` version may be older than this one.
pub fn run(releases: &str, exe: &Path, check: bool, wanted: Option<&str>) -> Result<String> {
    let current = env!("CARGO_PKG_VERSION");
    let target = target()?;
    let wanted = wanted.map(|text| version(text.trim_start_matches('v')).context("write the version as 1.2.3")).transpose()?;
    let place = wanted.map_or("latest/download".into(), |v| format!("download/v{}", v.map(|n| n.to_string()).join(".")));
    let sums = String::from_utf8(get(&format!("{releases}/{place}/SHA256SUMS"))?).context("SHA256SUMS is not text")?;
    let (latest, hash) = pick(&sums, &target).with_context(|| format!("that release has no binary for {target}"))?;
    ensure!(wanted.is_none_or(|v| v == latest), "the release holds another version; nothing was changed");
    if Some(latest) == version(current) || wanted.is_none() && Some(latest) < version(current) {
        return Ok(format!("sekisho {current} is up to date"));
    }
    let new = latest.map(|n| n.to_string()).join(".");
    if check {
        return Ok(format!("sekisho {new} is available, you have {current}; run `sekisho update`"));
    }

    let exe = exe.canonicalize().context("cannot find the installed binary")?;
    let folder = exe.parent().context("the binary has no folder")?;
    // Same folder as the binary, so the final rename is atomic.
    let dir = tempfile::Builder::new()
        .prefix(".sekisho-update-")
        .tempdir_in(folder)
        .with_context(|| format!("cannot write to {}; run the update as the user who installed sekisho", folder.display()))?;
    let name = format!("sekisho-v{new}-{target}");
    let bytes = get(&format!("{releases}/download/v{new}/{name}.tar.gz"))?;
    ensure!(hex::encode(Sha256::digest(&bytes)) == hash, "the download does not match its checksum; nothing was changed");
    let archive = dir.path().join("release.tar.gz");
    std::fs::write(&archive, bytes)?;
    let checked = if releases == RELEASES && attested(&archive, &new)? { "checksum and build attestation" } else { "checksum" };
    let member = format!("{name}/sekisho");
    let tar = Command::new("tar").arg("-xzf").arg(&archive).arg("-C").arg(dir.path()).arg(&member).status().context("cannot run tar")?;
    ensure!(tar.success(), "cannot unpack the download; nothing was changed");
    let fresh = dir.path().join(member);
    let says = Command::new(&fresh).arg("--version").output().context("the new binary does not start; nothing was changed")?;
    ensure!(says.stdout.trim_ascii() == format!("sekisho {new}").as_bytes(), "the new binary reports another version; nothing was changed");
    let kept = dir.path().join("previous");
    std::fs::copy(&exe, &kept).and_then(|_| std::fs::rename(&kept, previous(&exe))).context("cannot keep the old binary; nothing was changed")?;
    std::fs::rename(&fresh, &exe).with_context(|| format!("cannot replace {}", exe.display()))?;
    Ok(format!(
        "updated sekisho {current} to {new} ({checked} verified)\nIf you use the Claude Code hook, compare your settings with `sekisho hook --print-settings`."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Serves one release, version 99.0.0, and returns its address.
    fn release(good_hash: bool) -> String {
        let dir = tempfile::tempdir().unwrap();
        let name = format!("sekisho-v99.0.0-{}", target().unwrap());
        std::fs::create_dir(dir.path().join(&name)).unwrap();
        let bin = dir.path().join(&name).join("sekisho");
        std::fs::write(&bin, "#!/bin/sh\necho sekisho 99.0.0\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let tar = Command::new("tar").arg("-czf").arg(dir.path().join("a")).arg("-C").arg(dir.path()).arg(&name).status().unwrap();
        assert!(tar.success());
        let bytes = std::fs::read(dir.path().join("a")).unwrap();
        let hash = if good_hash { hex::encode(Sha256::digest(&bytes)) } else { "0".repeat(64) };
        let sums = format!("{hash}  ./{name}.tar.gz\n");
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let address = format!("http://{}", server.server_addr());
        std::thread::spawn(move || {
            for request in server.incoming_requests() {
                let body = if request.url().ends_with("SHA256SUMS") { sums.clone().into_bytes() } else { bytes.clone() };
                let _ = request.respond(tiny_http::Response::from_data(body));
            }
        });
        address
    }

    #[test]
    fn replaces_the_binary_only_after_the_checks_pass() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("sekisho");
        std::fs::write(&exe, "old").unwrap();
        assert!(run(&release(true), &exe, true, None).unwrap().contains("99.0.0 is available"));
        assert!(format!("{:#}", run(&release(false), &exe, false, None).unwrap_err()).contains("checksum"));
        assert_eq!(std::fs::read(&exe).unwrap(), b"old");
        assert!(run(&release(true), &exe, false, None).unwrap().contains("to 99.0.0"));
        assert!(std::fs::read_to_string(&exe).unwrap().contains("echo sekisho 99.0.0"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2, "only the new and the previous binary are left");

        // The kept binary does not start, so nothing is swapped. One that starts is.
        assert!(rollback(&exe).is_err());
        std::fs::write(previous(&exe), "#!/bin/sh\necho sekisho 98.0.0\n").unwrap();
        std::fs::set_permissions(previous(&exe), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(rollback(&exe).unwrap(), "back to sekisho 98.0.0");
        assert_eq!(rollback(&exe).unwrap(), "back to sekisho 99.0.0");
        assert!(run(&release(true), &exe, true, Some("99.0.0")).unwrap().contains("99.0.0"));
        assert!(run(&release(true), &exe, false, Some("98.0.0")).unwrap_err().to_string().contains("another version"));
        assert!(run(&release(true), &exe, false, Some("../x")).is_err());
    }

    #[test]
    fn release_notes_start_after_this_version() {
        let text = "# Changelog\n\n## Unreleased\n\n- a\n\n## 0.4.0\n\n- b\n\n## 0.3.0\n\n- c\n";
        assert_eq!(newer(text, [0, 3, 0]), "## 0.4.0\n\n- b");
        assert_eq!(newer(text, [0, 4, 0]), "");
    }

    #[test]
    fn picks_this_platform_and_never_an_older_version() {
        let sums = "aa  ./sekisho-0.10.0-cp310-abi3-x.whl\nbb  ./sekisho-v0.10.0-x-apple-darwin.tar.gz\n";
        assert_eq!(pick(sums, "x-apple-darwin"), Some(([0, 10, 0], "bb".into())));
        assert_eq!(pick(sums, "y-apple-darwin"), None);
        assert!(version("0.10.0") > version("0.9.9"));
        assert_eq!(version("1.0.0/../x"), None);
    }
}
