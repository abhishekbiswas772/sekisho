//! Reads a package exactly once: the bytes that are hashed are the bytes that are scanned.

use crate::SkillError;
use sekisho_core::canon::sha256_hex;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Component, Path};
use walkdir::WalkDir;

pub const MAX_FILES: usize = 20_000;
/// Larger files are hashed in a stream but not inspected.
pub const MAX_INSPECT: u64 = 8 << 20;
const MAX_TOTAL: u64 = 1 << 30;

pub enum Body {
    File { bytes: Vec<u8>, executable: bool },
    Big,
    Link { outside: bool },
    Special,
    Unreadable(String),
    TooMany,
}

/// Visit every entry below root in a stable order. Symbolic links are reported, never followed.
/// Returns the file map, or the first reason why the package has no trustworthy hash.
pub fn walk(root: &Path, mut visit: impl FnMut(&str, Body)) -> Result<BTreeMap<String, String>, SkillError> {
    let (mut files, mut failure, mut total) = (BTreeMap::new(), None, 0);
    let mut fail = |reason: String| {
        failure.get_or_insert(SkillError(reason));
    };
    for entry in WalkDir::new(root).follow_links(false).sort_by_file_name() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                let at = e.path().and_then(|p| p.strip_prefix(root).ok()).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                fail(format!("cannot read {}: {e}", root.display()));
                visit(&at, Body::Unreadable(e.to_string()));
                continue;
            }
        };
        if entry.depth() == 0 {
            if !entry.path().is_dir() {
                fail(format!("{} is not a directory", root.display()));
                visit("", Body::Unreadable("not a directory".into()));
            }
            continue;
        }
        if entry.file_type().is_dir() {
            continue;
        }
        let path = entry.path();
        let relative = path.strip_prefix(root).unwrap_or(path);
        let Some(rel) = portable(relative) else {
            fail("a file name is not valid UTF-8, so the package has no portable hash".into());
            visit(&relative.to_string_lossy(), Body::Unreadable("file name is not valid UTF-8".into()));
            continue;
        };
        if files.len() >= MAX_FILES {
            fail(format!("package has more than {MAX_FILES} files"));
            visit("", Body::TooMany);
            break;
        }
        let (hash, body) = if entry.path_is_symlink() {
            match fs::read_link(path).ok().and_then(|t| t.to_str().map(|t| (t.to_string(), escapes(relative, t)))) {
                Some((target, outside)) => (format!("link:{target}"), Body::Link { outside }),
                None => {
                    fail(format!("cannot read the link {rel}"));
                    visit(&rel, Body::Unreadable("link target cannot be read".into()));
                    continue;
                }
            }
        } else if entry.file_type().is_file() {
            match read(path, &mut total) {
                Ok(read) => read,
                Err(e) => {
                    fail(format!("cannot read {rel}: {e}"));
                    visit(&rel, Body::Unreadable(e.to_string()));
                    continue;
                }
            }
        } else {
            ("special".into(), Body::Special)
        };
        files.insert(rel.clone(), hash);
        visit(&rel, body);
    }
    match failure {
        Some(e) => Err(e),
        None => Ok(files),
    }
}

/// The hash is SHA-256 over the RFC 8785 JSON object {relative path: entry}. An entry is the file's SHA-256 in hex
/// followed by `x` (executable) or `-`; `link:<target>` for a symbolic link; `special` for a device, socket or pipe.
pub fn hash_of(files: &BTreeMap<String, String>) -> String {
    sha256_hex(&files.iter().map(|(k, v)| (k.clone(), v.clone().into())).collect::<serde_json::Map<_, _>>().into())
}

fn portable(relative: &Path) -> Option<String> {
    let parts: Option<Vec<_>> = relative.components().map(|c| c.as_os_str().to_str()).collect();
    parts.map(|p| p.join("/"))
}

/// Judged from the text of the link alone, so the answer is the same on every machine.
fn escapes(link: &Path, target: &str) -> bool {
    let mut depth = link.components().count() as i64 - 1;
    for part in Path::new(target).components() {
        match part {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => depth -= 1,
            Component::RootDir | Component::Prefix(_) => return true,
        }
        if depth < 0 {
            return true;
        }
    }
    false
}

fn read(path: &Path, total: &mut u64) -> io::Result<(String, Body)> {
    let expected = fs::symlink_metadata(path)?;
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || !same_file(&expected, &meta) {
        return Err(io::Error::other("file was replaced while it was being read"));
    }
    let (mut bytes, mut hash) = (Vec::new(), Sha256::new());
    file.by_ref().take(MAX_INSPECT + 1).read_to_end(&mut bytes)?;
    hash.update(&bytes);
    *total += bytes.len() as u64;
    let big = bytes.len() as u64 > MAX_INSPECT;
    if big {
        let mut buffer = vec![0; 1 << 16];
        loop {
            if *total > MAX_TOTAL {
                return Err(io::Error::other("package is larger than 1 GiB"));
            }
            match file.read(&mut buffer)? {
                0 => break,
                n => {
                    hash.update(&buffer[..n]);
                    *total += n as u64;
                }
            }
        }
    } else if *total > MAX_TOTAL {
        return Err(io::Error::other("package is larger than 1 GiB"));
    }
    let executable = is_executable(&meta);
    let entry = hex::encode(hash.finalize()) + if executable { "x" } else { "-" };
    Ok((entry, if big { Body::Big } else { Body::File { bytes, executable } }))
}

#[cfg(unix)]
fn is_executable(meta: &Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_: &Metadata) -> bool {
    false
}

/// A link swapped in between the directory listing and the open would point at another inode.
#[cfg(unix)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

#[cfg(not(unix))]
fn same_file(a: &Metadata, _: &Metadata) -> bool {
    a.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_escape_is_lexical() {
        for (link, target, outside) in [
            ("a", "b", false),
            ("a", "../b", true),
            ("x/a", "../b", false),
            ("x/a", "../../b", true),
            ("a", "/etc/passwd", true),
            ("x/a", "../../x/b", true),
            ("a", "./x/../b", false),
        ] {
            assert_eq!(escapes(Path::new(link), target), outside, "{link} -> {target}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn invalid_names_are_not_portable() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        assert_eq!(portable(Path::new(OsStr::from_bytes(b"a/\xff.py"))), None);
        assert_eq!(portable(Path::new("a/b.py")).as_deref(), Some("a/b.py"));
    }
}
