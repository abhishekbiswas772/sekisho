//! Enforce an invariant at the moment model-influenced data reaches a sink.
//!
//! These functions protect only the calls that go through them.

pub use crate::sql::{SqlDialect, check_sql};

use regex::{Captures, Regex};
use rustix::fs::{CWD, Mode, OFlags};
use sekisho_core::sense::{strip_control, strip_hidden};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::LazyLock;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use url::Url;

/// The value may not reach the sink.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SinkViolation(pub String);

pub(crate) fn refuse<T>(why: impl Into<String>) -> Result<T, SinkViolation> {
    Err(SinkViolation(why.into()))
}

fn violation(what: &str) -> impl Fn(std::io::Error) -> SinkViolation {
    move |e| SinkViolation(format!("{what}: {e}"))
}

// --- process ---

pub const SAFE_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin";

/// Executable name to argument patterns. Every argument must match one of them from end to end.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(try_from = "BTreeMap<String, Vec<String>>")]
pub struct CommandRules(BTreeMap<String, Vec<Regex>>);

impl TryFrom<BTreeMap<String, Vec<String>>> for CommandRules {
    type Error = regex::Error;
    fn try_from(allow: BTreeMap<String, Vec<String>>) -> Result<Self, regex::Error> {
        let compile = |patterns: &Vec<String>| patterns.iter().map(|p| full_match(p)).collect::<Result<_, _>>();
        Ok(Self(allow.into_iter().map(|(name, patterns)| Ok((name, compile(&patterns)?))).collect::<Result<_, regex::Error>>()?))
    }
}

/// Anchor a pattern at both ends. It is compiled alone first, so `a)|(b` cannot escape the group.
pub(crate) fn full_match(pattern: &str) -> Result<Regex, regex::Error> {
    Regex::new(pattern)?;
    Regex::new(&format!(r"\A(?:{pattern})\z"))
}

pub fn check_argv(argv: &[String], allow: &CommandRules) -> Result<(), SinkViolation> {
    let Some((name, args)) = argv.split_first() else {
        return refuse("command must not be empty");
    };
    let Some(patterns) = allow.0.get(name) else {
        return refuse(format!("executable not allowed: {name:?}"));
    };
    match args.iter().find(|a| a.contains('\0') || !patterns.iter().any(|p| p.is_match(a))) {
        Some(bad) => refuse(format!("argument not allowed for {name}: {bad:?}")),
        None => Ok(()),
    }
}

/// Run an allowlisted executable without a shell and without inheriting secrets from the environment.
/// Returns stdout and stderr together, cut at `max_output` bytes.
pub fn run_command(
    argv: &[String],
    allow: &CommandRules,
    cwd: Option<&Path>,
    timeout: Duration,
    max_output: usize,
) -> Result<(ExitStatus, Vec<u8>), SinkViolation> {
    check_argv(argv, allow)?;
    let runnable = |p: &Path| p.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    let found = if argv[0].contains('/') { None } else { SAFE_PATH.split(':').map(|d| Path::new(d).join(&argv[0])).find(|p| runnable(p)) };
    let Some(executable) = found else {
        return refuse(format!("executable not found on the fixed PATH: {:?}", argv[0]));
    };
    let failed = violation("cannot run the command");
    let (mut output, writer) = std::io::pipe().map_err(&failed)?;
    let mut command = Command::new(executable);
    command.arg0(&argv[0]).args(&argv[1..]).env_clear().env("PATH", SAFE_PATH).env("LANG", "C.UTF-8");
    command.stdin(Stdio::null()).stdout(writer.try_clone().map_err(&failed)?).stderr(writer).process_group(0);
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    let deadline = Instant::now() + timeout;
    let mut child = command.spawn().map_err(&failed)?;
    drop(command); // it holds the write end, which would keep the pipe open
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        // Past the cap, keep reading so that the child does not block on a full pipe.
        let result = output.by_ref().take(max_output as u64).read_to_end(&mut kept).and_then(|_| std::io::copy(&mut output, &mut std::io::sink()));
        let _ = done.send(result.map(|_| kept));
    });
    let outcome = finished.recv_timeout(timeout);
    let status = loop {
        match child.try_wait().map_err(&failed)? {
            Some(status) if outcome.is_ok() => break Some(status),
            None if outcome.is_ok() && Instant::now() < deadline => std::thread::sleep(Duration::from_millis(2)),
            _ => break None,
        }
    };
    let (Some(status), Ok(output)) = (status, outcome) else {
        // The group outlives its leader while a background process holds the pipe.
        if let Some(group) = i32::try_from(child.id()).ok().and_then(rustix::process::Pid::from_raw) {
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
        let _ = child.wait();
        return refuse(format!("command exceeded {timeout:?}"));
    };
    Ok((status, output.map_err(&failed)?))
}

// --- files ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenMode {
    Read,
    /// Create or replace.
    Write,
    Append,
    /// Fail if the file exists.
    Create,
}

/// Open a regular file under `root`, refusing every symlink below it. `relative` may also be absolute, below the resolved root,
/// which is the form the policy engine returns for a `path` argument.
///
/// Walks with directory descriptors, so a component cannot be swapped between check and open.
pub fn open_in_root(root: &Path, relative: &str, mode: OpenMode) -> Result<File, SinkViolation> {
    let mut parts = Vec::new();
    let real = real_path(root).map_err(violation("cannot resolve the workspace"))?;
    for component in Path::new(relative).strip_prefix(&real).unwrap_or(Path::new(relative)).components() {
        match component {
            Component::Normal(part) if !relative.contains('\0') => parts.push(part),
            _ => return refuse(format!("path must stay inside the workspace: {relative:?}")),
        }
    }
    // `a/` names a directory, and components() hides the slash.
    let (Some(name), false) = (parts.pop(), relative.ends_with('/')) else {
        return refuse(format!("path must name a file: {relative:?}"));
    };
    let failed = |e: rustix::io::Errno| SinkViolation(format!("refused to open {relative:?}: {e}"));
    let directory = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut dir = rustix::fs::openat(CWD, root, directory, Mode::empty()).map_err(failed)?;
    for part in parts {
        dir = rustix::fs::openat(&dir, part, directory | OFlags::NOFOLLOW, Mode::empty()).map_err(failed)?;
    }
    let flags = match mode {
        OpenMode::Read => OFlags::RDONLY,
        OpenMode::Write => OFlags::WRONLY | OFlags::CREATE,
        OpenMode::Append => OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND,
        OpenMode::Create => OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
    };
    // NONBLOCK: opening a FIFO must fail here, not wait for its other end.
    let flags = flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let file = File::from(rustix::fs::openat(&dir, name, flags, Mode::from_raw_mode(0o644)).map_err(failed)?);
    let io = violation("cannot use the file");
    if !file.metadata().map_err(&io)?.is_file() {
        return refuse(format!("not a regular file: {relative:?}"));
    }
    if mode == OpenMode::Write {
        file.set_len(0).map_err(&io)?;
    }
    Ok(file)
}

// --- URLs ---

/// Only addresses that are globally reachable and cannot smuggle an IPv4 address to a translator or tunnel.
pub fn public_ip(address: IpAddr) -> bool {
    const V4: &[(Ipv4Addr, u32)] = &[
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(168, 63, 129, 16), 32), // Azure host services
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 0, 0, 0), 24),
        (Ipv4Addr::new(192, 0, 2, 0), 24),
        (Ipv4Addr::new(192, 88, 99, 0), 24),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(198, 18, 0, 0), 15),
        (Ipv4Addr::new(198, 51, 100, 0), 24),
        (Ipv4Addr::new(203, 0, 113, 0), 24),
        (Ipv4Addr::new(224, 0, 0, 0), 3), // multicast, reserved, broadcast
    ];
    const V6: &[(Ipv6Addr, u32)] = &[
        (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23), // protocol assignments, Teredo included
        (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
        (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16), // 6to4
        (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
    ];
    match address {
        IpAddr::V4(ip) => !V4.iter().any(|(net, bits)| (ip.to_bits() ^ net.to_bits()) >> (32 - bits) == 0),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(mapped) => public_ip(mapped.into()),
            // Global unicast is 2000::/3; loopback, ULA, link-local, multicast and NAT64 all lie outside it.
            None => ip.segments()[0] >> 13 == 1 && !V6.iter().any(|(net, bits)| (ip.to_bits() ^ net.to_bits()) >> (128 - bits) == 0),
        },
    }
}

/// `api.x.com` matches exactly; `*.x.com` matches subdomains only.
fn host_allowed(host: &str, hosts: &[String]) -> bool {
    hosts.iter().map(|h| h.to_ascii_lowercase()).any(|h| match h.strip_prefix('*') {
        Some(suffix) => suffix.len() > 1 && suffix.starts_with('.') && host.len() > suffix.len() && host.ends_with(suffix),
        None => host == h,
    })
}

/// Static checks only. `fetch` adds address validation.
pub fn check_url(url: &str, hosts: &[String]) -> Result<Url, SinkViolation> {
    if url.contains(|c: char| c.is_whitespace() || c.is_control() || c == '\\') {
        return refuse("URL contains whitespace, control characters or a backslash");
    }
    let Ok(parsed) = Url::parse(url) else {
        return refuse("malformed URL");
    };
    let (true, Some(host)) = (parsed.scheme() == "https", parsed.host_str()) else {
        return refuse("only https URLs are allowed");
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return refuse("credentials in URLs are not allowed");
    }
    if let Some(port) = parsed.port() {
        return refuse(format!("port not allowed: {port}"));
    }
    // Other parsers must see the same host, so refuse any authority that parsing changed: 0x7f.1, %65xample, a@b, IDN.
    let written = url.get(8..).unwrap_or_default().split(['/', '?', '#']).next().unwrap_or_default().to_ascii_lowercase();
    if !url.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://")) || written.strip_suffix(":443").unwrap_or(&written) != host {
        return refuse("URL host is not in its normal form");
    }
    if !host_allowed(host, hosts) {
        return refuse(format!("host not allowed: {host}"));
    }
    Ok(parsed)
}

/// Resolves a name once and hands the connection those same addresses, or none if any of them is not public.
#[derive(Debug)]
struct PublicOnly(DefaultResolver);

impl Resolver for PublicOnly {
    fn resolve(&self, uri: &Uri, config: &ureq::config::Config, timeout: NextTimeout) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let found = self.0.resolve(uri, config, timeout)?;
        if found.is_empty() || !found.iter().all(|a| public_ip(a.ip())) {
            return Err(ureq::Error::Other(Box::new(SinkViolation("host resolves to a non-public address".into()))));
        }
        Ok(found)
    }
}

/// GET over https from an allowed host. Every redirect is checked like the first URL; `timeout` covers all of them.
pub fn fetch(url: &str, hosts: &[String], timeout: Duration, max_bytes: usize, max_redirects: u32) -> Result<(u16, Vec<u8>), SinkViolation> {
    let deadline = Instant::now() + timeout;
    let mut target = check_url(url, hosts)?;
    for _ in 0..=max_redirects {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return refuse(format!("request exceeded {timeout:?}"));
        }
        let config = ureq::Agent::config_builder()
            .proxy(None)
            .https_only(true)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .timeout_global(Some(left))
            .user_agent("sekisho")
            .build();
        let agent = ureq::Agent::with_parts(config, DefaultConnector::new(), PublicOnly(DefaultResolver::default()));
        let failed = |e: ureq::Error| SinkViolation(format!("request failed: {e}"));
        let mut response = agent.get(target.as_str()).call().map_err(failed)?;
        let status = response.status().as_u16();
        if let (301 | 302 | 303 | 307 | 308, Some(location)) = (status, response.headers().get("location")) {
            // An absolute target is checked as written, because join() would normalise an odd host first.
            let location = location.to_str().map_err(|_| SinkViolation("malformed redirect".into()))?;
            let next = match Url::parse(location) {
                Ok(_) => location.to_string(),
                Err(_) => target.join(location).map_err(|_| SinkViolation("malformed redirect".into()))?.into(),
            };
            target = check_url(&next, hosts)?;
            continue;
        }
        let mut body = Vec::new();
        response.body_mut().as_reader().take(max_bytes as u64 + 1).read_to_end(&mut body).map_err(violation("request failed"))?;
        if body.len() > max_bytes {
            return refuse(format!("response exceeds {max_bytes} bytes"));
        }
        return Ok((status, body));
    }
    refuse("too many redirects")
}

// --- rendering and messaging ---

/// Escape raw HTML and disable every image, link and bare URL outside `hosts`.
pub fn safe_markdown(text: &str, hosts: &[String]) -> String {
    static TARGET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\]([(:])(\s*)([^\s)]*)").expect("valid pattern"));
    static BARE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"([A-Za-z][A-Za-z0-9+.-]*)://[^\s)\]]*").expect("valid pattern"));
    static WWW: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(^|[^a-z0-9/.])www\.").expect("valid pattern"));
    let allowed = |url: &str| check_url(&url.replace("&amp;", "&"), hosts).is_ok();
    let text = safe_terminal(text).replace('&', "&amp;").replace('<', "&lt;");
    let text = TARGET.replace_all(&text, |m: &Captures| if allowed(&m[3]) { m[0].to_string() } else { format!("]\\{}{}{}", &m[1], &m[2], &m[3]) });
    let text = BARE.replace_all(&text, |m: &Captures| if allowed(&m[0]) { m[0].to_string() } else { m[0].replacen("://", "[:]//", 1) });
    WWW.replace_all(&text, "${1}www[.]").into_owned()
}

pub fn safe_terminal(text: &str) -> String {
    strip_control(&strip_hidden(text))
}

/// `allow` holds full addresses, or `@domain` for a whole domain.
pub fn check_email<S: AsRef<str> + fmt::Debug>(recipients: &[S], subject: &str, allow: &[String]) -> Result<(), SinkViolation> {
    static ADDRESS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9_.+-]+(@[A-Za-z0-9.-]+)\z").expect("valid pattern"));
    if subject.contains(char::is_control) {
        return refuse("control character in subject");
    }
    if recipients.is_empty() {
        return refuse("no recipient");
    }
    for to in recipients {
        let Some(parts) = ADDRESS.captures(to.as_ref()) else {
            return refuse(format!("malformed recipient: {to:?}"));
        };
        if !allow.iter().any(|a| a.eq_ignore_ascii_case(&parts[0]) || a.eq_ignore_ascii_case(&parts[1])) {
            return refuse(format!("recipient not allowed: {}", &parts[0]));
        }
    }
    Ok(())
}

/// Follow every symlink, a dangling one included, and resolve `..` as the kernel would. Missing parts are kept as written.
pub(crate) fn real_path(path: &Path) -> std::io::Result<std::path::PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut todo: Vec<_> = absolute.components().rev().map(|c| c.as_os_str().to_owned()).collect();
    let (mut out, mut links) = (std::path::PathBuf::new(), 0);
    while let Some(part) = todo.pop() {
        if part == ".." {
            out.pop();
            continue;
        }
        if part == "." {
            continue;
        }
        out.push(&part);
        match std::fs::symlink_metadata(&out) {
            Ok(meta) if meta.is_symlink() => {
                links += 1;
                if links > 40 {
                    return Err(std::io::Error::other("too many symlinks"));
                }
                let target = std::fs::read_link(&out)?;
                out.pop();
                // Pushing the root component of an absolute target replaces the whole path.
                todo.extend(target.components().rev().map(|c| c.as_os_str().to_owned()));
            }
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn rules(name: &str, patterns: &[&str]) -> CommandRules {
        CommandRules::try_from(BTreeMap::from([(name.into(), list(patterns))])).unwrap()
    }

    #[test]
    fn addresses() {
        for bad in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "100.100.100.200",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.0.1",
            "168.63.129.16",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.192",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "239.1.1.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:2::1",
            "2001:10::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "2002:a00:1::1",
            "3fff::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "5f00::1",
        ] {
            assert!(!public_ip(bad.parse().unwrap()), "{bad}");
        }
        for good in [
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "126.0.0.1",
            "128.0.0.1",
            "168.63.129.17",
            "169.253.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "192.167.0.1",
            "192.169.0.1",
            "198.17.0.1",
            "198.20.0.1",
            "223.255.255.1",
            "2606:4700::1111",
            "2001:4860:4860::8888",
            "2400:cb00::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(public_ip(good.parse().unwrap()), "{good}");
        }
    }

    #[test]
    fn urls() {
        let hosts = list(&["api.example.com", "*.docs.example"]);
        for good in ["https://api.example.com", "https://api.example.com/a?b=c#d", "HTTPS://API.example.com:443/", "https://a.b.docs.example/x"] {
            check_url(good, &hosts).unwrap_or_else(|e| panic!("{good}: {e}"));
        }
        for bad in [
            "http://api.example.com",
            "ftp://api.example.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "//api.example.com",
            "api.example.com",
            "",
            "https://evil.example",
            "https://docs.example",
            "https://xdocs.example",
            "https://api.example.com.evil.example",
            "https://api.example.com:8443",
            "https://api.example.com@evil.example",
            "https://a:b@api.example.com",
            "https://@api.example.com",
            "https://api.example.com\\@evil.example",
            "https://api.exam\nple.com",
            " https://api.example.com",
            "https://api%2eexample.com",
            "https:/api.example.com",
            "https:api.example.com",
            "https:///api.example.com",
            "https://api.example.com.",
            "https://\u{ff41}pi.example.com",
            "https://api.example.com:",
            "https://api.example.com:0443",
            "https://.docs.example",
        ] {
            assert!(check_url(bad, &hosts).is_err(), "{bad}");
        }
        for ip in ["https://2130706433/", "https://0x7f.1/", "https://127.1/", "https://0177.0.0.1/"] {
            assert!(check_url(ip, &list(&["127.0.0.1"])).is_err(), "{ip}");
        }
    }

    #[test]
    fn fetch_refuses_private_targets() {
        // No packet leaves the machine: both names resolve locally and the connection is never opened.
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let e = fetch(&format!("https://{host}/"), &list(&[host]), Duration::from_secs(5), 10, 0).unwrap_err();
            assert!(e.0.contains("non-public"), "{host}: {e}");
        }
        assert!(fetch("http://localhost/", &list(&["localhost"]), Duration::from_secs(5), 10, 0).is_err());
    }

    #[test]
    fn argv() {
        let allow = rules("git", &["log", "--max-count=[0-9]+", "a|b"]);
        check_argv(&list(&["git", "log", "--max-count=5", "b"]), &allow).unwrap();
        for bad in [&["git", "log\n"][..], &["git", "xlog"], &["git", "ab"], &["git", "-c", "log"], &["/usr/bin/git", "log"], &["sh"], &[], &["git", "log\0"]] {
            assert!(check_argv(&list(bad), &allow).is_err(), "{bad:?}");
        }
        assert!(CommandRules::try_from(BTreeMap::from([("x".into(), list(&["a)|(b"]))])).is_err());
    }

    #[test]
    fn commands_run_bounded() {
        let run = |argv: &[&str], ms, cap| run_command(&list(argv), &rules(argv[0], &["(?s).*"]), None, Duration::from_millis(ms), cap);
        let (status, out) = run(&["echo", "a; $(id)"], 10_000, 100).unwrap();
        assert!(status.success());
        assert_eq!(out, b"a; $(id)\n");
        assert_eq!(run(&["env"], 10_000, 1000).unwrap().1, format!("LANG=C.UTF-8\nPATH={SAFE_PATH}\n").as_bytes());
        // Far more than a pipe holds, on both streams: capped, not deadlocked.
        let (status, out) = run(&["sh", "-c", "head -c 3000000 /dev/zero; head -c 3000000 /dev/zero >&2; exit 3"], 20_000, 1000).unwrap();
        assert_eq!((status.code(), out.len()), (Some(3), 1000));
        assert!(run(&["no-such-program"], 1000, 10).is_err());
    }

    #[test]
    fn timeout_kills_the_group() {
        let dir = tempfile::tempdir().unwrap();
        let started = Instant::now();
        // The leader exits at once; its child holds the pipe and would write the marker later.
        let argv = list(&["sh", "-c", "(sleep 1; touch marker) & exit 0"]);
        assert!(run_command(&argv, &rules("sh", &["(?s).*"]), Some(dir.path()), Duration::from_millis(200), 10).is_err());
        assert!(started.elapsed() < Duration::from_millis(900));
        std::thread::sleep(Duration::from_millis(1300));
        assert!(!dir.path().join("marker").exists());
    }

    #[test]
    fn open_stays_in_root() {
        use std::io::Write;
        let (root, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let root = root.path();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/a"), "hello").unwrap();
        std::fs::write(outside.path().join("s"), "secret").unwrap();
        symlink(outside.path(), root.join("dir")).unwrap();
        symlink(outside.path().join("s"), root.join("file")).unwrap();
        symlink(outside.path().join("new"), root.join("dangling")).unwrap();
        rustix::fs::mkfifoat(CWD, root.join("fifo"), Mode::from_raw_mode(0o600)).unwrap();
        let mut text = String::new();
        open_in_root(root, "sub/a", OpenMode::Read).unwrap().read_to_string(&mut text).unwrap();
        assert_eq!(text, "hello");
        // The policy engine hands out absolute paths below the resolved root.
        let real = root.canonicalize().unwrap();
        let absolute = |path: &str| real.join(path).to_str().unwrap().to_string();
        open_in_root(root, &absolute("sub/a"), OpenMode::Read).unwrap();
        for bad in ["", "dir/s", "file", "../s", "sub/../../s"] {
            assert!(open_in_root(root, &absolute(bad), OpenMode::Read).is_err(), "{bad:?}");
        }
        for bad in
            ["", ".", "..", "../s", "sub/../../s", "/etc/passwd", "dir/s", "file", "dangling", "fifo", "sub", "sub/", "sub/a/", "sub/a/b", "a\0b", "missing"]
        {
            assert!(open_in_root(root, bad, OpenMode::Read).is_err(), "{bad:?}");
        }
        for bad in ["dir/new", "file", "dangling", "fifo", "sub"] {
            for mode in [OpenMode::Write, OpenMode::Append, OpenMode::Create] {
                assert!(open_in_root(root, bad, mode).is_err(), "{bad:?} {mode:?}");
            }
        }
        assert_eq!(std::fs::read_to_string(outside.path().join("s")).unwrap(), "secret");
        assert!(!outside.path().join("new").exists());
        open_in_root(root, "sub/a", OpenMode::Append).unwrap().write_all(b"!").unwrap();
        assert!(open_in_root(root, "sub/a", OpenMode::Create).is_err());
        assert_eq!(std::fs::read_to_string(root.join("sub/a")).unwrap(), "hello!");
        open_in_root(root, "sub/a", OpenMode::Write).unwrap().write_all(b"x").unwrap();
        assert_eq!(std::fs::read_to_string(root.join("sub/a")).unwrap(), "x");
    }

    #[test]
    fn real_path_follows_dangling_links() {
        let dir = tempfile::tempdir().unwrap();
        let root = real_path(dir.path()).unwrap();
        assert_eq!(root, dir.path().canonicalize().unwrap());
        symlink("/nowhere/new", root.join("out")).unwrap();
        symlink("loop", root.join("loop")).unwrap();
        std::fs::create_dir(root.join("d")).unwrap();
        symlink("d", root.join("in")).unwrap();
        assert_eq!(real_path(&root.join("out")).unwrap(), Path::new("/nowhere/new"));
        assert_eq!(real_path(&root.join("in/../x/./y")).unwrap(), root.join("x/y"));
        assert!(real_path(&root.join("loop")).is_err());
    }

    #[test]
    fn markdown() {
        let hosts = list(&["ok.example"]);
        for same in ["[a](https://ok.example/x?a=1)", "see https://ok.example/y", "a **b** `c`", "https://www.ok.example/"] {
            let hosts = list(&["ok.example", "www.ok.example"]);
            assert_eq!(safe_markdown(same, &hosts), same);
        }
        for bad in [
            "![x](https://evil.example/?q=s)",
            "![x](\n https://evil.example/)",
            "[a]: https://evil.example/",
            "![x](//evil.example/)",
            "[x](javascript:alert(1))",
            "[x](data:text/html,a)",
            "<img src=https://evil.example/>",
            "<https://evil.example/>",
            "![x](https:/evil.example)",
            "http://ok.example/",
            "![x](https://ok.example@evil.example/)",
        ] {
            let out = safe_markdown(bad, &hosts);
            assert!(!out.contains("](") && !out.contains("]:") && !out.contains("://") && !out.contains('<'), "{bad} -> {out}");
        }
        assert_eq!(safe_markdown("go to www.evil.example", &hosts), "go to www[.]evil.example");
    }

    #[test]
    fn email() {
        let allow = list(&["a@x.example", "@corp.example"]);
        check_email(&["A@x.example", "b.c+d@CORP.example"], "hi", &allow).unwrap();
        for bad in [
            "b@x.example",
            "a@evil.example",
            "a@corp.example.evil.example",
            "a@sub.corp.example",
            "a@corp.example, z@evil.example",
            "z@evil.example\n",
            "<a@x.example>",
            "a@b@corp.example",
            "@corp.example",
        ] {
            assert!(check_email(&[bad], "hi", &allow).is_err(), "{bad}");
        }
        assert!(check_email(&["a@x.example"], "hi\r\nBcc: z@evil.example", &allow).is_err());
        assert!(check_email::<&str>(&[], "hi", &allow).is_err());
    }
}
