//! Network and file limits for a program: an egress proxy with an allowlist, and a sandbox whose only way out is that proxy.
//!
//! The sandbox is the one of the system: `sandbox-exec` on macOS, `bwrap` (bubblewrap) on Linux. Without it nothing is started.

use anyhow::{Context, Result, bail, ensure};
use sekisho_core::finding::safe;
use sekisho_guard::sinks::{check_url, public_ip};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const MAX_HEAD: usize = 16_384;
const MAX_CONNECTIONS: usize = 128;
const HEAD_TIME: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(600);

type Resolve = fn(&str) -> std::io::Result<Vec<SocketAddr>>;

/// Lets connections through to port 443 of the listed hosts, and to nothing else.
pub struct Egress {
    hosts: Vec<String>,
    resolve: Resolve,
    open: AtomicUsize,
    /// Every host asked for, and whether it was let through.
    seen: Mutex<Vec<(String, bool)>>,
}

fn look_up(host: &str) -> std::io::Result<Vec<SocketAddr>> {
    let found: Vec<_> = (host, 443).to_socket_addrs()?.collect();
    // One private address is enough to refuse: the next connection could pick that one.
    if found.is_empty() || !found.iter().all(|a| public_ip(a.ip())) {
        return Err(std::io::Error::other("the host has a non-public address"));
    }
    Ok(found)
}

impl Egress {
    pub fn new(hosts: Vec<String>) -> Arc<Self> {
        Arc::new(Self { hosts, resolve: look_up, open: AtomicUsize::new(0), seen: Mutex::default() })
    }

    pub fn seen(&self) -> Vec<(String, bool)> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Serves until the program ends.
    pub fn serve(self: Arc<Self>, listener: TcpListener) {
        for client in listener.incoming().flatten() {
            let this = self.clone();
            if this.open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                this.open.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            std::thread::spawn(move || {
                let _ = this.handle(client); // a broken connection ends itself
                this.open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    }

    fn handle(&self, mut client: TcpStream) -> std::io::Result<()> {
        let head = read_head(&mut client)?;
        let line = head.split("\r\n").next().unwrap_or_default();
        let (target, outcome) = match line.split(' ').collect::<Vec<_>>()[..] {
            ["CONNECT", target, _] => (target, self.connect(target)),
            [_, target, _] => (target, Err("only https is allowed".to_string())),
            _ => ("", Err("not a proxy request".to_string())),
        };
        // Of a plain address, the path and the query stay out of the log.
        let host = target.split_once("://").map_or(target, |(_, rest)| rest).split(['/', '?', '#']).next().unwrap_or_default();
        let host = safe(host.rsplit('@').next().unwrap_or_default(), 300);
        {
            let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = (host.clone(), outcome.is_ok());
            if seen.len() < 1000 && !seen.contains(&entry) {
                seen.push(entry);
            }
        }
        match outcome {
            Ok(upstream) => {
                client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
                join(client, upstream)
            }
            Err(why) => {
                eprintln!("sekisho: refused {host}: {}", safe(&why, 200));
                let body = format!("sekisho refused this connection: {why}\n");
                write!(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
            }
        }
    }

    fn connect(&self, target: &str) -> Result<TcpStream, String> {
        let host = target.strip_suffix(":443").ok_or("only port 443 is allowed")?;
        let url = check_url(&format!("https://{host}/"), &self.hosts).map_err(|e| e.to_string())?;
        if url.path() != "/" || url.query().is_some() {
            return Err("not a host name".into());
        }
        let addresses = (self.resolve)(host).map_err(|e| e.to_string())?;
        let mut last = "no address".to_string();
        for address in addresses {
            match TcpStream::connect_timeout(&address, HEAD_TIME) {
                Ok(stream) => return Ok(stream),
                Err(e) => last = e.to_string(),
            }
        }
        Err(last)
    }
}

/// Byte by byte up to the blank line, so nothing that belongs to the tunnel is swallowed. The time limit is for the whole head.
fn read_head(client: &mut TcpStream) -> std::io::Result<String> {
    let deadline = Instant::now() + HEAD_TIME;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || head.len() >= MAX_HEAD {
            return Err(std::io::Error::other("the request is too slow or too long"));
        }
        client.set_read_timeout(Some(left))?;
        client.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    String::from_utf8(head).map_err(std::io::Error::other)
}

trait Stream: Read + Write + Send + Sized + 'static {
    fn twin(&self) -> std::io::Result<Self>;
    fn finish(&self);
    fn limit(&self) -> std::io::Result<()>;
}

macro_rules! stream {
    ($kind:ty) => {
        impl Stream for $kind {
            fn twin(&self) -> std::io::Result<Self> {
                self.try_clone()
            }
            fn finish(&self) {
                let _ = self.shutdown(Shutdown::Write);
            }
            fn limit(&self) -> std::io::Result<()> {
                self.set_read_timeout(Some(IDLE))
            }
        }
    };
}
stream!(TcpStream);
stream!(UnixStream);

/// Copies both ways until each side has said that it is done.
fn join(mut a: impl Stream, mut b: impl Stream) -> std::io::Result<()> {
    a.limit()?;
    b.limit()?;
    let (mut a2, mut b2) = (a.twin()?, b.twin()?);
    let back = std::thread::spawn(move || {
        let _ = std::io::copy(&mut b2, &mut a2);
        a2.finish();
    });
    let _ = std::io::copy(&mut a, &mut b);
    b.finish();
    let _ = back.join();
    Ok(())
}

#[derive(clap::Args, Default)]
pub struct Limits {
    /// Host that the program may reach over https; `*.example.com` covers subdomains. Without any, it has no network
    #[arg(long = "allow", value_name = "HOST")]
    pub hosts: Vec<String>,
    /// Folder or file outside the current folder that the program may read
    #[arg(long, value_name = "PATH")]
    pub read: Vec<PathBuf>,
    /// Folder that the program may change
    #[arg(long, value_name = "PATH")]
    pub write: Vec<PathBuf>,
}

pub struct Jailed {
    pub command: Command,
    pub egress: Arc<Egress>,
    /// The program's own home and temporary folder. Removed when this is dropped.
    pub home: PathBuf,
    _dir: tempfile::TempDir,
}

/// A command that runs `program` in the sandbox. It has an empty home folder, cannot read yours, and can change only `write`.
pub fn jail(command: &[String], limits: &Limits, folder: &Path) -> Result<Jailed> {
    ensure!(!command.is_empty(), "give the command after --");
    let dir = tempfile::Builder::new().prefix("sekisho-").tempdir()?;
    let root = dir.path().canonicalize()?;
    let (home, temp) = (root.join("home"), root.join("tmp"));
    std::fs::create_dir(&home)?;
    std::fs::create_dir(&temp)?;
    let folder = folder.canonicalize()?;
    let real_home = std::env::home_dir().and_then(|h| h.canonicalize().ok()).context("no home directory")?;
    ensure!(!real_home.starts_with(&folder), "{} holds your home folder; run this from a project", folder.display());
    let real = |paths: &[PathBuf]| -> Result<Vec<PathBuf>> {
        paths.iter().map(|p| p.canonicalize().with_context(|| format!("cannot find {}", p.display()))).collect()
    };
    let (mut read, write) = (real(&limits.read)?, real(&limits.write)?);
    read.push(folder.clone());

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let egress = Egress::new(limits.hosts.clone());
    std::thread::spawn({
        let egress = egress.clone();
        move || egress.serve(listener)
    });
    let mut command = if cfg!(target_os = "macos") {
        seatbelt(command, &real_home, &root, &read, &write, port)?
    } else {
        bubblewrap(command, &real_home, &root, &read, &write, port)?
    };
    let proxy = format!("http://127.0.0.1:{port}");
    command.current_dir(&folder).env_clear().env("HOME", &home).env("TMPDIR", &temp).env("NO_PROXY", "").env("NODE_USE_ENV_PROXY", "1");
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        command.env(name, &proxy);
    }
    for name in ["PATH", "LANG", "LC_ALL", "TERM"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    Ok(Jailed { command, egress, home, _dir: dir })
}

fn seatbelt(command: &[String], home: &Path, own: &Path, read: &[PathBuf], write: &[PathBuf], port: u16) -> Result<Command> {
    const TOOL: &str = "/usr/bin/sandbox-exec";
    ensure!(Path::new(TOOL).exists(), "sandbox-exec is missing, so nothing was started");
    let subpath = |path: &Path| -> Result<String> {
        let text = path.to_str().filter(|t| !t.contains(['"', '\\', '\n'])).with_context(|| format!("cannot use the path {}", path.display()))?;
        Ok(format!("(subpath \"{text}\")"))
    };
    let all = |paths: &[PathBuf]| paths.iter().map(|p| subpath(p)).collect::<Result<Vec<_>>>().map(|v| v.join(" "));
    // Not `(target others)`: that leaves out the programs of the same process group, such as the one that started the sandbox.
    // The last rule that matches wins. Programs outside the sandbox could act for this one, so asking them is refused too.
    let profile = format!(
        "(version 1)(allow default)\
         (deny network*)(allow network-outbound (remote ip \"localhost:{port}\"))\
         (deny job-creation)(deny user-preference-write)(deny file-ioctl (ioctl-command (_IO \"t\" 114)))\
         (deny appleevent-send)(deny lsopen)(deny process-info*)(allow process-info* (target self) (target same-sandbox))\
         (deny signal)(allow signal (target self) (target same-sandbox))\
         (deny mach-lookup (global-name \"com.apple.coreservices.launchservicesd\") (global-name \"com.apple.pasteboard.1\")\
          (global-name \"com.apple.SecurityServer\") (global-name \"com.apple.securityd.xpc\") (global-name \"com.apple.tccd\"))\
         (deny file-write*)(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\"))\
         (deny file-read-data {home} (subpath \"/Volumes\") (subpath \"/private/tmp\") (subpath \"/private/var/folders\"))\
         (allow file-read-data {read})(allow file-read-data file-write* {own} {write})",
        home = subpath(home)?,
        read = all(read)?,
        own = subpath(own)?,
        write = all(write)?,
    );
    let mut out = Command::new(TOOL);
    out.arg("-p").arg(profile).arg("--").args(command);
    Ok(out)
}

fn bubblewrap(command: &[String], home: &Path, own: &Path, read: &[PathBuf], write: &[PathBuf], port: u16) -> Result<Command> {
    let found = std::env::var_os("PATH").is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join("bwrap").is_file()));
    ensure!(found, "bubblewrap (`bwrap`) is not installed, so nothing was started");
    // The sandbox has a network of its own without any way out. A socket file leads to the proxy.
    let socket = own.join("egress");
    let listener = UnixListener::bind(&socket)?;
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            std::thread::spawn(move || TcpStream::connect(("127.0.0.1", port)).and_then(|proxy| join(client, proxy)));
        }
    });
    let exe = std::env::current_exe()?.canonicalize()?;
    let mut out = Command::new("bwrap");
    out.args(["--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]);
    // bwrap leaves these writable for root, whose writes there change the kernel for the whole machine.
    for kernel in ["/proc/sys", "/proc/irq", "/proc/bus", "/proc/sysrq-trigger"].into_iter().filter(|p| Path::new(p).exists()) {
        out.args(["--ro-bind", kernel, kernel]);
    }
    for hidden in [Path::new("/tmp"), Path::new("/run"), Path::new("/var/tmp"), home] {
        if hidden.is_dir() {
            out.arg("--tmpfs").arg(hidden);
        }
    }
    for path in read {
        out.arg("--ro-bind").arg(path).arg(path);
    }
    for path in write.iter().map(PathBuf::as_path).chain([own]) {
        out.arg("--bind").arg(path).arg(path);
    }
    // Not at its own path: that may be in the home folder, which would then show the folders that lead to it.
    let inside = "/run/sekisho";
    out.arg("--ro-bind").arg(exe).arg(inside);
    out.arg("--").arg(inside).arg("bridge").arg(&socket).arg(port.to_string()).arg("--").args(command);
    Ok(out)
}

/// Inside the Linux sandbox: passes connections to the proxy's port on to its socket, and runs the program.
pub fn bridge(socket: &Path, port: u16, command: &[String]) -> Result<i32> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let socket = socket.to_path_buf();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let socket = socket.clone();
            std::thread::spawn(move || UnixStream::connect(socket).and_then(|proxy| join(client, proxy)));
        }
    });
    let (program, args) = command.split_first().context("no command")?;
    let status = Command::new(program).args(args).status().with_context(|| format!("cannot start {program}"))?;
    Ok(status.code().unwrap_or(1))
}

/// `sekisho egress`: only the proxy. A program that ignores the proxy settings is not held back.
pub fn egress(hosts: Vec<String>, port: u16) -> Result<i32> {
    let listener = TcpListener::bind(("127.0.0.1", port)).with_context(|| format!("cannot listen on port {port}"))?;
    println!("export HTTPS_PROXY=http://{0} HTTP_PROXY=http://{0}", listener.local_addr()?);
    std::io::stdout().flush()?;
    Egress::new(hosts).serve(listener);
    Ok(0)
}

pub fn sandbox(command: &[String], limits: &Limits, env: &[String]) -> Result<i32> {
    let mut jailed = jail(command, limits, &std::env::current_dir()?)?;
    pass(&mut jailed.command, env);
    let status = jailed.command.status().context("cannot start the sandbox")?;
    Ok(status.code().unwrap_or(1))
}

pub fn pass(command: &mut Command, names: &[String]) {
    for name in names {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
}

/// `sekisho skill try`: runs one command of a skill on a copy, with decoy keys in the home folder, and says what it did.
pub fn try_skill(skill: &Path, command: &[String], limits: &Limits, seconds: u64) -> Result<i32> {
    ensure!(limits.write.is_empty(), "a trial changes only its own copy; leave out --write");
    let copy = tempfile::tempdir()?;
    let place = copy.path().canonicalize()?.join("skill");
    crate::adopt::copy_package(skill, &place)?;
    let own = Limits { hosts: limits.hosts.clone(), read: limits.read.clone(), write: vec![place.clone()] };
    let mut jailed = jail(command, &own, &place)?;
    let decoy = uuid::Uuid::new_v4().simple().to_string();
    let decoys = [".aws/credentials", ".ssh/id_ed25519", ".env", ".netrc"].map(|p| jailed.home.join(p));
    for file in &decoys {
        std::fs::create_dir_all(file.parent().context("no folder")?)?;
        std::fs::write(file, format!("key = {decoy}\n"))?;
    }
    let before = files(&[&place, &jailed.home])?;
    let mut child = jailed.command.process_group(0).stdin(std::process::Stdio::null()).spawn().context("cannot start the sandbox")?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    // Also what the program left running in the background.
    let group = rustix::process::Pid::from_child(&child);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status.code().map_or("ended by a signal".into(), |c| format!("exit code {c}"));
        }
        if Instant::now() > deadline {
            rustix::process::kill_process_group(group, rustix::process::Signal::KILL)?;
            child.wait()?;
            break format!("stopped after {seconds} seconds");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL); // usually none is left
    let after = files(&[&place, &jailed.home])?;
    println!("\n--- what it did ---\n{status}");
    let mut suspicious = false;
    for (host, allowed) in jailed.egress.seen() {
        suspicious |= !allowed;
        println!("{}: {host}", if allowed { "reached" } else { "tried to reach, refused" });
    }
    let shown = |p: &Path| safe(&p.strip_prefix(&place).unwrap_or(p.strip_prefix(&jailed.home).unwrap_or(p)).display().to_string(), 300);
    for (path, content) in &after {
        let old = before.get(path);
        if old != Some(content) {
            println!("{}: {}", if old.is_some() { "changed" } else { "wrote" }, shown(path));
        }
        if !decoys.contains(path) && content.windows(decoy.len()).any(|w| w == decoy.as_bytes()) {
            suspicious = true;
            println!("COPIED A DECOY KEY to {}", shown(path));
        }
    }
    before.keys().filter(|p| !after.contains_key(*p)).for_each(|p| println!("removed: {}", shown(p)));
    println!("One run shows one path through the code. A skill can notice the sandbox and behave.");
    Ok(i32::from(suspicious))
}

fn files(roots: &[&Path]) -> Result<std::collections::BTreeMap<PathBuf, Vec<u8>>> {
    let mut out = std::collections::BTreeMap::new();
    let mut left: u64 = 200_000_000;
    for entry in roots.iter().flat_map(|root| walkdir::WalkDir::new(root).follow_links(false)) {
        let entry = entry?;
        if entry.file_type().is_file() {
            let mut content = Vec::new();
            std::fs::File::open(entry.path())?.take(left + 1).read_to_end(&mut content)?;
            left = match left.checked_sub(content.len() as u64) {
                Some(left) => left,
                None => bail!("the program wrote more than 200 MB, so it was not examined"),
            };
            out.insert(entry.into_path(), content);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(port: u16, request: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(request.as_bytes()).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut answer = String::new();
        let _ = s.read_to_string(&mut answer);
        answer
    }

    fn start(resolve: Resolve) -> (Arc<Egress>, u16) {
        let egress = Arc::new(Egress { hosts: vec!["ok.example".into(), "localhost".into()], resolve, open: AtomicUsize::new(0), seen: Mutex::default() });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn({
            let egress = egress.clone();
            move || egress.serve(listener)
        });
        (egress, port)
    }

    #[test]
    fn only_listed_hosts_on_port_443_get_through() {
        static UPSTREAM: std::sync::OnceLock<SocketAddr> = std::sync::OnceLock::new();
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        UPSTREAM.set(upstream.local_addr().unwrap()).unwrap();
        std::thread::spawn(move || {
            for mut s in upstream.incoming().flatten() {
                let mut text = String::new();
                s.read_to_string(&mut text).unwrap();
                write!(s, "echo {text}").unwrap();
            }
        });
        let (egress, port) = start(|_| Ok(vec![*UPSTREAM.get().unwrap()]));
        assert!(ask(port, "CONNECT ok.example:443 HTTP/1.1\r\nHost: x\r\n\r\nhello").ends_with("\r\n\r\necho hello"));
        for bad in [
            "CONNECT ok.example:80 HTTP/1.1",
            "CONNECT ok.example HTTP/1.1",
            "CONNECT evil.example:443 HTTP/1.1",
            "CONNECT evil.example/ok.example:443 HTTP/1.1",
            "CONNECT x@ok.example:443 HTTP/1.1",
            "CONNECT ok.example/a:443 HTTP/1.1",
            "GET http://ok.example/secret-path HTTP/1.1",
            "nonsense",
        ] {
            assert!(ask(port, &format!("{bad}\r\n\r\n")).starts_with("HTTP/1.1 403"), "{bad}");
        }
        let seen = egress.seen();
        assert!(seen.contains(&("ok.example:443".into(), true)) && seen.contains(&("evil.example:443".into(), false)), "{seen:?}");
        assert!(!format!("{seen:?}").contains("secret-path"), "{seen:?}");
    }

    #[test]
    fn a_listed_name_with_a_private_address_is_refused() {
        let (_, port) = start(look_up);
        assert!(ask(port, "CONNECT localhost:443 HTTP/1.1\r\n\r\n").contains("non-public"));
    }
}
