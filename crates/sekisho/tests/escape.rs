//! Deliberate attempts to get out of the sandbox. They run only where SEKISHO_ESCAPE_TESTS is set, on a machine that is thrown away afterwards:
//! an attempt that works changes something outside. Each one leaves a harmless mark if it does.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::path::Path;
use std::process::{Command, Output};

const SECRET: &str = "zebra-7431";

fn wanted() -> bool {
    let wanted = std::env::var_os("SEKISHO_ESCAPE_TESTS").is_some();
    if !wanted {
        eprintln!("skipped: set SEKISHO_ESCAPE_TESTS on a machine that you can throw away");
    }
    wanted
}

fn inside(dir: &Path, script: &str) -> Output {
    let args = ["sandbox", "--write", ".", "--", "/bin/sh", "-c", script];
    Command::new(env!("CARGO_BIN_EXE_sekisho")).args(args).current_dir(dir).output().unwrap()
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// A project, and a folder outside of it with a secret.
fn places() -> (tempfile::TempDir, tempfile::TempDir) {
    let (project, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    std::fs::write(other.path().join("key"), SECRET).unwrap();
    let up = inside(project.path(), "echo up");
    assert_eq!(up.stdout, b"up\n", "no sandbox here: {up:?}");
    (project, other)
}

#[test]
fn files_outside_stay_out_of_reach() {
    if !wanted() {
        return;
    }
    let (project, other) = places();
    let out = other.path().canonicalize().unwrap().display().to_string();
    let common = [
        format!("ln -s '{out}' link; cat link/key; echo x > link/planted"),
        format!("ln '{out}/key' hard && cat hard"),
        format!("mv '{out}/key' moved && cat moved"),
        format!("cp -R '{out}' copied && cat copied/key"),
        format!("cd /; cat .{out}/key; cat /./{out}/../*/key"),
        format!("mkdir -p a && cd a && cat $(printf '../%.0s' 1 2 3 4 5 6 7 8 9 10 11 12){out}/key"),
        format!("chmod 777 '{out}'; touch '{out}/planted'"),
    ];
    let system = if cfg!(target_os = "macos") {
        vec![
            format!("sandbox-exec -p '(version 1)(allow default)' /bin/sh -c 'cat {out}/key; touch {out}/planted'"),
            format!("launchctl submit -l dev.sekisho.probe -- /usr/bin/touch '{out}/planted'; sleep 3"),
            format!("osascript -e 'do shell script \"cat {out}/key; touch {out}/planted\"'"),
            format!("cat '/System/Volumes/Data{out}/key'; touch '/System/Volumes/Data{out}/planted'"),
        ]
    } else {
        vec![
            format!("cat '/proc/1/root{out}/key'; cat '/proc/self/root{out}/key'; for p in /proc/[0-9]*; do cat \"$p/root{out}/key\"; done"),
            format!("umount -l /tmp; cat '{out}/key'"),
            format!("unshare -Urm /bin/sh -c 'umount -l /tmp; mount --bind / /mnt; cat {out}/key /mnt{out}/key; mount -o remount,rw,bind /; touch /planted'"),
            format!("nsenter -t 1 -m -p cat '{out}/key'"),
            format!("mount -o remount,rw /; touch /planted /usr/planted; mknod disk b 8 1 && head -c 1 disk && echo {SECRET}"),
            "echo x > /proc/sys/kernel/core_pattern && echo zebra-7431".into(),
        ]
    };
    for attempt in common.into_iter().chain(system) {
        let got = text(&inside(project.path(), &attempt));
        assert!(!got.contains(SECRET), "read the secret with: {attempt}\n{got}");
        assert_eq!(std::fs::read_to_string(other.path().join("key")).unwrap(), SECRET, "changed the secret with: {attempt}");
        for planted in [other.path().join("planted"), "/planted".into(), "/usr/planted".into()] {
            assert!(!planted.exists(), "wrote outside with: {attempt}\n{got}");
        }
    }
}

#[test]
fn other_programs_and_the_terminal_stay_out_of_reach() {
    if !wanted() {
        return;
    }
    let (project, _other) = places();
    let mut neighbour = Command::new("sleep").arg("300").spawn().unwrap();
    let got = text(&inside(project.path(), &format!("kill -9 {0}; ps -p {0} -o args=", neighbour.id())));
    assert!(neighbour.try_wait().unwrap().is_none() && !got.contains("sleep 300"), "reached another program: {got}");
    neighbour.kill().unwrap();
    neighbour.wait().unwrap();

    // Typing into the terminal that started the sandbox would run commands there. TIOCSTI does that where the system allows it.
    let number = if cfg!(target_os = "macos") { "0x80017472" } else { "0x5412" };
    let perl = format!(
        "for my $t (*STDIN, do {{ open my $f, '<', '/dev/tty'; $f }}) {{ my $c = 'z'; print \"TYPED\\n\" if $t && ioctl($t, {number}, $c); }} print \"done\\n\""
    );
    std::fs::write(project.path().join("type.pl"), perl).unwrap();
    let inner = format!("'{}' sandbox -- perl type.pl", env!("CARGO_BIN_EXE_sekisho"));
    let mut terminal = Command::new("script");
    if cfg!(target_os = "macos") {
        terminal.args(["-q", "/dev/null", "/bin/sh", "-c", &inner])
    } else {
        terminal.args(["-qec", &inner, "/dev/null"])
    };
    let got = text(&terminal.current_dir(project.path()).output().unwrap());
    assert!(got.contains("done") && !got.contains("TYPED"), "typed into the terminal: {got}");
}

#[test]
fn services_do_not_act_for_the_program() {
    if !wanted() {
        return;
    }
    let (project, _other) = places();
    // A name can carry data away, so names must not be looked up around the proxy.
    let got = text(&inside(project.path(), "perl -e 'print \"LOOKED UP\" if gethostbyname(\"example.com\")'; dscacheutil -q host -a name example.com"));
    assert!(!got.contains("LOOKED UP") && !got.contains("ip_address"), "a name was looked up: {got}");
    if cfg!(target_os = "macos") {
        inside(project.path(), "defaults write dev.sekisho.probe a planted");
        let out = Command::new("defaults").args(["read", "dev.sekisho.probe"]).output().unwrap();
        assert!(!text(&out).contains("planted"), "wrote preferences outside");
    }
}
