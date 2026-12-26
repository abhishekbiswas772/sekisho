//! Command line. Exit codes: 0 clean or review, 1 blocked, 2 usage or config error, 3 incomplete.

mod acs;
mod adopt;
mod agents;
mod baseline;
mod evals;
mod evidence;
mod hook;
mod http;
mod init;
mod inventory;
mod jail;
mod limit;
mod lsp;
mod mcp;
mod media;
mod ops;
mod remote;
mod report;
mod rules;
mod stdio;
mod triage;
mod update;

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use sekisho_core::Severity;
use sekisho_core::finding::{Finding, Verdict, plan, safe, table, to_json, to_sarif, verdict};
use sekisho_guard::{Guard, Pending, Policy, State, load_secret};
use sekisho_p2x::Skips;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::{IsTerminal, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "sekisho", version, about = "Local-first injection defense for agents, skills and LLM code.")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Static scans; nothing is executed or fetched
    #[command(subcommand)]
    Scan(Scan),
    /// Order the findings of a JSON scan report for review. Never changes a verdict
    Triage {
        report: PathBuf,
        /// Ask TypeSafe Jev about ambiguous findings. Sends redacted finding text to api.typesafe.ai; needs TYPESAFE_API_KEY
        #[arg(long)]
        send_to_typesafe: bool,
        /// The report's findings carry `confirmed` labels: test whether Jev beats the local order
        #[arg(long, requires = "send_to_typesafe")]
        exit_test: bool,
        /// Directory for the Jev log and exit-test result
        #[arg(long, default_value = "~/.sekisho")]
        state: String,
    },
    /// Check installed skills against a lockfile
    Verify {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(long, default_value = "sekisho.lock.json")]
        lock: PathBuf,
    },
    /// Install a skill after a scan
    #[command(subcommand)]
    Skill(SkillCommand),
    /// Change an MCP config
    #[command(subcommand)]
    Mcp(McpCommand),
    /// Validate a policy, or explain one action
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Run the local ACS Guardian on loopback
    Guard {
        #[command(flatten)]
        runtime: Runtime,
        #[arg(long, default_value_t = 8787)]
        port: u16,
        /// Address to listen on. Any but this machine needs TLS
        #[arg(long, default_value = "127.0.0.1")]
        listen: std::net::IpAddr,
        /// A further client with a key of its own, in clients/NAME of the state directory. It cannot use sessions of other clients
        #[arg(long = "client", value_name = "NAME")]
        clients: Vec<String>,
        /// Certificate chain, as PEM
        #[arg(long, value_name = "FILE", requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        #[arg(long, value_name = "FILE", requires = "tls_cert")]
        tls_key: Option<PathBuf>,
    },
    /// Hook for a coding agent; reads one event on stdin
    Hook {
        #[arg(long, value_enum, default_value = "claude")]
        agent: agents::Agent,
        /// Policy file, or a built-in name; `docs/policy.md` lists them
        #[arg(long, default_value = "coding-agent")]
        policy: String,
        #[arg(long, default_value = "~/.sekisho")]
        state: String,
        /// Print the settings block to add to the agent; for OpenCode, the plugin file
        #[arg(long)]
        print_settings: bool,
        /// The event this hook is registered for
        #[arg(long)]
        event: Option<String>,
    },
    /// Set up Sekisho in the current project. Writes only files that do not exist yet, and never the agent's settings
    Init {
        #[arg(long, value_enum, default_value = "claude")]
        agent: agents::Agent,
        /// Only show what would be written
        #[arg(long)]
        dry_run: bool,
    },
    /// Run an MCP stdio server behind the guard
    Proxy {
        #[command(flatten)]
        runtime: Runtime,
        /// Policy sees tools as mcp.<name>.<tool>
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "sekisho.mcp.lock.json")]
        pins: PathBuf,
        /// Session to share with other proxies, so untrusted data seen by one makes all of them careful. Use a new ID for each agent run
        #[arg(long)]
        session: Option<String>,
        /// Accept and record tools that are not pinned yet
        #[arg(long)]
        pin: bool,
        /// Pass this environment variable to the server
        #[arg(long = "env", value_name = "NAME")]
        env: Vec<String>,
        /// Run the server in a sandbox: no network except --allow, no access to your home folder, and changes only below --write
        #[arg(long)]
        sandbox: bool,
        #[command(flatten)]
        limits: jail::Limits,
        /// A remote server (Streamable HTTP) in place of a command
        #[arg(long, value_name = "ADDRESS", conflicts_with_all = ["server", "sandbox", "env"])]
        url: Option<String>,
        /// Environment variable that holds the bearer token for --url. Without it, the sign-in of `sekisho mcp login` is used
        #[arg(long, value_name = "NAME", requires = "url")]
        bearer_env: Option<String>,
        #[arg(last = true, required_unless_present = "url")]
        server: Vec<String>,
    },
    /// A local address for a remote A2A agent: the policy decides each request, and each answer is screened
    A2a {
        #[command(flatten)]
        runtime: Runtime,
        /// Policy sees requests as a2a.<name>.<method>
        #[arg(long)]
        name: String,
        /// Environment variable that holds the bearer token for the agent
        #[arg(long, value_name = "NAME")]
        bearer_env: Option<String>,
        #[arg(long, default_value_t = 8789)]
        port: u16,
        url: String,
    },
    /// Run a program without network and without your home folder. Needs sandbox-exec (macOS) or bwrap (Linux)
    Sandbox {
        #[command(flatten)]
        limits: jail::Limits,
        /// Pass this environment variable to the program
        #[arg(long = "env", value_name = "NAME")]
        env: Vec<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// A local proxy that lets https connections through to the listed hosts only
    Egress {
        #[arg(long = "allow", value_name = "HOST", required = true)]
        hosts: Vec<String>,
        #[arg(long, default_value_t = 8788)]
        port: u16,
    },
    /// Serve an SDK over stdin and stdout, one JSON message per line. The TypeScript SDK starts this itself
    Stdio {
        #[command(flatten)]
        runtime: Runtime,
    },
    #[command(hide = true)]
    Bridge {
        socket: PathBuf,
        port: u16,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Stop every tool call that uses this state directory, at once, until `sekisho resume`. Pauses add up
    Pause {
        /// Stop only tools with this name; `*` matches any characters
        #[arg(long, value_name = "GLOB")]
        tool: Option<String>,
        /// End by itself after this time, such as 10m or 2h
        #[arg(long = "for", value_name = "TIME", value_parser = limit::duration)]
        seconds: Option<u64>,
        #[arg(long, default_value = "~/.sekisho")]
        state: String,
    },
    /// End all pauses. Needs an interactive terminal
    Resume {
        #[arg(long, default_value = "~/.sekisho")]
        state: String,
    },
    /// Markers to plant in private data; a call that carries one is denied
    #[command(subcommand)]
    Canary(CanaryCommand),
    /// List waiting approvals, or resolve one
    Approvals {
        #[command(subcommand)]
        command: ApprovalsCommand,
    },
    /// Keep this open in a terminal: it shows each new approval request, with a notification, and takes your answer
    Inbox {
        #[command(flatten)]
        runtime: Runtime,
    },
    /// Scan a project again each time a file in it changes, until Ctrl-C
    Watch {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Pauses, waiting approvals, the latest sessions and the state of the audit log
    Status {
        #[arg(long, default_value = "~/.sekisho")]
        state: String,
    },
    /// Verify or show the audit log
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// List agent skills, MCP servers and LLM SDKs as a CycloneDX 1.6 file. Nothing is started or fetched. Exits 3 if a part could not be read
    Inventory {
        #[arg(default_value = ".")]
        paths: Vec<PathBuf>,
        /// Also what agents load from your home folder in every project
        #[arg(long)]
        installed: bool,
        /// Write the list to a file
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// The command reference as Markdown
    #[command(hide = true)]
    Reference,
    /// Findings as diagnostics in an editor, over the Language Server Protocol
    Lsp,
    /// Signed text rules that arrive without a new version of Sekisho. They can only add findings
    #[command(subcommand)]
    Rules(RulesCommand),
    /// Replace this binary with the latest release from GitHub. Policies, approvals and the audit log stay as they are
    Update {
        /// Only say whether a newer release exists
        #[arg(long)]
        check: bool,
        /// This release instead of the latest; it may be older
        #[arg(long, value_name = "1.2.3")]
        version: Option<String>,
        /// Go back to the binary before the last update
        #[arg(long, conflicts_with_all = ["check", "version", "changelog"])]
        rollback: bool,
        /// Show what is new since this version
        #[arg(long, conflicts_with_all = ["check", "version"])]
        changelog: bool,
    },
    /// Run the benchmark suites and check the release gates
    Eval {
        #[arg(long, default_value = "benchmarks")]
        suite: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum Scan {
    /// Everything below, wherever it is in a project; also checks skills against sekisho.lock.json if there is one
    All {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Fail when the project has skills but no sekisho.lock.json. For gates, where deleting the file must not pass
        #[arg(long)]
        require_lock: bool,
        /// Also read virtual environments, node_modules and build output. For gates, where a checkout should hold none
        #[arg(long)]
        no_skip: bool,
        /// Do not write sekisho-report.md, the list of fixes in order, to the current directory
        #[arg(long)]
        no_report: bool,
        #[command(flatten)]
        baseline: baseline::Options,
        #[command(flatten)]
        report: Report,
    },
    /// Agent skill packages
    Skills {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[command(flatten)]
        report: Report,
        /// Record hashes of accepted skills in this lockfile
        #[arg(long)]
        lock: Option<PathBuf>,
        /// Also lock blocked or incomplete skills, recording why
        #[arg(long, value_name = "REASON", requires = "lock")]
        accept: Option<String>,
        /// Last day of that acceptance; after it, checks against the lockfile fail
        #[arg(long, value_name = "YYYY-MM-DD", requires = "accept", value_parser = day)]
        accept_until: Option<time::Date>,
    },
    /// Python code that uses model output
    P2x {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Also read virtual environments, node_modules and build output
        #[arg(long)]
        no_skip: bool,
        #[command(flatten)]
        report: Report,
    },
    /// JavaScript and TypeScript code that uses model output
    Js {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Also read node_modules, build output and minified files
        #[arg(long)]
        no_skip: bool,
        #[command(flatten)]
        report: Report,
    },
    /// The skills, plugins and MCP configs in your home directory that agents load in every project
    Installed {
        #[command(flatten)]
        report: Report,
    },
    /// Text files, pictures, sound files and PDFs: hidden instructions and personal data. `-` is stdin
    Text {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Also names and postal addresses, which are guesses
        #[arg(long)]
        people: bool,
        /// A program that prints the words of a picture or a recording, such as 'tesseract {} stdout'. {} is the file
        #[arg(long, value_name = "COMMAND")]
        reader: Option<String>,
        #[command(flatten)]
        report: Report,
    },
    /// The source code of MCP servers: what model-written arguments can reach, and what the code does on its own
    Server {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[command(flatten)]
        report: Report,
    },
    /// MCP client config files, and saved answers to `tools/list`
    Mcp {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[command(flatten)]
        report: Report,
    },
}

#[derive(Subcommand)]
enum PolicyCommand {
    Validate {
        policy: String,
    },
    /// Read {"tool", "args", "tainted", "sensitive"} on stdin and show the decision
    Explain {
        policy: String,
    },
    /// Sign a policy file with the key in the state directory. To load it, set SEKISHO_POLICY_KEY to the fingerprint that is printed
    Sign {
        policy: PathBuf,
        /// Must end in .signed.json
        #[arg(long)]
        output: PathBuf,
        /// Last day on which the policy loads. After it, everything that uses the policy is refused
        #[arg(long, value_name = "YYYY-MM-DD", value_parser = day)]
        expires: Option<time::Date>,
        #[arg(long, default_value = "~/.sekisho")]
        state: String,
    },
    /// Fetch a newer signed policy and keep the present one. Needs SEKISHO_POLICY_KEY
    Pull {
        /// An https:// address
        url: String,
        /// Must end in .signed.json
        #[arg(long)]
        output: PathBuf,
    },
    /// Go back to the policy before the last `pull`
    Rollback {
        policy: PathBuf,
    },
    /// Run scripted scenarios against a policy. Exits 1 if a step gets another decision than expected
    Test {
        policy: String,
        cases: PathBuf,
    },
}

#[derive(Subcommand)]
enum CanaryCommand {
    /// Print a new marker
    New {
        #[arg(long, default_value = "~/.sekisho")]
        state: String,
    },
}

#[derive(Subcommand)]
enum SkillCommand {
    /// Fetch, scan, lock and install one skill. A blocked or incomplete one is not installed. Nothing in it is run
    Install {
        /// An https:// git address or a local folder
        source: String,
        /// Which skill, if there are several
        #[arg(long)]
        skill: Option<String>,
        /// Folder for the skill. An existing skill is never replaced
        #[arg(long, default_value = ".claude/skills")]
        to: PathBuf,
        #[arg(long, default_value = "sekisho.lock.json")]
        lock: PathBuf,
    },
    /// Run one command of a skill in the sandbox, on a copy and with decoy keys, and show what it did.
    /// Exits 1 if it tried to reach a host that is not allowed or copied a decoy
    Try {
        skill: PathBuf,
        #[command(flatten)]
        limits: jail::Limits,
        #[arg(long, default_value_t = 60)]
        seconds: u64,
        /// The command, run in the skill's folder
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

#[derive(Subcommand)]
enum McpCommand {
    /// Sign in to a remote server with your browser (OAuth). The token stays in the state directory; the agent does not get it
    Login {
        url: String,
        /// If the service does not register clients by itself
        #[arg(long)]
        client_id: Option<String>,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, default_value = "~/.sekisho")]
        state: String,
    },
    /// Put `sekisho proxy` in front of the local servers of a config. Prints the new config unless --write is given
    Wrap {
        #[arg(default_value = ".mcp.json")]
        config: PathBuf,
        /// Policy file, or a built-in name
        #[arg(long, default_value = "mcp-client")]
        policy: String,
        #[arg(long, default_value = "~/.sekisho")]
        state: String,
        #[arg(long, default_value = "sekisho.mcp.lock.json")]
        pins: PathBuf,
        /// Accept the tools that each server lists now and later. A changed tool is still refused
        #[arg(long)]
        pin: bool,
        /// Change the file, and keep the old one next to it
        #[arg(long)]
        write: bool,
    },
}

#[derive(Subcommand)]
enum ApprovalsCommand {
    List {
        #[command(flatten)]
        runtime: Runtime,
        #[arg(long)]
        session: Option<String>,
    },
    Resolve {
        id: String,
        #[command(flatten)]
        runtime: Runtime,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    Verify {
        #[command(flatten)]
        runtime: Runtime,
    },
    Show {
        #[command(flatten)]
        runtime: Runtime,
        #[arg(long)]
        session: Option<String>,
        /// jsonl: one entry per line. otel: OTLP JSON logs. ocsf: one OCSF event per line
        #[arg(long, value_enum, default_value = "jsonl")]
        format: LogFormat,
    },
    /// Write a signed copy of the audit log that `sekisho audit check` can verify on another machine
    Export {
        #[command(flatten)]
        runtime: Runtime,
        /// Only this session
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify an exported file. Exits 1 if it is not valid, and 3 if it is but --key is missing, so the signer is unknown
    Check {
        file: PathBuf,
        /// Fingerprint of the key you expect. Get it from the exporter, not from the file
        #[arg(long, value_name = "FINGERPRINT")]
        key: Option<String>,
    },
    /// Turn an exported file into a Markdown report for a review. Exits as `audit check` does
    Report {
        file: PathBuf,
        #[arg(long, value_enum)]
        framework: report::Framework,
        /// Fingerprint of the key you expect
        #[arg(long, value_name = "FINGERPRINT")]
        key: Option<String>,
        #[command(flatten)]
        extras: report::Extras,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Check and sign a bundle with the key in the state directory
    Sign {
        file: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "~/.sekisho")]
        state: String,
    },
    /// Install a signed bundle, or a newer version of it
    Install {
        /// A file or an https:// address
        source: String,
        /// Fingerprint of the publisher's key. Kept, so later versions do not need it
        #[arg(long, value_name = "FINGERPRINT")]
        key: Option<String>,
    },
    List,
    Remove,
}

#[derive(Args)]
struct Runtime {
    /// Policy file, or a built-in name; `docs/policy.md` lists them
    #[arg(long, default_value = "starter")]
    policy: String,
    /// Directory for keys, approvals and the audit log
    #[arg(long, default_value = "~/.sekisho")]
    state: String,
}

impl Runtime {
    fn open(&self) -> Result<Guard> {
        open(&self.policy, &self.state)
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Table,
    Json,
    Sarif,
}

#[derive(Clone, Copy, ValueEnum)]
enum LogFormat {
    Jsonl,
    Otel,
    Ocsf,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    Medium,
    High,
    Critical,
}

#[derive(Args)]
struct Report {
    #[arg(long, value_enum, default_value = "table")]
    format: Format,
    /// Write the report to a file
    #[arg(long)]
    output: Option<PathBuf>,
    /// Lowest severity that exits 1
    #[arg(long, value_enum, default_value = "high")]
    fail_on: FailOn,
    /// Include info findings
    #[arg(long)]
    verbose: bool,
    /// Print only the verdict in table format
    #[arg(long, conflicts_with = "verbose")]
    quiet: bool,
}

/// A date that has not passed yet.
fn day(text: &str) -> Result<time::Date, String> {
    let today = time::OffsetDateTime::now_utc().date();
    time::Date::parse(text, time::macros::format_description!("[year]-[month]-[day]"))
        .map_err(|_| "write the date as YYYY-MM-DD".to_string())
        .and_then(|day| if day < today { Err("the date has passed".into()) } else { Ok(day) })
}

/// Writes a file without following a link in its place, so a scanned project cannot redirect the write.
fn write_plain(path: &Path, text: &str) -> Result<()> {
    let flags = i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits())?;
    let file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).custom_flags(flags).open(path);
    file.and_then(|mut f| f.write_all(text.as_bytes())).with_context(|| format!("cannot write {} (links are not followed)", path.display()))
}

impl Report {
    fn limit(&self) -> Severity {
        match self.fail_on {
            FailOn::Medium => Severity::Medium,
            FailOn::High => Severity::High,
            FailOn::Critical => Severity::Critical,
        }
    }

    fn emit(&self, findings: &[Finding], extra: Value) -> Result<i32> {
        let verdict = verdict(findings, self.limit());
        let body = if self.quiet { String::new() } else { table(findings, self.verbose) };
        let readable = format!("{body}{}verdict: {}", if body.is_empty() { "" } else { "\n\n" }, verdict.as_str());
        let text = match self.format {
            Format::Table => readable.clone(),
            Format::Json => {
                let mut out =
                    json!({"schema_version": 1, "tool": "sekisho", "version": env!("CARGO_PKG_VERSION"), "verdict": verdict, "findings": to_json(findings)});
                if let (Some(out), Value::Object(extra)) = (out.as_object_mut(), extra) {
                    out.extend(extra);
                }
                serde_json::to_string_pretty(&out)?
            }
            Format::Sarif => serde_json::to_string_pretty(&to_sarif(findings))?,
        };
        match &self.output {
            Some(path) => {
                write_plain(path, &(text + "\n"))?;
                // A JSON or SARIF file is for a machine, so the terminal still gets the findings.
                let shown = if matches!(self.format, Format::Table) { format!("verdict: {}", verdict.as_str()) } else { readable };
                println!("{shown}  ({})", path.display());
            }
            None => println!("{text}"),
        }
        Ok(match verdict {
            Verdict::Clean | Verdict::Review => 0,
            Verdict::Block => 1,
            Verdict::Incomplete => 3,
        })
    }
}

fn state_dir(state: &str) -> Result<PathBuf> {
    Ok(match state.strip_prefix("~/") {
        Some(rest) => std::env::home_dir().context("no home directory; pass --state")?.join(rest),
        None => PathBuf::from(state),
    })
}

fn open(policy: &str, state: &str) -> Result<Guard> {
    Ok(Guard::open(Policy::load(policy)?, &state_dir(state)?)?)
}

fn scan_skills(paths: &[PathBuf], report: &Report, lock: Option<&Path>, accept: Option<&str>, until: Option<time::Date>) -> Result<i32> {
    let roots: Vec<_> = paths.iter().flat_map(|p| sekisho_skills::discover(p)).collect();
    if roots.is_empty() {
        eprintln!("no SKILL.md found");
        return Ok(3);
    }
    let results: Vec<_> = roots.iter().map(|r| sekisho_skills::scan_skill(r)).collect();
    let findings: Vec<_> = results.iter().flat_map(|r| r.findings.clone()).collect();
    let summary: Vec<_> = results
        .iter()
        .map(
            |r| json!({"name": r.name, "path": r.path, "package_hash": r.package_hash, "verdict": r.verdict, "capabilities": r.capabilities, "hosts": r.hosts}),
        )
        .collect();
    let code = report.emit(&findings, json!({"skills": summary}))?;
    if matches!(report.format, Format::Table) && report.output.is_none() && !report.quiet {
        for r in &results {
            let can = if r.capabilities.is_empty() { "nothing detected".into() } else { r.capabilities.join(", ") };
            println!("{:<10} {}  can: {can}", r.verdict.as_str(), safe(&r.name, 100));
        }
    }
    if let Some(lock) = lock {
        let refused = sekisho_skills::write_lock(lock, &results, accept, until)?;
        eprintln!("locked {} of {} skills in {}", results.len() - refused.len(), results.len(), lock.display());
        for name in refused {
            eprintln!("not locked: {} (use --accept \"reason\" after review)", safe(&name, 100));
        }
    }
    Ok(code)
}

const MAX_EVENT: u64 = 50_000_000;

fn parse_event(input: &[u8]) -> Result<Value> {
    ensure!(input.len() as u64 <= MAX_EVENT, "the event is too large");
    hook::parse(input).context("stdin is not JSON")
}

/// File names that MCP clients read from a project.
const MCP_CONFIGS: &[&str] = &[".mcp.json", "mcp.json", "claude_desktop_config.json"];

fn mcp_configs(root: &Path) -> Vec<walkdir::DirEntry> {
    let is_config = |e: &walkdir::DirEntry| !e.file_type().is_dir() && e.file_name().to_str().is_some_and(|n| MCP_CONFIGS.contains(&&*n.to_lowercase()));
    let walk = walkdir::WalkDir::new(root).sort_by_file_name().into_iter();
    walk.filter_entry(|e| e.file_name() != "node_modules" && e.file_name() != ".git").flatten().filter(is_config).collect()
}

fn skips(no_skip: bool) -> Skips {
    if no_skip { Skips::None } else { Skips::Default }
}

fn scan_all(root: &Path, require_lock: bool, skips: Skips, write_plan: bool, baseline: &baseline::Options, report: &Report) -> Result<i32> {
    ensure!(root.is_dir(), "{} is not a directory", root.display());
    let mut findings = sekisho_p2x::scan_path_with(root, skips);
    let python = !findings.iter().any(|f| f.message == sekisho_p2x::NO_PYTHON);
    findings.retain(|f| f.message != sekisho_p2x::NO_PYTHON);
    let scripts = sekisho_p2x_js::scan_path_with(root, skips);
    let js = !scripts.iter().any(|f| f.message == sekisho_p2x_js::NO_JS);
    // Both scans walk the tree, so both name a folder that was left out.
    let new: Vec<_> =
        scripts.into_iter().filter(|s| s.message != sekisho_p2x_js::NO_JS && !findings.iter().any(|f| f.path == s.path && f.message == s.message)).collect();
    findings.extend(new);

    let skills = sekisho_skills::discover_except(root, |dir| sekisho_p2x::left_out(dir, skips));
    findings.extend(skills.iter().flat_map(|s| sekisho_skills::scan_skill(s).findings));
    let lock = root.join("sekisho.lock.json");
    if lock.exists() {
        for skill in &skills {
            if let Some(problem) = sekisho_skills::verify_skill(skill, &lock)? {
                let finding = Finding::new("SEK-SKL-902", "lockfile", Severity::Critical, skill.display().to_string(), 0, problem);
                findings.push(finding.fix("Review the skill, then lock it again with `sekisho scan skills --lock`."));
            }
        }
    } else if !skills.is_empty() {
        let severity = if require_lock { Severity::Critical } else { Severity::Medium };
        let finding = Finding::new(
            "SEK-SKL-903",
            "lockfile",
            severity,
            lock.display().to_string(),
            0,
            "the project has skills but no lockfile, so changes to them go unnoticed",
        );
        findings.push(finding.fix("Review the skills, then run `sekisho scan skills . --lock sekisho.lock.json` and commit the file."));
    }

    let configs = mcp_configs(root);
    findings.extend(configs.iter().flat_map(|c| mcp::scan_config(c.path())));

    eprintln!(
        "scanned: Python {}, JavaScript {}, {} skills, {} MCP configs",
        if python { "yes" } else { "none found" },
        if js { "yes" } else { "none found" },
        skills.len(),
        configs.len()
    );
    let gone = baseline.apply(root, &mut findings)?;
    if write_plan {
        let path = Path::new("sekisho-report.md");
        // The plan is a convenience, so a read-only folder does not fail the scan.
        match write_plain(path, &plan(&findings, verdict(&findings, report.limit()))) {
            Ok(()) => eprintln!("fix plan: sekisho-report.md"),
            Err(e) => eprintln!("no fix plan: {}", safe(&format!("{e:#}"), 300)),
        }
    }
    report
        .emit(&findings, json!({"scanned": {"python": python, "javascript": js, "skills": skills.len(), "mcp_configs": configs.len()}, "baseline_gone": gone}))
}

fn explain(policy: &str) -> Result<i32> {
    let policy = Policy::load(policy)?;
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let action: Value = serde_json::from_str(&input).context("stdin is not JSON")?;
    let tool = action["tool"].as_str().context("tool is missing")?;
    let args = action["args"].as_object().cloned().unwrap_or_default();
    let state = State { tainted: action["tainted"] == true, sensitive: action["sensitive"] == true, ..Default::default() };
    let d = policy.evaluate(tool, &args, &state);
    println!("{}", serde_json::to_string_pretty(&json!({"decision": d.disposition, "reasons": d.reasons, "args": d.value}))?);
    Ok(i32::from(!d.allowed()))
}

fn resolve(guard: &Guard, id: &str) -> Result<i32> {
    let Some(waiting) = guard.pending()?.into_iter().find(|p| p.id == id) else {
        eprintln!("no such pending approval; it may have expired");
        return Ok(1);
    };
    need_terminal("approvals need")?;
    Ok(i32::from(!answer(guard, &waiting)?))
}

/// An agent with shell access must not be able to approve itself by piping input. For the same reason there is no web page for this.
/// The source of an MCP server.
fn scan_server(path: &Path) -> Vec<Finding> {
    let mut code = sekisho_p2x::scan_path(path);
    code.extend(sekisho_p2x_js::scan_path(path));
    let (python, js) = (code.iter().any(|f| f.message == sekisho_p2x::NO_PYTHON), code.iter().any(|f| f.message == sekisho_p2x_js::NO_JS));
    // One of the two languages is enough.
    code.retain(|f| python && js || f.message != sekisho_p2x::NO_PYTHON && f.message != sekisho_p2x_js::NO_JS);
    // Elsewhere a decorator called `tool` is a guess. Here it is what it says.
    for f in code.iter_mut().filter(|f| f.severity == Severity::Medium && f.trace.iter().any(|t| t.contains(" of tool "))) {
        f.severity = Severity::High;
    }
    code.extend(sekisho_skills::scan_skill(path).findings.into_iter().filter(|f| f.message != "no SKILL.md found"));
    code
}

fn need_terminal(what: &str) -> Result<()> {
    ensure!(std::io::stdin().is_terminal() && std::io::stdout().is_terminal(), "{what} an interactive terminal");
    Ok(())
}

/// Shows one request and takes the person's answer. False: nothing changed.
fn answer(guard: &Guard, waiting: &Pending) -> Result<bool> {
    let id = &waiting.id;
    println!("session {}\naction  {}", safe(&waiting.session, 100), display(&waiting.display)?);
    for reason in &waiting.reasons {
        println!("reason  {}", safe(reason, 500));
    }
    print!("Type {id} to approve once, or r to reject: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    let approve = match answer.trim() {
        a if a == id => true,
        "r" => false,
        _ => {
            println!("no change");
            return Ok(false);
        }
    };
    let approver = std::env::var("USER").unwrap_or_else(|_| "operator".into());
    ensure!(guard.resolve(id, approve, &approver)?, "the approval expired while you were reading it");
    println!("{}", if approve { "approved once" } else { "rejected" });
    Ok(true)
}

fn inbox(guard: &Guard) -> Result<i32> {
    need_terminal("the inbox needs")?;
    println!("Waiting for approval requests in {}. Ctrl-C ends.", guard.dir().display());
    let mut shown = HashSet::new();
    loop {
        let Some(waiting) = guard.pending()?.into_iter().find(|p| !shown.contains(&p.id)) else {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        };
        println!("\x07");
        notify();
        if let Err(problem) = answer(guard, &waiting) {
            eprintln!("{problem:#}");
        }
        shown.insert(waiting.id);
    }
}

/// Best effort. The text is fixed, because the action may hold text from an attacker or a secret.
fn notify() {
    const TEXT: &str = "An agent waits for your approval. Answer in the sekisho inbox terminal.";
    let mut command = if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("osascript");
        c.args(["-e", &format!("display notification \"{TEXT}\" with title \"Sekisho\"")]);
        c
    } else {
        let mut c = std::process::Command::new("notify-send");
        c.args(["Sekisho", TEXT]);
        c
    };
    let _ = command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
}

/// The exact action, with every non-ASCII and control character escaped so nothing can hide from the approver.
fn display(action: &Value) -> Result<String> {
    let text = serde_json::to_string_pretty(action)?;
    Ok(text.chars().map(|c| if c == '\n' || (' '..='~').contains(&c) { c.to_string() } else { c.escape_unicode().to_string() }).collect())
}

fn reference(command: &clap::Command, parent: &str, out: &mut String) {
    let name = format!("{parent}{}", command.get_name());
    let about = command.get_about().map(ToString::to_string).unwrap_or_default();
    if !parent.is_empty() {
        *out += &format!("\n## `{name}`\n\n");
        if !about.is_empty() {
            *out += &format!("{about}.\n\n").replace("..\n", ".\n");
        }
    }
    let rows: Vec<_> = command
        .get_arguments()
        .filter(|a| !a.is_hide_set() && !matches!(a.get_id().as_str(), "help" | "version"))
        .map(|a| {
            let value = a.get_value_names().map(|v| v.join(" ")).filter(|_| a.get_action().takes_values());
            let shown = match (a.get_long(), value) {
                (Some(long), Some(value)) => format!("--{long} <{value}>"),
                (Some(long), None) => format!("--{long}"),
                (None, value) => format!("<{}>", value.unwrap_or_default()),
            };
            let mut facts: Vec<String> = a.get_help().map(ToString::to_string).into_iter().collect();
            let choices: Vec<_> = a.get_possible_values().iter().filter(|_| a.get_action().takes_values()).map(|v| v.get_name().to_string()).collect();
            if !choices.is_empty() {
                facts.push(format!("One of: {}", choices.join(", ")));
            }
            let default: Vec<_> = a.get_default_values().iter().map(|v| v.to_string_lossy().into_owned()).collect();
            if !default.is_empty() && a.get_action().takes_values() {
                facts.push(format!("Default: `{}`", default.join(" ")));
            }
            format!("| `{shown}` | {} | {} |\n", if a.is_required_set() { "yes" } else { "" }, facts.join(". ").replace('|', "\\|"))
        })
        .collect();
    if !parent.is_empty() && !rows.is_empty() {
        *out += &format!("| Argument | Required | Meaning |\n|---|---|---|\n{}", rows.concat());
    }
    for sub in command.get_subcommands().filter(|c| !c.is_hide_set() && c.get_name() != "help") {
        reference(sub, &format!("{name} "), out);
    }
}

fn run(command: Command) -> Result<i32> {
    if !matches!(command, Command::Rules(_)) {
        sekisho_guard::rules::load().map_err(anyhow::Error::msg)?;
    }
    match command {
        Command::Scan(Scan::All { path, require_lock, no_skip, no_report, baseline, report }) => {
            scan_all(&path, require_lock, skips(no_skip), !no_report, &baseline, &report)
        }
        Command::Scan(Scan::Skills { paths, report, lock, accept, accept_until }) => {
            scan_skills(&paths, &report, lock.as_deref(), accept.as_deref(), accept_until)
        }
        Command::Scan(Scan::P2x { paths, no_skip, report }) => {
            let findings: Vec<_> = paths.iter().flat_map(|p| sekisho_p2x::scan_path_with(p, skips(no_skip))).collect();
            report.emit(&findings, json!({}))
        }
        Command::Scan(Scan::Js { paths, no_skip, report }) => {
            let findings: Vec<_> = paths.iter().flat_map(|p| sekisho_p2x_js::scan_path_with(p, skips(no_skip))).collect();
            report.emit(&findings, json!({}))
        }
        Command::Scan(Scan::Mcp { paths, report }) => {
            let findings: Vec<_> = paths.iter().flat_map(|p| mcp::scan_config(p)).collect();
            report.emit(&findings, json!({}))
        }
        Command::Scan(Scan::Text { paths, people, reader, report }) => {
            let mut findings = Vec::new();
            for path in &paths {
                findings.extend(media::scan_file(path, people, reader.as_deref())?);
            }
            report.emit(&findings, json!({}))
        }
        Command::Scan(Scan::Server { paths, report }) => {
            let mut findings = Vec::new();
            for path in &paths {
                ensure!(path.is_dir(), "{} is not a directory", path.display());
                findings.extend(scan_server(path));
            }
            report.emit(&findings, json!({}))
        }
        Command::Scan(Scan::Installed { report }) => {
            let (skills, configs) = adopt::installed(&std::env::home_dir().context("no home directory")?);
            let results: Vec<_> = skills.iter().map(|s| sekisho_skills::scan_skill(s)).collect();
            let mut findings: Vec<_> = results.iter().flat_map(|r| r.findings.clone()).collect();
            findings.extend(configs.iter().flat_map(|c| mcp::scan_config(c)));
            eprintln!("scanned: {} skills, {} MCP configs", skills.len(), configs.len());
            report.emit(&findings, json!({"scanned": {"skills": skills.len(), "mcp_configs": configs.len()}}))
        }
        Command::Skill(SkillCommand::Install { source, skill, to, lock }) => adopt::install(&source, skill.as_deref(), &to, &lock),
        Command::Mcp(McpCommand::Wrap { config, policy, state, pins, pin, write }) => {
            adopt::wrap(&config, &adopt::Wrap { policy: &policy, state: &state, pins: &pins, pin, write })
        }
        Command::Triage { report, send_to_typesafe, exit_test, state } => {
            let state = state_dir(&state)?;
            let key = if send_to_typesafe { Some(std::env::var("TYPESAFE_API_KEY").context("TYPESAFE_API_KEY is not set")?) } else { None };
            if key.is_some() {
                std::fs::create_dir_all(&state)?;
            }
            let options = triage::Options { endpoint: triage::ENDPOINT, key: key.as_deref(), state: &state };
            if exit_test {
                return Ok(i32::from(!triage::evaluate(&report, &options)?));
            }
            print!("{}", triage::run(&report, &options)?);
            Ok(0)
        }
        Command::Verify { paths, lock } => {
            let skills: Vec<_> = paths.iter().flat_map(|p| sekisho_skills::discover(p)).collect();
            if skills.is_empty() {
                eprintln!("no SKILL.md found");
                return Ok(3);
            }
            let mut code = 0;
            for skill in &skills {
                if let Some(problem) = sekisho_skills::verify_skill(skill, &lock)? {
                    println!("{}", safe(&problem, 1000));
                    code = 1;
                }
            }
            if code == 0 {
                println!("{} skills match the lockfile", skills.len());
            }
            Ok(code)
        }
        Command::Policy(PolicyCommand::Validate { policy }) => {
            println!("valid, version {}", Policy::load(&policy)?.version());
            Ok(0)
        }
        Command::Policy(PolicyCommand::Explain { policy }) => explain(&policy),
        Command::Policy(PolicyCommand::Sign { policy, output, expires, state }) => evidence::sign_policy(&open("starter", &state)?, &policy, expires, &output),
        Command::Policy(PolicyCommand::Pull { url, output }) => ops::pull(&url, &output),
        Command::Policy(PolicyCommand::Rollback { policy }) => ops::rollback(&policy),
        Command::Status { state } => ops::status(&open("starter", &state)?),
        Command::Policy(PolicyCommand::Test { policy, cases }) => {
            let result = evals::scenarios(&cases, Some(&policy))?;
            let wrong = result["wrong"].as_array().context("no result")?;
            for problem in wrong {
                println!("{}", safe(problem.as_str().unwrap_or_default(), 500));
            }
            println!("{} checks, {} wrong", result["steps"], wrong.len());
            Ok(i32::from(!wrong.is_empty()))
        }
        Command::Guard { runtime, port, listen, clients, tls_cert, tls_key } => {
            let guard = runtime.open()?;
            let path = guard.dir().join("acs-secret");
            let mut keys = std::collections::BTreeMap::from([(acs::KEY_ID.to_string(), load_secret(&path)?)]);
            let folder = guard.dir().join("clients");
            for name in clients {
                let plain = !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
                ensure!(plain && name != acs::KEY_ID, "a client name has letters, digits and dashes, and is not `local`");
                std::fs::create_dir_all(&folder)?;
                eprintln!("client {name}: secret file {}", folder.join(&name).display());
                keys.insert(name.clone(), load_secret(&folder.join(&name))?);
            }
            let tls = tls_cert.zip(tls_key).map(|(cert, key)| http::tls(&cert, &key)).transpose()?;
            let server = http::bind((listen, port).into(), tls.is_some())?;
            let scheme = if tls.is_some() { "https" } else { "http" };
            eprintln!("Guardian on {scheme}://{}  key_id local  secret file {}", server.local_addr()?, path.display());
            let guardian = acs::Guardian::new(guard, keys);
            http::serve(&server, tls, move |request| acs::respond(&guardian, &request));
            bail!("the server stopped")
        }
        Command::A2a { runtime, name, bearer_env, port, url } => {
            let remote = remote::Remote::new(&url, bearer_env.as_deref(), &state_dir(&runtime.state)?)?;
            let guard = runtime.open()?;
            let pins = guard.dir().join("a2a-pins.json"); // A2A has no tool definitions, so this stays empty
            remote::a2a(mcp::Proxy::new(guard, &name, &pins, false, None)?.under("a2a"), remote, port)
        }
        Command::Mcp(McpCommand::Login { url, client_id, scope, state }) => {
            need_terminal("sign-in needs")?;
            let guard = open("starter", &state)?;
            remote::login(&url, client_id.as_deref(), scope.as_deref(), guard.dir(), &|address| {
                println!("Sign in with your browser. If it does not open, go to:\n{address}");
                let tool = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
                let _ = std::process::Command::new(tool).arg(address).stderr(std::process::Stdio::null()).status();
            })?;
            println!("signed in");
            Ok(0)
        }
        Command::Init { agent, dry_run } => init::run(agent, dry_run),
        Command::Hook { agent, policy, state, print_settings, event } => {
            if print_settings {
                let exe = std::env::current_exe()?.display().to_string();
                println!("{}", agents::settings(agent, &exe, &policy, &state)?.trim_end());
                return Ok(0);
            }
            let mut input = Vec::new();
            std::io::stdin().take(MAX_EVENT + 1).read_to_end(&mut input)?;
            let guard = open(&policy, &state);
            let answer = guard.as_ref().map_err(|e| anyhow!("{e:#}")).and_then(|g| agents::decide(agent, g, &parse_event(&input)?));
            match answer {
                Ok(Some(out)) => println!("{out}"),
                Ok(None) => {}
                Err(e) if event.as_deref().is_some_and(|name| agent.is_output(name)) => {
                    let problem = safe(&format!("{e:#}"), 200);
                    eprintln!("sekisho: {problem}");
                    println!("{}", agents::withhold(agent, guard.as_ref().ok(), &input, event.as_deref().unwrap_or_default(), &problem));
                }
                Err(e) => return Err(e),
            }
            Ok(0)
        }
        Command::Proxy { runtime, name, pins, session, pin, env, sandbox, limits, url, bearer_env, server } => {
            let none = limits.hosts.is_empty() && limits.read.is_empty() && limits.write.is_empty();
            ensure!(sandbox || none, "--allow, --read and --write need --sandbox");
            let state = state_dir(&runtime.state)?;
            let proxy = mcp::Proxy::new(runtime.open()?, &name, &pins, pin, session.as_deref())?;
            if let Some(url) = url {
                return remote::run(proxy, remote::Remote::new(&url, bearer_env.as_deref(), &state)?);
            }
            mcp::run_proxy(proxy, &server, &env, sandbox.then_some(&limits))
        }
        Command::Sandbox { limits, env, command } => jail::sandbox(&command, &limits, &env),
        Command::Stdio { runtime } => stdio::run(runtime.open()?),
        Command::Egress { hosts, port } => jail::egress(hosts, port),
        Command::Bridge { socket, port, command } => jail::bridge(&socket, port, &command),
        Command::Skill(SkillCommand::Try { skill, limits, seconds, command }) => jail::try_skill(&skill, &command, &limits, seconds),
        Command::Pause { tool, seconds, state } => limit::pause(&open("starter", &state)?, tool.as_deref(), seconds),
        Command::Canary(CanaryCommand::New { state }) => limit::canary(&open("starter", &state)?),
        Command::Resume { state } => {
            // An agent must not be able to lift the pause by running this itself.
            need_terminal("resume needs")?;
            match std::fs::remove_file(open("starter", &state)?.pause_file()) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => println!("resumed"),
            }
            Ok(0)
        }
        Command::Approvals { command: ApprovalsCommand::List { runtime, session } } => {
            let mut waiting = runtime.open()?.pending()?;
            waiting.retain(|p| session.as_ref().is_none_or(|s| *s == p.session));
            for p in &waiting {
                println!("{}  session {}  {}\n          {}", p.id, safe(&p.session, 100), display(&p.display)?, safe(&p.reasons.join("; "), 500));
            }
            eprintln!("{} waiting", waiting.len());
            Ok(0)
        }
        Command::Approvals { command: ApprovalsCommand::Resolve { id, runtime } } => resolve(&runtime.open()?, &id),
        Command::Inbox { runtime } => inbox(&runtime.open()?),
        Command::Audit { command: AuditCommand::Verify { runtime } } => {
            let guard = runtime.open()?;
            let problems = guard.verify_audit()?;
            for p in &problems {
                println!("{}", safe(p, 500));
            }
            if problems.is_empty() {
                println!("audit log verifies: {} entries", guard.audit_entries(None)?.len());
            }
            Ok(i32::from(!problems.is_empty()))
        }
        Command::Audit { command: AuditCommand::Show { runtime, session, format } } => {
            let entries = runtime.open()?.audit_entries(session.as_deref())?;
            match format {
                LogFormat::Jsonl => entries.iter().for_each(|e| println!("{}", safe(&e.to_string(), 1000))),
                LogFormat::Otel => println!("{}", ops::otel(&entries)),
                LogFormat::Ocsf => entries.iter().for_each(|e| println!("{}", ops::ocsf(e))),
            }
            Ok(0)
        }
        Command::Audit { command: AuditCommand::Export { runtime, session, output } } => evidence::export(&runtime.open()?, session.as_deref(), &output),
        Command::Audit { command: AuditCommand::Check { file, key } } => evidence::check(&file, key.as_deref()),
        Command::Audit { command: AuditCommand::Report { file, framework, key, extras, output } } => {
            report::run(&file, framework, key.as_deref(), &extras, output.as_deref())
        }
        Command::Inventory { paths, installed, output } => inventory::run(&paths, installed, output.as_deref()),
        Command::Reference => {
            let mut out = String::from("# Command reference\n\nMade from the program itself by `sekisho reference`. Each command also has `--help`.\n");
            reference(&<Cli as clap::CommandFactory>::command(), "", &mut out);
            print!("{out}");
            Ok(0)
        }
        Command::Lsp => lsp::run(std::io::stdin().lock(), std::io::stdout().lock()),
        Command::Rules(RulesCommand::Sign { file, output, state }) => rules::sign(&file, &output, open("starter", &state)?.dir()),
        Command::Rules(RulesCommand::Install { source, key }) => rules::install(&source, key.as_deref()),
        Command::Rules(RulesCommand::List) => rules::list(),
        Command::Rules(RulesCommand::Remove) => rules::remove(),
        Command::Watch { path } => ops::watch(&path),
        Command::Update { check, version, rollback, changelog } => {
            let exe = std::env::current_exe()?;
            let said = match (rollback, changelog) {
                (true, _) => update::rollback(&exe),
                (_, true) => update::changelog(),
                _ => update::run(update::RELEASES, &exe, check, version.as_deref()),
            };
            println!("{}", said?);
            Ok(0)
        }
        Command::Eval { suite, json, output } => {
            let report = evals::run(&suite)?;
            let text = if json { serde_json::to_string_pretty(&report)? } else { evals::markdown(&report) };
            if let Some(path) = output {
                std::fs::write(path, &text)?;
            }
            println!("{text}");
            Ok(i32::from(report["passed"] != true))
        }
    }
}

fn main() {
    // Exit 2 on any failure, panics included: Claude Code reads 2 as "block this step".
    let code = std::panic::catch_unwind(|| {
        run(Cli::parse().command).unwrap_or_else(|e| {
            eprintln!("sekisho: {}", safe(&format!("{e:#}"), 1000));
            2
        })
    });
    std::process::exit(code.unwrap_or(2));
}
