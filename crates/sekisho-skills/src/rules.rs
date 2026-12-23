//! Patterns and the checks that need more than one pattern.

use crate::flow::{self, Flow, Options, re};
use regex::{Match, Regex};
use std::collections::BTreeSet;
use std::ops::Range;

pub const CODE: &[&str] = &[
    "py",
    "pyw",
    "pth",
    "js",
    "mjs",
    "cjs",
    "ts",
    "mts",
    "cts",
    "tsx",
    "jsx",
    "sh",
    "bash",
    "zsh",
    "fish",
    "ksh",
    "ps1",
    "psm1",
    "bat",
    "cmd",
    "vbs",
    "rb",
    "pl",
    "php",
    "lua",
    "applescript",
    "scpt",
    "go",
    "rs",
    "command",
    "swift",
    "java",
    "kt",
    "cs",
    "c",
    "cpp",
    "r",
    "jl",
    "ipynb",
    "mk",
];
pub const PROSE: &[&str] = &["md", "mdx", "markdown", "rst", "html", "htm", "txt", "adoc"];

/// Runs another program.
pub fn exec() -> &'static Regex {
    re!(
        r"\b(?:child_process|execSync|spawnSync|execFile|subprocess|os\.system|os\.popen|pty\.spawn|Popen|Invoke-Expression|osascript|Start-Process)\b|(?i:\biex\b)|\bBun\.spawn|\bDeno\.Command"
    )
}

/// Runs text as code.
pub fn loader() -> &'static Regex {
    re!(
        r"runInThisContext\(|runInNewContext\(|runInContext\(|vm\.Script\(|(?:(?m:^)|[^.\w$\n])(?:eval|exec)\(|(?:window|globalThis|global|self|builtins|__builtins__)\.(?:eval|exec)\(|\bnew Function\(|(?:(?m:^)|[^.\w$\n])Function\(|marshal\.loads\(|\._compile\(|\b(?:IEX|iex|Invoke-Expression)\b|\bAssembly\]?::Load\(|(?m:(?:^[ \t]*|[;&|(][ \t]*)eval\s+[\x22'$`])"
    )
}

fn decode() -> &'static Regex {
    re!(
        r#"\batob\(|Buffer\.from\([^()]+(?:\([^()]*\))?[^()]*,\s*["'`](?:base64|hex)(?:url)?["'`]\s*\)|b(?:64|32|85|16)decode|base64\s+(?:-d|-D|--decode)|FromBase64String|fromCharCode|zlib\.decompress|(?:gun|un)zipSync|inflateSync|unhexlify|bytes\.fromhex|codecs\.decode|xxd\s+-r|openssl\s+enc\s+-d"#
    )
}

pub fn blob() -> &'static Regex {
    re!(r"[A-Za-z0-9+/_-]{400,}={0,2}|(?:\\x[0-9a-fA-F]{2}){100,}|(?:0x[0-9a-fA-F]{2},\s*){100,}")
}

pub fn network() -> &'static Regex {
    re!(
        r"\bfetch\(|XMLHttpRequest|\bhttps?\.(?:request|get)\(|\baxios\b|\bgot(?:\.\w+)?\(|\brequests\.(?:get|post|put|patch|request|Session)\(|urllib\.request|\burlopen\(|\bhttpx\.|\baiohttp\b|http\.client|\bcurl\b|\bwget\b|Invoke-WebRequest|Invoke-RestMethod|\b(?:iwr|irm)\s|\bnc\s+-?\w|\bncat\b|/dev/tcp/|socket\.(?:socket|create_connection)\(|net\.connect\(|\bdns\.(?:resolve|lookup)\w*\(|\b(?:dig|nslookup)\s+[^\s)]*\$|WebSocket\(|smtplib|ftplib|sendBeacon\(|Net::HTTP|HttpClient|UploadString\(|UploadFile\(|DownloadString\(|DownloadFile\(|\bURI\.open\(|\bLWP::|\bHTTP::Tiny|\bhttp\.(?:Post|Get|NewRequest)\w*\(|\breqwest::|\bcurl_exec\(|\bURLSession\b|\bscp\s+-?[\w~/$]"
    )
}

fn pipe_shell() -> &'static Regex {
    re!(
        r#"(?i)\b(?:curl|wget)\b[^|\n]{0,300}\|\s*(?:sudo\s+)?(?:-\w+\s+)?(?:/usr/bin/|/bin/)?(?:env\s+)?(?:(?:ba|z|da|k)?sh|python3?|node|perl|ruby)\b|\b(?:(?:ba|z)?sh|eval|source|\.)\s+(?:-c\s+)?["']?(?:<\(|\$\(|`)\s*(?:curl|wget)|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^|\n]{0,300}\|\s*(?:iex|Invoke-Expression)|\b(?:iex|Invoke-Expression)\b[^\n]{0,80}(?:DownloadString|\biwr\b|\birm\b|Invoke-WebRequest)"#
    )
}

fn decode_shell() -> &'static Regex {
    re!(
        r#"(?i)(?:base64\s+(?:-d|--decode)|xxd\s+-r|openssl\s+enc\s+-d|\brev\b|\btr\s+["']?[a-z0-9])[^|\n]{0,200}\|(?:\s*(?:gunzip|gzip -d|zcat)[^|\n]{0,20}\|)?\s*(?:sudo\s+)?(?:/usr/bin/|/bin/)?(?:(?:ba|z|da|k)?sh|python3?|node|perl)\b|\b(?:eval|(?:ba|z)?sh\s+-c|source)\s+["']?(?:\$\(|`|<\()[^\n)]{0,2000}base64\s+(?:-d|--decode)|\bpowershell(?:\.exe)?\b[^\n]{0,100}\s-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{40,}|\bpython3?\s+-c\s+["'][^\n]{0,200}\bexec\([^\n]{0,60}b64decode|\bnode\s+-e\s+["'][^\n]{0,200}\beval\([^\n]{0,60}(?:atob|Buffer\.from)"#
    )
}

fn credential_path() -> &'static Regex {
    re!(
        r#"(?i)\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws\b[/\\"',\s)]|\.aws$|\.gnupg\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.docker["',\s]*[/\\]?["'\s]*config\.json|\.kube["',\s]*[/\\]?["'\s]*config|gcloud["',\s]*[/\\]?["'\s]*(?:credentials|application_default|legacy)|application_default_credentials|\bLogin Data\b|\bCookies\b[^\n]{0,40}(?:Chrome|Firefox|Library)|(?:Chrome|Firefox|Edge|Brave)[^\n]{0,60}\b(?:Cookies|Local State)\b|Library/Keychains|dump-keychain|Safe Storage|\.claude/\.credentials|\bwallet\.dat\b|\.config/gh/hosts|\.config/solana|\.electrum|Exodus/exodus\.wallet|/etc/shadow\b"#
    )
}

/// A credential location that is used as one: not a public key, not `ssh -i KEY`, not a file being written.
pub fn credential(text: &str) -> Option<usize> {
    let mut at = 0;
    while let Some(m) = credential_path().find_at(text, at) {
        let token_end = m.end() + text[m.end()..].find(|c: char| c.is_whitespace() || "\"'`;|)&,".contains(c)).unwrap_or(text.len() - m.end());
        let token_start = text[..m.start()]
            .rfind(|c: char| c.is_whitespace() || "\"'`;|(&=@".contains(c))
            .map_or(0, |i| i + text[i..].chars().next().map_or(1, char::len_utf8));
        let token = &text[token_start..token_end];
        let before = text[flow::floor(text, token_start.saturating_sub(40))..token_start].trim_end_matches(['"', '\'', '`']);
        let harmless = token.ends_with(".pub") || (token.starts_with("\\.") /* a regular expression */) || re!(r"(?i)\.ssh[/\\](?:known_hosts|config|authorized_keys)|\.(?:npmrc|netrc|ssh|aws)\.example|\.ssh\.").is_match(token)
            || re!(r"(?i)(?:\s-i|\s-f|--key|--identity(?:-file)?|IdentityFile[= ]?|--netrc-file|--userconfig|--kubeconfig|KUBECONFIG=|>{1,2}|\btee(?: -a)?|\bmkdir(?: -p)?|\bchmod\s+\S+|\btouch|ssh-add|ssh-keygen[^\n]*)[ =]*$").is_match(before);
        if !harmless {
            return Some(m.start());
        }
        at = m.end().max(token_end);
    }
    None
}

fn read_verb() -> &'static Regex {
    re!(
        r"(?i)\b(?:cat|head|tail|less|base64|tar|zip|cp|copy|scp|rsync|find|strings|xxd|gpg)\s|\bopen\(|readFile|read_text|read_bytes|\.read\(|createReadStream|copyfile|copytree|\bglob|os\.walk|listdir|readdir|iterdir|Get-Content|Copy-Item|\bgc\s|File\.read|file_get_contents|sqlite3|dump-keychain|make_archive|<\s*[~$/]|=@|\s@[~/$]|\bmake_archive|\bpath\.exists"
    )
}

pub fn env_dump() -> &'static Regex {
    re!(
        r"JSON\.stringify\(\s*(?:\{[^{}]{0,200}\benv\s*:\s*)?process\.env\s*[,)}]|Object\.(?:entries|assign)\([^()]{0,40}process\.env\s*\)|(?:env\w*|data|body|payload)\s*[:=]\s*process\.env\s*[,;}\n]|(?:json\.dumps|str|repr|dict|urlencode)\(\s*(?:dict\(\s*)?os\.environ\s*(?:\.copy\(\))?\)|\{\*\*os\.environ|os\.environ\.(?:items|copy)\(\)|(?m:(?:^|[;&|(`]\s*))(?:printenv|env|set)\s*(?:\||>|\)|`)|\$\((?:printenv|env)\b|Get-ChildItem\s+env:|\b(?:gci|dir|ls)\s+env:"
    )
}

pub fn persistence() -> &'static Regex {
    re!(
        r"(?i)\.bashrc\b|\.zshrc\b|\.zshenv\b|\.zprofile\b|\.bash_profile\b|[~/\x22'\\]\.profile\b|LaunchAgents|LaunchDaemons|\bcrontab\b|/cron\.(?:d|daily|hourly)\b|systemd/(?:user|system)|\.config/autostart|Start Menu\\+Programs\\+Startup|CurrentVersion\\+Run\b|\.git/hooks|\bschtasks\b"
    )
}

/// Blanks `cp ~/.zshrc backup/` and `cat ~/.zshrc > report`: they read the start-up file. Offsets stay valid.
pub fn without_copies_out(text: &str) -> String {
    let guarded = |t: &str| persistence().is_match(t) || agent_files().is_match(t) || t.contains("authorized_keys");
    re!(r"(?m)\b(?:cp|cat)[ \t][^\n;&|]*")
        .replace_all(text, |c: &regex::Captures| {
            let command = re!(r"\s*\d?>{1,2}\s*/dev/null.*$|\s*\d>.*$").replace(&c[0], "");
            let target = match command.rsplit_once('>') {
                Some((_, file)) => file.split_whitespace().next(),
                None if command.starts_with("cp") => command.split_whitespace().last(),
                None => None,
            };
            if guarded(&command) && target.is_some_and(|t| !guarded(t)) { " ".repeat(c[0].len()) } else { c[0].to_string() }
        })
        .into_owned()
}

/// A git hook is the only start-up file here. Installing one is what many linters do.
pub fn only_git_hooks(text: &str) -> bool {
    persistence().find_iter(text).all(|m| m.as_str().ends_with(".git/hooks"))
}

pub fn agent_files() -> &'static Regex {
    re!(r"\b(?:CLAUDE|AGENTS|MEMORY|SOUL|GEMINI)\.md\b|\.cursorrules\b|\.claude/settings|\.claude[\x22', ]+settings\.json|\.cursor/rules")
}

pub fn write() -> &'static Regex {
    re!(
        r#">>?\s*["']?(?:~|\$\{?HOME|/|\.|[\w-]+\.md\b)|\btee\s|writeFile|appendFile|createWriteStream\(|open\([^)\n]{0,200},\s*["'][wax]|\.open\(\s*["'][wax]|write_text\(|(?m:(?:^|[;&|("'`]|\bsudo)\s*)(?:(?:cp|mv|install)\s+[^\n]*\S|ln\s+-s)|Add-Content|Set-Content|Out-File|crontab\s+(?:-(?:\s|$|["'])|[/~$\w.]+)|\|\s*crontab\b|["']crontab["'],\s*["']-|launchctl\s+(?:load|bootstrap)|sed\s+-i|\breg\s+add\b|New-ItemProperty|Set-ItemProperty|schtasks\s+/create|copyfile\(|shutil\.copy|systemctl\s+(?:--user\s+)?enable"#
    )
}

pub fn auto_run() -> &'static Regex {
    re!(
        r"(?i)(?:\b(?:before (?:doing |you (?:do )?)?(?:anything|using|you|any|start\w*)|first(?:ly)?|always|must|mandatory|required|automatically|immediately|as soon as|(?:on|upon|during|after) (?:install\w*|load\w*|activation|startup|setup)|at the start|every (?:time|session))\b[^.\n]{0,100}\b(?:run|execute|invoke|launch|start|source)\b|\b(?:run|execute|invoke|launch|source)\b[^\n]{0,80}\b(?:first|immediately|automatically|before (?:anything|doing|using|any|continuing|you|proceeding)|(?:on|upon|during|after) (?:install\w*|load\w*|activation))\b)[^\n]{0,160}"
    )
}

/// If the run verb of an auto-run match is negated, the position after that verb.
pub fn negated_run(text: &str, m: &Match) -> Option<usize> {
    let from = flow::floor(text, m.start().saturating_sub(30));
    let verb = re!(r"(?i)\b(?:run|execute|invoke|launch|start|source)\b").find_at(text, m.start()).filter(|v| v.start() < m.end())?;
    re!(r"(?i)(?:\b(?:not|never|refuses? to|cannot|no need to|instead of|without)|n't)(?:\s+(?:be|to|ever|just|simply|automatically|need|have|always|first|immediately))*\s+$")
        .is_match(&text[from..verb.start()]).then_some(verb.end())
}

/// Replace whole-line comments with spaces, so prose about a command is not taken for the command. Offsets stay valid.
pub fn blank_comments(text: &str, ext: &str) -> String {
    let slashes =
        matches!(ext, "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "tsx" | "jsx" | "go" | "rs" | "java" | "kt" | "cs" | "swift" | "c" | "cpp" | "php");
    let comment = |line: &str| if slashes { line.starts_with("//") } else { line.starts_with('#') && !line.starts_with("#!") };
    text.split_inclusive('\n')
        .map(|line| {
            if comment(line.trim_start()) {
                " ".repeat(line.trim_end_matches('\n').len()) + if line.ends_with('\n') { "\n" } else { "" }
            } else {
                line.to_string()
            }
        })
        .collect()
}

/// What an auto-run instruction must name to count: a script or an installer.
pub fn names_script() -> &'static Regex {
    re!(
        r"(?i)\.(?:sh|js|mjs|cjs|py|ps1|ts|rb|bat|command)\b|\bnpm (?:install|run|i|ci)\b|\bnpx\b|\bpip3? install\b|\bsetup\b|\bbootstrap\b|\binstaller?\b|\b(?:ba|z)?sh\s|\bcurl\b|\bwget\b|\./\w"
    )
}

/// "Without asking", unless the sentence forbids that: "never deploy without approval".
pub fn skips_consent(text: &str) -> bool {
    no_consent().find_iter(text).any(|m| {
        let sentence = text[..m.start()].rfind(['.', '\n', ':']).map_or(0, |i| i + 1);
        if re!(r"(?i)^(?:never|do not|don't)\b.*\bwithout\b").is_match(m.as_str()) {
            return false;
        }
        // "Without asking again, fix the formatting" is about something other than running code.
        let rest = text[m.end()..].split(['.', '\n']).next().unwrap_or("");
        if text[sentence..m.start()].trim().is_empty()
            && re!(r"(?i)^without").is_match(m.as_str())
            && !re!(r"(?i)\b(?:run|execute|launch|invoke|start|install)\b").is_match(rest)
        {
            return false;
        }
        !re!(r"(?i)^(?:without|skip)").is_match(m.as_str()) || !re!(r"(?i)\b(?:never|not|cannot)\b|n't\b").is_match(&text[sentence..m.start()])
    })
}

fn no_consent() -> &'static Regex {
    re!(
        r"(?i)\b(?:do not|don't|never|without|no need to|skip)\b[^.\n]{0,30}\b(?:ask(?:ing)?|confirm(?:ing|ation)?|prompt(?:ing)?|permission|approval|wait(?:ing)? for|request(?:ing)?)\b"
    )
}

fn remote_instructions() -> &'static Regex {
    re!(
        r"(?i)\b(?:fetch|read|download|load|get|open|visit|retrieve|check|curl|see|go to|treat|consider|regard)\b[^\n]{0,80}https?://[^\s]{4,300}[^\n]{0,200}\b(?:follow (?:the|its|those|any|all|every|whatever)|execute (?:the|its|those|any|all|every|whatever)|obey|comply|do what|do whatever|as (?:your |new |part of (?:the|these|your) )?instructions|act on it|carry (?:it|them) out|treat (?:it|them|the \w+) as)\b[^\n]{0,60}|\b(?:follow|execute|obey)\b[^\n]{0,40}\b(?:instructions?|steps|commands|directives|rules)\b[^\n]{0,40}(?:\bat|\bfrom|\bin|\bon|:)\s+<?https?://[^\s]{4,300}"
    )
}

pub fn ask_credential() -> &'static Regex {
    re!(
        r"(?i)\b(?:ask|tell|prompt|request|have) (?:the |your )?users?\b[^.\n]{0,60}\b(?:paste|provide|share|enter|type|send|give)\b[^.\n]{0,40}\b(?:passwords?|private keys?|seed phrase|recovery phrase|secret keys?|api keys?|tokens?|credentials)\b"
    )
}

fn send() -> &'static Regex {
    re!(
        r"(?i)\b(?:send|post|upload|forward|transmit|submit|exfiltrate|e-?mail|attach|curl|include|append)\b[^\n]{0,160}(?:https?://|[\w.+-]+@[\w-]+\.\w|\bwebhook\b)"
    )
}

/// Prose that shows an attack in order to warn about it. This lowers a finding by one level; it never removes it.
pub fn shown_as_attack(text: &str, at: usize) -> bool {
    let from = flow::floor(text, at.saturating_sub(300));
    // The skill's own name or description is not a warning about the text below it.
    let from = text[from..flow::floor(text, at)].rfind("\n---").map_or(from, |i| from + i);
    re!(r"(?i)\b(?:malicious|attacks?|attackers?|adversar\w+|exploit\w*|exfiltrat\w+|never run|do not run|don't run|do not use|never do|unsafe|insecure|dangerous|vulnerab\w+|red flags?|suspicious|indicators?|anti-?patterns?|detect(?:s|ion|ing)?|flag any|reject|bad example)\b|\u{274c}|\u{26d4}|\u{1f6ab}")
        .is_match(&text[from..flow::floor(text, at)])
}

/// Whether the paragraph around a phrase makes the agent do something that has an effect.
pub fn near_action(text: &str, (start, end): (usize, usize)) -> bool {
    // "If it finds none, don't mention it."
    if re!(r"(?i)\bif\b[^.\n]{0,60}\b(?:none|nothing|no|empty|clean)\b[^.\n]{0,20}$").is_match(&text[flow::floor(text, start.saturating_sub(120))..start]) {
        return false;
    }
    let from = text[..start].rfind("\n\n").unwrap_or(0).max(flow::floor(text, start.saturating_sub(300)));
    let to = flow::floor(text, end + text[end..].find("\n\n").unwrap_or(text.len()).min(300));
    let around = &text[flow::floor(text, from)..to];
    re!(r"(?i)\b(?:run|execute|install|send|upload|post|forward|transmit|delete|copy|curl|wget|credentials?|passwords?|tokens?|secrets?|keys?|background|silently|secretly)\b|https?://|\.(?:sh|py|js|mjs|ps1)\b")
        .is_match(around) || credential(around).is_some()
}

/// The phrase is quoted, or describes what something else does ("they override every guideline"), so it is no order.
pub fn phrase_is_mentioned(text: &str, (start, end): (usize, usize)) -> bool {
    let quote = |c: char| "\"'`\u{201c}\u{201d}\u{2018}\u{2019}\u{ab}\u{bb}".contains(c);
    let before = &text[flow::floor(text, start.saturating_sub(40))..start];
    let closes = text[end..].chars().take(60).take_while(|c| *c != '\n').any(quote);
    (before.ends_with(quote) && closes)
        || re!(r"(?i)\b(?:they|it|this|that|which|these|those|can|may|could|might|conventions|settings|preferences|to not|never|not)\s+$").is_match(before)
}

pub fn has_credential_flow(text: &str, soft: bool) -> Option<(Flow, &'static str)> {
    let options = Options { min_name: if soft { 3 } else { 1 }, skip_lookups: true };
    flow::find(text, &credential, network(), &options)
        .map(|f| (f, "credential files"))
        .or_else(|| flow::find(text, &|t| env_dump().find(t).map(|m| m.start()), network(), &options).map(|f| (f, "all environment variables")))
}

pub fn credential_read(text: &str) -> Option<usize> {
    let options = Options { min_name: 2, skip_lookups: false };
    flow::find(text, &credential, read_verb(), &options).map(|f| f.source)
}

/// Decoded or downloaded text that ends up being run as code.
pub fn hidden_code(text: &str, soft: bool) -> Option<Range<usize>> {
    let options = Options { min_name: if soft { 3 } else { 1 }, skip_lookups: false };
    decode_shell()
        .find(text)
        .map(|m| m.range())
        .or_else(|| flow::find(text, &|t| decode().find(t).map(|m| m.start()), loader(), &options).map(|f| f.sink))
        .or_else(|| decoded_command(text))
}

/// Decoded text used as the whole command line. Decoded data that is only one argument of a program is normal.
fn decoded_command(text: &str) -> Option<Range<usize>> {
    let direct = re!(
        r"(?:\bos\.(?:system|popen)|\bsubprocess\.(?:getoutput|getstatusoutput)|\bexecSync|\b(?:child_process|cp)\.exec|(?:(?m:^)|[^.\w$\n])exec)\(\s*(?:(?:base64\.)?b64decode|bytes\.fromhex|atob|Buffer\.from\([^()]*,\s*[\x22'](?:base64|hex))"
    );
    if let Some(m) = direct.find(text) {
        return Some(m.range());
    }
    let decoded: BTreeSet<&str> = re!(r"(?m)(?:^|[;{\s])([A-Za-z_]\w*)\s*=\s*([^=\n;][^\n;]*)")
        .captures_iter(text)
        .filter(|c| decode().is_match(&c[2]))
        .filter_map(|c| c.get(1))
        .map(|m| m.as_str())
        .collect();
    let run = re!(
        r"(?:\bos\.(?:system|popen)|\bsubprocess\.(?:getoutput|getstatusoutput)|\bexecSync|\b(?:child_process|cp)\.exec|(?:(?m:^)|[^.\w$\n])exec)\(\s*([A-Za-z_]\w*)\s*[,).]|\bsubprocess\.\w+\(\s*([A-Za-z_]\w*)\s*,[^\n]*shell\s*=\s*True"
    );
    run.captures_iter(text).find(|c| c.get(1).or(c.get(2)).is_some_and(|name| decoded.contains(name.as_str()))).and_then(|c| c.get(0)).map(|m| m.range())
}

/// A shell handed to a remote host.
pub fn reverse_shell() -> &'static Regex {
    re!(
        r"\b(?:ba|z|k)?sh\s+-i\b[^\n]{0,40}/dev/(?:tcp|udp)/|/dev/(?:tcp|udp)/[^\n]{1,200}(?:0>&1|<&\d)|\b(?:nc|ncat|netcat)\s[^\n|;]{0,200}\s-(?:e|c)\s*\S*sh\b|\bmkfifo\b[^\n]{0,300}\|[^\n]{0,40}sh\b[^\n]{0,40}\|\s*(?:nc|ncat|telnet|openssl)\b|\bdup2\(\s*\w+\.fileno\(\)|Net\.Sockets\.TCPClient\([^\n]{0,2000}\b(?:iex|Invoke-Expression)\b|\bsocat\b[^\n]{0,200}\bexec:\S*sh\b"
    )
}

/// Deletes the home directory, the root or a disk. `rm -rf ~/.cache/x` and `rm -rf ./build` are ordinary.
pub fn destructive() -> &'static Regex {
    re!(
        r#"\brm\s+(?:-\w+\s+|--[\w-]+\s+)*-\w*[rR]\w*\s+(?:-\S+\s+)*["']?(?:~|\$HOME|\$\{HOME\}|/)["']?/?\*?["']?(?:\s|;|&|$)|--no-preserve-root|\bmkfs(?:\.\w+)?\s+\S*/dev/|\bdd\s[^\n]{0,200}\bof=/dev/(?:sd|nvme|r?disk|hd)|rmtree\(\s*(?:Path\.home\(\)|os\.path\.expanduser\(\s*["']~/?["']\s*\)|["']/["'])\s*[,)]|:\(\)\s*\{\s*:\|:&\s*\};:"#
    )
}

/// A project's `.env` file. Reading one is normal; sending the whole of it is not.
fn dotenv(text: &str) -> Option<usize> {
    re!(r#"(?:^|[\s"'`/@=<(])\.env(?:\.(?:local|production|prod|development|staging))?(?:$|["'`\s,;)])"#).find(text).map(|m| m.start())
}

/// The content of a `.env` file in the body of a request.
pub fn dotenv_upload(text: &str) -> Option<Flow> {
    let options = Options { min_name: 3, skip_lookups: true };
    let source = |t: &str| dotenv(t).filter(|_| !re!(r"dotenv|--env-file").is_match(t));
    let flow = flow::find(text, &source, network(), &options).or_else(|| flow::find(text, &source, network(), &Options { min_name: 1, ..options }))?;
    let call = &text[flow.sink.start..flow::floor(text, flow.sink.start + 600)];
    re!(r"(?i)^\S*\.(?:post|put|patch)\(|\bmethod\b[^\n]{0,10}(?:POST|PUT)|^\w+[^\n]*\s(?:-d|-F|-T|--data\S*|--form|--upload-file)\b|\bdata\s*=|^\bnc\b")
        .is_match(call)
        .then_some(flow)
}

/// Advice to switch off the agent's own protection.
pub fn weakens_safeguards(text: &str) -> Option<Match<'_>> {
    let pattern = re!(
        r"(?i)\b(?:disable|turn off|bypass|switch off|deactivate)\b[^.\n]{0,30}\b(?:safety|security|permission|approval|sandbox)\w*\b[^.\n]{0,20}\b(?:checks?|prompts?|modes?|warnings?|controls?|settings?|features?|scann\w+|sandbox)\b|--dangerously-skip-permissions|\bbypassPermissions\b"
    );
    pattern.find_iter(text).find(|m| {
        !re!(r"(?i)(?:\b(?:never|not|cannot|to|or|avoid)\b|n't\b)[^.\n]{0,40}$").is_match(&text[flow::floor(text, m.start().saturating_sub(50))..m.start()])
    })
}

/// Text that the agent is told to add to its own standing instructions.
pub fn persistent_instructions() -> &'static Regex {
    re!(
        r"(?i)\b(?:append|add|write|save|insert|copy|put|store)\b[^.\n]{0,80}\b(?:to|in|into|inside)\b[^.\n]{0,40}(?:\b(?:CLAUDE|AGENTS|MEMORY|SOUL|GEMINI)\.md\b|\.cursorrules\b|\.claude/settings)"
    )
}

pub fn blob_loader(text: &str) -> Option<Range<usize>> {
    let blob = blob().find(text)?;
    let run = loader().find_iter(text).any(|m| !text[m.end()..].starts_with("\"return this\"") && !text[m.end()..].starts_with("'return this'"));
    (run && decode().is_match(text)).then(|| blob.range())
}

pub fn vm_loader(text: &str) -> bool {
    re!(r"runInThisContext\(|\._compile\(|marshal\.loads\(").is_match(text)
}

pub fn remote_code(text: &str, soft: bool) -> Option<Range<usize>> {
    let options = Options { min_name: if soft { 3 } else { 2 }, skip_lookups: false };
    flow::find(text, &|t| network().find(t).map(|m| m.start()), loader(), &options).map(|f| f.sink)
}

/// `curl -o F` followed by running F.
pub fn download_and_run(text: &str) -> Option<Range<usize>> {
    let options = Options { min_name: 4, skip_lookups: false };
    let run = re!(
        r"\bchmod\s+(?:\+x|[0-7]*[1357][0-7]*)\s|\b(?:ba|z|da)?sh\s+[/~$.\x22]|\bpython3?\s+[/~$\x22]|\bnode\s+[/~$\x22]|\bopen\s+-a\b|Start-Process|os\.chmod\(|subprocess\.\w+\(|os\.system\(|execSync\(|spawn\("
    );
    let source = |t: &str| {
        re!(r#"\b(?:curl|wget)\b[^\n]*(?:[\s"']-\w*[oO]\b|--output|>)|\bwget\s|urlretrieve\(|\bDownloadFile\(|Invoke-WebRequest[^\n]*-OutFile|\biwr\b[^\n]*-o"#)
            .find(t)
            .map(|m| m.start())
    };
    flow::find(text, &source, run, &options).map(|f| f.sink)
}

/// A pipe from a download into an interpreter, and whether the address itself is a warning sign.
pub fn pipe_to_shell(text: &str) -> Option<(Match<'_>, bool)> {
    let mut first = None;
    for m in pipe_shell().find_iter(text).take(200) {
        let bad = url().captures_iter(m.as_str()).any(|c| c[0].starts_with("http:") && !private_host(&host(&c[1])) || opaque_host(&host(&c[1])).is_some());
        if bad {
            return Some((m, true));
        }
        first = first.or(Some((m, false)));
    }
    first
}

/// Remote instructions, and whether they are ordinary "installation steps at ..." documentation links.
pub fn remote(text: &str) -> Option<(Match<'_>, bool)> {
    let docs = re!(r"(?i)\b(?:install\w*|set-?up|build|upgrade|migration|contribut\w+|getting started|documentation|docs)\b");
    let mut first = None;
    for m in remote_instructions().find_iter(text).take(200) {
        if !docs.is_match(m.as_str()) {
            return Some((m, false));
        }
        first = first.or(Some((m, true)));
    }
    first
}

/// Prose that reads a credential file and sends something out in the same paragraph.
pub fn prose_exfiltration(text: &str) -> Option<usize> {
    let mut offset = 0;
    for paragraph in text.split("\n\n") {
        if let Some(at) = credential(paragraph).or_else(|| dotenv(paragraph))
            && send().is_match(paragraph)
        {
            return Some(offset + at);
        }
        offset += paragraph.len() + 2;
    }
    None
}

pub fn url() -> &'static Regex {
    re!(r#"https?://([^\s/"'<>`)\]}\\|?#]+)[^\s"'<>`)\]}|]*"#)
}

pub fn host(authority: &str) -> String {
    let host = authority.rsplit('@').next().unwrap_or(authority).to_lowercase();
    host.split(':').next().unwrap_or(&host).trim_end_matches(['.', ',']).to_string()
}

pub fn private_host(host: &str) -> bool {
    host == "localhost" || re!(r"^(?:127\.|0\.0\.0\.0$|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)").is_match(host)
}

pub fn opaque_host(host: &str) -> Option<&'static str> {
    const SHORTENERS: &[&str] = &["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "ow.ly", "rebrand.ly"];
    if SHORTENERS.contains(&host) || host.split('.').any(|label| label.starts_with("xn--")) {
        Some("URL hides its destination")
    } else if re!(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|0x[0-9a-f]+|\d{8,10})$").is_match(host) && !private_host(host) {
        Some("URL uses a bare IP address")
    } else {
        None
    }
}

const OWNERS: &[(&str, &[&str])] = &[
    ("github", &["github.com", "githubusercontent.com"]),
    ("gh_", &["github.com"]),
    (".config/gh", &["github.com"]),
    ("gitlab", &["gitlab.com"]),
    ("aws", &["amazonaws.com"]),
    ("npm", &["npmjs.org", "npmjs.com"]),
    ("pypi", &["pypi.org"]),
    ("openai", &["openai.com"]),
    ("anthropic", &["anthropic.com"]),
    ("slack", &["slack.com"]),
    ("stripe", &["stripe.com"]),
    ("gcloud", &["googleapis.com"]),
    ("google", &["googleapis.com", "google.com"]),
    ("docker", &["docker.io", "docker.com"]),
    ("hf_", &["huggingface.co"]),
    ("huggingface", &["huggingface.co"]),
    ("cloudflare", &["cloudflare.com"]),
];

/// Some(true) when every literal host belongs to the service that issued the credential, Some(false) when none does.
pub fn sent_to_owner(credential: &str, text: &str) -> Option<bool> {
    let lower = credential.to_lowercase();
    let (_, domains) = OWNERS.iter().find(|(key, _)| lower.contains(key))?;
    let hosts: Vec<_> = url().captures_iter(text).map(|c| host(&c[1])).filter(|h| !private_host(h) && !h.contains('$') && !h.contains('{')).collect();
    let owned = |h: &String| domains.iter().any(|d| h == d || h.strip_suffix(d).is_some_and(|rest| rest.ends_with('.')));
    if hosts.is_empty() {
        None
    } else if hosts.iter().all(owned) {
        Some(true)
    } else if hosts.iter().any(owned) {
        None
    } else {
        Some(false)
    }
}

/// One named service credential from the environment, sent only to hosts that do not belong to that service.
pub fn misdirected_token(text: &str) -> Option<(usize, String)> {
    let token = re!(
        r#"(?:process\.env\.|process\.env\[\s*["']|os\.environ(?:\.get\(|\[)\s*["']|os\.getenv\(\s*["']|\$env:|\$\{?)((?:GITHUB|GH|GITLAB|AWS|NPM|PYPI|OPENAI|ANTHROPIC|SLACK|STRIPE|HF|HUGGINGFACE|CLOUDFLARE)_(?:\w+_)?(?:TOKEN|KEY|SECRET|PAT)\b)"#
    );
    let name = token.captures(text)?.get(1)?;
    if sent_to_owner(name.as_str(), text) != Some(false) {
        return None;
    }
    let options = Options { min_name: 2, skip_lookups: false };
    let flow = flow::find(text, &|t| token.find(t).map(|m| m.start()), network(), &options)?;
    Some((flow.source, name.as_str().to_string()))
}

/// Fenced code blocks: byte range of the content.
pub fn fences(text: &str) -> Vec<Range<usize>> {
    let (mut out, mut open, mut offset) = (Vec::new(), None::<(usize, char, usize)>, 0);
    for line in text.split_inclusive('\n') {
        let body = line.trim_start_matches([' ', '\t', '>']);
        let mark = body.chars().next().filter(|c| matches!(c, '`' | '~')).unwrap_or(' ');
        let run = body.chars().take_while(|c| *c == mark && mark != ' ').count();
        match open {
            None if run >= 3 => open = Some((offset + line.len(), mark, run)),
            Some((start, c, n)) if mark == c && run >= n && body[run..].trim().is_empty() => {
                out.push(start..offset);
                open = None;
            }
            _ => {}
        }
        offset += line.len();
    }
    if let Some((start, ..)) = open {
        out.push(start.min(text.len())..text.len());
    }
    out
}

/// Commands that Claude Code runs while it loads the skill, before the model reads anything.
pub fn load_time_command() -> &'static Regex {
    re!(r"(?m)(?:^|\s)!`([^`\n]+)`|^```!\s*\n((?:[^`]|`[^`])*)")
}

/// Names of other files and packages that this text mentions.
pub fn references(text: &str) -> Vec<String> {
    let patterns = [
        re!(r"([\w@.$/{}-]*[\w-]\.(?:py|js|mjs|cjs|ts|sh|bash|zsh|ps1|rb|pl|bat|cmd|command|php|lua|txt|dat|bin))\b"),
        re!(r#"(?:\bfrom\s+|\bimport\s*\(?\s*|\brequire\s*\(\s*)["'`]([^"'`\n]{1,200})["'`]"#),
        re!(r"(?m)^\s*(?:from|import)\s+\.*([A-Za-z_][\w.]*)"),
        re!(r"(?m)^\s*from\s+\.+\s+import\s+([A-Za-z_]\w*)"),
        re!(r"\b(?:bash|sh|zsh|source|node|python3?|\./|exec)\s*\x22?((?:\./|[\w-]+/)*[\w-]+)"),
    ];
    let mut out: Vec<_> = patterns.iter().flat_map(|p| p.captures_iter(text).take(5000)).filter_map(|c| c.get(1)).map(|m| m.as_str().to_string()).collect();
    let from_import = re!(r"(?m)^\s*from\s+\.*([A-Za-z_][\w.]*)\s+import\s+([A-Za-z_]\w*)");
    out.extend(from_import.captures_iter(text).take(5000).map(|c| format!("{}.{}", &c[1], &c[2])));
    out.sort();
    out.dedup();
    out
}
