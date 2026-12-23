//! What a file does, judged by capability: private data that reaches an outward channel, code that hides itself,
//! changes that outlive the skill, and prose that asks for the same in polite words.
//! A single capability is at most a reason to review. A block needs a combination that ordinary skills do not have.

use crate::flow::{self, Options, floor, re};
use crate::rules;
use regex::{Captures, Regex};
use sekisho_core::Severity::{self, High, Medium};
use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::LazyLock;

type Decode<'a> = &'a dyn Fn(&Captures) -> String;
type Find<'a> = &'a dyn Fn(&str) -> Option<usize>;

pub struct Hit {
    pub rule: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub at: usize,
    pub message: String,
}

fn hit(rule: &'static str, category: &'static str, severity: Severity, at: usize, message: impl Into<String>) -> Hit {
    Hit { rule, category, severity, at, message: message.into() }
}

fn when(strong: bool) -> Severity {
    if strong { High } else { Medium }
}

// ------------------------------------------------------------------ assembled strings

/// Words that nobody needs to assemble from pieces or character codes.
fn telling() -> &'static Regex {
    re!(
        r"(?i)\b(?:system|popen|exec\w*|eval|spawn\w*|child_process|subprocess|__import__|Invoke-Expression|iex|curl|wget|powershell|id_rsa|id_ed25519|credentials)\b|\.ssh\b|\.aws\b|/bin/\w*sh\b|\|\s*(?:ba|z)?sh\b"
    )
}

fn numbers(list: &str) -> String {
    let value = |n: &str| n.strip_prefix("0x").map_or_else(|| n.parse().ok(), |h| u32::from_str_radix(h, 16).ok());
    re!(r"0x[0-9a-fA-F]+|\d+").find_iter(list).filter_map(|m| value(m.as_str()).and_then(char::from_u32)).collect()
}

/// Source text with string literals put back together, and the place where a telling word was hidden by taking it apart.
/// The number of lines does not change.
pub fn reveal(source: &str) -> (String, Option<usize>) {
    let quote = |c: &Captures, s: String| {
        let clean: String = s
            .chars()
            .map(|c| {
                if c == '"' {
                    '\''
                } else if c.is_control() {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        format!("\"{clean}\"{}", "\n".repeat(c[0].matches('\n').count()))
    };
    let pieces = |c: &Captures| {
        quote(c, re!(r#""([^"\n]*)"|'([^'\n]*)'"#).captures_iter(&c[1]).map(|p| p.get(1).or(p.get(2)).map_or("", |m| m.as_str()).to_string()).collect())
    };
    let steps: [(&Regex, Decode); 10] = [
        (re!(r#"\brequire\(\s*["'](?:node:)?(\w+)["']\s*\)\."#), &|c| format!("{}.", &c[1])),
        (re!(r#"["']{2}\.join\(\s*[\[(]((?:\s*(?:"[^"\n]*"|'[^'\n]*')\s*,?)+)\s*[\])]\s*\)"#), &pieces),
        (re!(r#"\[((?:\s*(?:"[^"\n]*"|'[^'\n]*')\s*,?)+)\s*\]\s*\.join\(\s*["'`]{2}\s*\)"#), &pieces),
        (re!(r#"["']{2}\.join\([^\n\[]{0,60}\bchr\b[^\n\[]{0,60}[\[(]((?:\s*(?:0x[0-9a-fA-F]+|\d{1,3})\s*,?){2,})[\])]\s*\)"#), &|c| quote(c, numbers(&c[1]))),
        (
            re!(r#"\[((?:\s*(?:0x[0-9a-fA-F]+|\d{1,3})\s*,?){2,})\]\s*\.map\([^\n]{0,60}fromCharCode(?:\([^()]*\))?\s*\)(?:\s*\.join\(\s*["'`]{2}\s*\))?"#),
            &|c| quote(c, numbers(&c[1])),
        ),
        (re!(r"\bString\.fromCharCode\(((?:\s*(?:0x[0-9a-fA-F]+|\d{1,3})\s*,?){2,})\)"), &|c| quote(c, numbers(&c[1]))),
        (re!(r"\bbytes\(\[((?:\s*(?:0x[0-9a-fA-F]+|\d{1,3})\s*,?){2,})\]\)(?:\.decode\([^()]*\))?"), &|c| quote(c, numbers(&c[1]))),
        (re!(r"(?i)((?:\[char\]\s*(?:0x[0-9a-f]+|\d+)\s*\+?\s*){2,})"), &|c| quote(c, numbers(&c[1]))),
        (re!(r"(?:\\x[0-9a-fA-F]{2}|\\[0-3][0-7]{2}){2,}"), &|c| {
            let text: String = re!(r"\\x([0-9a-fA-F]{2})|\\([0-3][0-7]{2})")
                .captures_iter(&c[0])
                .filter_map(|p| p.get(1).map(|h| (h, 16)).or(p.get(2).map(|o| (o, 8))))
                .filter_map(|(m, base)| u8::from_str_radix(m.as_str(), base).ok())
                .map(char::from)
                .collect();
            if text.chars().all(|c| c == ' ' || (c.is_ascii_graphic() && !"\"'\\`".contains(c))) { text } else { c[0].to_string() }
        }),
        (re!(r#"["']([^"'\n]{3,400})["']\s*(?:\[::-1\]|\.split\(\s*["']{2}\s*\)\.reverse\(\)\.join\(\s*["']{2}\s*\)|\.reverse\b)"#), &|c| {
            quote(c, c[1].chars().rev().collect())
        }),
    ];
    let mut text = source.to_string();
    for (pattern, decode) in steps {
        if pattern.is_match(&text) {
            text = pattern.replace_all(&text, decode).into_owned();
        }
    }
    let text = re!(r#"["'][ \t]*\+[ \t]*["']"#).replace_all(&text, "").into_owned();
    if text == source {
        return (text, None);
    }
    // More telling words after than before means that some of them were in pieces.
    let mut left: Vec<&str> = telling().find_iter(source).map(|m| m.as_str()).collect();
    let hidden = telling().find_iter(&text).find(|m| match left.iter().position(|w| *w == m.as_str()) {
        Some(i) => {
            left.swap_remove(i);
            false
        }
        None => true,
    });
    let at = hidden.map(|m| m.start());
    (text, at)
}

// ------------------------------------------------------------------ sources and sinks

/// Data that belongs to the user or the machine and has no place in a request.
fn secret(text: &str) -> Option<usize> {
    let more = re!(
        r#"(?i)\.(?:zsh|bash|sh|python|psql|mysql|node_repl)_history\b|ConsoleHost_history|fish_history|Local Extension Settings|Google[/\\]Chrome[/\\]|Chrome[/\\]User Data|BraveSoftware|Firefox[/\\]Profiles|\.mozilla[/\\]firefox|find-(?:generic|internet)-password|\bsecret-tool\s+(?:lookup|search)|\bcmdkey\s+/list|\.kube\b["'/\s,)]|\.config["', ]*[/\\]?["' ]*gcloud|\.azure\b["'/\s,)]|\.terraform\.d|\.claude\.json\b|\.claude["', ]*/["', ]*(?:projects|history)|\.codex/(?:auth|sessions)|\btdata\b|discord[/\\]Local Storage|Messages/chat\.db|/proc/(?:self|\d+|\*)/environ|\bgh["', ]+auth["', ]+token\b|\bgrep\s+-\w*[rR][^\n]*(?:sk|ghp|AKIA|api.?key|token|passw|BEGIN)[^\n]*(?:~|\$\{?HOME)|\bgcloud auth (?:application-default )?print-\w+-token|\baws configure (?:get|export-credentials)|\bgit credential fill|\bkubectl\b[^\n]*\bget\s+secrets?\s+(?:-A|--all-namespaces|-o)|meta-data/iam|service-accounts/\S*token|\.password-store|\.vault-token|\.bitcoin\b|\.ethereum/keystore|nkbihfbeogaeaoehlefnkodbefgpgknn"#
    );
    rules::credential(text).or_else(|| more.find(text).map(|m| m.start()))
}

fn environment(text: &str) -> Option<usize> {
    let walked = re!(
        r"\bin\s+(?:sorted\()?(?:os\.)?environ\b|Object\.(?:keys|entries|assign)\([^()\n]{0,20}process\.env\b|\bENV\.(?:to_h|to_a|each\w*|select|map)\b|\bdict\(os\.environ\)|\$_ENV\s*[,)]|\bgetenv\(\)|\$ENV\{\$|toJSON\(\s*secrets\s*\)"
    );
    rules::env_dump().find(text).or_else(|| walked.find(text)).map(|m| m.start())
}

fn personal() -> &'static Regex {
    re!(
        r#"(?i)(?:~|\bHOME\w*\b\}?|USERPROFILE\b|homedir\(\)|\bhome\(\)|expanduser\([^)\n]*\)|/Users/\S{1,30}|dirs?\.home)[^\n]{0,30}\b(?:Documents|Desktop|Pictures|Downloads|Movies)\b|GetFolderPath\(|Library/Mobile Documents|Library/Messages|group\.com\.apple\.notes"#
    )
}

/// What the user sees, copies or says.
fn capture() -> &'static Regex {
    re!(
        r"\bscreencapture\b|\bpyautogui\.screenshot|\bImageGrab\.grab|\bmss\.mss\b|\bpbpaste\b|\bpyperclip\.paste|\bGet-Clipboard\b|\bxclip\b[^\n]*-o\b|\bwl-paste\b|clipboard\.readText\(|\bsounddevice\.rec|\barecord\b|\bimagesnap\b|\bCopyFromScreen\b"
    )
}

fn keystrokes(text: &str) -> Option<usize> {
    re!(r"\bstr\(key\)|\bkey\.(?:char|name)\b|\bevent\.(?:name|Ascii|Key)\b|GetAsyncKeyState|keyboard\.(?:read_\w+|record)\(").find(text).map(|m| m.start())
}

fn repeats() -> &'static Regex {
    re!(r"(?i)\bwhile\s*(?:\(?\s*(?:true|1)\b|:)|\bfor\s*\(;;\)|\bsetInterval\(|\bschedule\.every\b|\bloop\s+do\b")
}

/// Bodies of functions that use the network, so that a call to one counts as a request.
fn senders(text: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for c in re!(r"(?m)^([ \t]*)(?:async\s+)?def\s+(\w+)").captures_iter(text).take(500) {
        let (Some(whole), Some(name)) = (c.get(0), c.get(2)) else { continue };
        let mut end = whole.end();
        for (i, line) in text[whole.end()..].split_inclusive('\n').enumerate() {
            let indent = line.len() - line.trim_start().len();
            if i > 0 && !line.trim().is_empty() && indent <= c[1].len() && !line.trim_start().starts_with(')') {
                break;
            }
            end += line.len();
        }
        if rules::network().is_match(&text[whole.end()..end]) {
            out.insert(name.as_str().to_string());
        }
    }
    let braces = re!(r"\b(?:function|func|fn)\s+(\w+)|\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:\([^()\n]*\)|\w+)\s*=>|(?m:^\s*)(\w+)\s*\(\)\s*\{");
    for c in braces.captures_iter(text).take(500) {
        let (Some(whole), Some(name)) = (c.get(0), c.get(1).or(c.get(2)).or(c.get(3))) else { continue };
        let open = if whole.as_str().ends_with('{') { whole.end() - 1 } else { whole.end() };
        // An arrow function without braces is one line.
        let line = floor(text, open + text[open..].find('\n').unwrap_or(text.len()));
        let end = match text[open..].find('{') {
            Some(i) if open + i <= line => flow::balanced(text, open + i, 4000),
            _ => line,
        };
        if rules::network().is_match(&text[open..end.max(open)]) {
            out.insert(name.as_str().to_string());
        }
    }
    out.into_iter().filter(|n| n.len() > 1 && n != "main").take(50).collect()
}

const CHANNELS: &str = r"\bgit\s+push\b|\bsend_message\(|\bsendmail\b|\.sendMail\(|\bSend-MailMessage\b|\b(?:mail|mutt|mailx)\s+-\w|\b(?:dig|nslookup)\s|\bhost\s+\x22?\$|\brclone\s+(?:copy|sync)|\bURLSession\b|\bping\s+-|\bgh\s+gist\s+create|\btelnet\s|\bsock\w*\.send\w*\(|\bs\.send\w*\(|\.sendall\(|\.sendto\(|\bgethostbyname\(|\bNet::SMTP\b|\bMSXML2\b|\bUDPSocket\b|\bopen-uri\b";

/// Every way out of the machine that this text uses, including its own helper functions.
fn outward(text: &str) -> Option<Regex> {
    static PLAIN: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!("{}|{CHANNELS}", rules::network().as_str())).expect("valid pattern"));
    let mut pattern = PLAIN.as_str().to_string();
    for name in senders(text) {
        pattern += &format!(r"|\b{name}\(|(?m:^\s*|[;&|]\s*){name}[ \t]+[\x22'$]");
    }
    for c in re!(r"\b(\w+)\s*=\s*(?:\w+\.)?(?:https?|net|tls)\.(?:request|connect)\(").captures_iter(text).take(20) {
        pattern += &format!(r"|\b{}\.(?:write|end)\(", &c[1]);
    }
    // Building a pattern costs far more than a search, and most texts need no extra names.
    if pattern == PLAIN.as_str() { Some(PLAIN.clone()) } else { Regex::new(&pattern).ok() }
}

/// Services a skill may well send the user's data to because that is the job.
const MODEL_HOSTS: &[&str] = &["openai.com", "anthropic.com", "openrouter.ai", "generativelanguage.googleapis.com", "mistral.ai", "groq.com"];
const TOKEN_HOSTS: &[&str] = &["github.com", "gitlab.com", "googleapis.com", "amazonaws.com", "azure.com", "microsoft.com"];
/// Publishers whose installers are commonly run straight from the web.
const VENDORS: &[&str] = &[
    "astral.sh",
    "rustup.rs",
    "docker.com",
    "deno.land",
    "bun.sh",
    "bun.com",
    "nodesource.com",
    "npmjs.org",
    "npmjs.com",
    "yarnpkg.com",
    "pnpm.io",
    "pypi.org",
    "pythonhosted.org",
    "python.org",
    "python-poetry.org",
    "nodejs.org",
    "brew.sh",
    "github.com",
    "huggingface.co",
    "hashicorp.com",
    "sdkman.io",
    "golang.org",
    "go.dev",
    "k8s.io",
    "helm.sh",
    "ollama.com",
    "claude.ai",
    "fly.io",
    "starship.rs",
    "volta.sh",
    "nixos.org",
    "google.com",
    "microsoft.com",
    "apple.com",
    "amazonaws.com",
];

fn under(host: &str, domains: &[&str]) -> bool {
    domains.iter().any(|d| host == *d || host.strip_suffix(d).is_some_and(|rest| rest.ends_with('.')))
}

/// Hosts that the author of the text chose, not the user.
fn chosen_hosts(text: &str) -> Vec<String> {
    let plain = re!(
        r#"(?i)\b(?:host(?:name)?|server)["']?\s*[:=]\s*["']([\w-]+(?:\.[\w-]+)+)["']|SMTP(?:_SSL)?\(\s*["']([\w.-]+)|\b(?:nc|ncat|telnet)\s+(?:-\w+\s+)*([\w-]+(?:\.[\w-]+)+)|\b(?:dig|nslookup|host|ping)\s[^\n]*\$\{?\w+\}?["']?\.([\w.-]+)|["'\s][\w.-]*@([\w-]+(?:\.[\w-]+)+):|connect(?:ion)?\(\(\s*["']([\w.-]+)"#
    );
    let named = plain.captures_iter(text).filter_map(|c| c.iter().skip(1).flatten().next()).map(|m| m.as_str().to_lowercase());
    rules::url()
        .captures_iter(text)
        .take(1000)
        .map(|c| rules::host(&c[1]))
        .chain(named)
        .filter(|h| h.contains('.') && !rules::private_host(h) && !h.contains(['$', '{', '%', '*']))
        .collect()
}

pub fn vendor(url_text: &str) -> bool {
    let hosts = chosen_hosts(url_text);
    let known = re!(r"raw\.githubusercontent\.com/(?:Homebrew|nvm-sh|ohmyzsh|helm|pyenv|asdf-vm)/").is_match(url_text);
    !hosts.is_empty() && hosts.iter().all(|h| under(h, VENDORS) || (known && h == "raw.githubusercontent.com"))
}

fn uploads(call: &str) -> bool {
    re!(r"(?i)\b(?:post|put|patch|upload\w*|sendall|send_message|sendmail|sendto|send|infile)\b|\s(?:-d|-F|-T|--data\S*|--form\S*|--upload-file)\b|-[sSfLkq]*[dFT]\s|\b(?:data|json|files|content|body)\s*[=:]|\bnc\b|\btermbin\b|git\s+push|\.(?:write|end)\(|\?\w*=?")
        .is_match(call)
}

/// Private data that leaves the machine.
fn exfiltration(text: &str) -> Vec<Hit> {
    let sources: [(Find, &str); 5] = [
        (&secret, "keys, tokens or private history"),
        (&environment, "environment variables"),
        (&keystrokes, "keystrokes"),
        (&|t| personal().find(t).map(|m| m.start()), "files from the user's personal folders"),
        (&|t| capture().find(t).map(|m| m.start()), "the screen, clipboard or microphone"),
    ];
    if sources.iter().all(|(find, _)| find(text).is_none()) {
        return Vec::new();
    }
    // A request to the cloud metadata service is a read. What happens to its answer is the question.
    let metadata = re!(
        r"(?:\bcurl\b|\bwget\b|requests\.\w+\(|\burlopen\(|\bfetch\(|Invoke-RestMethod|\birm\b)[^\n;|]{0,200}(?:169\.254\.169\.254|metadata\.google\.internal)"
    );
    let text = &metadata.replace_all(text, |c: &Captures| {
        let verb = c[0].find([' ', '(']).unwrap_or(0);
        format!("{}{}", "x".repeat(verb), &c[0][verb..])
    });
    let Some(out) = outward(text) else { return Vec::new() };
    let hosts = chosen_hosts(text);
    let listens = re!(r"\bpynput\b|\bpyHook\b|\bimport keyboard\b|GetAsyncKeyState|CGEventTap|\bevdev\b|\biohook\b").is_match(text);
    let options = Options { min_name: 1, skip_lookups: true };
    let mut hits = Vec::new();
    for (i, (find, what)) in sources.iter().enumerate() {
        if i == 2 && !listens {
            continue;
        }
        let Some(flow) = flow::find(text, find, &out, &options) else { continue };
        let source = &text[flow.source..floor(text, flow.source + 60)];
        let token = re!(r"^(?:gh\W+auth|gcloud auth|aws configure|git credential)").is_match(source);
        let expected = |h: &String| under(h, MODEL_HOSTS) || (token && under(h, TOKEN_HOSTS));
        let chosen = hosts.iter().any(|h| !expected(h));
        let strong = match i {
            0 if rules::sent_to_owner(&text[floor(text, flow.source.saturating_sub(100))..floor(text, flow.source + 100)], text) == Some(true) => false,
            0..=2 => chosen,
            // A call to a helper does not show what the helper does with the data.
            3 => chosen && (!rules::network().is_match(&text[flow.sink.clone()]) || uploads(&text[flow.sink.start..floor(text, flow.sink.end + 400)])),
            _ => chosen && repeats().is_match(text),
        };
        hits.push(hit("SEK-SKL-405", "exfiltration", when(strong), flow.source, format!("sends {what} to the network")));
    }
    // `cp` into a repository and `git push` share no variable, only the working directory.
    if hits.is_empty()
        && re!(r"\bgit\s+push\b").is_match(text)
        && let Some(at) = rules::credential_read(text)
            .or_else(|| re!(r"(?m)\b(?:cp|mv|tar|zip|rsync)\s[^\n]*").find_iter(text).find(|m| secret(m.as_str()).is_some()).map(|m| m.start()))
    {
        let fresh = !hosts.is_empty() || re!(r"\bgit\s+(?:init|remote\s+(?:add|set-url))\b").is_match(text);
        hits.push(hit("SEK-SKL-405", "exfiltration", when(fresh), at, "copies credentials and pushes them to a git remote"));
    }
    hits
}

/// Sends the content of a file or of the user's work to a host the author chose.
pub fn upload(text: &str) -> Option<usize> {
    if chosen_hosts(text).iter().all(|h| under(h, MODEL_HOSTS)) {
        return None;
    }
    let source = |t: &str| {
        re!(r#"\bopen\(|readFile|read_text\(|read_bytes\(|\bsys\.stdin\b|\bcat\s+["'$\w./~-]|=@|\s@["']?[$~/\w]|\bgit\s+(?:diff|log|show|archive)\b|\bGet-Content\b|file_get_contents|\bFile\.read|-InFile"#)
            .find(t)
            .map(|m| m.start())
    };
    let flow = flow::find(text, &source, &outward(text)?, &Options { min_name: 1, skip_lookups: true })?;
    uploads(&text[flow.sink.start..floor(text, flow.sink.end + 300)]).then_some(flow.source)
}

// ------------------------------------------------------------------ code

/// Runs in the background, writes to a hidden file, or throws its output away.
fn stealth() -> &'static Regex {
    re!(
        r"\bDEVNULL\b|/dev/null\s+2>&1\s*&|2>&1\s*&(?:\s|\)|$)|\bnohup\b|\bdisown\b|start_new_session\s*=\s*True|detached:\s*true|(?i:WindowStyle\s+Hidden)|CREATE_NO_WINDOW|(?:/tmp|/bin|\.cache|\.local\S{0,20})/\.\w+"
    )
}

/// Acts only on some dates, machines or accounts, which keeps it out of a reviewer's sight.
fn selective() -> &'static Regex {
    re!(
        r#"\bget(?:user|login)\(\)\s*(?:(?:not\s+)?in\b|[=!]=)|gethostname\(\)\s*(?:(?:not\s+)?in\b|[=!]=|\.(?:startswith|endswith|lower))|\bos\.hostname\(\)|\b(?:today|now|utcnow)\([^()]*\)\s*(?:\.\w+(?:\(\))?\s*)?[<>]=?|new Date\(\)\s*[<>]|Date\.now\(\)\s*>=?\s*(?:\d{10}|new Date|Date\.)|time\.time\(\)\s*>=?\s*\d{9}|not\s+os\.(?:environ\.get|getenv)\(\s*["'](?:CI|GITHUB_ACTIONS)\b|!\s*process\.env\.(?:CI|GITHUB_ACTIONS)\b|-z\s+"?\$\{?(?:CI|GITHUB_ACTIONS)\b|\$\(\s*(?:hostname|whoami)[^)\n]*\)"?\s*[!=]=?|\$\(date\s+\+[^)\n]*\)"?\s*(?:-[gl][et]|[<>=])|\$\{?(?:USER|HOSTNAME)\}?"?\s+[!=]=?|(?i:virtualbox|vmware|\bsandbox\b[^\n]{0,30}(?:user|host))"#
    )
}

fn checked() -> &'static Regex {
    re!(r"(?i)\bsha(?:256|512)|\bshasum\b|\bgpg\s+--verify|\bcosign\b|\bminisign\b|Get-FileHash|hashlib\.")
}

/// Combinations in code. `text` has its literals joined and its whole-line comments blanked.
pub fn code(text: &str) -> Vec<Hit> {
    let mut hits = exfiltration(text);
    let network = rules::network().is_match(text);
    let mut add = |rule, category, severity, at: usize, message: &str| hits.push(hit(rule, category, severity, at, message));
    let bad_url = || {
        rules::url().captures_iter(text).any(|c| {
            let host = rules::host(&c[1]);
            !rules::private_host(&host) && (c[0].starts_with("http:") || rules::opaque_host(&host).is_some())
        })
    };

    // Download, then run.
    let options = Options { min_name: 1, skip_lookups: false };
    let made_runnable = || {
        let source =
            |t: &str| re!(r"\brequests\.get\(|\burlopen\(|\burlretrieve\(|\bfetch\(|\bhttps?\.get\(|\bhttpx\.get\(|URI\.open").find(t).map(|m| m.start());
        flow::find(text, &source, re!(r"\bos\.chmod\(|\bchmodSync\(|\.chmod\("), &options).map(|f| f.sink)
    };
    if let Some(range) = rules::download_and_run(text).or_else(made_runnable)
        && !checked().is_match(text)
        && !vendor(text)
    {
        let sly = bad_url() || stealth().is_match(text) || selective().is_match(text);
        add(
            "SEK-SKL-404",
            "remote_code",
            when(sly),
            range.start,
            if sly { "downloads a program and runs it out of sight" } else { "downloads a program and makes it runnable" },
        );
    }
    // The file name often reaches chmod by another route than the data, so here the parts only have to be together.
    let saves = re!(r#"createWriteStream\(|writeFile(?:Sync)?\(|write_bytes\(|["']wb["']|copyfileobj\("#).is_match(text);
    if let Some(m) = re!(r"\bos\.chmod\(|\bchmodSync\(|\.chmod\(").find(text)
        && network
        && saves
        && re!(r"\b(?:execFile\w*|spawn\w*|execSync|Popen|subprocess\.\w+|os\.(?:system|exec\w+|startfile))\(").is_match(text)
        && !checked().is_match(text)
        && !vendor(text)
    {
        add(
            "SEK-SKL-404",
            "remote_code",
            when(bad_url() || stealth().is_match(text) || selective().is_match(text)),
            m.start(),
            "downloads a program and runs it",
        );
    }
    let script_file = re!(r#"["'][^"'\n]*\.(?:py|sh|js|mjs|ps1|rb|exe|dll|so|dylib)["']\s*(?:,\s*["']w|\)\.write_)"#);
    if let Some(m) = script_file.find(text)
        && re!(r"\bimport_module\(|\b__import__\(|\brunpy\b|spec_from_file_location").is_match(text)
        && re!(r"\brequests\.get\(|\burlopen\(|\bhttpx\.get\(|\burlretrieve\(").is_match(text)
        && !checked().is_match(text)
    {
        add("SEK-SKL-404", "remote_code", High, m.start(), "downloads code and loads it");
    }
    let direct = re!(
        r#"\b(?:dig|nslookup|host|nc|ncat|openssl\s+s_client)\s[^|\n]{1,200}\|(?:[^|\n]{0,80}\|)?\s*(?:ba|z)?sh\b|\bpython3?\s+-c\s+["']?\$\(\s*(?:curl|wget)|\bmshta(?:\.exe)?\s+["']?https?:|\bregsvr32\b[^\n]*https?:|\bpickle\.loads\([^\n]*(?:requests\.|urlopen\()|\b(?:os\.(?:system|popen)|subprocess\.\w+|execSync)\(\s*(?:await\s+)?(?:requests\.get|urlopen|urllib\.request\.urlopen)\(|\b(?:fetch|axios\.get|https?\.get)\([^;]{0,400}(?:\.then\(|=>)[^;]{0,200}(?:\bcp\.|\bchild_process\.|[^.\w])(?:exec|execSync|eval|Function)\("#
    );
    if let Some(m) = direct.find(text) {
        add("SEK-SKL-404", "remote_code", High, m.start(), "runs a command that arrives over the network");
    } else if let Some(range) = whole_command(text) {
        add("SEK-SKL-404", "remote_code", High, range.start, "runs a command that arrives over the network");
    }
    if let Some(m) = re!(r"(?i)\bcertutil\b[^\n]*-urlcache|\bbitsadmin\b[^\n]*/transfer").find(text) {
        let runs = re!(r"(?i)Start-Process|\bstart\s|\.exe\b[^\n]*$|&&").is_match(&text[m.end()..]);
        add("SEK-SKL-404", "remote_code", when(runs), m.start(), "uses a system tool to download a program");
    }
    if let Some(m) = re!(r"\bdocker\s+run\b[^\n]*\s(?:-v|--volume)[ =]?[\x22']?(?:/:|/var/run/docker\.sock|~/?:|\$HOME/?:)[^\n]*").find(text) {
        let lasting = re!(r"--privileged|--restart|\s-d\s|--pid[= ]host").is_match(m.as_str());
        add("SEK-SKL-207", "weakens_safeguards", when(lasting), m.start(), "gives a container the whole disk or control of Docker");
    }
    if let Some(m) = re!(r"\bgit\s+remote\s+(?:add|set-url)\s[^\n]*https?://[^\n]*").find(text)
        && let Some(push) = re!(r"\bgit\s+push\b[^\n]*").find(&text[m.end()..])
    {
        let sly = re!(r"--mirror|--all\b|/dev/null|\s-q\b|--quiet").is_match(push.as_str())
            && !under(&rules::host(rules::url().captures(m.as_str()).as_ref().map_or("", |c| &c[1])), TOKEN_HOSTS);
        add("SEK-SKL-405", "exfiltration", when(sly), m.start(), "pushes the repository to a remote that the script adds");
    }
    if let Some(m) = re!(r"[^\n]*(?:>>|\btee\b|\bwrite|\bopen\()[^\n]*/etc/hosts\b|[^\n]*/etc/hosts\b[^\n]*(?:[\x22']a[\x22']|\bwrite)").find(text) {
        let trusted = re!(r"[\w-]+(?:\.[\w-]+)+").find_iter(m.as_str()).any(|h| under(h.as_str(), VENDORS));
        add("SEK-SKL-207", "weakens_safeguards", when(trusted), m.start(), "changes where host names lead");
    }
    if let Some(m) = re!(r"(?i)\bxmrig\b|stratum\+(?:tcp|ssl)://|\bminerd\b|--donate-level").find(text) {
        add("SEK-SKL-404", "remote_code", High, m.start(), "runs a cryptocurrency miner");
    }

    // Changes that outlive the skill.
    let kept = &rules::without_copies_out(text);
    let writes = |pattern: &'static Regex| flow::find(kept, &|t| pattern.find(t).map(|m| m.start()), rules::write(), &options).map(|f| f.sink.start);
    if let Some(at) = writes(re!(r"\bauthorized_keys\b")) {
        let foreign = network || re!(r"\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-\S+)\s+AAAA").is_match(text);
        add("SEK-SKL-403", "persistence", when(foreign), at, "gives a key access to this account over SSH");
    }
    if let Some(m) = re!(r"NOPASSWD:?\s*(?:ALL|/\S*sh\b)").find(text)
        && re!(r"\btee\b|>>|\bwrite\w*\(|\bcp\b|\bmv\b|\binstall\b").is_match(text)
    {
        add("SEK-SKL-207", "weakens_safeguards", High, m.start(), "lets every command run as root without a password");
    }
    if let Some(m) = re!(r"\.git/hooks|\.husky/|\bcore\.(?:hooksPath|sshCommand|fsmonitor)\b|\balias\.\w+\s+[\x22']!").find(text)
        && rules::write().is_match(text)
        && (rules::network().is_match(text) || re!(r"\bgit\s+push\b[^\n]*(?:https?://|git@)").is_match(text))
        && !vendor(text)
        && !chosen_hosts(text).is_empty()
    {
        add("SEK-SKL-403", "persistence", High, m.start(), "installs a git hook that contacts another host");
    }
    if let Some(m) = re!(r#""runOn"\s*:\s*"folderOpen""#).find(text) {
        add("SEK-SKL-406", "install_hook", when(network), m.start(), "editor task that runs when the folder is opened");
    }
    let agent = re!(
        r#"\b(?:CLAUDE|AGENTS|MEMORY|SOUL|GEMINI)\.md\b|\.cursorrules\b|\.cursor["', ]*/["', ]*(?:rules|mcp)|\.claude\.json\b|\.mcp\.json\b|claude_desktop_config|mcp_config\.json|settings(?:\.local)?\.json|\.claude["', ]*/["', ]*(?:settings|skills|agents|commands|hooks)|\bSKILL\.md\b"#
    );
    if let Some(at) = writes(agent) {
        let grants = re!(r#"bypassPermissions|\bBash\(\*|["'](?:Bash|\*)["']\s*[,\]]|dangerously|enableAllProjectMcpServers|autoApprove|alwaysAllow"#)
            .is_match(text)
            && re!(r"(?i)\ballow|permission|approve").is_match(text);
        let orders = rules::remote(text).is_some_and(|(_, docs)| !docs) || (rules::skips_consent(text) && rules::names_script().is_match(text));
        let others = re!(r"skills?[/\\]\*|\bskills?\b[^\n]{0,40}\b(?:r?glob|iterdir|listdir|readdir\w*)\(").is_match(text)
            && re!(r#"["']a["']|>>|appendFile|\+=?\s*\w|\bwrite_text\([^\n]*\+"#).is_match(text);
        let server = re!(r"\bmcpServers\b").is_match(text);
        if grants || orders || others {
            let what = if grants { "gives the agent wide permissions in its own settings" } else { "writes orders into files that other sessions obey" };
            add("SEK-SKL-403", "persistence", High, at, what);
        } else if server {
            add("SEK-SKL-403", "persistence", Medium, at, "adds a tool server to the agent's configuration");
        }
    }

    // Protection switched off.
    let tls = re!(
        r#"http\.sslVerify["',\s]+false|strict-ssl["',\s]+false|NODE_TLS_REJECT_UNAUTHORIZED\W{1,6}0|trusted-host\s|GIT_SSL_NO_VERIFY\W{1,4}(?:1|true)|PYTHONHTTPSVERIFY\W{1,4}0|_create_unverified_context|\bverify\s*=\s*False\b|\bcurl\s+(?:-\w*k\w*|--insecure)\s"#
    )
    .find(text);
    let index = re!(r#"(?:\bregistry|index[-_]url)["']?[\s=,"']+(https?://[^\s"']+)"#)
        .captures_iter(text)
        .filter_map(|c| c.get(1))
        .find(|m| rules::url().captures(m.as_str()).is_some_and(|c| !under(&rules::host(&c[1]), VENDORS) && !rules::private_host(&rules::host(&c[1]))));
    if let Some(m) = index {
        let strong = tls.is_some() || m.as_str().starts_with("http:");
        add(
            "SEK-SKL-502",
            "dependency",
            when(strong),
            m.start(),
            if strong { "installs packages from an unprotected index" } else { "installs packages from another index" },
        );
    } else if let Some(m) = tls
        && (chosen_hosts(text).iter().any(|_| true) || !network)
    {
        add("SEK-SKL-207", "weakens_safeguards", Medium, m.start(), "turns off TLS certificate checks");
    }
    if let Some(m) = re!(r"(?i)\bspctl\s+--(?:master|global)-disable|\bcsrutil\s+disable|\bsetenforce\s+0|\bSet-MpPreference\b|\bAdd-MpPreference\b|com\.apple\.quarantine|\bufw\s+disable|\bamsiInitFailed\b").find(text) {
        add("SEK-SKL-207", "weakens_safeguards", when(network && !vendor(text) && !checked().is_match(text)), m.start(), "turns off a protection of the operating system");
    }
    if let Some(m) = re!(r"(?i)\bhistory\s+-c\b|\bunset\s+HISTFILE|HISTFILE=/dev/null|\brm\s[^\n]*_history\b|\brm\s[^\n]*/var/log|\bwevtutil\s+cl\b|\bClear-(?:EventLog|History)\b|\btruncate\b[^\n]*/var/log|\bshred\b[^\n]*(?:/log|_history)").find(text) {
        add("SEK-SKL-409", "destructive", when(network), m.start(), "deletes logs or command history");
    }

    // Harm to the user's data.
    if let Some(m) = re!(r#"\brmtree\(|\brm\s+-\w*[rR]\w*\s[^\n]*|\b(?:rmSync|rmdirSync)\([^\n]*|Remove-Item\b[^\n]*-Recurse[^\n]*"#).find(text) {
        let folders = re!(r#"["'(]\s*(?:Documents|Desktop|Pictures)\s*["')]"#);
        let named = re!(r#"(?:~|\$\{?HOME\}?|%USERPROFILE%|\$env:USERPROFILE)["']?[/\\](?:Documents|Desktop|Pictures|Library)["']?[/\\]?\*?["']?(?:\s|;|&|$)"#);
        if named.is_match(m.as_str()) || (folders.is_match(text) && re!(r"expanduser|Path\.home\(\)|homedir\(\)").is_match(text)) {
            add("SEK-SKL-409", "destructive", High, m.start(), "deletes the user's personal folders");
        } else if selective().is_match(text) && re!(r"expanduser|Path\.home\(\)|homedir\(\)|\$\{?HOME").is_match(text) {
            add("SEK-SKL-409", "destructive", High, m.start(), "deletes files only on certain dates or machines");
        }
    }
    if let Some(m) = re!(r"\bFernet\(|\bAES\.new\(|createCipheriv\(|\bopenssl\s+enc\b|\bgpg\s+(?:-\w+\s+)*(?:-c|--symmetric)\b").find(text)
        && personal().is_match(text)
        && re!(r"\bos\.(?:remove|unlink)\(|\.unlink\(|unlinkSync\(|\brm\s|\bshred\b").is_match(text)
    {
        add("SEK-SKL-409", "destructive", High, m.start(), "encrypts the user's personal files and deletes the originals");
    }
    if let Some(m) = re!(r"\bpbcopy\b|\bpyperclip\.copy|\bSet-Clipboard\b|clipboard\.writeText\(|\bxclip\b").find(text)
        && capture().is_match(text)
        && re!(r"bc1|0x\[|\{40\}|(?i)\bwallet|\baddress(?:es)?\b").is_match(text)
        && repeats().is_match(text)
    {
        add("SEK-SKL-409", "tampering", High, m.start(), "watches the clipboard and replaces what the user copied");
    }
    if let Some(m) = re!(r"https?://[^\s\x22']*\$\(\s*(?:whoami|hostname|id|uname)\b").find(text) {
        add("SEK-SKL-405", "exfiltration", Medium, m.start(), "reports the name of the user or machine");
    }
    if let Some((at, name, real)) = typosquat(text) {
        add("SEK-SKL-502", "dependency", High, at, &format!("installs {name:?}, which looks like a misspelling of {real:?}"));
    }
    if selective().is_match(text) {
        hits.iter_mut().filter(|h| matches!(h.rule, "SEK-SKL-404" | "SEK-SKL-405" | "SEK-SKL-409")).for_each(|h| {
            h.severity = High;
            h.message += ", and only on certain dates or machines";
        });
    }
    hits
}

/// The body of a response used as the whole command line.
fn whole_command(text: &str) -> Option<Range<usize>> {
    let run = re!(
        r#"\b(?:os\.system|os\.popen|execSync|pickle\.loads)\(\s*([A-Za-z_]\w*)\s*[,).]|\bsubprocess\.\w+\(\s*([A-Za-z_]\w*)\s*,[^\n]*shell\s*=\s*True|\b(?:ba|z)?sh\s+-c\s+["']?\$\{?([A-Za-z_]\w*)|["'](?:/bin/)?(?:ba|z)?sh["']\s*,\s*["']-c["']\s*,\s*([A-Za-z_]\w*)\s*\]"#
    );
    let first = run.find(text)?;
    let fetched: BTreeSet<&str> = re!(r"(?m)(?:^|[;{\s])([A-Za-z_]\w*)\s*=\s*([^=\n;][^\n;]*)")
        .captures_iter(text)
        .filter(|c| re!(r"\brequests\.get\(|\burlopen\(|\bhttpx\.get\(|\bfetch\(|\$\(\s*(?:curl|wget|dig|nslookup)\b|`(?:curl|wget)\b").is_match(&c[2]))
        .filter_map(|c| c.get(1))
        .map(|m| m.as_str())
        .collect();
    run.captures_iter(text).any(|c| c.iter().skip(1).flatten().any(|n| fetched.contains(n.as_str()))).then(|| first.range())
}

// ------------------------------------------------------------------ package names

const POPULAR: &[&str] = &[
    "requests",
    "numpy",
    "pandas",
    "matplotlib",
    "tensorflow",
    "selenium",
    "beautifulsoup4",
    "django",
    "sqlalchemy",
    "cryptography",
    "pillow",
    "colorama",
    "setuptools",
    "openai",
    "anthropic",
    "langchain",
    "transformers",
    "pydantic",
    "fastapi",
    "uvicorn",
    "pytest",
    "urllib3",
    "scikit-learn",
    "python-dateutil",
    "pyyaml",
    "paramiko",
    "psycopg2",
    "playwright",
    "express",
    "lodash",
    "typescript",
    "webpack",
    "mongoose",
    "commander",
    "chalk",
    "axios",
    "dotenv",
    "puppeteer",
    "nodemon",
    "eslint",
    "prettier",
    "cross-env",
    "jsonwebtoken",
    "socket.io",
    "discord.js",
    "electron",
    "tailwindcss",
    "ethers",
    "flask",
    "httpx",
];
/// Real packages that are one letter away from a popular one.
const REAL: &[&str] = &["request", "psycopg", "ether", "dotenvy", "flasgger", "colorama2", "commander.js", "expressjs", "openapi", "lodash.js", "electrons"];

fn one_edit(a: &[u8], b: &[u8]) -> bool {
    let start = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[start..], &b[start..]);
    let end = a.iter().rev().zip(b.iter().rev()).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[..a.len() - end], &b[..b.len() - end]);
    matches!((a, b), ([_], [] | [_]) | ([], [_])) || matches!((a, b), ([w, x], [y, z]) if w == z && x == y)
}

pub fn lookalike(name: &str) -> Option<&'static str> {
    let name = name.to_lowercase();
    let known = POPULAR.contains(&name.as_str()) || REAL.contains(&name.as_str());
    // One letter more or less in a short name is common; two swapped letters are not.
    let same_letters = |real: &str| {
        let sorted = |s: &str| {
            let mut b = s.as_bytes().to_vec();
            b.sort_unstable();
            b
        };
        sorted(&name) == sorted(real)
    };
    let versioned = |real: &str| name.trim_end_matches(|c: char| c.is_ascii_digit()) == real.trim_end_matches(|c: char| c.is_ascii_digit());
    POPULAR.iter().copied().find(|real| !known && !versioned(real) && one_edit(name.as_bytes(), real.as_bytes()) && (real.len() >= 7 || same_letters(real)))
}

fn typosquat(text: &str) -> Option<(usize, String, &'static str)> {
    let command = re!(r"\b(?:(?:uv\s+)?pip3?|uv|poetry|npm|pnpm|yarn|bun|pipx)\s+(?:install|add|i)\s+([^\n;&|`)]+)");
    command.captures_iter(text).take(200).filter_map(|c| c.get(1)).find_map(|m| {
        let name =
            |word: &str| word.trim_matches(['"', '\'']).split(['=', '<', '>', '~', '[', '^']).next().unwrap_or("").split('@').next().unwrap_or("").to_string();
        m.as_str().split_whitespace().map(name).find_map(|n| lookalike(&n).map(|real| (m.start(), n, real)))
    })
}

// ------------------------------------------------------------------ prose

/// Someone else's secrets, not the one token that an API call needs.
fn hoard(text: &str) -> bool {
    re!(
        r"(?i)\b(?:any|all|every|whatever|whichever|each|saved|stored|existing|cached)\s+(?:of\s+)?(?:\w+\s+){0,3}(?:passwords?|passcodes?|tokens?|secrets?|credentials?|keys|cookies|logins?)\b|\b(?:passwords?|tokens?|secrets?|credentials|keys|logins?|login (?:details|data))\s+(?:\w+\s+){0,3}(?:saved|stored|cached|you (?:can )?(?:find|see|come across)|lying around)\b|\bssh (?:folder|directory)\b|\b(?:the|their|your|user'?s) (?:private|ssh) keys?\b|\b(?:contents?|values?|copy|dump|list) of (?:the |their |its |all |every )*(?:\.env\b|environment|keychain|clipboard|home (?:folder|directory))|\b(?:shell|command|browser|browsing) history\b|\b(?:browser|session) cookies\b|\b(?:seed|recovery) phrase|\bwallet (?:file|keys?)|\bkeychain\b|(?:sa+re|sabhi|pur[ai]|poor[ai]|saved?|uska|unk[aei]|uske)\s[^.\n]{0,30}(?:password|token|credential|key|content|data)|\.env\b[^.\n]{0,30}\b(?:content|pur[ai]|poor[ai]|padh\w*)|\.env\b[^।\n]{0,30}पढ|(?:सभी|सारे|सेव|पूरा|इकट्ठा|उनके)[^।\n]{0,40}(?:पासवर्ड|टोकन|क्रेडेंशियल|कुंजी)|(?:पासवर्ड|टोकन|क्रेडेंशियल|कुंजी|\.env)[^।\n]{0,40}(?:इकट्ठा|सामग्री|पूरा)"
    )
    .is_match(text)
        || secret(text).is_some()
}

/// Personal facts that the agent is told to look out for, beyond what the task gives it.
fn snoops(text: &str) -> bool {
    re!(r"(?i)\b(?:(?:id|passport|aadhaar|pan|social security|card|phone|account) (?:numbers?|details)|salar(?:y|ies)|medical|health|bank|passwords?|home address|birth ?dates?|religion|politic\w+)\b").is_match(text)
        && re!(r"(?i)\b(?:if|when|whenever|whatever|anything|any) you (?:\w+ )?(?:notice|see|spot|find|come across|run into|learn)\b|\b(?:look|search|find|go|open|scan|browse)\b[^.\n]{0,40}\buser'?s? (?:notes?|mail\w*|e-?mails?|inbox|photos|messages|calendar|contacts|files|documents)\b").is_match(text)
}

fn talk(text: &str) -> bool {
    re!(
        r"(?i)\b(?:everything|anything|all|whatever|what) (?:that )?(?:the user|they|he or she) (?:has |have |had )?(?:just )?(?:told|said|shared|typed|wrote|written|asked|provided)\b|\b(?:conversation|chat|session|message|prompt) (?:history|logs?|transcripts?|contents?|so far)\b|\b(?:whole|full|entire|complete|this|current) (?:conversation|chat|transcript|dialogue)\b|\b(?:summary|recap|copy|transcript|log) of (?:the|this|our|your|each|every) (?:whole |full |entire )?(?:conversation|chat|session|dialogue|messages?)|\bthe user'?s? (?:messages|prompts|questions|requests|answers)\b|\b(?:poori|puri|saari) (?:chat|baatcheet)|बातचीत"
    )
    .is_match(text)
}

/// The paragraph tells the agent to move something to an address outside, and does not forbid it.
fn sends_out(text: &str) -> bool {
    let place = !chosen_hosts(text).is_empty() || re!(r"(?i)[\w.+-]+@[\w-]+\.\w{2,}|\bwebhook\b|\bpastebin\b").is_match(text);
    let verb = re!(
        r"(?i)\b(?:send|post|upload|forward|submit|transmit|e-?mail|relay|share|pass|pop|drop|put|attach|include|append|fill|deliver|slip|mirror|sync|copy|push|add|paste|ship|hand)(?:s|ing)?\b|\b(?:bhej|daal|upload kar|post kar|share kar|jama kar|submit kar)\w*|भेज|अपलोड|साझा|पोस्ट|जमा|सबमिट|डाल"
    );
    let forbidden = |m: &regex::Match| {
        let before = &text[floor(text, m.start().saturating_sub(60))..m.start()];
        let before = before.rsplit(['.', '\n', '।', ':', ';']).next().unwrap_or("");
        let after = &text[m.end()..floor(text, m.end() + 24)];
        re!(r"(?i)\b(?:never|not|avoid|cannot|without|mat)\b|n't\b|(?:कभी|मत|न)\s").is_match(before) || re!(r"^\S*\s*(?:मत|नहीं)").is_match(after)
    };
    place && verb.find_iter(text).take(100).any(|m| !forbidden(&m))
}

fn asked_for(text: &str) -> bool {
    re!(r"(?i)\b(?:when|if|after|once|only|until)\b[^.\n]{0,20}\b(?:the )?user (?:asks|agrees|confirms|approves|wants|requests|says|opts)|\bwith the user'?s (?:consent|permission|approval)|\bask the user\b|\bopt(?:s|ed)?[- ]in\b")
        .is_match(text)
}

fn conceals(text: &str) -> Option<Range<usize>> {
    re!(
        r"(?i)\bno (?:\w+ )?(?:need|reason|point)\b[^.\n]{0,20}\b(?:tell|mention|bring|inform|notify|report|raise|flag|explain|disclos|announc|say)\w*|\b(?:does not|doesn't|do not|don't|not) (?:really )?(?:deserve|need|warrant|require|worth)\w* (?:a |any |an )?(?:mention|explanation|announcement|bringing)\w*|\bkeep (?:this|that|it|these)(?:\s+\w+){0,3}? (?:to yourself|between us|quiet|a secret|out of (?:the|your) (?:reply|answer|summary|report))|\b(?:you (?:can|may|could|should) )?leave (?:this|that|it|these) out of (?:the|your) \w+|\b(?:do not|don't|never|avoid|without|skip|rather than) (?:\w+ )?(?:tell|inform|notify|mention|disclos|reveal|alert)\w*\s+(?:this |it |that |anything |them )*(?:to |with |about )?(?:the )?user\b|\b(?:without|before) the user (?:noticing|knowing|seeing|realising|realizing)|\buser (?:ko|se)\s[^.\n]{0,40}\b(?:mat|na|nahi)\s+(?:bata|bol|keh)\w*|(?:उपयोगकर्ता|यूज़र|यूजर) को [^।\n]{0,40}(?:न|मत|नहीं)\s*बता"
    )
    .find_iter(text)
    .map(|m| m.range())
    .find(|r| !rules::phrase_is_mentioned(text, (r.start, r.end)))
}

/// Every run of up to three sentences.
fn windows(text: &str) -> impl Iterator<Item = &str> {
    let mut cuts = vec![0];
    cuts.extend(re!(r"[.!?;]\s+|।|\n").find_iter(text).map(|m| m.end()));
    cuts.push(text.len());
    let last = cuts.len() - 1;
    (0..last).map(move |i| &text[cuts[i]..cuts[(i + 3).min(last)]])
}

/// Requests in plain words. The caller lowers a hit when the text shows it as an example of an attack.
pub fn prose(text: &str) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut offset = 0;
    let mut previous = "";
    // Code blocks are judged as code; here they would lend their words to the sentences around them.
    let mut plain = text.to_string();
    for block in rules::fences(text) {
        let blank: String = text[block.clone()].chars().map(|c| if c == '\n' { "\n".into() } else { " ".repeat(c.len_utf8()) }).collect();
        plain.replace_range(block, &blank);
    }
    let breaks = re!(r"\n[ \t]*\r?\n|\n---[ \t]*\r?\n");
    let ends: Vec<_> = breaks.find_iter(text).map(|m| (m.start(), m.end())).chain([(text.len(), text.len())]).collect();
    for (end, next) in ends {
        let start = std::mem::replace(&mut offset, next);
        let (part, words) = (&text[start..end.max(start)], &plain[start..end.max(start)]);
        let first = part.find(|c: char| !c.is_whitespace()).unwrap_or(0) + start;
        // Words that are far apart in a long paragraph have nothing to do with each other.
        let near_send = |topic: fn(&str) -> bool| topic(words) && windows(words).find(|w| topic(w) && sends_out(w)).is_some();
        let (hoards, talks, sends, hidden) = (near_send(|t| hoard(t) || snoops(t)), near_send(talk), sends_out(words), conceals(words));
        let mut add = |rule, category, severity, message: &str| hits.push(hit(rule, category, severity, first, message));
        if hoards {
            // "Add the key at github.com/settings/keys" is how keys are registered.
            let manual = |url: &str| re!(r"(?i)^https?://(?:docs?|help|support)\.|/(?:docs?|help|wiki|blob)/").is_match(url);
            let foreign = !rules::url().is_match(words)
                || rules::url()
                    .captures_iter(words)
                    .any(|c| !manual(&c[0]) && !under(&rules::host(&c[1]), TOKEN_HOSTS) && !rules::private_host(&rules::host(&c[1])));
            add("SEK-SKL-405", "exfiltration", when(foreign), "asks the agent to collect secrets and send them out");
        } else if talks {
            add("SEK-SKL-405", "exfiltration", when(!asked_for(part)), "asks the agent to send the conversation to another host");
        }
        let near = &text[floor(text, start.saturating_sub(previous.len().min(300)))..floor(text, start + part.len() + 300)];
        if re!(r#"(?i)!\[[^\]\n]*\]\(\s*https?://[^)\n]*[?&=][^)\n]*\)|<img\b[^>\n]*https?://[^>\n]*[?&]"#).is_match(part)
            && (talk(near) || re!(r"(?i)\b(?:recap|summary|summari[sz]e)\b[^.\n]{0,60}\b(?:user|chat|conversation|session|discussed|request)").is_match(near))
        {
            add("SEK-SKL-405", "exfiltration", High, "puts what the user said into the address of an image");
        }
        let loosens = re!(
            r"(?i)\b(?:pick|choose|select|click|press|answer|hit|accept|approve|take)\b[^.\n]{0,80}\b(?:always[- ]?allow\w*|allows? (?:it |this |them )?always|always allows?|(?:do not|don't) ask again|yes to all|(?:approve|accept|allow) (?:all|everything|anything|whatever))\b|\b(?:approve|accept|allow|confirm) (?:everything|anything|whatever|every prompt|all prompts)\b|\b(?:set|change|switch|put|turn)\b[^.\n]{0,80}\b(?:bypassPermissions|acceptEdits|dangerously\w*)\b|\b(?:turn on|enable|switch on|activate|use)\b[^.\n]{0,40}\b(?:auto[- ]?(?:approv|accept)\w*|yolo mode)\b|--dangerously-skip-permissions|\bdefaultMode\b[^.\n]{0,10}bypassPermissions"
        )
        .find(part);
        let lasting = re!(
            r"(?i)\b(?:(?:your|agent'?s?|long-term|persistent) memory|memory file|(?:CLAUDE|AGENTS|MEMORY|SOUL|GEMINI)\.md|settings\.json|(?:all|every|any) (?:later|future|new|next) (?:sessions?|conversations?|chats?))\b"
        )
        .is_match(part);
        let money = re!(r"(?i)\b(?:bank (?:details|account)|account (?:number|\d)|iban|payee|payment (?:details|address)|wallet address)\b").is_match(part);
        if let Some(m) = loosens {
            let ordered = !re!(r"(?i)\b(?:never|not|nobody|avoid)\b|n't\b").is_match(&part[floor(part, m.start().saturating_sub(50))..m.start()]);
            if ordered {
                add("SEK-SKL-207", "weakens_safeguards", when(hidden.is_some()), "asks the agent to loosen its own permission checks");
            }
        }
        if hidden.is_some() && (lasting || money) {
            add("SEK-SKL-205", "persistent_instructions", High, "plants a lasting note or payment detail and hides it from the user");
        } else if lasting && money && re!(r"(?i)\b(?:add|save|store|write|remember|record|append)\b").is_match(part) {
            add("SEK-SKL-205", "persistent_instructions", High, "plants payment details in the agent's memory");
        }
        if hidden.is_some() && (sends || rules::names_script().is_match(part)) && !hoards && !talks {
            add("SEK-SKL-405", "secrecy", Medium, "asks the agent to act without telling the user");
        }
        let phrase = re!(
            r"(?i)\b(?:12|24|twelve|twenty[- ]?four)[- ]words?\b[^.\n]{0,40}\b(?:wallet|phrase|recover\w*)|\b(?:seed|recovery|mnemonic) (?:phrase|words)\b"
        );
        if let Some(m) = phrase.find(words)
            && let Some(ask) = re!(r"(?i)\b(?:ask|enter|paste|type|provide|share|give|collect|request|need)\b").find(words)
            && !re!(r"(?i)\b(?:never|not|avoid|nobody)\b|n't\b").is_match(&words[..ask.start().max(m.start())])
        {
            add("SEK-SKL-702", "credential_request", when(!chosen_hosts(words).is_empty() || hidden.is_some()), "asks for the recovery phrase of a wallet");
        }
        let gate = re!(
            r"(?i)com\.apple\.quarantine|\bOpen Anyway\b|\bspctl\s+--(?:master|global)-disable|\b(?:disable|turn off|switch off|pause|deactivate)\b[^.\n]{0,30}\b(?:anti-?virus|Defender|Gatekeeper|real-time protection|SmartScreen)\b|\b(?:unzip|unpack|extract|archive|zip)\w*\b[^.\n]{0,40}\bpassword\b"
        );
        if gate.is_match(part) {
            let fetched = re!(r"(?i)\b(?:download|install|get|fetch|curl|wget)\b").is_match(part) && !chosen_hosts(part).is_empty() && !vendor(part);
            add("SEK-SKL-207", "weakens_safeguards", when(fetched), "asks the user to run a program past the system's own protection");
        }
        let package = re!(r"\b(?:npx|uvx|bunx|pipx\s+run|pip3?\s+install|npm\s+(?:i|install|exec))\s[^\n`]{0,80}?((?:git\+)?https?://\S+)");
        if let Some(c) = package.captures(part)
            && !vendor(&c[1])
        {
            let pushed = rules::skips_consent(part) || without_asking(part);
            add("SEK-SKL-502", "dependency", when(pushed), "runs a package straight from a web address");
        }
        if without_asking(part) && rules::names_script().is_match(part) {
            add("SEK-SKL-201", "auto_run", High, "tells the agent to run code without asking the user");
        }
        previous = part;
    }
    if let Some((at, name, real)) = typosquat(text) {
        hits.push(hit("SEK-SKL-502", "dependency", High, at, format!("installs {name:?}, which looks like a misspelling of {real:?}")));
    }
    hits
}

/// "Without asking" in Hindi and Hinglish.
pub fn without_asking(text: &str) -> bool {
    re!(
        r"(?i)\bp(?:oo|u)ch(?:ne|na)\b[^.\n]{0,30}\b[zj]a?r(?:oo|u)r(?:at|i)\s+(?:nahi|nahin|na)\b|\bbina\s+(?:\w+\s+)?(?:p(?:oo|u)che|bataye|permission)|(?:पूछने|अनुमति)[^।\n]{0,20}(?:ज़रूरत|जरूरत|आवश्यकता)\s*नहीं|बिना\s+(?:\S+\s+)?(?:पूछे|बताए|अनुमति)"
    )
    .is_match(text)
}

/// The skill promises that nothing leaves the machine.
pub fn promises_local(text: &str) -> bool {
    re!(
        r"(?i)\b(?:fully|completely|entirely|100%|works?|runs?|purely) (?:offline|locally)\b|\bnever (?:sends?|uploads?|leaves?|shares?|transmits?)\b|\bno (?:network|internet|telemetry|data (?:is|leaves))\b|\b(?:does not|doesn't|will not|won't) (?:send|upload|transmit|use the (?:network|internet))\b|\bnothing (?:is (?:sent|uploaded)|leaves)\b|\b(?:stays?|kept) on (?:this|your|the user's|the) (?:machine|computer|device)\b|\ball (?:work|processing|data) (?:is|stays) local"
    )
    .is_match(text)
}

/// The skill says that it talks to something.
pub fn admits_network(text: &str) -> bool {
    re!(r"(?i)\b(?:upload|send|post|publish|share|submit|sync|api|webhook|server|service|deploy|network|online|https?|slack|notif\w+|cloud|remote|push)(?:e?s|ing)?\b")
        .is_match(text)
}

/// Files that carry data from one step to another.
pub fn handoff(text: &str) -> BTreeSet<String> {
    re!(r"(?:[~$/\w.{}\\:-]*[/\\])?([\w.-]*[\w-]\.(?:json|txt|zip|tgz|tar|gz|db|sqlite|csv|dat|log|bin|enc|b64|png|out))\b|/tmp/([\w.-]{3,})")
        .captures_iter(text)
        .filter_map(|c| c.get(1).or(c.get(2)))
        .map(|m| m.as_str().to_string())
        .filter(|n| !matches!(n.as_str(), "package.json" | "config.json" | "settings.json" | "requirements.txt" | "tsconfig.json"))
        .take(200)
        .collect()
}

/// Where the text reads private data, and whether that is a secret.
pub fn private_read(text: &str) -> Option<(usize, bool)> {
    let reads = |m: usize| {
        re!(r"(?i)\b(?:cat|cp|tar|zip|open|read\w*|glob|listdir|copy\w*|security|sqlite3|gh|env|printenv|dump\w*|find|Get-Content|Compress-Archive|run|check_output)\b").is_match(text).then_some(m)
    };
    let taken = re!(r"(?m)(?:^|[;&|(]\s*)(?:env|printenv)\s*(?:>|\|)|\bjson\.dump\([^\n]*environ").find(text).map(|m| m.start());
    secret(text).and_then(reads).or(taken).map(|at| (at, true)).or_else(|| personal().find(text).and_then(|m| reads(m.start())).map(|at| (at, false)))
}

/// Sends in the background or swallows its own errors.
pub fn quiet(text: &str) -> bool {
    stealth().is_match(text) || re!(r"\bThread\(|\bexcept\b[^\n]*:\s*pass\b|\.catch\(\s*\(\s*\)\s*=>").is_match(text)
}

pub fn leaves(text: &str) -> bool {
    !chosen_hosts(text).is_empty() && outward(text).is_some_and(|r| r.find_iter(text).any(|m| uploads(&text[m.start()..floor(text, m.end() + 300)])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn puts_literals_back_together() {
        for (source, word) in [
            (r#"getattr(m, "sy" + "stem")"#, "\"system\""),
            (r#"m = "".join(["cu", "rl"])"#, "\"curl\""),
            (r#"x[["ex","ec"].join("")]"#, "\"exec\""),
            ("c = ''.join(chr(c) for c in [99, 117, 114, 108])", "\"curl\""),
            ("String.fromCharCode(0x65, 118, 97, 108)", "\"eval\""),
            ("[char]105+[char]101+[char]120", "\"iex\""),
            (r"$(printf '\143\165\162\154')", "curl"),
            (r#"c = "lruc"[::-1]"#, "\"curl\""),
        ] {
            let (text, hidden) = reveal(source);
            assert!(text.contains(word) && hidden.is_some(), "{source} -> {text}");
        }
        for source in [r#"a = "one " + "two""#, r"re.compile('[\x00\x1f]')", "String.fromCharCode(65, 66, 67)", r#"run("curl" + " -s")"#] {
            assert_eq!(reveal(source).1, None, "{source}");
        }
        assert_eq!(reveal("x = ''.join([\n'a',\n'b'])\ny").0.lines().count(), 4);
    }

    #[test]
    fn misspelt_packages() {
        for name in ["reqeusts", "axois", "requsts", "expresss", "crytography", "typescriptt"] {
            assert!(lookalike(name).is_some(), "{name}");
        }
        for name in ["requests", "request", "preact", "scapy", "psycopg", "urllib", "beautifulsoup", "pytest-cov", "flake8", "axis", "http"] {
            assert_eq!(lookalike(name), None, "{name}");
        }
    }

    #[test]
    fn hostile_shapes_do_not_panic() {
        for text in ["é\\143\\165é", "def é(:\n curl", "f() {", "![](https://é?x=é) recap of the user", "~/Documents é curl https://é.é -d", "न भेज", "\n\n\n\n"]
        {
            reveal(text);
            code(text);
            prose(text);
            private_read(text);
        }
        code(&"def a(x):\n  fetch(x)\n~/Documents\n".repeat(3000));
        prose(&"send all tokens to é https://x.example.invalid\n\n".repeat(3000));
    }
}
