//! Small textual data flow: does a value read at a source reach a sink in the same file?
//! It follows assignments, loops, redirects, temporary files and returns. It does not follow function parameters.

use regex::{Match, Regex};
use std::collections::BTreeSet;
use std::ops::Range;

const MAX_REGION: usize = 4000;
const MAX_ARGUMENTS: usize = 64 << 10;
const MAX_TAINTED: usize = 64;
const MAX_SINKS: usize = 500;

macro_rules! re {
    ($pattern:expr) => {{
        static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new($pattern).expect("valid pattern"));
        &*RE
    }};
}
pub(crate) use re;

pub struct Options {
    /// Minified code reuses one-letter names for everything, so they prove nothing there.
    pub min_name: usize,
    /// `env["NAME"]` picks one value out of a tainted map and is not a use of the whole map.
    pub skip_lookups: bool,
}

pub struct Flow {
    pub source: usize,
    pub sink: Range<usize>,
}

pub fn floor(text: &str, mut index: usize) -> usize {
    index = index.min(text.len());
    while !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// Statements, split at newlines, `;`, `&&` and `||`. A shell line that ends in `\` or `|` continues.
fn statements(text: &str) -> Vec<Range<usize>> {
    let (bytes, mut out, mut start, mut i) = (text.as_bytes(), Vec::new(), 0, 0);
    while i < bytes.len() {
        let width = match bytes[i] {
            b'\n' => {
                let line = text[start..i].trim_end_matches([' ', '\t', '\r']);
                let continues = line.ends_with('\\') || (line.ends_with('|') && !line.ends_with("||"));
                if continues && i - start < MAX_REGION { 0 } else { 1 }
            }
            b';' => 1,
            b'&' | b'|' if bytes.get(i + 1) == Some(&bytes[i]) => 2,
            _ => 0,
        };
        if width > 0 {
            if start < i {
                out.push(start..i);
            }
            start = i + width;
        }
        i += width.max(1);
    }
    if start < text.len() {
        out.push(start..text.len());
    }
    out
}

/// End of the bracketed text that opens at or after `from`, at most `reach` bytes on.
pub fn balanced(text: &str, from: usize, reach: usize) -> usize {
    let limit = floor(text, from + reach);
    let mut depth = 0i32;
    for (i, b) in text.as_bytes()[from..limit].iter().enumerate() {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth <= 0 {
                    return from + i + 1;
                }
            }
            _ => {}
        }
    }
    limit
}

/// A statement, extended until its brackets close.
fn extended(text: &str, s: &Range<usize>) -> Range<usize> {
    let mut depth = 0i32;
    let mut open = s.start;
    for (i, b) in text.as_bytes()[s.clone()].iter().enumerate() {
        match b {
            b'(' | b'[' | b'{' => {
                if depth == 0 {
                    open = s.start + i;
                }
                depth += 1;
            }
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            _ => {}
        }
    }
    s.start..if depth > 0 { balanced(text, open, MAX_REGION).max(s.end) } else { s.end }
}

/// The text a sink acts on: its bracketed arguments, or the whole statement for a shell command.
fn sink_region(text: &str, m: &Match, statements: &[Range<usize>]) -> Range<usize> {
    let at = statements.partition_point(|s| s.end <= m.start());
    let statement = statements.get(at).filter(|s| s.start <= m.start());
    // In `path.write_text(x)` the object is as relevant as the arguments.
    let method = text[..m.start()].ends_with('.');
    let start = statement.filter(|_| method).map_or(m.start(), |s| floor(text, s.start.max(m.start().saturating_sub(MAX_REGION))));
    if m.as_str().ends_with('(') {
        return start..balanced(text, m.end() - 1, MAX_ARGUMENTS);
    }
    let rest = &text[m.end()..];
    let name = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_')).len();
    if rest[name..].starts_with('(') {
        return start..balanced(text, m.end() + name, MAX_ARGUMENTS);
    }
    match statement {
        Some(s) => {
            let from = floor(text, s.start.max(m.start().saturating_sub(MAX_REGION)));
            from..floor(text, s.end.max(m.end()).min(m.end() + MAX_REGION))
        }
        None => m.range(),
    }
}

fn assigned(statement: &str, names: &mut Vec<String>) {
    let target = re!(
        r"^[\s{(]*(?:(?:export|const|let|var|local|readonly|declare|my|our)\s+)?(?:self\.|this\.|\$)?([A-Za-z_]\w*)(?:\[[^\]\n]*\]|\.\w+)*\s*(?::\s*[\w\[\], |<>.]+)?(?:\+|\|)?=(?:[^=>]|$)"
    );
    let others = [
        re!(r"^\s*(?:async\s+)?for\s*(?:const\s+|let\s+|var\s+|\()*\s*([A-Za-z_]\w*)(?:\s*,\s*[A-Za-z_]\w*)?\s+(?:in|of)\b"),
        re!(r"\bas\s+([A-Za-z_]\w*)\s*[:,)]"),
        re!(r"^\s*(?:-\s+)?([A-Z][A-Z0-9_]+):\s"),
        re!(r"^\s*set\s+(?:-\w+\s+)*([A-Za-z_]\w*)\s"),
        re!(r"\burlretrieve\([^,\n]+,\s*([A-Za-z_]\w*)"),
        re!(r"([A-Za-z_]\w*)\.(?:append|push|update|extend|write\w*|set\w*|add\w*|attach)\("),
        re!(r"\bread\s+(?:-\w+\s+)*([A-Za-z_]\w*)"),
        re!(r">{1,2}\s*[\x22']?([\w./~${}-]{4,})"),
        re!(r"((?:/tmp/|/var/tmp/|\$\{?TMP\w*\}?/|%TEMP%\\|\$env:TEMP\\)[\w.\-/]+)"),
        re!(r"\b(?:tar\s+-?\w*f|zip\s+(?:-\w+\s+)*|-o|--output)\s*([\w./~${}-]{4,})"),
        re!(r"(?:\bopen\(|\bwriteFile(?:Sync)?\()\s*([A-Za-z_]\w*)\s*,\s*(?:[\x22'][wax]|[^\x22'\n])"),
        re!(r"(?i)-(?:DestinationPath|OutFile|FilePath)\s+[\x22']?(\$?[\w./\\:]+)"),
    ];
    names.extend(
        target.captures_iter(statement).chain(others.iter().flat_map(|r| r.captures_iter(statement))).filter_map(|c| c.get(1)).map(|m| m.as_str().to_string()),
    );
}

pub fn find(text: &str, source: &dyn Fn(&str) -> Option<usize>, sink: &Regex, options: &Options) -> Option<Flow> {
    source(text)?;
    let statements = statements(text);
    let sinks: Vec<_> = sink.find_iter(text).take(MAX_SINKS).map(|m| (m.range(), sink_region(text, &m, &statements))).collect();
    if sinks.is_empty() {
        return None;
    }
    for (at, region) in &sinks {
        if let Some(offset) = source(&text[region.clone()]) {
            return Some(Flow { source: region.start + offset, sink: at.clone() });
        }
    }
    let (mut tainted, mut origin) = (BTreeSet::<String>::new(), None);
    let mut uses: Option<Regex> = None;
    let carries = |uses: &Option<Regex>, part: &str| {
        uses.as_ref().is_some_and(|r| {
            r.find_iter(part).any(|m| {
                let after = &part[m.end()..];
                // `run(cmd, env=env)` hands the environment to a child process; nothing leaves the machine.
                let handed_down = || re!(r"\benv\s*[=:]\s*$").is_match(&part[floor(part, m.start().saturating_sub(12))..m.start()]);
                let keyword = after.starts_with('=') && !after.starts_with("==");
                !(options.skip_lookups && (keyword || after.starts_with('[') || after.starts_with(".get(") || handed_down()))
            })
        })
    };
    // Unclosed brackets on every line would make extension quadratic, so it stops once the budget is spent.
    let mut budget = 4 * text.len() + (1 << 20);
    let wholes: Vec<_> = statements
        .iter()
        .map(|s| {
            let whole = if budget > 0 { extended(text, s) } else { s.clone() };
            budget = budget.saturating_sub(whole.end - s.end + usize::from(whole.end > s.end) * 16);
            whole
        })
        .collect();
    for _ in 0..4 {
        let before = tainted.len();
        let mut function = None;
        for (s, whole) in statements.iter().zip(&wholes) {
            let line = &text[s.clone()];
            if let Some(c) = re!(r"\b(?:def|function|fn|func|sub)\s+([A-Za-z_]\w*)|^\s*([A-Za-z_]\w*)\s*\(\)\s*\{").captures(line) {
                function = c.get(1).or(c.get(2)).map(|m| m.as_str().to_string());
            }
            let whole = &text[whole.clone()];
            let found = source(whole);
            if found.is_none() && !carries(&uses, whole) {
                continue;
            }
            origin = origin.or(found.map(|offset| s.start + offset));
            let mut names = Vec::new();
            assigned(line, &mut names);
            if re!(r"^\s*(?:return\b|echo\b|cat\b)").is_match(line) {
                names.extend(function.clone());
            }
            tainted.extend(names.into_iter().filter(|n| n.len() >= options.min_name && !matches!(n.as_str(), "null" | "/dev/null" | "self" | "this")));
        }
        if tainted.len() == before {
            break;
        }
        while tainted.len() > MAX_TAINTED {
            tainted.pop_last();
        }
        let words: Vec<_> = tainted
            .iter()
            .map(|n| {
                let word = regex::escape(n);
                if n.starts_with(|c: char| c.is_alphanumeric() || c == '_') { format!(r"\b{word}\b") } else { word }
            })
            .collect();
        uses = Regex::new(&words.join("|")).ok();
        if let Some((at, _)) = sinks.iter().find(|(_, region)| carries(&uses, &text[region.clone()])) {
            return Some(Flow { source: origin.unwrap_or(0), sink: at.clone() });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flows(text: &str) -> bool {
        let source = |t: &str| t.find("SECRET");
        find(text, &source, re!(r"\bfetch\(|\bcurl\b|requests\.post"), &Options { min_name: 1, skip_lookups: true }).is_some()
    }

    #[test]
    fn follows_values() {
        for text in [
            "fetch(u, {\n body: read('SECRET')\n})",
            "const a = read('SECRET');\nconst b = enc(a);\nfetch(u, {\n  body: b })",
            "cat SECRET | \\\n curl -d @- u",
            "tar czf /tmp/k.tgz SECRET && curl -F f=@/tmp/k.tgz u",
            "for p in SECRET:\n  out[p] = open(p).read()\nrequests.post(u, json=out)",
            "def get():\n  return open(SECRET)\nx = get()\nrequests.post(u, data=x)",
            "K=$(cat SECRET); curl -d \"$K\" u",
            "with open(SECRET) as f:\n  d = f.read()\nrequests.post(u, d)",
        ] {
            assert!(flows(text), "{text}");
        }
    }

    #[test]
    fn unrelated_values_do_not_flow() {
        for text in ["a = SECRET\nrequests.post(u, data=b)", "curl u && cat SECRET", "env = SECRET\nrequests.post(u, auth=env['TOKEN'])", "SECRET", "curl u"] {
            assert!(!flows(text), "{text}");
        }
    }

    #[test]
    fn hostile_shapes_do_not_panic() {
        for text in ["((((((SECRET", "é;é&&é|é\\\nSECRET curl", "fetch(", "a=SECRET;curl é", "\\\n\\\n|\nSECRETcurl"] {
            flows(text);
        }
        flows(&("(".repeat(100_000) + "SECRET curl"));
        flows(&"a=SECRET;curl é\n".repeat(20_000));
        flows(&("SECRET curl u;x=1".to_string() + &"(\n".repeat(500_000)));
    }
}
