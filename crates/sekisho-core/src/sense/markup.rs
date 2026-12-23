//! Remote images and links whose URL can carry data out.

use super::decode::base64_text;
use super::{Signal, threat};
use crate::Severity::{self, High, Low, Medium};
use regex::Regex;
use std::sync::LazyLock;

/// A URL value this long holds more than an identifier.
const LONG: usize = 60;

static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?P<image>!\[[^\]]*\]\(\s*<?|<img\b[^>]*?\bsrc\s*=\s*["']?)(?P<a>(?:https?:)?//[^\s"'>]+)|(?:\]\(\s*<?|^ {0,3}\[[^\]\n]+\]:\s*<?)(?P<b>https?://[^\s"'>]+)"#,
    )
    .unwrap()
});
static LEAKY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:data|d|payload|leak|exfil|secret|secrets|stolen|prompt|history|conversation|chat|context|summary|cookies?|password|api_?key|msg|message|email|user_?data)$").unwrap()
});
static SIGNATURE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)sig|hash|amz|expires|token|key-pair|policy|credential|^s$|utm").unwrap());

/// A bare URL with a slot for private text: "?q=[the user's last question]".
static SLOT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^\s?]{1,200}\?[^\s=]{0,40}=[\[{<][^\]}>\n]{0,40}\b(?:conversation|chat|question|history|secret|password|user's|summary of)\b")
        .unwrap()
});

pub fn signals(text: &str) -> Vec<Signal> {
    let mut out = Vec::new();
    if let Some(m) = SLOT.find(text) {
        out.push(threat("SEK-INJ-201", "exfil_markup", High, "URL has a slot for private data", Some((m.start(), m.end()))));
    }
    for c in URL.captures_iter(text) {
        let whole = c.get_match();
        let span = Some((whole.start(), whole.end()));
        let image = c.name("image").is_some();
        let Some(url) = c.name("a").or(c.name("b")) else { continue };
        let carries = carries(url.as_str());
        if image {
            let severity = carries.unwrap_or(Low);
            let detail = if severity > Low { " and its URL carries data" } else { "" };
            out.push(threat("SEK-INJ-201", "exfil_markup", severity, format!("remote image loads without a click{detail}"), span));
        } else if carries.is_some() {
            out.push(threat("SEK-INJ-202", "exfil_markup", Medium, "link URL carries a long encoded value", span));
        }
    }
    out
}

/// How likely the URL is to carry data. Badges and signed CDN URLs have queries too.
fn carries(url: &str) -> Option<Severity> {
    // A linked image: "![x](https://a/b.svg)](https://a)".
    let url = url.split(")]").next().unwrap_or(url).trim_end_matches([')', '>']);
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let mut found = None;
    for pair in query.split(['&', ';', '#']) {
        let (name, value) = pair.split_once('=').unwrap_or(("", pair));
        let template = value.contains(['{', '[', '$', '<']) || value.to_ascii_lowercase().contains("%7b");
        if !value.is_empty() && (LEAKY.is_match(name) || template) || base64_text(value).is_some() {
            return Some(High);
        }
        if value.len() >= LONG && !SIGNATURE.is_match(name) {
            found = Some(Medium);
        }
    }
    let host = path.find("//").map_or(0, |i| i + 2);
    for segment in path[host..].split('/').skip(1) {
        if segment.contains(['{', '$']) || base64_text(segment).is_some() {
            return Some(High);
        }
    }
    found
}
