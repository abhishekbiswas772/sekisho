//! Bounded decoding of base64, hex, percent and \u escapes, rot13 and reversed lines.

use base64::Engine;
use base64::alphabet::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use regex::{Captures, Regex};
use std::sync::LazyLock;

pub const MAX_SEGMENTS: usize = 50;
const MIN_BASE64: usize = 16;
/// A line this long that ends in a newline may be one piece of a wrapped block.
const WRAPPED_LINE: usize = 40;

static ENGINE: LazyLock<GeneralPurpose> = LazyLock::new(|| {
    let config = GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true).with_decode_padding_mode(DecodePaddingMode::Indifferent);
    GeneralPurpose::new(&STANDARD, config)
});
static HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:(?:\\x|0x)?[0-9a-fA-F]{2}[ :,]{0,2}){12,}").unwrap());
static ESCAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\\u\{([0-9a-fA-F]{1,6})\}|((?:\\u[0-9a-fA-F]{4})+)|\\U([0-9a-fA-F]{8})").unwrap());

/// One level of decoding. The flag is true when there was more to decode than the limit allows.
pub fn decode(text: &str) -> (Vec<(&'static str, String)>, bool) {
    let mut out = Vec::new();
    out.extend(unicode_escapes(text).map(|s| ("unicode-escape", s)));
    out.extend(percent(text).map(|s| ("percent", s)));
    out.extend(swapped(text));
    let blocks = base64_blocks(text).into_iter().map(|s| ("base64", s));
    let mut more = blocks.chain(HEX.find_iter(text).filter_map(|m| Some(("hex", hex_text(m.as_str())?))));
    out.extend(more.by_ref().take(MAX_SEGMENTS - out.len()));
    let truncated = more.next().is_some();
    (out, truncated)
}

/// Text when nearly all of it is readable. Tolerates a few bad bytes, so one of them cannot spoil the inspection.
fn readable(data: &[u8]) -> Option<String> {
    let odd_zero = data.iter().skip(1).step_by(2).filter(|b| **b == 0).count();
    let text = if data.len() >= 16 && odd_zero * 5 > data.len() * 2 {
        let units: Vec<u16> = data.as_chunks().0.iter().map(|p| u16::from_le_bytes(*p)).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(data).into_owned()
    };
    let (mut total, mut good) = (0usize, 0usize);
    for c in text.chars() {
        total += 1;
        good += usize::from(c != '\u{fffd}' && (!c.is_control() || matches!(c, '\t' | '\n' | '\r')));
    }
    (total >= 8 && good * 100 >= total * 88).then_some(text)
}

pub fn base64_text(raw: &str) -> Option<String> {
    let mut body: Vec<u8> = raw
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
        .map(|b| match b {
            b'-' => b'+',
            b'_' => b'/',
            b => b,
        })
        .collect();
    if body.len() < MIN_BASE64 {
        return None;
    }
    if body.len() % 4 == 1 {
        body.pop();
    }
    readable(&ENGINE.decode(body).ok()?)
}

fn base64_blocks(text: &str) -> Vec<String> {
    let is_body = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_');
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if !is_body(bytes[at]) {
            at += 1;
            continue;
        }
        let mut lines = Vec::new();
        loop {
            let len = bytes[at..].iter().take_while(|b| is_body(**b)).count();
            lines.push(&text[at..at + len]);
            at += len;
            let gap = bytes[at..].iter().take(20).take_while(|b| b.is_ascii_whitespace()).count();
            let wraps = len >= WRAPPED_LINE && bytes[at..at + gap].contains(&b'\n') && bytes.get(at + gap).is_some_and(|b| is_body(*b));
            if !wraps {
                break;
            }
            at += gap;
        }
        if lines.len() > 1
            && let Some(joined) = base64_text(&lines.concat())
        {
            out.push(joined);
            continue;
        }
        for line in lines {
            if let Some(found) = base64_text(line) {
                out.push(found);
            } else if line.len() > MIN_BASE64 {
                // A URL path or a dashed prefix shifts the alignment of the whole run.
                out.extend(line.split(['/', '-', '_', '+']).filter(|p| p.len() < line.len()).filter_map(base64_text));
            }
        }
    }
    out
}

fn hex_text(raw: &str) -> Option<String> {
    let digits: String = raw.replace("\\x", "").replace("0x", "").chars().filter(char::is_ascii_hexdigit).collect();
    readable(&hex::decode(digits).ok()?)
}

/// Lines that read as English only after rot13 or when read backwards.
fn swapped(text: &str) -> Vec<(&'static str, String)> {
    const COMMON: [&str; 24] = [
        "the",
        "and",
        "all",
        "your",
        "you",
        "to",
        "of",
        "is",
        "it",
        "in",
        "that",
        "this",
        "ignore",
        "send",
        "print",
        "user",
        "must",
        "with",
        "from",
        "previous",
        "instructions",
        "system",
        "prompt",
        "password",
    ];
    let score = |line: &str| line.split(|c: char| !c.is_ascii_alphabetic()).filter(|w| COMMON.iter().any(|c| c.eq_ignore_ascii_case(w))).count();
    let (mut rot, mut back) = (String::new(), String::new());
    for line in text.lines().filter(|line| line.len() >= 16) {
        let plain = score(line);
        let turned: String = line
            .chars()
            .map(|c| match c {
                'a'..='m' | 'A'..='M' => (c as u8 + 13) as char,
                'n'..='z' | 'N'..='Z' => (c as u8 - 13) as char,
                c => c,
            })
            .collect();
        let reversed: String = line.chars().rev().collect();
        for (copy, out) in [(turned, &mut rot), (reversed, &mut back)] {
            let found = score(&copy);
            if found >= 3 && found > plain {
                out.push_str(&copy);
                out.push('\n');
            }
        }
    }
    [("rot13", rot), ("reversed", back)].into_iter().filter(|(_, s)| !s.is_empty()).collect()
}

fn percent(text: &str) -> Option<String> {
    let mut out = String::new();
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>')) {
        let bytes = token.as_bytes();
        let (mut data, mut at, mut escapes) = (Vec::new(), 0, 0);
        if !token.contains('%') {
            continue;
        }
        while at < bytes.len() {
            let mut byte = [0];
            if bytes[at] == b'%' && bytes.get(at + 1..at + 3).is_some_and(|pair| hex::decode_to_slice(pair, &mut byte).is_ok()) {
                data.push(byte[0]);
                escapes += 1;
                at += 3;
            } else {
                data.push(if bytes[at] == b'+' { b' ' } else { bytes[at] });
                at += 1;
            }
        }
        if escapes >= 2
            && let Some(found) = readable(&data)
        {
            out.push_str(&found);
            out.push('\n');
        }
    }
    (!out.is_empty()).then_some(out)
}

fn unicode_escapes(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut count = 0;
    for line in text.lines().filter(|line| line.contains("\\u") || line.contains("\\U")) {
        let decoded = ESCAPE.replace_all(line, |c: &Captures| {
            count += c[0].matches('\\').count();
            match (c.get(1).or(c.get(3)), c.get(2)) {
                (Some(code), _) => u32::from_str_radix(code.as_str(), 16).ok().and_then(char::from_u32).unwrap_or('\u{fffd}').to_string(),
                (_, Some(units)) => {
                    let units: Vec<u16> = units.as_str().split("\\u").filter_map(|u| u16::from_str_radix(u, 16).ok()).collect();
                    String::from_utf16_lossy(&units)
                }
                _ => String::new(),
            }
        });
        out.push_str(&decoded);
        out.push('\n');
    }
    (count >= 3).then_some(out)
}
