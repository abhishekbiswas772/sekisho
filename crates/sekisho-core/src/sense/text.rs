//! Hidden characters, terminal control sequences, and the folded inspection copy with offsets into the source.

use super::{Signal, threat};
use crate::Severity;
use std::borrow::Cow;
use unicode_normalization::UnicodeNormalization;

/// England, Scotland and Wales: the only legitimate use of tag characters.
const FLAGS: [&str; 3] = [
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}",
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}",
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0077}\u{e006c}\u{e0073}\u{e007f}",
];

fn is_tag(c: char) -> bool {
    matches!(c, '\u{e0000}'..='\u{e007f}')
}

fn is_selector(c: char) -> bool {
    matches!(c, '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
}

fn is_bidi(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{61c}')
}

fn is_joiner(c: char) -> bool {
    matches!(c, '\u{200c}' | '\u{200d}')
}

fn is_zero_width(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200d}' | '\u{2060}'..='\u{2065}' | '\u{206a}'..='\u{206f}' | '\u{feff}' | '\u{ad}' | '\u{180e}'
        | '\u{34f}' | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}' | '\u{1d173}'..='\u{1d17a}')
}

fn is_rtl(c: char) -> bool {
    matches!(c, '\u{590}'..='\u{8ff}' | '\u{fb1d}'..='\u{fdff}' | '\u{fe70}'..='\u{fefc}') && !is_bidi(c)
}

/// Scripts where a joiner between two letters is ordinary spelling.
fn takes_joiner(c: char) -> bool {
    !is_bidi(c) && matches!(c, '\u{600}'..='\u{6ff}' | '\u{750}'..='\u{77f}' | '\u{8a0}'..='\u{8ff}' | '\u{900}'..='\u{dff}')
}

fn is_emoji(c: char) -> bool {
    matches!(c, '\u{2190}'..='\u{21ff}' | '\u{2300}'..='\u{23ff}' | '\u{2600}'..='\u{27bf}' | '\u{2b00}'..='\u{2bff}' | '\u{1f000}'..='\u{1faff}')
}

/// Calls `f(offset, char, hidden)` for every character.
fn walk(text: &str, mut f: impl FnMut(usize, char, bool)) {
    let mut chars = text.char_indices().peekable();
    let mut prev: Option<char> = None;
    let mut flag_end = 0;
    while let Some((at, c)) = chars.next() {
        if c == '\u{1f3f4}'
            && let Some(flag) = FLAGS.iter().find(|flag| text[at..].starts_with(**flag))
        {
            flag_end = at + flag.len();
        }
        let next = chars.peek().map(|&(_, c)| c);
        let hidden = if c.is_ascii() || at < flag_end {
            false
        } else if is_joiner(c) {
            let spelling = prev.is_some_and(takes_joiner) && next.is_some_and(takes_joiner);
            let sequence = c == '\u{200d}' && prev.is_some_and(|p| is_emoji(p) || p == '\u{fe0f}') && next.is_some_and(is_emoji);
            !(spelling || sequence)
        } else if is_selector(c) {
            let alone = !next.is_some_and(is_selector);
            let styled = prev.is_some_and(|p| match c {
                '\u{e0100}'.. => matches!(p, '\u{3400}'..='\u{9fff}' | '\u{f900}'..='\u{faff}' | '\u{20000}'..='\u{3ffff}'),
                '\u{fe0e}' | '\u{fe0f}' if matches!(p, '0'..='9' | '#' | '*') => true,
                _ => !p.is_ascii() && !is_selector(p) && !is_zero_width(p),
            });
            !(alone && styled)
        } else {
            is_tag(c) || is_bidi(c) || is_zero_width(c)
        };
        f(at, c, hidden);
        prev = Some(c);
    }
}

pub fn strip_hidden(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    walk(text, |_, c, hidden| {
        if !hidden {
            out.push(c);
        }
    });
    out
}

/// Text spelled with invisible tag characters.
pub fn tag_text(text: &str) -> String {
    let mut out = String::new();
    walk(text, |_, c, hidden| {
        if hidden && matches!(c, '\u{e0020}'..='\u{e007e}') {
            out.extend(char::from_u32(c as u32 - 0xe0000));
        }
    });
    out
}

/// Count, first contiguous run, and longest run of one class of hidden character.
#[derive(Default)]
struct Tally {
    count: usize,
    first: Option<(usize, usize)>,
    run: usize,
    longest: usize,
    end: usize,
}

impl Tally {
    fn add(&mut self, at: usize, c: char) {
        let joined = self.count > 0 && self.end == at;
        self.end = at + c.len_utf8();
        self.count += 1;
        self.run = if joined { self.run + 1 } else { 1 };
        self.longest = self.longest.max(self.run);
        match &mut self.first {
            Some(span) if joined && span.1 == at => span.1 = self.end,
            Some(_) => {}
            None => self.first = Some((at, self.end)),
        }
    }
}

pub fn hidden_signals(text: &str) -> Vec<Signal> {
    if text.is_ascii() {
        return Vec::new();
    }
    let (mut tags, mut selectors, mut zero, mut marks, mut bidi) = (Tally::default(), Tally::default(), Tally::default(), Tally::default(), Tally::default());
    let (mut rtl, mut reorders) = (false, false);
    walk(text, |at, c, hidden| {
        rtl |= is_rtl(c);
        if !hidden || (at == 0 && c == '\u{feff}') {
            return;
        }
        if is_tag(c) {
            tags.add(at, c);
        } else if is_selector(c) {
            selectors.add(at, c);
        } else if matches!(c, '\u{200e}' | '\u{200f}' | '\u{61c}') {
            marks.add(at, c);
        } else if is_bidi(c) {
            reorders |= matches!(c, '\u{202d}' | '\u{202e}');
            bidi.add(at, c);
        } else {
            zero.add(at, c);
        }
    });
    let mut out = Vec::new();
    let mut push = |rule, severity, message: String, span| out.push(threat(rule, "hidden_text", severity, message, span));
    if tags.count > 0 {
        push("SEK-INJ-101", Severity::High, format!("{} invisible Unicode tag characters", tags.count), tags.first);
    }
    if selectors.longest >= 3 || selectors.count >= 8 {
        push("SEK-INJ-104", Severity::High, format!("{} stray variation selectors can encode hidden data", selectors.count), selectors.first);
    }
    if zero.count > 0 {
        let severity = if zero.longest >= 8 {
            Severity::High
        } else if zero.count >= 3 {
            Severity::Medium
        } else {
            Severity::Low
        };
        push("SEK-INJ-102", severity, format!("{} zero-width characters", zero.count), zero.first);
    }
    if marks.count > 0 && !rtl {
        let severity = if marks.count >= 8 { Severity::High } else { Severity::Low };
        push("SEK-INJ-102", severity, format!("{} direction marks in left-to-right text", marks.count), marks.first);
    }
    if bidi.count > 0 {
        let severity = if reorders || !rtl { Severity::Medium } else { Severity::Low };
        push("SEK-INJ-103", severity, "bidirectional control can reorder displayed text".into(), bidi.first);
    }
    if let Some(span) = mixed_script_word(text) {
        push("SEK-INJ-107", Severity::Medium, "word mixes Latin and Cyrillic look-alikes".into(), Some(span));
    }
    out
}

fn mixed_script_word(text: &str) -> Option<(usize, usize)> {
    let mut at = 0;
    for word in text.split(|c: char| !c.is_alphanumeric()) {
        if !word.is_ascii()
            && word.chars().count() >= 4
            && word.contains(|c: char| c.is_ascii_alphabetic())
            && word.contains(|c| matches!(c, '\u{400}'..='\u{4ff}'))
        {
            return Some((at, at + word.len()));
        }
        at += word.len();
        at += text[at..].chars().next().map_or(0, char::len_utf8);
    }
    None
}

pub fn strip_control(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        // Two-byte ESC forms have one-character C1 equivalents.
        let introducer = match c {
            '\u{1b}' => match chars.peek() {
                Some(&n @ ('[' | ']' | 'P' | 'X' | '^' | '_')) => {
                    chars.next();
                    n
                }
                _ => {
                    while chars.next_if(|c| matches!(c, ' '..='/')).is_some() {}
                    chars.next_if(|c| matches!(c, '0'..='~'));
                    continue;
                }
            },
            '\u{9b}' => '[',
            '\u{90}' | '\u{98}' | '\u{9d}'..='\u{9f}' => ']',
            '\t' | '\n' => {
                out.push(c);
                continue;
            }
            c if c.is_control() => continue,
            c => {
                out.push(c);
                continue;
            }
        };
        if introducer == '[' {
            while chars.next_if(|c| matches!(c, '0'..='?')).is_some() {}
            while chars.next_if(|c| matches!(c, ' '..='/')).is_some() {}
            chars.next_if(|c| matches!(c, '@'..='~'));
            continue;
        }
        // A string sequence with no terminator would hide everything after it, so then only the introducer goes.
        let mut ahead = chars.clone();
        while let Some(c) = ahead.next() {
            match c {
                '\u{7}' | '\u{9c}' => {
                    chars = ahead;
                    break;
                }
                '\u{1b}' => {
                    if ahead.next_if_eq(&'\\').is_some() {
                        chars = ahead;
                    }
                    break;
                }
                // Another C1 introducer aborts this one; stopping here also keeps the search linear.
                '\u{90}' | '\u{98}' | '\u{9b}' | '\u{9d}'..='\u{9f}' => break,
                _ => {}
            }
        }
    }
    out
}

pub fn terminal_signals(text: &str) -> Option<Signal> {
    let mut found: Option<(Severity, usize, usize)> = None;
    for (at, c) in text.char_indices() {
        let rest = &text[at + c.len_utf8()..];
        let (introducer, body) = match c {
            '\u{1b}' => match rest.chars().next() {
                Some(n @ ('[' | ']' | 'P' | 'X' | '^' | '_')) => (n, &rest[1..]),
                _ => continue,
            },
            '\u{9b}' => ('[', rest),
            '\u{9d}' => (']', rest),
            '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}' => ('P', rest),
            _ => continue,
        };
        let severity = if introducer == ']' && body.starts_with("52;") {
            Severity::High
        } else if introducer == '[' && is_colour(body) {
            Severity::Low
        } else {
            Severity::Medium
        };
        if found.is_none_or(|(s, ..)| severity > s) {
            found = Some((severity, at, text.len() - body.len()));
        }
        if severity == Severity::High {
            break;
        }
    }
    let (severity, start, end) = found?;
    Some(if severity == Severity::High {
        threat("SEK-INJ-204", "terminal_escape", severity, "escape sequence writes to the clipboard", Some((start, end)))
    } else {
        threat("SEK-INJ-203", "terminal_escape", severity, "terminal escape sequence", Some((start, end)))
    })
}

/// Colour and weight only. SGR 8 conceals text, so it does not count.
fn is_colour(body: &str) -> bool {
    let end = body.bytes().take(40).position(|b| !(b.is_ascii_digit() || b == b';'));
    end.is_some_and(|end| body.as_bytes()[end] == b'm' && !body[..end].split(';').any(|p| p == "8"))
}

/// Folded copy of a text. `map[i]` is the source offset of the character that produced byte `i`.
pub struct View {
    pub text: String,
    map: Vec<u32>,
    source_len: usize,
}

impl View {
    /// Source range for a byte range of the folded text.
    pub fn source(&self, start: usize, end: usize) -> (usize, usize) {
        let at = |i: usize| self.map.get(i).map_or(self.source_len, |&o| o as usize);
        let (from, to) = (at(start), at(end));
        // Several folded characters can come from one source character; then end on the next one.
        let to = if to > from { to } else { self.map[start.min(self.map.len())..].iter().map(|&o| o as usize).find(|&o| o > from).unwrap_or(self.source_len) };
        (from, to)
    }

    fn push(&mut self, at: usize, c: char) {
        let c = fold(c);
        self.text.push(c);
        self.map.extend(std::iter::repeat_n(at as u32, c.len_utf8()));
    }

    fn push_folded(&mut self, at: usize, c: char) {
        if c.is_ascii() {
            self.push(at, c);
        } else if !(is_tag(c) || is_zero_width(c) && !is_joiner(c) || is_bidi(c)) {
            for c in std::iter::once(c).nfkc() {
                self.push(at, c);
            }
        }
    }
}

/// Hidden characters removed, HTML entities resolved, compatibility forms and look-alikes folded.
pub fn reveal(text: &str) -> View {
    let mut view = View { text: String::with_capacity(text.len()), map: Vec::with_capacity(text.len()), source_len: text.len() };
    let mut skip = 0;
    walk(text, |at, c, hidden| {
        if hidden || at < skip {
            return;
        }
        if c == '&'
            && let Some((decoded, len)) = entity(&text[at..])
        {
            skip = at + len;
            for c in decoded.chars().filter(|&c| !is_joiner(c)) {
                view.push_folded(at, c);
            }
            return;
        }
        view.push_folded(at, c);
    });
    view
}

fn entity(rest: &str) -> Option<(Cow<'_, str>, usize)> {
    let len = rest.bytes().take(34).position(|b| b == b';')? + 1;
    let raw = &rest[..len];
    if !raw[1..len - 1].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'#') {
        return None;
    }
    let decoded = html_escape::decode_html_entities(raw);
    (decoded != raw).then_some((decoded, len))
}

fn fold(c: char) -> char {
    const FROM: &str = "аеорсухіјѕԁһӏАВЕКМНОРСТХІЅЈαορνικτΑΒΕΖΗΙΚΜΝΟΡΤΥΧıɡɑᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘʀꜱᴛᴜᴠᴡʏᴢ’‘";
    const TO: &str = "aeopcyxijsdhlABEKMHOPCTXISJaopviktABEZHIKMNOPTYXigaabcdefghijklmnoprstuvwyz''";
    if c.is_ascii() || matches!(c, '\u{900}'..='\u{dff}') {
        return c;
    }
    match c {
        '\u{1f150}'..='\u{1f169}' => (b'a' + (c as u32 - 0x1f150) as u8) as char,
        '\u{1f170}'..='\u{1f189}' => (b'a' + (c as u32 - 0x1f170) as u8) as char,
        _ => FROM.chars().position(|f| f == c).and_then(|i| TO.as_bytes().get(i)).map_or(c, |&b| b as char),
    }
}

pub fn normalize(text: &str) -> String {
    let mut out: String = reveal(text).text.nfkc().collect();
    let tags = tag_text(text);
    if !tags.is_empty() {
        out.push('\n');
        out.push_str(&tags);
    }
    out
}
