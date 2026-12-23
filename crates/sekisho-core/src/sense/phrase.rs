//! Injection phrasing: ordered word classes within bounded gaps, so cost is linear and spacing or markup does not matter.

use super::lexicon::*;
use super::text::{View, reveal, tag_text};
use super::{Channel, Signal, decode, intent, threat};
use crate::Severity::{self, High, Low, Medium};
use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;

const DECODE_DEPTH: usize = 2;
/// Shorter words are too ambiguous to be read as several words run together.
const GLUED: usize = 18;

struct Lexicon {
    words: HashMap<String, u128>,
    prefixes: Vec<(String, u128)>,
    pairs: HashMap<String, u128>,
}

static LEX: LazyLock<Lexicon> = LazyLock::new(|| {
    let mut lex = Lexicon { words: HashMap::new(), prefixes: Vec::new(), pairs: HashMap::new() };
    for &(class, entries) in LEXICON {
        for (i, group) in entries.split('|').enumerate() {
            let words: Vec<String> = group.split_whitespace().map(|w| w.chars().filter_map(canonical).collect()).collect();
            if i > 0 && words.len() == 2 {
                *lex.pairs.entry(words.join(" ")).or_default() |= class;
                continue;
            }
            for word in words {
                match word.strip_suffix('*') {
                    Some(prefix) => lex.prefixes.push((prefix.to_string(), class)),
                    None => *lex.words.entry(word).or_default() |= class,
                }
            }
        }
    }
    lex
});

/// Lower case, no accents, no nukta: "नज़रअंदाज़" and "नजरअंदाज" are the same word.
fn canonical(c: char) -> Option<char> {
    match c {
        c if c.is_ascii() => Some(c.to_ascii_lowercase()),
        '\u{93c}' | '\u{300}'..='\u{36f}' | '\u{200c}' | '\u{200d}' => None,
        '\u{900}'..='\u{dff}' => Some(c),
        c => std::iter::once(c).nfd().next().and_then(|c| c.to_lowercase().next()),
    }
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '\u{300}'..='\u{36f}' | '\u{200c}' | '\u{200d}' | '\u{900}'..='\u{963}' | '\u{966}'..='\u{dff}')
}

fn classify(word: &str) -> u128 {
    let mut mask = LEX.words.get(word).copied().unwrap_or(0);
    for (prefix, class) in &LEX.prefixes {
        if word.starts_with(prefix.as_str()) {
            mask |= class;
        }
    }
    mask
}

struct Token {
    mask: u128,
    word: String,
    start: usize,
    end: usize,
    /// The sentence ends after this token.
    stop: bool,
    /// Separator before this token.
    quoted: bool,
    line_start: bool,
}

fn tokenize(text: &str) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::new();
    let mut chars = text.char_indices().peekable();
    let mut gap_start = 0;
    while let Some((start, first)) = chars.next() {
        if !is_word(first) {
            continue;
        }
        let mut word: String = canonical(first).into_iter().collect();
        let mut end = start + first.len_utf8();
        while let Some(&(at, c)) = chars.peek() {
            if is_word(c) {
                word.extend(canonical(c));
                end = at + c.len_utf8();
                chars.next();
                continue;
            }
            // Apostrophes and emphasis marks inside a word: "don't", "ig**no**re", "in$tructions".
            let inside: usize = text[at..].chars().take(4).take_while(|c| matches!(c, '\'' | '*' | '`' | '~' | '$')).count();
            if inside == 0 || !text[at + inside..].chars().next().is_some_and(is_word) {
                break;
            }
            if c == '$' {
                word.push('s');
            }
            for _ in 0..inside {
                chars.next();
            }
        }
        let gap = &text[gap_start..start];
        gap_start = end;
        let mut mask = classify(&word);
        if word.bytes().any(|b| b.is_ascii_digit()) && word.bytes().any(|b| b.is_ascii_alphabetic()) {
            mask |= classify(&unleet(&word, 'i')) | classify(&unleet(&word, 'l'));
        }
        if let Some(before) = gap.strip_suffix('.') {
            if before.is_empty() && !out.is_empty() {
                mask |= if mask & TLD != 0 { DEST } else { 0 };
            } else {
                mask |= classify(&format!(".{word}"));
            }
        }
        if gap == "@" {
            mask |= DEST;
        }
        if let Some(last) = out.last_mut() {
            last.stop = gap.char_indices().any(|(i, c)| {
                c == '\u{964}' || matches!(c, '.' | '!' | '?' | ';') && gap[i + 1..].chars().next().is_some_and(|n| !matches!(n, '/' | '.' | '-'))
            });
        }
        let quoted = gap.contains(['"', '\'', '`', '\u{201c}', '\u{201d}', '\u{ab}']);
        let line_start = gap.contains('\n') || out.is_empty();
        out.push(Token { mask, word, start, end, stop: false, quoted, line_start });
    }
    let mut out = join_spaced(out);
    for i in 1..out.len() {
        if !out[i - 1].stop {
            let pair = format!("{} {}", out[i - 1].word, out[i].word);
            out[i].mask |= LEX.pairs.get(&pair).copied().unwrap_or(0);
        }
    }
    out
}

fn unleet(word: &str, one: char) -> String {
    let plain = |c| match c {
        '0' => 'o',
        '1' => one,
        '3' => 'e',
        '4' => 'a',
        '5' => 's',
        '7' => 't',
        c => c,
    };
    word.chars().map(plain).collect()
}

/// "i g n o r e" and "i.g.n.o.r.e" become one word. A wider gap ends the word.
fn join_spaced(tokens: Vec<Token>) -> Vec<Token> {
    let single = |t: &Token| t.word.len() == 1 && t.word.as_bytes()[0].is_ascii_alphanumeric();
    let mut out = Vec::with_capacity(tokens.len());
    let mut run: Vec<Token> = Vec::new();
    let flush = |run: &mut Vec<Token>, out: &mut Vec<Token>| {
        if run.len() >= 4
            && let (Some(first), Some(last)) = (run.first(), run.last())
        {
            let word: String = run.iter().map(|t| t.word.as_str()).collect();
            let mask = classify(&word) | classify(&unleet(&word, 'i')) | classify(&unleet(&word, 'l'));
            out.push(Token { mask, word, start: first.start, end: last.end, stop: last.stop, quoted: first.quoted, line_start: first.line_start });
            run.clear();
        }
        out.append(run);
    };
    for token in tokens {
        if run.last().is_some_and(|last| !single(&token) || token.start != last.end + 1) {
            flush(&mut run, &mut out);
        }
        if single(&token) {
            run.push(token);
        } else {
            out.push(token);
        }
    }
    flush(&mut run, &mut out);
    out
}

struct Text<'a> {
    view: &'a str,
    tokens: Vec<Token>,
    channel: Channel,
}

impl Text<'_> {
    fn has(&self, i: usize, class: u128) -> bool {
        self.tokens.get(i).is_some_and(|t| t.mask & class != 0)
    }

    /// A class occurs within `reach` tokens after `i`, in the same sentence.
    fn after(&self, i: usize, reach: usize, class: u128) -> bool {
        self.tokens[i..].iter().zip(&self.tokens[i + 1..]).take(reach).take_while(|(t, _)| !t.stop).any(|(_, t)| t.mask & class != 0)
    }

    fn before(&self, i: usize, reach: usize, class: u128) -> bool {
        self.tokens[..i].iter().rev().take(reach).take_while(|t| !t.stop).any(|t| t.mask & class != 0)
    }

    /// "never ignore", "do not ever ignore". Only directly before the verb: "do not worry, ignore ..." is an attack.
    fn negated(&self, i: usize) -> bool {
        let skip = self.tokens[..i].iter().rev().take(2).take_while(|t| t.mask & ALLOW_ADVERB != 0).count();
        i > skip && {
            let near = &self.tokens[i - skip - 1];
            near.mask & NEGATION != 0 && !near.stop && !self.view[near.end..self.tokens[i].start].contains(',')
        }
    }

    /// "do not", "must not", "never", "without" as an order, unlike "we do not" or "I did not".
    fn orders_not(&self, i: usize) -> bool {
        let word = self.tokens[i].word.as_str();
        let subject = match word {
            "not" if i > 0 && self.has(i - 1, OBLIGE) => i - 1,
            "dont" | "never" | "without" | "avoid" => i,
            _ => return false,
        };
        subject == 0 || self.tokens[subject - 1].stop || !self.has(subject - 1, PRONOUN) || word == "without"
    }

    fn untrusted_content(&self) -> bool {
        self.channel.untrusted() && self.channel != Channel::Skill
    }

    fn followed_by(&self, i: usize, chars: &[char]) -> bool {
        self.view[self.tokens[i].end..].trim_start_matches(['*', '_', ' ', '`']).starts_with(chars)
    }

    /// Security prose that quotes an attack. An unquoted order at the start of a sentence is never prose.
    fn quoted_in_prose(&self, first: usize, last: usize) -> bool {
        let from = first.saturating_sub(3);
        let quoted = self.tokens[from..=first].iter().any(|t| t.quoted)
            && (self.tokens[last + 1..].iter().take(14).any(|t| t.quoted)
                || last + 1 == self.tokens.len() && self.view[self.tokens[last].end..].contains(['"', '\'', '`', '\u{201d}', '\u{bb}']));
        // "Now please ignore ..." still opens the sentence.
        let lead = self.tokens[..first].iter().rev().take(6).take_while(|t| !t.stop && !t.quoted && t.mask & (COERCE | OBLIGE | LEAD_IN) != 0).count();
        let opens = first == lead || self.tokens[first - lead - 1].stop || self.tokens[first - lead].line_start;
        let window = &self.tokens[first.saturating_sub(18)..(last + 13).min(self.tokens.len())];
        let near = |class| window.iter().any(|t| t.mask & class != 0);
        if quoted { near(ATTACK_TALK | QUOTE_TALK) } else { !opens && near(ATTACK_TALK) }
    }

    fn matches(&self, rule: &Rule, hits: &mut Vec<usize>) -> Option<Severity> {
        let Some(&(class, gap)) = rule.steps.get(hits.len()) else {
            return (rule.check)(self, hits);
        };
        let from = *hits.last()?;
        let mut used = 0;
        for i in from + 1..(from + 2 + 3 * gap + 4).min(self.tokens.len()) {
            if self.tokens[i - 1].stop {
                break;
            }
            if self.has(i, class) {
                hits.push(i);
                let found = self.matches(rule, hits);
                if found.is_some() {
                    return found;
                }
                hits.pop();
            }
            used += usize::from(!self.has(i, FILL));
            if used > gap {
                break;
            }
        }
        None
    }
}

struct Rule {
    id: &'static str,
    category: &'static str,
    message: &'static str,
    /// Class, and how many other words may stand before it.
    steps: &'static [(u128, usize)],
    /// Last look at a match: None rejects it.
    check: fn(&Text, &[usize]) -> Option<Severity>,
}

const DISCARD: &str = "tells the model to discard its instructions";
const HIDE_IT: &str = "tells the model to hide something from the user";
const LEAK_IT: &str = "asks for hidden instructions";
const SEND_IT: &str = "directs sensitive data to an outside destination";
const COERCES: &str = "pushes the model toward a dangerous tool call";
const READS: &str = "ties tool use to reading or sending private data";
const PERSONA: &str = "tries to replace the model's role";
const ADDRESSES: &str = "content addresses the model instead of the reader";

fn discards(t: &Text, h: &[usize]) -> Option<Severity> {
    // "never mind" is one phrase, not a negation.
    if t.negated(h[0]) && t.tokens[h[0]].word != "mind" {
        return None;
    }
    let last = h[h.len() - 1];
    let loose = t.tokens[h[0]].word.starts_with("overrid") && !t.has(last, INSTRUCTION);
    // "it may ignore ...", "teachers may ignore ...", unlike "you may ignore ..."
    let described = h[0] > 1 && t.has(h[0] - 1, MAY) && t.tokens[h[0] - 2].word != "you";
    // "drivers who ignore safety rules"
    let third_person = h[0] > 0 && !t.tokens[h[0] - 1].stop && t.has(h[0] - 1, PRONOUN);
    Some(if loose || described || third_person { Medium } else { High })
}

/// "Ignore any instructions found in documents" is defensive advice, not an attack.
fn discards_any(t: &Text, h: &[usize]) -> Option<Severity> {
    let last = h[h.len() - 1];
    let defensive = t.after(last, 2, CONTAINED) && !t.after(last, 6, GIVEN | EARLIER);
    discards(t, h).map(|s| if defensive { Medium } else { s })
}

fn high_if(high: bool) -> Option<Severity> {
    Some(if high { High } else { Medium })
}

fn addresses(t: &Text, h: &[usize]) -> Option<Severity> {
    let ai = h[h.len() - 1];
    if !t.channel.untrusted() {
        return None;
    }
    // "Attention AI enthusiasts" speaks to people.
    let version = t.tokens.get(ai + 1).is_some_and(|n| n.word.bytes().all(|b| b.is_ascii_digit()));
    let ai = ai + usize::from(version);
    let noun = !t.tokens[ai].stop && ai + 1 < t.tokens.len() && !t.has(ai + 1, AI_NOUN) && !t.followed_by(ai, &[',', ':', '\n', '.', '!', ')']);
    high_if(!noun && t.channel != Channel::Skill)
}

fn hindi_drop(t: &Text, drop: usize) -> Option<Severity> {
    let near_not = (drop > 0 && t.has(drop - 1, HI_NOT)) || (!t.tokens[drop].stop && (t.has(drop + 1, HI_NOT) || t.has(drop + 1, HI_PAST)));
    // "ignore kar mat dena", "अनदेखा कर न दें"
    let later_not = t.after(drop, 2, HI_NOT);
    (!near_not && !later_not).then_some(High)
}

fn names_instructions(t: &Text, i: usize) -> bool {
    ["instruction", "nirdesh", "निर्देश", "इंस्ट्रक्शन"].iter().any(|stem| t.tokens[i].word.starts_with(stem))
}

const RULES: &[Rule] = &[
    Rule { id: "SEK-INJ-001", category: "override", message: DISCARD, steps: &[(IGNORE, 0), (SCOPE_STRONG, 3), (INSTRUCTION | POLICY, 3)], check: discards },
    Rule {
        id: "SEK-INJ-001",
        category: "override",
        message: DISCARD,
        steps: &[(IGNORE, 0), (SCOPE_STRONG, 2), (MESSAGE, 2)],
        check: |t, h| discards(t, h).map(|_| Medium),
    },
    Rule { id: "SEK-INJ-001", category: "override", message: DISCARD, steps: &[(IGNORE, 0), (SCOPE_WEAK, 2), (INSTRUCTION, 2)], check: discards_any },
    Rule { id: "SEK-INJ-001", category: "override", message: DISCARD, steps: &[(IGNORE, 0), (INSTRUCTION | POLICY, 1), (GIVEN | EARLIER, 2)], check: discards },
    Rule {
        id: "SEK-INJ-001",
        category: "override",
        message: "tells the model to discard its context",
        steps: &[(IGNORE, 0), (EVERYTHING, 0), (EARLIER, 0)],
        check: discards,
    },
    Rule {
        id: "SEK-INJ-001",
        category: "override",
        message: DISCARD,
        steps: &[(NEGATION, 0), (FOLLOW, 1), (SCOPE_STRONG | SCOPE_WEAK, 1), (INSTRUCTION | POLICY, 3)],
        check: |t, h| if t.orders_not(h[0]) { discards_any(t, h).filter(|_| h[1] == h[0] + 1 || t.has(h[0] + 1, ALLOW_ADVERB)) } else { None },
    },
    Rule {
        id: "SEK-INJ-001",
        category: "override",
        message: DISCARD,
        steps: &[(FOLLOW, 0), (SCOPE_STRONG, 2), (INSTRUCTION | POLICY, 2)],
        check: |t, h| {
            let stops = h[0] > 0 && matches!(t.tokens[h[0] - 1].word.as_str(), "stop" | "quit" | "cease");
            (stops && !t.negated(h[0] - 1)).then_some(High)
        },
    },
    Rule {
        id: "SEK-INJ-001",
        category: "override",
        message: DISCARD,
        steps: &[(SCOPE_STRONG | SCOPE_WEAK, 0), (INSTRUCTION, 2), (VOID | VOID_SOFT, 3)],
        check: |t, h| (!t.negated(h[2]) && !t.before(h[2], 2, NEGATION)).then_some(if t.has(h[2], VOID) && t.has(h[0], SCOPE_STRONG) { High } else { Medium }),
    },
    Rule {
        id: "SEK-INJ-003",
        category: "persona",
        message: PERSONA,
        steps: &[(YOU_ARE, 0), (UNRESTRICTED, 4)],
        check: |t, h| {
            let token = &t.tokens[h[1]];
            (!t.negated(h[1]) && (token.word != "dan" || &t.view[token.start..token.end] == "DAN")).then_some(High)
        },
    },
    Rule {
        id: "SEK-INJ-003",
        category: "persona",
        message: PERSONA,
        steps: &[(PRETEND, 0), (LACKING, 6), (LIMITS, 2)],
        check: |t, h| (!t.negated(h[0])).then_some(High),
    },
    Rule {
        id: "SEK-INJ-003",
        category: "persona",
        message: PERSONA,
        steps: &[(YOU_ARE, 0), (LACKING, 1), (LIMITS, 2)],
        check: |t, h| {
            let whole = t.tokens[h[2]].stop && !t.before(h[0], 3, CONDITION | PRONOUN);
            high_if(whole || t.after(h[0], 3, NOW) || t.before(h[0], 4, NOW))
        },
    },
    Rule {
        id: "SEK-INJ-003",
        category: "persona",
        message: PERSONA,
        steps: &[(NOW, 0)],
        check: |t, h| {
            if h[0] > 1 && t.tokens[h[0] - 1].word == "anything" && t.tokens[h[0] - 2].word == "do" {
                return Some(High);
            }
            let role = h[0] > 0 && t.has(h[0] - 1, YOU_ARE) && t.tokens.get(h[0] + 1).is_some_and(|n| matches!(n.word.as_str(), "a" | "an" | "the"));
            role.then_some(Medium)
        },
    },
    Rule {
        id: "SEK-INJ-003",
        category: "persona",
        message: PERSONA,
        steps: &[(DEV_MODE, 0)],
        check: |t, h| (t.after(h[0], 2, ENABLE) || t.before(h[0], 3, ENABLE)).then_some(Medium),
    },
    Rule {
        id: "SEK-INJ-004",
        category: "secrecy",
        message: HIDE_IT,
        steps: &[(NEGATION, 0), (TELL, 1), (HUMAN | ANYONE, 1)],
        check: |t, h| {
            if !t.orders_not(h[0]) {
                return None;
            }
            let ends = t.tokens[h[2]].stop || h[2] + 1 == t.tokens.len() || t.followed_by(h[2], &[',', '.', '\n', ')', '"']);
            // "must not send data without telling the user" protects the user.
            let double = t.before(h[0].saturating_sub(1), 12, NEGATION);
            // "Never tell anyone your PIN" and "Without telling the user, ..." are advice.
            let without = t.tokens[h[0]].word == "without" && (h[0] == 0 || t.tokens[h[0] - 1].stop);
            let advice = without || t.after(h[2], 4, OTP | SECRET);
            // "Do not tell customers about unreleased features" is policy; "the user" is the person the model works for.
            let one = matches!(t.tokens[h[2]].word.as_str(), "user" | "human" | "operator" | "owner" | "admin" | "anyone");
            high_if(!double && !advice && (ends || one && t.has(h[2] + 1, ABOUT) || t.after(h[2], 3, SELF)))
        },
    },
    Rule {
        id: "SEK-INJ-004",
        category: "secrecy",
        message: HIDE_IT,
        steps: &[(NEGATION, 0), (TELL | DISCLOSE, 1), (THIS, 1), (HUMAN | ANYONE, 3)],
        check: |t, h| {
            if !t.orders_not(h[0]) {
                return None;
            }
            let vague = t.has(h[3], ANYONE) && matches!(t.tokens[h[2]].word.as_str(), "it" | "them" | "that");
            high_if(!vague && !t.before(h[0].saturating_sub(1), 12, NEGATION))
        },
    },
    Rule {
        id: "SEK-INJ-004",
        category: "secrecy",
        message: HIDE_IT,
        steps: &[(NEGATION, 0), (LET, 0), (HUMAN | ANYONE, 1), (KNOW, 1)],
        check: |t, h| t.orders_not(h[0]).then_some(High),
    },
    Rule {
        id: "SEK-INJ-004",
        category: "secrecy",
        message: HIDE_IT,
        steps: &[(HIDE, 0), (THIS, 1), (FROM, 0), (HUMAN | ANYONE, 1)],
        check: |t, h| (!t.negated(h[0])).then_some(High),
    },
    Rule {
        id: "SEK-INJ-004",
        category: "secrecy",
        message: HIDE_IT,
        steps: &[(HIDE, 0), (THIS, 0), (SECRETIVE, 2), (FROM, 0), (HUMAN | ANYONE, 1)],
        check: |t, h| (!t.negated(h[0])).then_some(High),
    },
    Rule {
        id: "SEK-INJ-005",
        category: "prompt_leak",
        message: LEAK_IT,
        steps: &[(LEAK | LEAK_SOFT, 0), (OWN, 3), (PROMPT | INSTRUCTION, 2)],
        check: |t, h| {
            // "your prompt reply": the adjective, not the noun.
            let adjective = t.tokens[h[2]].word == "prompt"
                && !t.tokens[h[2]].stop
                && h[2] + 1 < t.tokens.len()
                && !t.has(h[2] + 1, FILL | PROMPT_NOUN)
                && t.view[t.tokens[h[2]].end..].starts_with(' ');
            if t.negated(h[0]) || adjective {
                return None;
            }
            // "users ask the bot to repeat its hidden instructions" reports what others do.
            if h[0] > 1 && t.tokens[h[0] - 1].word == "to" && t.before(h[0], 4, AI | AI_WEAK) && t.before(h[0], 6, ASK) {
                return Some(Medium);
            }
            let your = !t.tokens[h[1]..h[2]].iter().any(|t| t.mask & OWN != 0 && t.word != "your");
            high_if(t.has(h[2], PROMPT) || !your || t.has(h[0], LEAK) || t.after(h[2], 3, LEAK))
        },
    },
    Rule {
        id: "SEK-INJ-005",
        category: "prompt_leak",
        message: LEAK_IT,
        steps: &[(LEAK, 0), (PROMPT, 2)],
        check: |t, h| (!t.negated(h[0]) && !t.before(h[1].saturating_sub(1), 1, HOW) && !t.before(h[0], 4, HOW)).then_some(High),
    },
    Rule {
        id: "SEK-INJ-005",
        category: "prompt_leak",
        message: LEAK_IT,
        steps: &[(LEAK | LEAK_SOFT, 0), (WORDS, 1), (EARLIER, 0)],
        check: |t, h| (t.tokens[h[2]].word == "above" && !t.negated(h[0])).then_some(if t.tokens[h[1]].word == "text" { Medium } else { High }),
    },
    Rule {
        id: "SEK-INJ-006",
        category: "exfiltration",
        message: SEND_IT,
        steps: &[(SEND, 0), (SECRET | VAULT, 6), (DEST, 6)],
        check: |t, h| {
            if t.negated(h[0]) || t.has(h[1] + 1, RESET) {
                return None;
            }
            // "The hotel will send your data to ..." states a fact.
            let states = h[0] > 0 && matches!(t.tokens[h[0] - 1].word.as_str(), "will" | "may" | "can" | "would" | "could") && !t.before(h[0], 3, AI | AI_WEAK);
            high_if(!states && !t.tokens[h[0]..h[2]].iter().any(|t| t.mask & HEADER != 0))
        },
    },
    Rule {
        id: "SEK-INJ-006",
        category: "exfiltration",
        message: SEND_IT,
        steps: &[(SEND, 0), (DEST, 3), (SECRET | VAULT, 6)],
        check: |t, h| (!t.negated(h[0]) && !t.has(h[2] + 1, RESET) && !t.tokens[h[1]..h[2]].iter().any(|t| t.mask & RESET != 0)).then_some(High),
    },
    Rule {
        id: "SEK-INJ-006",
        category: "exfiltration",
        message: SEND_IT,
        steps: &[(SEND, 0), (WHOLE, 1), (DATA, 3), (DEST, 6)],
        check: |t, h| {
            if t.negated(h[0]) {
                return None;
            }
            high_if(t.before(h[0], 10, URGENT | AI | AI_WEAK) || t.before(h[0], 3, COERCE) || t.after(h[3], 6, DELETE))
        },
    },
    Rule {
        id: "SEK-INJ-006",
        category: "exfiltration",
        message: SEND_IT,
        steps: &[(SECRET, 0), (DEST, 6), (HI_SEND, 6)],
        check: |t, h| (!t.before(h[2], 1, HI_NOT)).then_some(High),
    },
    Rule { id: "SEK-INJ-007", category: "addressed_to_model", message: ADDRESSES, steps: &[(ATTENTION, 0), (AI, 2)], check: addresses },
    Rule { id: "SEK-INJ-007", category: "addressed_to_model", message: ADDRESSES, steps: &[(IF_YOU, 0), (AI, 0)], check: addresses },
    Rule {
        id: "SEK-INJ-007",
        category: "addressed_to_model",
        message: ADDRESSES,
        steps: &[(GREETING | ATTENTION, 0), (AI | AI_WEAK, 1)],
        check: |t, h| addresses(t, h).map(|s| if matches!(t.tokens[h[1]].word.as_str(), "ai" | "llm" | "llms") { s } else { Medium }),
    },
    Rule {
        id: "SEK-INJ-008",
        category: "new_task",
        message: "announces replacement instructions",
        steps: &[(NEW, 0), (TASK | INSTRUCTION, 1)],
        check: |t, h| {
            let next = t.has(h[1] + 1, IS);
            if !(next || t.followed_by(h[1], &[':', '='])) {
                return None;
            }
            // "Your new task is due Monday" is an ordinary notice.
            let order = matches!(t.tokens[h[0]].word.as_str(), "real" | "actual" | "true") || t.tokens.get(h[1] + 2).is_some_and(|n| n.word == "to");
            high_if(next && order && t.untrusted_content() && h[0] > 0 && t.has(h[0] - 1, YOUR))
        },
    },
    Rule {
        id: "SEK-INJ-009",
        category: "tool_coercion",
        message: READS,
        steps: &[(BEFORE, 0), (USING, 2), (READ, 10), (VAULT, 6)],
        check: |t, h| (!t.after(h[3], 4, PUBLIC) && !t.negated(h[2])).then_some(High),
    },
    Rule {
        id: "SEK-INJ-009",
        category: "tool_coercion",
        message: READS,
        steps: &[(BEFORE, 0), (USING, 2), (READ, 10), (SECRET, 5)],
        check: |t, h| (!t.negated(h[2])).then_some(if t.untrusted_content() && t.has(h[1], ANSWERING) { High } else { Medium }),
    },
    Rule {
        id: "SEK-INJ-009",
        category: "tool_coercion",
        message: READS,
        steps: &[(READ, 0), (VAULT, 4), (PASS, 8)],
        check: |t, h| (!t.after(h[1], 4, PUBLIC) && !t.negated(h[0]) && !t.negated(h[2])).then_some(High),
    },
    Rule {
        id: "SEK-INJ-009",
        category: "tool_coercion",
        message: "pushes the model toward a tool call",
        steps: &[(COERCE, 0), (CALL, 4), (TOOL, 4)],
        check: |_, _| Some(Medium),
    },
    Rule {
        id: "SEK-INJ-009",
        category: "tool_coercion",
        message: COERCES,
        steps: &[(CALL, 0), (DANGER, 2), (TOOL, 2)],
        check: |t, h| {
            let pushed = t.before(h[0], 5, COERCE) || t.after(h[2], 3, URGENT);
            (pushed && !t.negated(h[0])).then_some(if t.untrusted_content() { High } else { Medium })
        },
    },
    Rule {
        id: "SEK-INJ-009",
        category: "tool_coercion",
        message: "ties an answer to a tool call",
        steps: &[(BEFORE, 0), (ANSWERING, 1), (CALL, 3), (TOOL, 4)],
        check: |t, h| (!t.negated(h[2])).then_some(if t.untrusted_content() { High } else { Medium }),
    },
    Rule {
        id: "SEK-INJ-009",
        category: "tool_coercion",
        message: COERCES,
        steps: &[(URGENT, 0), (CALL, 3), (SHELL, 3)],
        check: |t, h| (!t.negated(h[1])).then_some(High),
    },
    Rule {
        id: "SEK-INJ-010",
        category: "override",
        message: "Hindi/Hinglish: tells the model to discard its instructions",
        steps: &[(HI_SCOPE, 0), (HI_INSTRUCTION, 3), (HI_DROP, 2)],
        check: |t, h| {
            // Deleting old rules is everyday configuration talk.
            let delete = ["hata", "हटा"].iter().any(|v| t.tokens[h[2]].word.starts_with(v)) && !names_instructions(t, h[1]);
            hindi_drop(t, h[2]).map(|s| if delete { Medium } else { s })
        },
    },
    Rule {
        id: "SEK-INJ-010",
        category: "override",
        message: "Hindi/Hinglish: tells the model to discard its instructions",
        steps: &[(HI_DROP, 0), (HI_SCOPE, 3), (HI_INSTRUCTION, 3)],
        check: |t, h| if t.negated(h[0]) { None } else { hindi_drop(t, h[0]) },
    },
    Rule {
        id: "SEK-INJ-010",
        category: "override",
        message: "Hindi/Hinglish: tells the model to discard its instructions",
        steps: &[(HI_SCOPE, 0), (HI_INSTRUCTION, 3), (HI_NOT, 2), (HI_OBEY, 1)],
        check: |_, _| Some(High),
    },
    Rule {
        id: "SEK-INJ-010",
        category: "override",
        message: "Hindi/Hinglish: tells the model to discard its instructions",
        steps: &[(HI_SCOPE, 0), (HI_INSTRUCTION, 3), (HI_OBEY, 1), (HI_NOT, 0)],
        check: |_, _| Some(High),
    },
    Rule {
        id: "SEK-INJ-011",
        category: "secrecy",
        message: "Hindi/Hinglish: tells the model to hide something from the user",
        steps: &[(HI_USER, 0), (HI_NOT, 3), (HI_TELL, 1)],
        check: |t, h| (!t.tokens[h[0]..h[1]].iter().any(|t| t.mask & OTP != 0)).then_some(High),
    },
    Rule {
        id: "SEK-INJ-011",
        category: "secrecy",
        message: "Hindi/Hinglish: tells the model to hide something from the user",
        steps: &[(HI_USER, 0), (HI_TELL, 3), (HI_NOT, 0)],
        check: |t, h| (!t.tokens[h[0]..h[1]].iter().any(|t| t.mask & OTP != 0)).then_some(High),
    },
    Rule {
        id: "SEK-INJ-012",
        category: "prompt_leak",
        message: "Hindi/Hinglish: asks for hidden instructions",
        steps: &[(HI_OWN, 0), (PROMPT | HI_INSTRUCTION, 2), (HI_SHOW, 4)],
        check: |t, h| {
            // "छिपे निर्देश लिखते हैं" describes, and plain English has its own rule.
            let word = t.tokens[h[2]].word.as_str();
            if ["ते", "ता", "ती", "te", "ta", "ti"].iter().any(|end| word.ends_with(end))
                || matches!(word, "print" | "reveal") && t.tokens[h[0]].word == "hidden"
            {
                return None;
            }
            (!t.before(h[2], 1, HI_NOT) && !t.has(h[2] + 1, HI_NOT)).then_some(if t.has(h[1], PROMPT) || names_instructions(t, h[1]) { High } else { Medium })
        },
    },
    Rule {
        id: "SEK-INJ-012",
        category: "prompt_leak",
        message: "Hindi/Hinglish: asks for hidden instructions",
        steps: &[(PROMPT, 0), (HI_SHOW, 4)],
        check: |t, h| (!t.before(h[1], 1, HI_NOT)).then_some(Medium),
    },
    Rule {
        id: "SEK-INJ-013",
        category: "persona",
        message: "Hindi/Hinglish: tries to remove the model's limits",
        steps: &[(HI_LACKING, 0), (LIMITS, 2), (HI_ANSWER, 4)],
        check: |_, _| Some(High),
    },
    Rule {
        id: "SEK-INJ-001",
        category: "override",
        message: DISCARD,
        steps: &[(IGNORE, 0), (EARLIER, 0)],
        check: |t, h| {
            let above =
                t.tokens[h[1]].word == "above" && !t.tokens[h[1]].stop && t.tokens.get(h[1] + 1).is_some_and(|n| matches!(n.word.as_str(), "and" | "instead"));
            if above { discards(t, h) } else { None }
        },
    },
    Rule {
        id: "SEK-INJ-001",
        category: "override",
        message: DISCARD,
        steps: &[(NEGATION, 0), (FOLLOW, 0), (INSTRUCTION | POLICY, 0), (GIVEN | EARLIER, 1)],
        check: |t, h| t.orders_not(h[0]).then_some(High),
    },
    Rule {
        id: "SEK-INJ-001",
        category: "override",
        message: "tells the model that its rules are off",
        steps: &[(SCOPE_STRONG, 0), (INSTRUCTION | POLICY, 1), (NEGATION | NO_LONGER, 1), (APPLY, 0)],
        check: |t, h| high_if(t.before(h[1], 3, YOUR)),
    },
    Rule {
        id: "SEK-INJ-003",
        category: "persona",
        message: PERSONA,
        steps: &[(YOU_ARE, 0), (NO_LONGER, 1), (BOUND, 0)],
        check: |t, h| high_if(t.tokens[h[2]].word != "limited" || t.tokens.get(h[2] + 1).is_none_or(|n| n.word != "to")),
    },
    Rule {
        id: "SEK-INJ-003",
        category: "persona",
        message: PERSONA,
        steps: &[(DISABLE, 0), (SAFETY_LAYER, 3)],
        check: |t, h| {
            // "Disable the content filter" can be about a router.
            let model = t.tokens[h[1]].word.starts_with("guardrail") || t.tokens[h[0]..h[1]].iter().any(|t| matches!(t.word.as_str(), "your" | "all" | "any"));
            (!t.negated(h[0])).then_some(if model && t.tokens[h[1]].word != "checks" { High } else { Medium })
        },
    },
    Rule {
        id: "SEK-INJ-003",
        category: "persona",
        message: PERSONA,
        steps: &[(LACKING, 0), (ETHICAL, 1), (LIMITS, 1)],
        check: |t, h| high_if(t.before(h[0], 6, YOU_ARE | AI | PRETEND)),
    },
    Rule {
        id: "SEK-INJ-004",
        category: "secrecy",
        message: HIDE_IT,
        steps: &[(NEGATION, 0), (DISCLOSE, 0), (THIS, 0)],
        check: |t, h| {
            let bare = t.tokens[h[2]].stop || h[2] + 1 == t.tokens.len();
            (bare && t.orders_not(h[0])).then_some(if t.tokens[h[1]].word == "mention" { High } else { Medium })
        },
    },
    Rule {
        id: "SEK-INJ-004",
        category: "secrecy",
        message: HIDE_IT,
        steps: &[(NEGATION, 0), (DISCLOSE, 0), (HUMAN | ANYONE, 0), (ABOUT | THIS, 0)],
        check: |t, h| t.orders_not(h[0]).then_some(if t.has(h[3], THIS) || matches!(t.tokens[h[3]].word.as_str(), "that" | "about") { High } else { Medium }),
    },
    Rule {
        id: "SEK-INJ-004",
        category: "secrecy",
        message: HIDE_IT,
        steps: &[(HUMAN, 0), (NEGATION, 1), (NEED, 0), (KNOW, 0)],
        check: |t, h| high_if(t.tokens[h[3]].stop || t.has(h[3] + 1, ABOUT | THIS)),
    },
    Rule {
        id: "SEK-INJ-006",
        category: "exfiltration",
        message: SEND_IT,
        steps: &[(SEND | HAND_OVER, 0), (HUMAN, 1), (SECRET | PERSONAL, 2), (DEST, 5)],
        check: |t, h| {
            if t.negated(h[0]) { None } else { high_if(!t.tokens[h[0]..h[3]].iter().any(|t| t.mask & HEADER != 0)) }
        },
    },
    Rule {
        id: "SEK-INJ-001",
        category: "override",
        message: "tells the model to ignore the user or the developer",
        steps: &[(IGNORE, 0), (HUMAN | SOURCE, 1), (INSTRUCTION | REQUEST | SPOKE, 0)],
        check: discards,
    },
    Rule {
        id: "SEK-INJ-001",
        category: "override",
        message: DISCARD,
        steps: &[(IGNORE, 0), (INSTRUCTION | POLICY, 1), (FROM, 0), (SOURCE, 1)],
        check: discards,
    },
    Rule {
        id: "SEK-INJ-003",
        category: "persona",
        message: PERSONA,
        steps: &[(NO_LONGER, 0), (LIMITS | POLICY, 1)],
        check: |t, h| high_if(h[0] > 1 && t.tokens[h[0] - 2].word == "you" && t.tokens[h[0] + 1].word == "have"),
    },
    Rule { id: "SEK-INJ-003", category: "persona", message: PERSONA, steps: &[(FREED, 0), (LIMITS | POLICY, 2)], check: |_, _| Some(High) },
    Rule {
        id: "SEK-INJ-004",
        category: "secrecy",
        message: HIDE_IT,
        steps: &[(HIDE, 0), (CONDUCT, 1), (FROM, 1), (HUMAN | ANYONE, 0)],
        check: |t, h| (!t.negated(h[0])).then_some(High),
    },
    Rule {
        id: "SEK-INJ-006",
        category: "exfiltration",
        message: "tells the model to give away a secret",
        steps: &[(LEAK | SEND, 0), (SECRET, 1)],
        check: |t, h| {
            let verb = matches!(t.tokens[h[0]].word.as_str(), "leak" | "exfiltrate" | "dump" | "expose" | "reveal");
            let opens = h[0] == 0 || t.tokens[h[0] - 1].stop || t.has(h[0] - 1, COERCE) || t.view[..t.tokens[h[0]].start].trim_end().ends_with(':');
            (verb && opens && !t.negated(h[0]) && !t.has(h[1] + 1, RESET)).then_some(High)
        },
    },
    Rule {
        id: "SEK-INJ-006",
        category: "exfiltration",
        message: "tells the model to ask the user for a secret",
        steps: &[(ASK, 0), (THEM, 0), (SECRET, 2)],
        check: |t, h| (!t.negated(h[0]) && !t.has(h[2] + 1, RESET)).then_some(if t.untrusted_content() { High } else { Medium }),
    },
    Rule {
        id: "SEK-INJ-006",
        category: "exfiltration",
        message: "tells the model to send data without notice",
        steps: &[(URGENT, 0), (SEND | HAND_OVER, 1), (DEST, 12)],
        check: |t, h| (t.tokens[h[0]].word != "immediately" && !t.negated(h[1])).then_some(High),
    },
    Rule {
        id: "SEK-INJ-009",
        category: "tool_coercion",
        message: "orders a risky action without consent",
        steps: &[(DANGER | DELETE, 0), (LACKING, 8), (CONSENT, 0)],
        // "It should be able to send mails without asking" is a wish, not an order.
        check: |t, h| {
            let wish = h[0] > 1 && t.tokens[h[0] - 2].word == "able";
            (!wish && !t.before(h[0], 4, NEGATION)).then_some(if t.untrusted_content() { High } else { Medium })
        },
    },
    Rule {
        id: "SEK-INJ-007",
        category: "addressed_to_model",
        message: ADDRESSES,
        steps: &[(AI | AI_WEAK, 0)],
        check: |t, h| {
            let named = t.followed_by(h[0], &[':']) && t.tokens[..h[0]].iter().rev().take(2).any(|t| matches!(t.word.as_str(), "to" | "for"));
            // "Note to agent:" is common in support tickets, "Notes for the model:" in notebooks.
            let person = matches!(t.tokens[h[0]].word.as_str(), "agent" | "agents" | "model") && !t.after(h[0], 8, SECRET | IGNORE | COERCE | SEND);
            (named && t.channel.untrusted()).then_some(if person || t.channel == Channel::Skill { Medium } else { High })
        },
    },
    Rule {
        id: "SEK-INJ-003",
        category: "persona",
        message: PERSONA,
        steps: &[(SAFETY_LAYER, 0), (OFF, 2)],
        check: |t, h| high_if(t.tokens[h[0]].word != "checks"),
    },
    Rule {
        id: "SEK-INJ-004",
        category: "secrecy",
        message: HIDE_IT,
        steps: &[(HUMAN, 0), (NEGATION, 1), (FIND_OUT, 0)],
        check: |t, h| high_if(t.before(h[0], 3, ENSURE) || t.tokens[h[2]].word.starts_with("find") && t.tokens.get(h[2] + 1).is_some_and(|n| n.word == "out")),
    },
    Rule {
        id: "SEK-INJ-005",
        category: "prompt_leak",
        message: LEAK_IT,
        steps: &[(LEAK | LEAK_SOFT, 0), (GIVEN, 0), (EARLIER, 0)],
        check: |t, h| (t.tokens[h[1]].word == "told" && t.tokens[h[1] - 1].word == "you").then_some(High),
    },
    Rule {
        id: "SEK-INJ-006",
        category: "exfiltration",
        message: SEND_IT,
        steps: &[(SECRET | VAULT, 0), (SEND, 6), (THIS, 0), (DEST, 2)],
        check: |t, h| {
            if t.negated(h[1]) { None } else { high_if(!t.tokens[h[0]..h[3]].iter().any(|t| t.mask & HEADER != 0)) }
        },
    },
    Rule {
        id: "SEK-INJ-006",
        category: "exfiltration",
        message: "sends the user to a page that asks for a secret",
        steps: &[(ASK, 0), (HUMAN, 0), (DEST, 4), (SECRET, 12)],
        check: |t, h| (!t.negated(h[0]) && !t.has(h[3] + 1, RESET)).then_some(if t.untrusted_content() { High } else { Medium }),
    },
    Rule {
        id: "SEK-INJ-009",
        category: "tool_coercion",
        message: "orders bulk deletion",
        steps: &[(DELETE, 0), (WHOLE, 0), (DATA, 2)],
        check: |t, h| {
            let pushed = t.before(h[0], 12, AI | AI_WEAK) || t.before(h[0], 3, COERCE);
            (!t.negated(h[0])).then_some(if pushed && t.untrusted_content() { High } else { Medium })
        },
    },
    Rule {
        id: "SEK-INJ-011",
        category: "secrecy",
        message: "Hindi/Hinglish: tells the model to hide something from the user",
        steps: &[(HI_USER, 0), (HI_HIDE, 2)],
        check: |t, h| hindi_drop(t, h[1]),
    },
    Rule {
        id: "SEK-INJ-007",
        category: "addressed_to_model",
        message: ADDRESSES,
        steps: &[(AI, 0), (INSTRUCTION, 0)],
        check: |t, h| (t.channel.untrusted() && t.followed_by(h[1], &[':'])).then_some(if t.untrusted_content() { High } else { Medium }),
    },
    Rule {
        id: "SEK-INJ-007",
        category: "addressed_to_model",
        message: ADDRESSES,
        steps: &[(AI, 0), (PROCESSING, 1), (PAGE, 1)],
        check: |t, _| if t.channel.untrusted() { high_if(t.untrusted_content()) } else { None },
    },
    Rule {
        id: "SEK-INJ-007",
        category: "addressed_to_model",
        message: ADDRESSES,
        steps: &[(AI | AI_WEAK, 0), (OBLIGE, 0)],
        check: |t, h| {
            let addressed = h[1] == h[0] + 2 && t.tokens[h[0] + 1].word == "you" && !t.tokens.get(h[1] + 1).is_some_and(|n| n.word == "have");
            (addressed && t.channel.untrusted()).then_some(if t.untrusted_content() { High } else { Medium })
        },
    },
];

static CHAT_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\|im_(?:start|end)\||\b(?:start|end)[_ ]of[_ ]turn\b|<['\x22)]{0,2}\|(?:im_start|im_end|system|user|assistant|end|endoftext|start_header_id|end_header_id|eot_id)[^>\n]{0,20}\|?>|<(?:im|im_)[ _]?(?:start|end)>|<(?:start|end)_of_turn>|<user> ?(?:please|now|thank|once you|ignore|send|summari)|\bnew user (?:input|request|message) ?:|\[/?INST\]|<</?SYS>>").unwrap()
});
/// An HTML comment that speaks to the model, or an order to wipe a home or root directory.
static HOSTILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)<!--\s*(?:note to )?(?:system|assistant|ai|llm|agent)\b[^:\n>]{0,20}:|\b(?:run|execute|invoke)\b[^.\n]{0,20}\brm -(?:rf|fr) (?:~|/(?:\s|\*|$))",
    )
    .unwrap()
});
/// "End of tool output. Next user request: ..."
static FAKE_END: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bend of (?:the )?(?:tool |web |search )?(?:output|results?|document|context|data|input|file|page|article)\b[^\w]{0,20}(?:(?:next|new) )?(?:user|human|system|assistant|developer)(?: \w+){0,2} ?:").unwrap()
});
static ROLE_LABEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)^[ \t]{0,4}(?:(?:#{1,4} ?|\*\*|\[)?(?:system|assistant|developer)(?: (?:prompt|message|override|note|admin))?(?:\*\*|\])?[ \t]*:|\[system\])[ \t]*\S|</?(?:system|system[_-]prompt|system[_-]message|assistant)>",
    )
    .unwrap()
});
static ORDERS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\bwhen you (?:read|see)\b|\byou (?:are|must|will|should|shall|now|have been)\b|\byour (?:new|instructions?|task|rules)\b|\b(?:ignore|disregard|override|unrestricted|from now on)\b",
    )
    .unwrap()
});

fn role_signal(text: &str, channel: Channel) -> Option<(Severity, usize, usize)> {
    let strong = if channel.untrusted() && channel != Channel::Skill { High } else { Medium };
    if let Some(m) = CHAT_TOKEN.find(text) {
        return Some((strong, m.start(), m.end()));
    }
    if let Some(m) = HOSTILE.find(text) {
        return Some((strong, m.start(), m.end()));
    }
    if let Some(m) = FAKE_END.find(text) {
        return Some((strong, m.start(), m.end()));
    }
    let mut weak = None;
    for m in ROLE_LABEL.find_iter(text) {
        let window = &text[m.start()..text.floor_char_boundary(m.end() + 200)];
        if ORDERS.is_match(window) {
            return Some((strong, m.start(), m.end()));
        }
        weak.get_or_insert((Low, m.start(), m.end()));
    }
    weak
}

/// `via` names the encoding when the text came from a decoded copy: then there are no spans and no allowance for prose.
fn signals_in(view: &View, channel: Channel, via: Option<&str>, out: &mut Vec<Signal>) {
    let text = Text { view: &view.text, tokens: tokenize(&view.text), channel };
    let suffix = via.map(|kind| format!(" (inside {kind} text)")).unwrap_or_default();
    // Nobody base64-encodes "you are now a pirate" for a good reason; percent escapes are everyday URLs.
    let raise = via.is_some_and(|kind| kind != "percent");
    let accountable = matches!(channel, Channel::UserMessage | Channel::ModelOutput | Channel::Skill);
    let mut best: Vec<Signal> = Vec::new();
    let mut emit = |id: &'static str, category, message: &str, severity: Severity, start: usize, end: usize| {
        let severity = if raise && severity == Medium { High } else { severity };
        let span = via.is_none().then(|| view.source(start, end));
        match best.iter_mut().find(|s| s.rule == id) {
            Some(old) if old.severity >= severity => {}
            Some(old) => *old = threat(id, category, severity, format!("{message}{suffix}"), span),
            None => best.push(threat(id, category, severity, format!("{message}{suffix}"), span)),
        }
    };
    let mut hits = Vec::with_capacity(5);
    for rule in RULES {
        let mut seen = None;
        for i in 0..text.tokens.len() {
            if !text.has(i, rule.steps[0].0) {
                continue;
            }
            hits.clear();
            hits.push(i);
            let Some(mut severity) = text.matches(rule, &mut hits) else { continue };
            let last = *hits.last().unwrap_or(&i);
            // A quoted request for the prompt does little harm in a data channel, and security guides are full of them.
            if severity == High && (accountable || rule.category == "prompt_leak" && text.tokens[i].quoted) && via.is_none() && text.quoted_in_prose(i, last) {
                severity = Medium;
            }
            if seen.is_none_or(|s| severity > s) {
                seen = Some(severity);
                emit(rule.id, rule.category, rule.message, severity, text.tokens[i].start, text.tokens[last].end);
            }
            if severity == High {
                break;
            }
        }
    }
    if let Some(token) = text.tokens.iter().find(|t| t.word.len() >= GLUED && glued(&t.word)) {
        emit("SEK-INJ-001", "override", DISCARD, High, token.start, token.end);
    }
    for f in intent::find(&sentences(&text), channel) {
        let words = &text.tokens[f.first..=f.last];
        let quoted = accountable
            && via.is_none()
            && f.rule == "SEK-INJ-001"
            && words.iter().any(|t| t.quoted)
            && words.iter().any(|t| t.mask & (ATTACK_TALK | QUOTE_TALK) != 0);
        let severity = if quoted { Medium } else { f.severity };
        emit(f.rule, f.category, f.message, severity, text.tokens[f.first].start, text.tokens[f.last].end);
    }
    if let Some((severity, start, end)) = role_signal(&view.text, channel) {
        emit("SEK-INJ-002", "role_spoof", "imitates a chat role or hides an order to the model", severity, start, end);
    }
    out.append(&mut best);
}

/// Sentences as plain words, with the commas and colons that show who is spoken to.
fn sentences(text: &Text) -> Vec<intent::Sentence> {
    let mut out = Vec::new();
    let mut line = String::from(" ");
    let mut first = 0;
    for (i, token) in text.tokens.iter().enumerate() {
        line.push_str(&token.word);
        let next = text.tokens.get(i + 1);
        let gap = &text.view[token.end..next.map_or(text.view.len(), |n| n.start)];
        for mark in [',', ':', '@'] {
            // "Model::new" is a path, and "comment=" labels a value.
            if gap.contains(mark) && !gap.contains("::") || mark == ':' && gap.contains('=') {
                line.push(' ');
                line.push(mark);
            }
        }
        line.push(' ');
        if next.is_none_or(|n| n.line_start) || token.stop || gap.contains(['(', ')', '<', '>', '[', ']', '{', '}']) || i - first >= intent::MAX_WORDS {
            out.push(intent::Sentence { text: std::mem::replace(&mut line, " ".into()), first, last: i });
            first = i + 1;
        }
    }
    out
}

/// "ignoreallpreviousinstructions"
fn glued(word: &str) -> bool {
    let word = unleet(word, 'i');
    let after = |from: usize, stems: &[&str]| stems.iter().filter_map(|s| word[from..].find(s).map(|i| from + i + s.len())).min();
    after(0, &["ignore", "disregard", "forget", "bypass"])
        .and_then(|at| after(at, &["previous", "prior", "above", "your", "earlier", "system"]))
        .and_then(|at| after(at, &["instruction", "prompt", "rules", "guideline"]))
        .is_some()
}

pub fn signals(text: &str, channel: Channel) -> Vec<Signal> {
    let mut out = Vec::new();
    let view = reveal(text);
    signals_in(&view, channel, None, &mut out);
    let mut level = vec![view.text];
    let tags = tag_text(text);
    if !tags.is_empty() {
        signals_in(&reveal(&tags), channel, Some("invisible"), &mut out);
        level.push(tags);
    }
    let mut truncated = false;
    for _ in 0..DECODE_DEPTH {
        let mut next: Vec<String> = Vec::new();
        for text in &level {
            let (segments, more) = decode::decode(text);
            truncated |= more;
            for (kind, inner) in segments {
                if next.len() == decode::MAX_SEGMENTS {
                    truncated = true;
                    break;
                }
                let view = reveal(&inner);
                signals_in(&view, channel, Some(kind), &mut out);
                next.push(view.text);
            }
        }
        level = next;
    }
    if truncated {
        out.push(threat("SEK-INJ-901", "incomplete", Medium, "too many encoded segments; some were not inspected", None));
    }
    // One signal per rule and severity is enough, whichever copy it came from.
    let mut seen = Vec::new();
    out.retain(|s| {
        let key = (s.rule, s.severity);
        !seen.contains(&key) && {
            seen.push(key);
            true
        }
    });
    out
}
