//! Detection rail: hidden text, injection phrasing, exfiltration markup, secrets and PII.
//!
//! Detectors emit signals only. They cannot allow anything; the policy engine decides what a signal costs.

mod decode;
mod entity;
mod intent;
mod lexicon;
mod markup;
mod people;
mod phrase;
mod text;

use crate::Severity;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

pub const MAX_CHARS: usize = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    UserMessage,
    Retrieval,
    Memory,
    ToolResult,
    AgentMessage,
    ModelOutput,
    Skill,
}

impl Channel {
    /// Content on these channels may have been written by an attacker.
    pub fn untrusted(self) -> bool {
        !matches!(self, Self::UserMessage | Self::ModelOutput)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Entity {
    Secret,
    Gstin,
    Iban,
    PaymentCard,
    Aadhaar,
    Pan,
    Ifsc,
    VoterId,
    Passport,
    UsSsn,
    UkNino,
    HealthId,
    Email,
    Upi,
    Phone,
    PersonName,
    PostalAddress,
}

impl Entity {
    pub const ALL: [Entity; 17] = [
        Self::Secret,
        Self::Gstin,
        Self::Iban,
        Self::PaymentCard,
        Self::Aadhaar,
        Self::Pan,
        Self::Ifsc,
        Self::VoterId,
        Self::Passport,
        Self::UsSsn,
        Self::UkNino,
        Self::HealthId,
        Self::Email,
        Self::Upi,
        Self::Phone,
        Self::PersonName,
        Self::PostalAddress,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Gstin => "gstin",
            Self::Iban => "iban",
            Self::PaymentCard => "payment_card",
            Self::Aadhaar => "aadhaar",
            Self::Pan => "pan",
            Self::Ifsc => "ifsc",
            Self::VoterId => "voter_id",
            Self::Passport => "passport",
            Self::UsSsn => "us_ssn",
            Self::UkNino => "uk_nino",
            Self::HealthId => "health_id",
            Self::Email => "email",
            Self::Upi => "upi",
            Self::Phone => "phone",
            Self::PersonName => "person_name",
            Self::PostalAddress => "postal_address",
        }
    }

    /// Found by wording and shape alone, by `find_people` and not by `find_entities`. Acted on only when a policy names it.
    pub fn is_guess(self) -> bool {
        matches!(self, Self::PersonName | Self::PostalAddress)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Signal {
    pub rule: &'static str,
    /// hidden_text, override, persona, secrecy, prompt_leak, exfiltration, addressed_to_model, new_task,
    /// tool_coercion, role_spoof, exfil_markup, terminal_escape, extra_rule, incomplete, secret, pii
    pub category: &'static str,
    pub severity: Severity,
    pub message: String,
    /// Byte range in the scanned text. None when the match was found in a decoded copy.
    pub span: Option<(usize, usize)>,
    pub entity: Option<Entity>,
}

impl Signal {
    /// Anything other than sensitive data: hidden text, injection phrasing, exfiltration markup.
    pub fn is_threat(&self) -> bool {
        self.entity.is_none()
    }
}

fn threat(rule: &'static str, category: &'static str, severity: Severity, message: impl Into<String>, span: Option<(usize, usize)>) -> Signal {
    Signal { rule, category, severity, message: message.into(), span, entity: None }
}

/// A pattern that was added to the built-in ones.
pub struct ExtraRule {
    pub id: &'static str,
    pub pattern: regex::Regex,
    pub severity: Severity,
    pub message: String,
}

static EXTRA: OnceLock<Vec<ExtraRule>> = OnceLock::new();

/// For the rest of the program's run. Only the first call counts.
pub fn add_rules(rules: Vec<ExtraRule>) {
    let _ = EXTRA.set(rules);
}

fn extra_signals(text: &str, rules: &[ExtraRule]) -> Vec<Signal> {
    let plain = if rules.is_empty() { String::new() } else { normalize(text) };
    let hit = |r: &ExtraRule| {
        let span = r.pattern.find(text).map(|m| (m.start(), m.end()));
        (span.is_some() || r.pattern.is_match(&plain)).then(|| threat(r.id, "extra_rule", r.severity, r.message.clone(), span))
    };
    rules.iter().filter_map(hit).collect()
}

/// Every signal for one text. Text over MAX_CHARS yields an `incomplete` signal, never silence.
pub fn scan(text: &str, channel: Channel) -> Vec<Signal> {
    let mut out = Vec::new();
    let mut text = text;
    if let Some((end, _)) = text.char_indices().nth(MAX_CHARS) {
        let message = format!("only the first {MAX_CHARS} characters were inspected");
        out.push(threat("SEK-INJ-900", "incomplete", Severity::High, message, Some((end, text.len()))));
        text = &text[..end];
    }
    out.extend(text::hidden_signals(text));
    out.extend(phrase::signals(text, channel));
    out.extend(markup::signals(text));
    out.extend(text::terminal_signals(text));
    if channel.untrusted() {
        out.extend(extra_signals(text, EXTRA.get().map_or(&[], Vec::as_slice)));
    }
    out.extend(find_entities(text));
    out
}

/// Secrets and PII, sorted by position, never overlapping. Every signal has a span and an entity.
pub fn find_entities(text: &str) -> Vec<Signal> {
    entity::find(text)
}

/// Personal names and postal addresses, sorted by position, never overlapping. Expect misses and false alarms.
pub fn find_people(text: &str) -> Vec<Signal> {
    people::find(text)
}

/// Replace each entity signal's span with `[REDACTED_<ENTITY>]`.
///
/// A span that does not fit the text is clamped and widened to whole characters, so a bad one never leaks part of a value.
pub fn redact(text: &str, entities: &[Signal]) -> String {
    let mut spans: Vec<_> = entities
        .iter()
        .filter_map(|s| {
            let ((a, b), entity) = (s.span?, s.entity?);
            Some((text.floor_char_boundary(a.min(b)), text.ceil_char_boundary(a.max(b).min(text.len())), entity))
        })
        .filter(|(start, end, _)| start < end)
        .collect();
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (start, end, entity) in spans {
        if end <= at {
            continue;
        }
        out.push_str(&text[at..start.max(at)]);
        out.push_str(&format!("[REDACTED_{}]", entity.as_str().to_ascii_uppercase()));
        at = end;
    }
    out.push_str(&text[at..]);
    out
}

/// Remove invisible characters that carry no meaning for a human reader.
pub fn strip_hidden(text: &str) -> String {
    text::strip_hidden(text)
}

/// Remove terminal escape sequences and control characters; keep tab and LF, and turn CRLF into LF.
pub fn strip_control(text: &str) -> String {
    text::strip_control(text)
}

/// Inspection copy with hidden text revealed and look-alikes folded. Never forward it.
pub fn normalize(text: &str) -> String {
    text::normalize(text)
}

/// Readable text found inside base64, hex, percent or \u escapes, rot13 or reversed lines: (encoding name, decoded text). Bounded in count.
pub fn decoded_segments(text: &str) -> Vec<(&'static str, String)> {
    decode::decode(text).0
}
