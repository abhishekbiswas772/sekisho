//! Secrets and PII. Formats with a checksum are validated; formats without one need context nearby.

use super::{Entity, Signal};
use crate::Severity;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// A candidate value in its text.
struct Hit<'a> {
    text: &'a str,
    start: usize,
    end: usize,
}

struct Recognizer {
    entity: Entity,
    pattern: Regex,
    /// The value must not be part of a longer token.
    whole: bool,
    /// End of the accepted value, or None.
    check: fn(&Hit) -> Option<usize>,
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)example|placeholder|your|xxxx|change[_-]?me|dummy|sample|redacted|<|\{\{|\$\{|\$\(|\*\*\*|\.\.\.|environ|process\.env|getenv")
});
static CALL: LazyLock<Regex> = LazyLock::new(|| regex(r"^(?:[A-Za-z_][\w.:]*[(\[]|[$/%&]|\.{1,2}/|https?:)"));
static PHONE_WORD: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?i)phone|mobile|\bmob\b|\bcell\b|\bcall\b|contact|whats ?app|\btel\b|\bsms\b|\bph\b|helpline|landline|dial|फ़?ोन|मोबाइल|कॉल|संपर्क|सम्पर्क|व्हाट्सएप|व्हाट्सऐप",
    )
});
static NUMBER_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\bnumber\b|\bno\b|\bnum\b|नंबर|नम्बर"));
static RECORD_WORD: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?i)\border|\bord\b|invoice|\binv\b|ticket|tracking|\bawb\b|shipment|transaction|\btxn|\butr\b|\brrn\b|\bref\b|reference|\bsku\b|serial|barcode|\bean\b|\bisbn\b|\bbuild\b|\bseed\b|timestamp|\bepoch\b|checksum|\baccount|\ba/c\b|batch|ऑर्डर|आर्डर|इनवॉइस|टिकट|ट्रैकिंग",
    )
});
static AADHAAR_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)aa?dh?aa?r|\buid(?:ai)?\b|आधार"));
static CARD_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\bcard|credit|debit|visa|master ?card|rupay|amex|कार्ड"));
static PAN_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\bpan\b|पैन"));
static IFSC_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\bifsc\b|आईएफएससी"));
static VOTER_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)voter|\bepic\b|election|मतदाता|वोटर"));
static PASSPORT_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)passport|पासपोर्ट"));
static SSN_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\bssn\b|social security"));
static NINO_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)national insurance|\bnino\b|\bni (?:number|no)\b"));
static NHS_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\bnhs\b"));
static ABHA_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\babha\b|health id|आभा"));
static MEDICARE_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)medicare|\bmbi\b"));
static RECORD_ID_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)(?:\bmrn\b|medical record(?: (?:number|no\.?))?)[ :#-]{0,4}(?:is )?$"));
static UPI_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\bupi\b|\bvpa\b|\bg ?pay\b|phonepe|paytm|bhim|यूपीआई"));

const BANKS: &str = "SBIN HDFC ICIC UTIB PUNB KKBK YESB IDIB BARB CNRB UBIN IOBA BKID MAHB CBIN UCBA PSIB IDFB INDB FDRL SIBL KVBL CIUB RATN BDBL \
    AUBL AIRP PYTM JAKA KARB DCBL TMBL CSBK DLXB ESFB UJVN JIOP IPOS SCBL CITI HSBC DEUT SRCB COSB SVCB ABHY NKGS KARB ALLA ANDB CORP ORBC SYNB VIJB";

impl<'a> Hit<'a> {
    fn value(&self) -> &'a str {
        &self.text[self.start..self.end]
    }

    fn before(&self) -> &'a str {
        &self.text[self.text.floor_char_boundary(self.start.saturating_sub(60))..self.start]
    }

    fn after(&self) -> &'a str {
        &self.text[self.end..self.text.floor_char_boundary(self.end + 40)]
    }

    fn near(&self, words: &Regex) -> bool {
        words.is_match(self.before()) || words.is_match(self.after())
    }

    /// A record number such as an order id, with no closer word that names the entity.
    fn is_record(&self, words: &Regex) -> bool {
        let last = |re: &Regex| re.find_iter(self.before()).last().map(|m| m.end());
        last(&RECORD_WORD).is_some_and(|record| last(words).is_none_or(|own| own < record))
    }

    fn keep(&self, ok: bool) -> Option<usize> {
        ok.then_some(self.end)
    }
}

/// Zero of each digit script accepted in identifiers: ASCII, Arabic, Persian, the Indic scripts, full width.
const ZEROS: [u32; 13] = [0x30, 0x660, 0x6f0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66, 0xff10];

fn digit(c: char) -> Option<u32> {
    ZEROS.iter().find_map(|zero| (c as u32).checked_sub(*zero).filter(|d| *d < 10))
}

fn digits(text: &str) -> Vec<u32> {
    text.chars().filter_map(digit).collect()
}

fn verhoeff(ds: &[u32]) -> bool {
    const D: [&[u8; 10]; 10] =
        [b"0123456789", b"1234067895", b"2340178956", b"3401289567", b"4012395678", b"5987604321", b"6598710432", b"7659821043", b"8765932104", b"9876543210"];
    const P: [&[u8; 10]; 8] = [b"0123456789", b"1576283094", b"5803796142", b"8916043527", b"9453126870", b"4286573901", b"2793806415", b"7046913258"];
    ds.iter().rev().enumerate().fold(0usize, |c, (i, d)| usize::from(D[c][usize::from(P[i % 8][*d as usize] - b'0')] - b'0')) == 0
}

fn luhn(ds: &[u32]) -> bool {
    let sum: u32 = ds.iter().rev().enumerate().map(|(i, &d)| if i % 2 == 0 { d } else { d * 2 / 10 + d * 2 % 10 }).sum();
    sum.is_multiple_of(10) && ds.iter().any(|d| *d != ds[0])
}

/// Length and leading digits that a card network issues.
fn issued(ds: &[u32]) -> bool {
    let lead = |n: usize| ds.iter().take(n).fold(0, |a, d| a * 10 + d);
    match ds.len() {
        13 | 19 => ds[0] == 4 || ds.len() == 19 && matches!(lead(2), 60 | 62 | 65),
        14 => matches!(lead(2), 36 | 38 | 39) || matches!(lead(3), 300..=305),
        15 => matches!(lead(2), 34 | 37),
        16 => {
            ds[0] == 4
                || matches!(lead(2), 51..=55 | 60 | 62 | 65 | 81 | 82)
                || matches!(lead(3), 508 | 644..=649)
                || matches!(lead(4), 2221..=2720 | 3528..=3589)
        }
        _ => false,
    }
}

/// The digits may run on into an expiry date, so try each length from the longest.
fn card(hit: &Hit) -> Option<usize> {
    if hit.is_record(&CARD_WORD) {
        return None;
    }
    let mut ds = Vec::new();
    let mut found = None;
    let mut chars = hit.value().char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        ds.extend(digit(c));
        let ends = digit(c).is_some() && chars.peek().is_none_or(|(_, n)| digit(*n).is_none());
        if ends && issued(&ds) && luhn(&ds) {
            found = Some(hit.start + i + c.len_utf8());
        }
    }
    found
}

fn aadhaar(hit: &Hit) -> Option<usize> {
    let ds = digits(hit.value());
    let separators: Vec<char> = hit.value().chars().filter(|c| digit(*c).is_none()).collect();
    let named = hit.near(&AADHAAR_WORD);
    // A fourth group of four makes it a card or another long number.
    let mut rest = hit.after().chars();
    let longer = separators.first().is_some_and(|s| rest.next() == Some(*s)) && rest.take_while(|c| digit(*c).is_some()).count() == 4;
    let phone = ds.starts_with(&[9, 1]) && ds.get(2).is_some_and(|d| *d >= 6) && hit.near(&PHONE_WORD);
    let ok = ds.len() == 12
        && ds[0] >= 2
        && matches!(separators[..], [] | [_, _])
        && separators.first() == separators.last()
        && verhoeff(&ds)
        && (named || !longer && !phone && !hit.is_record(&AADHAAR_WORD));
    hit.keep(ok)
}

fn gstin(hit: &Hit) -> Option<usize> {
    let value = hit.value().to_ascii_uppercase();
    let codes: Vec<u32> = value.chars().filter_map(|c| c.to_digit(36)).collect();
    let (check, body) = codes.split_last()?;
    let total: u32 = body.iter().enumerate().map(|(i, code)| code * if i % 2 == 0 { 1 } else { 2 }).map(|p| p / 36 + p % 36).sum();
    let state = codes[0] * 10 + codes[1];
    hit.keep(codes.len() == 15 && (36 - total % 36) % 36 == *check && matches!(state, 1..=38 | 97 | 99))
}

/// The pattern may run on into a following capitalised word, so try each group end from the longest.
fn iban(hit: &Hit) -> Option<usize> {
    let mut value = hit.value();
    loop {
        let compact: Vec<char> = value.chars().filter(|c| *c != ' ').collect();
        if compact.len() < 15 {
            return None;
        }
        let mut rest = 0;
        for c in compact[4..].iter().chain(&compact[..4]) {
            let code = c.to_digit(36)?;
            rest = (rest * if code > 9 { 100 } else { 10 } + code) % 97;
        }
        if rest == 1 && compact.len() <= 34 {
            return Some(hit.start + value.len());
        }
        value = value[..value.rfind(' ')?].trim_end();
    }
}

fn ssn(hit: &Hit) -> Option<usize> {
    let ds = digits(hit.value());
    let number = |part: &[u32]| part.iter().fold(0, |a, d| a * 10 + d);
    let issued = !matches!(number(&ds[..3]), 0 | 666 | 900..) && number(&ds[3..5]) > 0 && number(&ds[5..]) > 0;
    hit.keep(issued && hit.near(&SSN_WORD))
}

fn nino(hit: &Hit) -> Option<usize> {
    let prefix = hit.value()[..2].to_ascii_uppercase();
    hit.keep(!matches!(prefix.as_str(), "BG" | "GB" | "NK" | "KN" | "TN" | "NT" | "ZZ") && hit.near(&NINO_WORD))
}

fn nhs(hit: &Hit) -> Option<usize> {
    let ds = digits(hit.value());
    let total: u32 = ds.iter().take(9).zip((2..=10).rev()).map(|(d, weight)| d * weight).sum();
    hit.keep((11 - total % 11) % 11 == ds[9] && hit.near(&NHS_WORD))
}

fn entropy(text: &str) -> f64 {
    let mut counts = BTreeMap::new();
    let mut total = 0.0;
    for c in text.chars() {
        *counts.entry(c).or_insert(0.0) += 1.0;
        total += 1.0;
    }
    -counts.values().map(|n: &f64| n / total * (n / total).log2()).sum::<f64>()
}

fn real(hit: &Hit) -> Option<usize> {
    hit.keep(!PLACEHOLDER.is_match(hit.value()))
}

fn random_value(hit: &Hit) -> Option<usize> {
    let value = hit.value();
    let numbers = value.bytes().filter(u8::is_ascii_digit).count();
    let mixed = value.bytes().any(|b| b.is_ascii_uppercase()) || numbers >= 4;
    hit.keep(real(hit).is_some() && !CALL.is_match(value) && numbers > 0 && mixed && entropy(value) >= 3.3)
}

/// People choose short passwords, so accept eight characters when they mix kinds.
fn password(hit: &Hit) -> Option<usize> {
    let value = hit.value();
    let kinds: [fn(&u8) -> bool; 3] = [u8::is_ascii_digit, u8::is_ascii_alphabetic, u8::is_ascii_punctuation];
    let mixed = kinds.iter().all(|kind| value.as_bytes().iter().any(kind));
    let chosen = mixed && real(hit).is_some() && !CALL.is_match(value) && !value.contains(['(', ')', '[', ']', '{', '}']);
    hit.keep(chosen || value.len() >= 12 && random_value(hit).is_some())
}

fn phone(hit: &Hit) -> Option<usize> {
    let named = hit.near(&PHONE_WORD) && !hit.is_record(&PHONE_WORD);
    hit.keep(named || NUMBER_WORD.is_match(hit.before()) && !RECORD_WORD.is_match(hit.before()))
}

fn world_phone(hit: &Hit) -> Option<usize> {
    let ds = digits(hit.value());
    // "+2026-12-23" is an added line in a diff.
    let date = ds.len() >= 8 && matches!(ds[0] * 10 + ds[1], 19 | 20) && ds[4] * 10 + ds[5] <= 12 && hit.value().contains('-');
    hit.keep((8..=15).contains(&ds.len()) && !date)
}

fn upi(hit: &Hit) -> Option<usize> {
    const HANDLES: &str = " ybl ibl axl paytm ptyes ptaxis pthdfc ptsbi okaxis okhdfcbank okicici oksbi upi apl yapl rapl axisbank axisb hdfcbank \
        icici sbi kotak idfcbank freecharge jupiteraxis fam waaxis wahdfcbank waicici wasbi yesbank pnb barodampay cnrb indus federal idbi slice ikwik ";
    let (_, handle) = hit.value().rsplit_once('@')?;
    let known = HANDLES.contains(&format!(" {} ", handle.to_ascii_lowercase()));
    hit.keep(known || UPI_WORD.is_match(hit.before()))
}

fn email(hit: &Hit) -> Option<usize> {
    let value = hit.value().to_ascii_lowercase();
    let (local, domain) = value.split_once('@')?;
    let machine = matches!(local, "git" | "noreply" | "no-reply" | "donotreply" | "do-not-reply") || domain == "users.noreply.github.com";
    let reserved = matches!(domain, "example.com" | "example.org" | "example.net" | "domain.com" | "email.com");
    let stand_in = matches!(
        local,
        "user" | "username" | "you" | "your" | "name" | "yourname" | "your.name" | "your-name" | "email" | "me" | "someone" | "foo" | "bar" | "test" | "admin"
    );
    // "logo@2x.png" is an image.
    let file = matches!(domain.rsplit('.').next(), Some("png" | "jpg" | "jpeg" | "svg" | "gif" | "webp" | "js" | "css" | "ts"));
    hit.keep(!machine && !file && !(reserved && stand_in))
}

/// Order matters: where two entities overlap, the first listed wins.
static RECOGNIZERS: LazyLock<Vec<Recognizer>> = LazyLock::new(|| {
    use Entity::*;
    let one = |entity, whole, pattern: &str, check| Recognizer { entity, pattern: regex(pattern), whole, check };
    vec![
        one(Secret, false, r"-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----", private_key),
        one(Secret, true, r"(?:AKIA|ASIA)[0-9A-Z]{16}", |h| h.keep(!h.value().contains("EXAMPLE"))),
        one(
            Secret,
            true,
            r"gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255}|glpat-[A-Za-z0-9_-]{20,64}|npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{30,64}|xox[abeoprs]-[A-Za-z0-9-]{10,200}|(?:sk|rk)_live_[A-Za-z0-9]{16,200}|AIza[A-Za-z0-9_-]{35}|sk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,200}|SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}|rzp_live_[A-Za-z0-9]{14}",
            |h| h.keep(real(h).is_some() && h.value().bytes().any(|b| b.is_ascii_digit())),
        ),
        one(Secret, true, r"eyJ[A-Za-z0-9_-]{8,4000}\.eyJ[A-Za-z0-9_-]{8,8000}\.[A-Za-z0-9_-]{8,2000}", |h| Some(h.end)),
        one(Secret, false, r#"[A-Za-z][A-Za-z0-9+]{1,20}://[^\s:/@"']{0,64}:([^\s/@"']{3,128})@[A-Za-z0-9\[]"#, |h| {
            h.keep(real(h).is_some() && !matches!(h.value().to_ascii_lowercase().as_str(), "password" | "pass" | "postgres" | "root" | "secret" | "pwd"))
        }),
        one(Secret, false, r"(?i)\bauthorization[\x22']?\s{0,3}[:=]\s{0,3}[\x22']?(?:bearer|basic|token)\s{1,3}([A-Za-z0-9_.+/=~-]{16,2000})", real),
        one(
            Secret,
            false,
            r#"(?i)(?:password|passwd|passphrase|pwd|पासवर्ड)["']?(?:\s{0,3}(?::|=>?)\s{0,3}|\s(?:is|hai|है)\s{1,3}(?:[:-]\s{0,3})?)["']?([^\s"',;<>]{8,200})"#,
            password,
        ),
        one(
            Secret,
            false,
            r#"(?i)(?:secret|api[_ -]?key|access[_-]?key|secret[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token|bearer[_-]?token|bot[_-]?token)["']?(?:\s{0,3}(?::|=>?)\s{0,3}|\s(?:is|hai|है)\s{1,3})["']?([^\s"',;<>]{16,400})"#,
            random_value,
        ),
        one(Gstin, true, r"(?i)[0-9]{2}[a-z]{5}[0-9]{4}[a-z][1-9a-z]z[0-9a-z]", gstin),
        one(Iban, true, r"[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?", iban),
        one(HealthId, true, r"\d{2}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}", |h| h.keep(h.near(&ABHA_WORD))),
        one(HealthId, true, r"\d{3}[ -]?\d{3}[ -]?\d{4}", nhs),
        one(HealthId, true, r"[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y]{2}\d{2}", |h| {
            h.keep(h.near(&MEDICARE_WORD))
        }),
        one(HealthId, true, r"\d{6,10}", |h| h.keep(RECORD_ID_WORD.is_match(h.before()))),
        one(UsSsn, true, r"\d{3}[ -]?\d{2}[ -]?\d{4}", ssn),
        one(UkNino, true, r"(?i)[a-ceghj-pr-tw-z][a-ceghj-npr-tw-z] ?\d{2} ?\d{2} ?\d{2} ?[a-d]", nino),
        one(PaymentCard, true, r"[2-68२-६८]\d{3}(?:[ -]?\d){9,15}", card),
        one(Aadhaar, true, r"\d{4}[ -]?\d{4}[ -]?\d{4}", aadhaar),
        one(Pan, true, r"(?i)[a-z]{3}[abcfghjlpt][a-z][0-9]{4}[a-z]", |h| h.keep(!h.value().bytes().any(|b| b.is_ascii_lowercase()) || h.near(&PAN_WORD))),
        one(Ifsc, true, r"(?i)[a-z]{4}0[a-z0-9]{6}", |h| {
            let value = h.value();
            let listed = BANKS.split_whitespace().any(|bank| value.starts_with(bank)) && value[5..].bytes().filter(u8::is_ascii_digit).count() >= 3;
            h.keep(listed || h.near(&IFSC_WORD))
        }),
        one(VoterId, true, r"(?i)[a-z]{3}/?[0-9]{7}", |h| h.keep(h.near(&VOTER_WORD))),
        one(Passport, true, r"(?i)[a-z][ -]?[0-9]{7}", |h| h.keep(h.near(&PASSPORT_WORD))),
        one(Email, true, r"[A-Za-z0-9_][A-Za-z0-9_.%+-]{0,63}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}", email),
        one(Upi, true, r"[A-Za-z0-9][A-Za-z0-9_.-]{1,63}@[A-Za-z][A-Za-z0-9]{1,19}", upi),
        one(Phone, false, r"(?:\+|00|००)[ ]?(?:91|९१)[ -]{0,2}(?:0|\(0\)[ ]?)?[6-9६-९](?:[ -]?\d){9}", |h| {
            h.keep(!h.before().ends_with(|c: char| c.is_alphanumeric()))
        }),
        one(Phone, true, r"(?:0|91[ -]?|९१[ -]?)?[6-9६-९](?:[ -]?\d){9}", phone),
        one(Phone, true, r"0[1-9]\d{1,3}[ -]\d{6,8}", |h| h.keep(h.near(&PHONE_WORD) && !h.is_record(&PHONE_WORD))),
        one(Phone, false, r"\+[1-9]\d{0,2}(?:[ .-]?\(?\d{1,4}\)?){2,6}", |h| world_phone(h).filter(|_| !h.before().ends_with(|c: char| c.is_alphanumeric()))),
        one(Phone, false, r"\([2-9]\d{2}\)[ .-]?[2-9]\d{2}[ .-]\d{4}", |h| h.keep(!h.before().ends_with(|c: char| c.is_alphanumeric()))),
        one(Phone, true, r"(?:1[ .-])?[2-9]\d{2}[ .-][2-9]\d{2}[ .-]\d{4}", |h| {
            // Three numbers in a table row look the same unless dashes join them.
            h.keep(!h.is_record(&PHONE_WORD) && (h.near(&PHONE_WORD) || !h.value().contains([' ', '.'])))
        }),
    ]
});

/// Covers the key body too. Without an END line, takes the lines that look like key material.
fn private_key(hit: &Hit) -> Option<usize> {
    const FAR: usize = 16_000;
    let window = &hit.text[hit.end..hit.text.floor_char_boundary(hit.end + FAR)];
    let footer = window.find("-----END ").and_then(|at| window[at + 9..].find("-----").map(|len| (at, at + 9 + len + 5)));
    let (body, end) = match footer {
        Some((at, end)) if end - at < 80 => (at, end),
        _ => {
            let key = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '\\' | '\r');
            let len = window.split_inclusive('\n').take_while(|line| line.trim_end_matches('\n').chars().all(key)).map(str::len).sum();
            (len, len)
        }
    };
    let material = window[..body].bytes().filter(u8::is_ascii_alphanumeric).count();
    (material >= 16).then_some(hit.end + end)
}

fn is_token(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || digit(c).is_some()
}

/// The value starts a token. A dash counts as part of a token only when that token holds digits, as in a UUID.
fn starts_token(text: &str, start: usize) -> bool {
    let mut back = text[..start].chars().rev();
    match back.next() {
        None => true,
        Some('+') => false,
        Some('.') => !back.next().is_some_and(|c| digit(c).is_some()),
        Some('-') => !back.take(40).take_while(|c| is_token(*c) || *c == '-').any(|c| digit(c).is_some()),
        Some(c) => !is_token(c),
    }
}

fn ends_token(text: &str, end: usize) -> bool {
    let mut ahead = text[end..].chars();
    match ahead.next() {
        None => true,
        Some('-') => !ahead.next().is_some_and(is_token),
        Some('.') => !ahead.next().is_some_and(|c| digit(c).is_some()),
        Some(c) => !is_token(c),
    }
}

pub fn find(text: &str) -> Vec<Signal> {
    let mut taken: BTreeMap<usize, (usize, Entity)> = BTreeMap::new();
    for rule in RECOGNIZERS.iter() {
        let mut at = 0;
        while at < text.len() {
            // Captures are slower, so only patterns that have a group pay for them.
            let (whole, value) = if rule.pattern.captures_len() > 1 {
                let Some(c) = rule.pattern.captures_at(text, at) else { break };
                let whole = c.get_match();
                (whole.range(), c.get(1).unwrap_or(whole).range())
            } else {
                let Some(m) = rule.pattern.find_at(text, at) else { break };
                (m.range(), m.range())
            };
            let next = text.ceil_char_boundary(whole.start + 1);
            if let Some((_, &(end, _))) = taken.range(..value.end).next_back().filter(|(_, (end, _))| *end > value.start) {
                at = end.max(next);
                continue;
            }
            if rule.whole && !starts_token(text, whole.start) {
                // Every other start in this run of token characters fails too.
                at = text[next..].find(|c| !is_token(c)).map_or(text.len(), |i| next + i);
                continue;
            }
            let hit = Hit { text, start: value.start, end: value.end };
            match (rule.check)(&hit).filter(|end| !rule.whole || ends_token(text, *end)) {
                Some(end) if taken.range(value.start..end).next().is_none() => {
                    taken.insert(value.start, (end, rule.entity));
                    at = end;
                }
                _ => at = next,
            }
        }
    }
    let signal = |(start, (end, entity)): (usize, (usize, Entity))| {
        let secret = entity == Entity::Secret;
        Signal {
            rule: if secret { "SEK-PII-001" } else { "SEK-PII-002" },
            category: if secret { "secret" } else { "pii" },
            severity: if secret { Severity::High } else { Severity::Medium },
            message: format!("{} value", entity.as_str()),
            span: Some((start, end)),
            entity: Some(entity),
        }
    };
    taken.into_iter().map(signal).collect()
}
