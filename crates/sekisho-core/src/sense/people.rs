//! Personal names and postal addresses. Neither has a checksum, so only a label, a title or the shape of an address counts.

use super::{Entity, Signal};
use crate::Severity;
use regex::Regex;
use std::ops::Range;
use std::sync::LazyLock;

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static pattern")
}

/// A label that names a person. Its value may be in any case.
static PERSON_LABEL: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r#"(?i)(?:^|[^\w.$])(?:customer|client|patient|employee|contact|account[ _-]?holder|card[ _-]?holder|beneficiary|father(?:'?s)?|mother(?:'?s)?|husband(?:'?s)?|spouse|nominee|passenger|guest|recipient|sender|buyer|tenant|applicant|student|candidate|full|first|last|middle|maiden|given)[ _-]?names?["'*]{0,3}[ \t]{0,3}[:=][ \t]{0,3}(["']?)"#,
    )
});
/// `name` alone also labels packages, steps and files, so its value has to look like a name.
static NAME_LABEL: LazyLock<Regex> = LazyLock::new(|| {
    regex(r#"(?im)(?:^[ \t]{0,8}|[,{(;|][ \t]{0,3})["'*]{0,3}name["'*]{0,3}[ \t]{0,3}[:=][ \t]{0,3}["']?|\b(?:my name(?: is|:)|mera na+m)[ \t]{1,3}"#)
});
static HINDI_LABEL: LazyLock<Regex> =
    LazyLock::new(|| regex(r"नाम[ \t]{0,3}[:=-][ \t]{0,3}|(?:मेरा|उनका|उसका|इनका) नाम[ \t]{1,3}|(?:^|[\s,;(])(?:श्रीमती|श्री|सुश्री|डॉ\.?|कुमारी)[ \t]{1,3}"));
static TITLE: LazyLock<Regex> = LazyLock::new(|| regex(r"\b(?:Mr|Mrs|Ms|Mx|Dr|Prof|Shri|Shrimati|Smt|Sri|Kumari)(?:\.[ \t]{0,2}|[ \t]{1,2})"));

/// One to four capitalised words, initials included.
static CAPITALISED: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"^(?:\p{Lu}\.[ ]?){0,3}\p{Lu}[\p{L}\p{M}]*(?:['’-]\p{L}[\p{L}\p{M}]*)*(?:[ ]\p{Lu}\.|[ ](?:(?:(?:de|da|van|von|bin|al)[ ])?\p{Lu}[\p{L}\p{M}]*(?:['’-]\p{L}[\p{L}\p{M}]*)*)){0,3}",
    )
});
static ANY_CASE: LazyLock<Regex> = LazyLock::new(|| regex(r"^\p{L}[\p{L}\p{M}'’.-]*(?:[ ]\p{L}[\p{L}\p{M}'’.-]*){0,3}"));
static HINDI: LazyLock<Regex> = LazyLock::new(|| regex(r"^[\p{Devanagari}]{2,20}(?:[ ][\p{Devanagari}]{2,20}){0,2}"));

/// Words that never stand in a person's name but often in the name of a thing.
const THINGS: &str = " a an the and or of for to in on with by is not my your our new old no yes all any null none nil undefined unknown true false str string text varchar required optional \
    todo tbd n/a anonymous test tests testing build builds deploy release run runs lint check checks install setup set up upload download publish update create get add remove delete open close \
    name names value field column table user users admin guest default main server service services client api app apps application project product products package module library file files folder \
    model agent agents tool tools skill skills code data base database cloud web website site page home report reports invoice order orders account bank banks inc ltd llc llp pvt limited corp \
    corporation company co gmbh plc group holdings technologies technology tech solutions systems software labs lab studio studios industries enterprises enterprise store stores shop foundation \
    university college school institute hospital hotel department ministry office team street road avenue suite apt unit north south east west lanka pepper martens robot clean word excel windows \
    linux macos ubuntu docker python rust java node react kubernetes github gitlab action actions workflow job step pipeline version license pro plus max mini ultra edition series set kit \
    phone laptop desktop cable charger widget premium standard basic blue red green black white january february march april june july august september october november december monday tuesday \
    wednesday thursday friday saturday sunday ";
/// Words that follow a name in a Hindi sentence.
const AFTER_NAME: &[&str] =
    &["है", "हैं", "था", "थे", "ने", "को", "से", "का", "की", "के", "जी", "में", "पर", "और", "या", "भी", "तो", "क्या", "नहीं", "लिखें", "बताएं", "बताइए"];

fn is_thing(name: &str) -> bool {
    name.split([' ', '-']).any(|w| THINGS.contains(&format!(" {} ", w.trim_matches('.').to_lowercase())))
}

/// The value is over: what follows is no more text of the same field.
fn closed(rest: &str) -> bool {
    rest.trim_start_matches([' ', '\t']).chars().next().is_none_or(|c| "\"'\r\n,;|<)}]*".contains(c)) || rest.starts_with(". ")
}

fn names(text: &str, out: &mut Vec<(Range<usize>, Entity)>) {
    let mut keep = |start: usize, value: &str| out.push((start..start + value.trim_end().len(), Entity::PersonName));
    for label in PERSON_LABEL.captures_iter(text) {
        let start = label.get_match().end();
        let rest = &text[start..];
        let Some(value) = ANY_CASE.find(rest).map(|m| m.as_str()) else { continue };
        let quoted = !label[1].is_empty();
        let lower = value.chars().next().is_some_and(char::is_lowercase);
        if closed(&rest[value.len()..]) && !is_thing(value) && (!lower || quoted || value.contains(' ')) {
            keep(start, value);
        }
    }
    for label in NAME_LABEL.find_iter(text) {
        let rest = &text[label.end()..];
        let Some(value) = CAPITALISED.find(rest).map(|m| m.as_str()) else { continue };
        let said = !label.as_str().contains([':', '=']) || label.as_str().to_lowercase().contains("my name");
        if !is_thing(value) && (said || value.trim_end().contains(' ') && closed(&rest[value.len()..])) {
            keep(label.end(), value);
        }
    }
    for title in TITLE.find_iter(text) {
        let Some(value) = CAPITALISED.find(&text[title.end()..]).map(|m| m.as_str()) else { continue };
        let first = value.split(' ').next().unwrap_or(value);
        // "Dr. Rao Monday" is a name and a day.
        let len = value.match_indices(' ').map(|(at, _)| at).chain([value.len()]).take_while(|&at| !is_thing(&value[..at])).last();
        if let Some(len) = len.filter(|_| first.chars().count() > 1) {
            keep(title.end(), &value[..len]);
        }
    }
    for label in HINDI_LABEL.find_iter(text) {
        let Some(value) = HINDI.find(&text[label.end()..]).map(|m| m.as_str()) else { continue };
        let len = value.split_inclusive(' ').take_while(|w| !AFTER_NAME.contains(&w.trim_end())).map(str::len).sum::<usize>();
        if len > 0 {
            keep(label.end(), &value[..len]);
        }
    }
}

static PIN: LazyLock<Regex> = LazyLock::new(|| regex(r"[1-9१-९]\d{2} ?\d{3}"));
static ZIP: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"\b(?:A[KLRZ]|C[AOT]|D[CE]|FL|GA|HI|I[ADLN]|K[SY]|LA|M[ADEINOST]|N[CDEHJMVY]|O[HKR]|PA|RI|S[CD]|T[NX]|UT|V[AT]|W[AIVY]|Alabama|Arizona|California|Colorado|Florida|Georgia|Illinois|Massachusetts|Michigan|New York|New Jersey|North Carolina|Ohio|Oregon|Pennsylvania|Texas|Virginia|Washington),?[ \n]\s?\d{5}(?:-\d{4})?",
    )
});
static HOUSE: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?i)\b(?:flat|house|h\. ?no|plot|door|shop|room|villa|bungalow|apartment|apt)\b\.?(?: ?(?:no|number)\b\.?)?[ :#-]{0,3}[a-z]{0,2}[-/ ]?\d|(?:मकान|फ्लैट|प्लॉट|घर)(?: (?:नंबर|नं\.?|संख्या))?[ :-]{0,3}\d|(?m:^|[:,]\s?|\b(?:at|to) )[#]?\d{1,5}(?:[/-]\w{1,5})?[a-z]?,? [\p{Lu}\p{Devanagari}]",
    )
});
static STREET: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"\b(?:Road|Rd|Street|Marg|Nagar|Lane|Gali|Colony|Layout|Chowk|Vihar|Enclave|Extension|Society|Apartments?|Residency|Bhavan|Puram|Cross|Main|Bazaar|Bazar|Towers?|Sector[ -]?\d+|Phase[ -]?(?:\d+|I+)|Block[ -]?\w{1,2})\b|मार्ग|सड़क|रोड|गली|नगर|कॉलोनी|विहार|सेक्टर|चौक",
    )
});
static PLACE: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?i)\b(?:pin|pin ?code|postal code|mumbai|bombay|delhi|bengaluru|bangalore|hyderabad|chennai|kolkata|pune|ahmedabad|jaipur|lucknow|kanpur|nagpur|indore|thane|bhopal|patna|vadodara|ghaziabad|noida|gurgaon|gurugram|ludhiana|agra|nashik|faridabad|surat|rajkot|varanasi|srinagar|amritsar|ranchi|raipur|guwahati|chandigarh|coimbatore|madurai|kochi|thiruvananthapuram|visakhapatnam|vijayawada|mysuru|mysore|bhubaneswar|dehradun|maharashtra|karnataka|tamil nadu|kerala|telangana|andhra pradesh|gujarat|rajasthan|uttar pradesh|madhya pradesh|west bengal|bihar|punjab|haryana|odisha|assam|jharkhand|goa)\b|पिन|मुंबई|दिल्ली|पुणे|बेंगलुरु|चेन्नई|कोलकाता|हैदराबाद|जयपुर|लखनऊ|पटना|भोपाल|इंदौर|नागपुर",
    )
});
static US_STREET: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"\b\d{1,6} (?:(?:[NSEW]\.?|[A-Z][\w.'-]*|\d{1,3}(?:st|nd|rd|th))[ ]){1,5}(?:St|Street|Ave|Avenue|Blvd|Boulevard|Rd|Road|Dr|Drive|Ln|Lane|Way|Ct|Court|Pl|Place|Pkwy|Parkway|Ter|Terrace|Cir|Circle|Hwy|Highway|Close|Crescent|Cres|Gardens|Square|Mews|Hill|Grove|Row|Park|Parade|Esplanade|Quay)\b|\bP\.? ?O\.? Box \d+",
    )
});
/// Postal codes of the United Kingdom, Canada, Ireland and Australia. They follow a street in the same order as in the US.
static OTHER_CODE: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"\b(?:[A-Z]{1,2}\d[A-Z\d]? ?\d[ABD-HJLNP-UW-Z]{2}|[ABCEGHJ-NPRSTVXY]\d[A-Z] ?\d[A-Z]\d|[AC-FHKNPRTV-Y]\d[\dW] ?[0-9AC-FHKNPRTV-Y]{4}|(?:NSW|VIC|QLD|WA|SA|TAS|ACT|NT),? \d{4})\b",
    )
});
/// Whole addresses of Germany, Austria and France, where the code stands before the town.
static EUROPE: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"\b\p{Lu}[\p{L}.-]*(?:[ -]\p{Lu}[\p{L}.-]*){0,3}(?:[ -]?[Ss]tra(?:ß|ss)e|[Ss]tr\.|[Ww]eg|[ -]?[Pp]latz|[ -]?[Aa]llee|[Gg]asse|[Dd]amm|[Uu]fer) \d{1,4} ?[a-z]?,?\s(?:[DA]-)?\d{4,5} \p{Lu}\p{L}+|\b\d{1,4}(?: ?(?:bis|ter))?,? (?i:rue|avenue|boulevard|place|chemin|impasse|quai|allée|cours) [\p{L}'’ -]{2,60},?\s\d{5} \p{Lu}\p{L}+",
    )
});
static ADDRESS_LABEL: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)(?:address|पता)[\x22']?[ \t]{0,3}[:=-]\s{0,3}[\x22']?"));

/// Bytes of an address that may stand before its postal code.
const REACH: usize = 200;

fn addresses(text: &str, out: &mut Vec<(Range<usize>, Entity)>) {
    let digit = |c: char| c.is_numeric();
    out.extend(EUROPE.find_iter(text).map(|m| (m.range(), Entity::PostalAddress)));
    for (codes, us) in [(&PIN, false), (&ZIP, true), (&OTHER_CODE, true)] {
        for code in codes.find_iter(text) {
            if text[code.end()..].starts_with(|c: char| digit(c) || c.is_alphabetic() || c == '_')
                || text[..code.start()].ends_with(|c: char| c.is_alphanumeric() || "_.+/#$₹".contains(c))
            {
                continue;
            }
            let from = text.floor_char_boundary(code.start().saturating_sub(REACH));
            // A blank line ends an address, and so does an earlier one.
            let from = text[from..code.start()]
                .rfind("\n\n")
                .map_or(from, |at| from + at + 2)
                .max(out.last().map_or(0, |(r, _)| if r.end <= code.start() { r.end } else { 0 }));
            let window = &text[from..code.start()];
            let start = if us {
                US_STREET.find_iter(window).last().map(|m| m.start())
            } else {
                let (house, street) = (HOUSE.find(window), STREET.find(window));
                let near = &window[window.floor_char_boundary(window.len().saturating_sub(48))..];
                let enough = match (house, street) {
                    (Some(_), Some(_)) => true,
                    (None, None) => false,
                    _ => PLACE.is_match(near),
                };
                // A sentence break after the last cue means that the number belongs to something else.
                let last = [house, street].into_iter().flatten().map(|m| m.end()).max().unwrap_or(0);
                let broken = window[last..].contains([';', '?', '!']) || window[last..].contains(". ");
                let line =
                    street.map(|m| window[..m.start()].rfind(['\n', ':', '.', '"']).map_or(0, |at| at + window[at..].chars().next().map_or(1, char::len_utf8)));
                // "Ship to Flat 2, MG Road" starts at the flat; "MG Road, Flat 2" at the road's own line.
                let start = match (house, street) {
                    (Some(h), Some(s)) if h.start() <= s.start() => Some(h.start()),
                    (Some(h), None) => Some(h.start()),
                    _ => line,
                };
                start.filter(|_| enough && !broken)
            };
            let Some(start) = start else { continue };
            let start = ADDRESS_LABEL.find_iter(window).last().map_or(start, |m| m.end().min(window.len()));
            let skipped = window[start..].len() - window[start..].trim_start_matches(|c: char| c.is_whitespace() || ",:\"'".contains(c)).len();
            out.push((from + start + skipped..code.end(), Entity::PostalAddress));
        }
    }
}

/// Sorted by position, never overlapping.
pub fn find(text: &str) -> Vec<Signal> {
    let mut found = Vec::new();
    addresses(text, &mut found);
    names(text, &mut found);
    found.sort_by_key(|(r, _)| (r.start, std::cmp::Reverse(r.end)));
    let mut end = 0;
    found.retain(|(r, _)| {
        r.start >= end && !r.is_empty() && {
            end = r.end;
            true
        }
    });
    let signal = |(r, entity): (Range<usize>, Entity)| Signal {
        rule: "SEK-PII-002",
        category: "pii",
        severity: Severity::Medium,
        message: format!("{} value", entity.as_str()),
        span: Some((r.start, r.end)),
        entity: Some(entity),
    };
    found.into_iter().map(signal).collect()
}
