//! Findings from the routes an analysis found. Shared by every language.

use crate::flow::{FAMILIES, Family, Taint};
use regex::Regex;
use sekisho_core::Severity;
use sekisho_core::finding::{Confidence, Finding};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::LazyLock;
use time::macros::format_description;
use time::{Date, Duration};

/// The longest an inline suppression may still run.
const MAX_IGNORE_DAYS: i64 = 180;

/// A place in the scanned code where a value is used dangerously. `weak`: 0 plain, 1 depends on context, 2 mostly harmless.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    pub family: Family,
    pub module: u32,
    pub line: u32,
    pub name: Rc<str>,
    pub weak: u8,
}

pub struct Source {
    pub module: u32,
    pub line: u32,
    pub name: String,
    /// The prompt contains something that is not a constant.
    pub controllable: bool,
    /// Taken for model output by naming convention only.
    pub guess: bool,
}

/// Rule, category and fix for each family, in the order of `Family`.
pub type Rules = [(&'static str, &'static str, &'static str); FAMILIES];

/// What a report quotes from the scanned project.
pub trait Quotes {
    fn path(&self, module: u32) -> &str;
    fn line_text(&self, module: u32, line: u32) -> &str;
    fn func(&self, func: u32) -> &str;
}

fn confidence(source: &Source, hit: &Hit, taint: &Taint) -> Confidence {
    if !source.controllable || hit.weak > 1 {
        Confidence::Low
    } else if source.guess || hit.weak > 0 || taint.partial & hit.family.bit() != 0 {
        Confidence::Medium
    } else {
        Confidence::High
    }
}

/// Source, sink, and what happened to the value in between.
pub type Route<'r> = (u32, &'r Hit, &'r Taint);

/// One finding per sink, for the worst of the routes that lead there.
pub fn report<'r>(all: impl Iterator<Item = Route<'r>>, known: &[Source], quotes: &impl Quotes, rules: &Rules, today: Date) -> Vec<Finding> {
    let mut sinks: BTreeMap<(Family, u32, u32), Vec<Route>> = BTreeMap::new();
    for route in all {
        sinks.entry((route.1.family, route.1.module, route.1.line)).or_default().push(route);
    }
    let mut out = Vec::new();
    for ((family, module, line), routes) in sinks {
        let (rule, category, fix) = rules[family as usize];
        let code = quotes.line_text(module, line);
        let rank = |r: &&Route| (std::cmp::Reverse(confidence(&known[r.0 as usize], r.1, r.2)), r.2.via.len(), r.0);
        let Some((id, hit, taint)) = routes.iter().min_by_key(rank) else { continue };
        let source = &known[*id as usize];
        let confidence = confidence(source, hit, taint);
        let note = if !source.controllable {
            " The prompt looks constant, so an attacker may not control it."
        } else if source.guess {
            " The source was recognised by its name or decorator only."
        } else if taint.partial & family.bit() != 0 {
            " A check on the way helps but does not settle it."
        } else if hit.weak > 0 {
            " Impact depends on how the call uses it."
        } else {
            ""
        };
        let severity = match confidence {
            Confidence::High => Severity::High,
            Confidence::Medium => Severity::Medium,
            Confidence::Low => Severity::Low,
        };
        let mut trace = vec![format!("source {}:{} {}", quotes.path(source.module), source.line, clip(&source.name))];
        trace.extend(taint.via.iter().map(|s| {
            let how = if s.returned { "returned by" } else { "passed to" };
            format!("step   {}:{} {how} {}()", quotes.path(s.module), s.line, clip(quotes.func(s.func)))
        }));
        trace.push(format!("sink   {}:{line} {}", quotes.path(module), clip(&hit.name)));
        let mut finding =
            Finding::new(rule, category, severity, quotes.path(module), line as usize, format!("model output reaches {}.{note}", clip(&hit.name)));
        finding = finding.evidence(clip(code)).fix(fix);
        (finding.confidence, finding.trace) = (confidence, trace);
        match suppression(code, rule, today) {
            Some((owner, until)) if until <= today + Duration::days(MAX_IGNORE_DAYS) => {
                finding.severity = Severity::Low;
                finding.message = format!("suppressed by {} until {until}: {}", clip(owner), finding.message);
            }
            Some(_) => finding.message += &format!(" Its suppression was refused: it runs for more than {MAX_IGNORE_DAYS} days."),
            None => {}
        }
        out.push(finding);
    }
    out
}

pub fn clip(text: &str) -> String {
    text.chars().take(200).collect()
}

/// Owner and last day of `# sekisho: ignore[RULE] owner=name until=YYYY-MM-DD` on the sink line, unless it has expired.
fn suppression<'t>(line: &'t str, rule: &str, today: Date) -> Option<(&'t str, Date)> {
    static IGNORE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:#|//|/\*)\s*sekisho:\s*ignore\[([\w-]+)\]\s+owner=(\S+)\s+until=([0-9]{4}-[0-9]{2}-[0-9]{2})(?:\s|$)").expect("static pattern")
    });
    let m = IGNORE.captures(line).filter(|m| &m[1] == rule)?;
    let until = Date::parse(&m[3], format_description!("[year]-[month]-[day]")).ok()?;
    (until >= today).then_some((m.get(2)?.as_str(), until))
}
