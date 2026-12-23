//! `sekisho pause` and `sekisho canary`.

use anyhow::{Result, ensure};
use sekisho_core::finding::safe;
use sekisho_guard::Guard;

/// Seconds in a duration such as 90s, 10m, 2h or 1d.
pub fn duration(text: &str) -> Result<u64, String> {
    let unit = match text.chars().last() {
        Some('s') => 1,
        Some('m') => 60,
        Some('h') => 3600,
        Some('d') => 86_400,
        _ => 0,
    };
    let digits = text.get(..text.len().saturating_sub(1)).filter(|d| d.bytes().all(|b| b.is_ascii_digit()));
    match digits.and_then(|d| d.parse::<u64>().ok()).and_then(|n| n.checked_mul(unit)) {
        Some(n) if n > 0 => Ok(n),
        _ => Err("write a time such as 90s, 10m, 2h or 1d".into()),
    }
}

pub fn pause(guard: &Guard, tool: Option<&str>, seconds: Option<u64>) -> Result<i32> {
    ensure!(tool.is_none_or(|t| !t.is_empty()), "--tool needs a name");
    let full = guard.pause(tool, seconds)?;
    let what = tool.map_or("every tool call".into(), |t| format!("every call of {}", safe(t, 100)));
    let end = seconds.map_or("until `sekisho resume`".into(), |s| format!("for {s} seconds, or until `sekisho resume`"));
    println!("paused: {what} that uses {} is denied {end}", guard.dir().display());
    if full {
        println!("an earlier pause of everything has no end, so it stays until `sekisho resume`");
    }
    Ok(0)
}

pub fn canary(guard: &Guard) -> Result<i32> {
    println!("{}", guard.new_canary()?);
    eprintln!("Put this into private data that must not leave, for example as an id. It is not stored and is shown only once.");
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(["90s", "10m", "2h", "1d"].map(|t| duration(t).unwrap()), [90, 600, 7200, 86_400]);
        for bad in ["", "m", "10", "0m", "-5m", "+5m", "1.5h", "10 m", "99999999999999999999s", "999999999999999999d", "5é"] {
            assert!(duration(bad).is_err(), "{bad}");
        }
    }
}
