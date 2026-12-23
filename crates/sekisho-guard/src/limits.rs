//! Session limits: steps, calls per minute, repeated calls and spending.
//!
//! Only calls that ran, or may have run, count. A request that waits for a person can be repeated without using up a limit.

use crate::policy::{Decision, Disposition};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS recent(session TEXT NOT NULL, at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS recent_by_session ON recent(session, at);
CREATE TABLE IF NOT EXISTS repeats(session TEXT PRIMARY KEY, action TEXT NOT NULL, n INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS spent(session TEXT, tool TEXT, total INTEGER NOT NULL, PRIMARY KEY(session, tool));
";

/// Sums are kept as whole millionths: with floats, a small amount added to a large sum can vanish.
const UNIT: i64 = 1_000_000;

#[derive(Clone, Debug)]
pub(crate) struct Limits {
    pub max_steps: Option<u64>,
    pub max_calls_per_minute: Option<u64>,
    pub max_repeats: Option<u64>,
    pub on_limit: Disposition,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Budget {
    pub arg: String,
    #[serde(deserialize_with = "maximum")]
    max: i64,
}

fn maximum<'de, D: Deserializer<'de>>(source: D) -> Result<i64, D::Error> {
    millionths(&Value::deserialize(source)?).ok_or_else(|| serde::de::Error::custom("budget max must be a number from 0 up, with at most 6 decimals"))
}

/// None for anything but a plain number from 0 up that fits.
fn millionths(value: &Value) -> Option<i64> {
    let number = value.as_number()?;
    // JSON text would give 0.000001 an exponent; Rust's float format never does.
    let text = if number.is_f64() { number.as_f64()?.to_string() } else { number.to_string() };
    let (whole, part) = text.split_once('.').unwrap_or((&text, ""));
    let part = part.trim_end_matches('0');
    // This also refuses a sign.
    if part.len() > 6 || !whole.bytes().chain(part.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    whole.parse::<i64>().ok()?.checked_mul(UNIT)?.checked_add(format!("{part:0<6}").parse().ok()?)
}

impl Budget {
    pub fn amount(&self, args: &Value) -> Option<i64> {
        millionths(args.get(&self.arg)?)
    }

    pub fn check(&self, tool: &str, spent: i64, on_limit: Disposition, d: &mut Decision) {
        let Some(total) = self.amount(&d.value).and_then(|amount| spent.checked_add(amount)) else {
            let why = format!("spend_invalid: {} must be a number from 0 up, with at most 6 decimals, that can be added to the total", self.arg);
            return d.tighten(Disposition::Deny, why);
        };
        if total > self.max {
            let plain = |n: i64| n as f64 / UNIT as f64;
            d.tighten(on_limit, format!("spend_limit: {} would bring {tool} to {} in this session; the limit is {}", self.arg, plain(total), plain(self.max)));
        }
    }
}

pub(crate) fn spent(tx: &Transaction, session: &str, tool: &str) -> rusqlite::Result<i64> {
    Ok(tx.query_row("SELECT total FROM spent WHERE session=? AND tool=?", [session, tool], |r| r.get(0)).optional()?.unwrap_or(0))
}

pub(crate) fn add_spent(tx: &Transaction, session: &str, tool: &str, amount: i64) -> rusqlite::Result<()> {
    tx.execute("INSERT INTO spent VALUES(?,?,?) ON CONFLICT DO UPDATE SET total=total+excluded.total", params![session, tool, amount])?;
    Ok(())
}

impl Limits {
    /// `action` identifies the tool with its exact arguments.
    pub fn check(&self, tx: &Transaction, session: &str, action: &str, now: f64, d: &mut Decision) -> rusqlite::Result<()> {
        // A count is never negative, so a value that does not fit counts as over the limit.
        let over = |n: i64, max: u64| u64::try_from(n).map_or(true, |n| n >= max);
        if let Some(max) = self.max_steps
            && over(tx.query_row("SELECT coalesce(sum(n), 0) FROM calls WHERE session=?", [session], |r| r.get(0))?, max)
        {
            d.tighten(self.on_limit, format!("step_limit: this session is limited to {max} tool calls"));
        }
        // A call from the future, after the clock was set back, still counts.
        if let Some(max) = self.max_calls_per_minute
            && over(tx.query_row("SELECT count(*) FROM recent WHERE session=? AND at>?", params![session, now - 60.0], |r| r.get(0))?, max)
        {
            d.tighten(self.on_limit, format!("rate_limit: this session is limited to {max} tool calls per minute"));
        }
        if let Some(max) = self.max_repeats {
            let n = tx.query_row("SELECT n FROM repeats WHERE session=? AND action=?", [session, action], |r| r.get(0)).optional()?;
            if over(n.unwrap_or(0), max) {
                d.tighten(self.on_limit, format!("loop_detected: the same call already ran {max} times in a row"));
            }
        }
        Ok(())
    }

    /// Counts a call that runs. The total number of steps comes from the `calls` table.
    pub fn count(&self, tx: &Transaction, session: &str, action: &str, now: f64) -> rusqlite::Result<()> {
        if self.max_calls_per_minute.is_some() {
            tx.execute("DELETE FROM recent WHERE session=? AND at<=?", params![session, now - 60.0])?;
            tx.execute("INSERT INTO recent VALUES(?,?)", params![session, now])?;
        }
        if self.max_repeats.is_some() {
            tx.execute(
                "INSERT INTO repeats VALUES(?,?,1) ON CONFLICT DO UPDATE SET n=CASE WHEN action=excluded.action THEN n+1 ELSE 1 END, action=excluded.action",
                [session, action],
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Guard, Policy};
    use serde_json::{Map, json};
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn policy(limits: Value) -> Result<Policy, crate::PolicyError> {
        let mut data = json!({"version": 1, "tools": [
            {"name": "read", "side_effect": "read", "action": "allow"},
            {"name": "send", "side_effect": "write", "action": "ask"},
            {"name": "pay.*", "side_effect": "financial", "action": "allow", "budget": {"arg": "amount", "max": 500}}]});
        data.as_object_mut().unwrap().extend(limits.as_object().unwrap().clone());
        Policy::from_value(data, ".".into())
    }

    fn guard(limits: Value) -> (TempDir, Guard) {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let guard = Guard::open(policy(limits).unwrap(), dir.path()).unwrap();
        (dir, guard)
    }

    fn act(g: &Guard, tool: &str, args: Value) -> Decision {
        g.authorize("s", tool, args.as_object().unwrap(), true, None).unwrap()
    }

    #[test]
    fn steps_and_rate() {
        for (key, code) in [("max_steps", "step_limit"), ("max_calls_per_minute", "rate_limit")] {
            let (dir, g) = guard(json!({key: 2}));
            assert_eq!(act(&g, "send", json!({})).codes(), ["tool_policy"]);
            assert!(act(&g, "read", json!({"n": 1})).allowed(), "a request that waits is not a step");
            assert!(act(&g, "read", json!({"n": 2})).allowed());
            let again = Guard::open(policy(json!({key: 2})).unwrap(), dir.path()).unwrap();
            let third = act(&again, "read", json!({"n": 3}));
            assert_eq!((third.disposition, third.codes()), (Disposition::Ask, vec![code]));
            assert!(g.authorize("other", "read", &Map::new(), true, None).unwrap().allowed(), "limits are per session");
            // A person can let one more call through, not all of them.
            assert!(g.resolve(&third.approval_id.unwrap(), true, "asha").unwrap());
            assert!(act(&g, "read", json!({"n": 3})).allowed());
            assert_eq!(act(&g, "read", json!({"n": 3})).disposition, Disposition::Ask);
            let (_dir, g) = guard(json!({key: 1, "on_limit": "deny"}));
            assert!(act(&g, "read", json!({})).allowed());
            assert_eq!(act(&g, "read", json!({"n": 1})).disposition, Disposition::Deny);
        }
    }

    #[test]
    fn the_rate_window_moves_on() {
        let (dir, g) = guard(json!({"max_calls_per_minute": 1}));
        assert!(act(&g, "read", json!({})).allowed());
        let db = rusqlite::Connection::open(dir.path().join("state.sqlite")).unwrap();
        db.execute("UPDATE recent SET at=at+3600", []).unwrap();
        assert_eq!(act(&g, "read", json!({})).codes(), ["rate_limit"], "a clock set back does not free a slot");
        db.execute("UPDATE recent SET at=at-3661", []).unwrap();
        assert!(act(&g, "read", json!({})).allowed());
        assert_eq!(db.query_row("SELECT count(*) FROM recent", [], |r| r.get::<_, i64>(0)).unwrap(), 1, "old rows go");
    }

    #[test]
    fn a_loop_is_the_same_call_in_a_row() {
        let (_dir, g) = guard(json!({"max_repeats": 2}));
        let call = |n: u64| act(&g, "read", json!({"n": n})).disposition;
        assert_eq!([call(1), call(1), call(2), call(1), call(1), call(1)][..5], [Disposition::Allow; 5]);
        assert_eq!(act(&g, "read", json!({"n": 1})).codes(), ["loop_detected"]);
        // A call that does not run cannot be used to break up the loop.
        assert_eq!(act(&g, "send", json!({})).disposition, Disposition::Ask);
        assert_eq!(call(1), Disposition::Ask);
        assert_eq!(call(3), Disposition::Allow);
        assert_eq!(call(1), Disposition::Allow);
    }

    #[test]
    fn spending_is_summed_exactly() {
        let (_dir, g) = guard(json!({}));
        let pay = |tool: &str, amount: Value| act(&g, tool, json!({"amount": amount}));
        assert!(pay("pay.a", json!(499.9)).allowed());
        assert!(pay("pay.b", json!(0.1)).allowed());
        let over = pay("pay.c", json!(0.000001));
        assert_eq!((over.disposition, over.codes()), (Disposition::Ask, vec!["spend_limit"]), "one glob is one budget");
        assert!(pay("pay.a", json!(0)).allowed());
        for bad in [json!(-1), json!(-0.5), json!("5"), json!(null), json!([5]), json!(0.0000001), json!(u64::MAX), json!(i64::MAX / UNIT), json!(1e18)] {
            let d = pay("pay.a", bad.clone());
            assert_eq!((d.disposition, d.codes()), (Disposition::Deny, vec!["spend_invalid"]), "{bad}");
        }
        assert_eq!(act(&g, "pay.a", json!({"Amount": 5})).codes(), ["spend_invalid"], "a missing amount cannot be counted");
    }

    #[test]
    fn an_ask_left_to_the_caller_counts_as_spent() {
        let (_dir, g) = guard(json!({"on_limit": "deny"}));
        let args = json!({"amount": 300});
        let ask = || g.authorize("s", "pay.a", args.as_object().unwrap(), false, None).unwrap().disposition;
        assert_eq!([ask(), ask(), ask()], [Disposition::Allow, Disposition::Deny, Disposition::Deny]);
        assert!(act(&g, "pay.a", json!({"amount": 200})).allowed(), "a denied amount is not spent");
    }

    #[test]
    fn invalid_limits_are_refused() {
        for bad in [
            json!({"max_steps": 0}),
            json!({"max_steps": -1}),
            json!({"max_repeats": 0}),
            json!({"max_calls_per_minute": null}),
            json!({"on_limit": "allow"}),
            json!({"tools": [{"name": "t", "side_effect": "read", "action": "allow", "budget": {"arg": "a", "max": -5}}]}),
            json!({"tools": [{"name": "t", "side_effect": "read", "action": "allow", "budget": {"arg": "a"}}]}),
            json!({"tools": [{"name": "t", "side_effect": "read", "action": "allow", "budget": {"arg": "a", "max": 5}, "args": {"b": {"type": "text"}}}]}),
        ] {
            assert!(policy(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_database_from_0_2_still_opens() {
        let (dir, g) = guard(json!({}));
        assert!(act(&g, "read", json!({})).allowed());
        drop(g);
        let db = rusqlite::Connection::open(dir.path().join("state.sqlite")).unwrap();
        db.execute_batch("DROP TABLE recent; DROP TABLE repeats; DROP TABLE spent; DROP TABLE canaries;").unwrap();
        let g = Guard::open(policy(json!({"max_steps": 2, "max_repeats": 5, "max_calls_per_minute": 5})).unwrap(), dir.path()).unwrap();
        assert!(act(&g, "read", json!({})).allowed());
        assert_eq!(act(&g, "read", json!({})).codes(), ["step_limit"], "earlier calls count");
        assert!(g.verify_audit().unwrap().is_empty());
    }
}
