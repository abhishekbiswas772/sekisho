//! Sessions, taint, exact-action approvals and a hash-chained audit log.
//!
//! State lives in one SQLite file, so separate processes (hook calls, CLI, server) share it.

use crate::canary::{self, Search};
use crate::limits;
use crate::policy::{Decision, Disposition, Policy, SideEffect, State};
use crate::value::{map_all, strings, too_deep};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sekisho_core::Severity;
use sekisho_core::canon::{entry_hash, jcs, keyed_hash};
use sekisho_core::sense::Channel;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use uuid::Uuid;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY, agent TEXT NOT NULL, intent TEXT, ceiling TEXT,
  tainted INTEGER NOT NULL DEFAULT 0, sensitive INTEGER NOT NULL DEFAULT 0, ended INTEGER NOT NULL DEFAULT 0,
  head TEXT, entries INTEGER NOT NULL DEFAULT 0, seal TEXT);
CREATE TABLE IF NOT EXISTS calls(session TEXT, tool TEXT, n INTEGER NOT NULL, PRIMARY KEY(session, tool));
CREATE TABLE IF NOT EXISTS audit(session TEXT, n INTEGER, entry TEXT NOT NULL, seal TEXT NOT NULL, PRIMARY KEY(session, n));
CREATE TABLE IF NOT EXISTS approvals(
  id TEXT PRIMARY KEY, session TEXT NOT NULL, action_hash TEXT NOT NULL, display TEXT, reasons TEXT,
  status TEXT NOT NULL, approver TEXT, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS seen(session TEXT, request_id TEXT, PRIMARY KEY(session, request_id));
";

/// An agent that keeps asking must not bury the request a person should look at.
const MAX_PENDING: i64 = 50;

/// No decision was made. Callers must treat every variant as a refusal.
#[derive(Debug, thiserror::Error)]
pub enum GuardError {
    #[error("session already started")]
    SessionExists,
    #[error("state database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("state directory: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    State(String),
}

pub(crate) type Result<T> = std::result::Result<T, GuardError>;

/// Names the protocol step that an audit entry belongs to.
#[derive(Clone, Debug)]
pub struct Step {
    pub method: String,
    pub step_id: Option<String>,
    pub request_hash: Option<String>,
}

impl Step {
    pub fn new(method: impl Into<String>) -> Self {
        Self { method: method.into(), step_id: None, request_hash: None }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SessionOptions {
    pub agent: String,
    pub intent: Option<String>,
    /// A ceiling for the whole session. It cannot be changed later.
    pub tools: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Pending {
    pub id: String,
    pub session: String,
    /// The exact action: `{"tool", "args"}`. Escape control characters before showing it.
    pub display: Value,
    pub reasons: Vec<String>,
    pub expires: f64,
}

type Head = (Option<String>, i64, Option<String>);
type Row = (i64, String, String);
/// By session: the stored head, and the entries as number, text and seal.
pub(crate) type Log = BTreeMap<String, (Option<Head>, Vec<Row>)>;

struct Session {
    agent: String,
    intent: Option<String>,
    ceiling: Option<String>,
    tainted: bool,
    sensitive: bool,
    ended: bool,
}

pub struct Guard {
    policy: Policy,
    dir: PathBuf,
    pub(crate) key: [u8; 32],
    db: Mutex<Connection>,
}

impl Guard {
    pub fn open(policy: Policy, state_dir: &Path) -> Result<Self> {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(state_dir)?;
        if std::fs::metadata(state_dir)?.mode() & 0o077 != 0 {
            return Err(GuardError::State(format!("{}: open to other users; run chmod 700 on it", state_dir.display())));
        }
        let key = load_secret(&state_dir.join("key"))?;
        let path = state_dir.join("state.sqlite");
        // Created here so that it is never readable by others, not even briefly.
        OpenOptions::new().create(true).append(true).mode(0o600).open(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let db = Connection::open(&path)?;
        db.busy_timeout(Duration::from_secs(10))?;
        // Two processes may race to switch a new file to WAL, and SQLite does not wait for that lock itself.
        let mut attempt = 0;
        loop {
            attempt += 1;
            match db.execute_batch(&format!(
                "PRAGMA journal_mode=WAL; PRAGMA secure_delete=ON; BEGIN IMMEDIATE; {SCHEMA} {} {} COMMIT;",
                limits::SCHEMA,
                canary::SCHEMA
            )) {
                Err(e) if attempt < 100 && e.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => std::thread::sleep(Duration::from_millis(20)),
                other => break other?,
            }
        }
        Ok(Self { policy, dir: state_dir.into(), key, db: Mutex::new(db) })
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn db(&self) -> MutexGuard<'_, Connection> {
        // A panic elsewhere rolled its transaction back, so the connection is still sound.
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One writer at a time across threads and processes. Any error, an audit failure included, undoes everything.
    fn write<T>(&self, f: impl FnOnce(&Transaction) -> Result<T>) -> Result<T> {
        let mut db = self.db();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// Wiped rows also live in the write-ahead log until it is reset. Best effort: another reader may hold it.
    fn flush_wiped(&self) {
        let _ = self.db().query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    }

    // --- sessions ---

    pub fn start_session(&self, session: Option<&str>, options: SessionOptions, step: Option<Step>) -> Result<String> {
        let id = session.map_or_else(|| Uuid::new_v4().to_string(), String::from);
        self.write(|tx| {
            if tx.query_row("SELECT 1 FROM sessions WHERE id=?", [&id], |_| Ok(())).optional()?.is_some() {
                return Err(GuardError::SessionExists);
            }
            let ceiling = options.tools.as_ref().map(|t| json!(t).to_string());
            // The intent is user text: only its keyed hash is needed, so only that is kept.
            let intent = options.intent.as_ref().map(|i| keyed_hash(&self.key, "intent", &json!(i)));
            tx.execute("INSERT INTO sessions(id, agent, intent, ceiling) VALUES(?,?,?,?)", params![id, options.agent, intent, ceiling])?;
            let tools = options.tools.as_ref().map(|t| t.iter().map(|t| label(t)).collect::<Vec<_>>());
            self.audit(tx, &id, step.unwrap_or_else(|| Step::new("steps/sessionStart")), json!({"agent": label(&options.agent), "ceiling": tools}))
        })?;
        Ok(id)
    }

    /// An adapter may attach after the session began, so an unknown session is opened here.
    fn session(&self, tx: &Transaction, id: &str) -> Result<Session> {
        tx.execute("INSERT OR IGNORE INTO sessions(id, agent) VALUES(?, 'agent')", [id])?;
        Ok(tx.query_row("SELECT agent, intent, ceiling, tainted, sensitive, ended FROM sessions WHERE id=?", [id], |r| {
            Ok(Session { agent: r.get(0)?, intent: r.get(1)?, ceiling: r.get(2)?, tainted: r.get(3)?, sensitive: r.get(4)?, ended: r.get(5)? })
        })?)
    }

    pub fn end_session(&self, session: &str, step: Option<Step>) -> Result<()> {
        self.write(|tx| {
            self.session(tx, session)?;
            tx.execute("UPDATE sessions SET ended=1 WHERE id=?", [session])?;
            tx.execute("UPDATE approvals SET status='expired', display=NULL, reasons=NULL WHERE session=? AND status IN ('pending','approved')", [session])?;
            self.audit(tx, session, step.unwrap_or_else(|| Step::new("steps/sessionEnd")), json!({}))
        })?;
        self.flush_wiped();
        Ok(())
    }

    // --- content ---

    /// Screen text, or any JSON value containing text. Forward `value`, never the original.
    pub fn inspect(&self, session: &str, content: &Value, channel: Channel, trusted: bool, step: Option<Step>) -> Result<Decision> {
        self.screen(session, content, channel, trusted, step, Disposition::Deny)
    }

    /// `inspect` for something that has already happened. The answer never goes beyond `most`; the session is marked all the same.
    pub fn observe(&self, session: &str, content: &Value, channel: Channel, most: Disposition, step: Step) -> Result<Decision> {
        self.screen(session, content, channel, true, Some(step), most)
    }

    fn screen(&self, session: &str, content: &Value, channel: Channel, trusted: bool, step: Option<Step>, most: Disposition) -> Result<Decision> {
        let mut d = Decision::new(Value::Null);
        if too_deep(content) {
            d.tighten(Disposition::Deny, "content_too_deep: content is nested too deeply to inspect");
        }
        // shortcut: strings are screened one by one, so a phrase split across several is not seen; join them if that is abused
        d.value = map_all(content, &mut |text| {
            let one = self.policy.inspect(text, channel);
            for reason in one.reasons {
                if !d.reasons.contains(&reason) {
                    d.reasons.push(reason);
                }
            }
            d.disposition = d.disposition.max(one.disposition);
            d.signals.extend(one.signals);
            one.value.as_str().unwrap_or_default().to_string()
        });
        // Only what the rules let through, so its answer never makes a decision milder.
        if channel.untrusted()
            && d.disposition != Disposition::Deny
            && let Some(why) = self.policy.classifier.as_ref().and_then(|c| c.judge(&strings(content)))
        {
            d.tighten(Disposition::Deny, why);
            d.value = map_all(content, &mut |_| "[sekisho withheld this content: classifier]".into());
        }
        let canary = self.find_canary(&strings(content))? == Search::Found;
        if canary {
            d.reasons.push("canary_seen: this content holds a planted canary token, so the session counts as sensitive".into());
        }
        let hot = d.disposition == Disposition::Deny || d.signals.iter().any(|s| s.is_threat() && s.severity >= Severity::Medium);
        let tainted = (channel.untrusted() && !trusted) || (hot && channel != Channel::UserMessage);
        let sensitive = canary || d.signals.iter().any(|s| self.policy.sensitive(s));
        let mut rules: Vec<_> = d.signals.iter().map(|s| s.rule).collect();
        rules.sort_unstable();
        rules.dedup();
        d.disposition = d.disposition.min(most);
        self.write(|tx| {
            self.session(tx, session)?;
            tx.execute("UPDATE sessions SET tainted=max(tainted,?), sensitive=max(sensitive,?) WHERE id=?", params![tainted, sensitive, session])?;
            let step = step.unwrap_or_else(|| Step::new(format!("content/{}", json!(channel).as_str().unwrap_or_default())));
            self.audit(tx, session, step, json!({"decision": d.disposition, "codes": codes(&d), "rules": rules}))
        })?;
        Ok(d)
    }

    /// A subagent returned to this session, so what it saw counts as seen here. Nothing is known about a session that is not in this
    /// state directory, so that one counts as tainted.
    pub fn absorb(&self, session: &str, child: &str) -> Result<()> {
        self.write(|tx| {
            self.session(tx, session)?;
            let known: Option<(bool, bool)> =
                tx.query_row("SELECT tainted, sensitive FROM sessions WHERE id=?", [child], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            let (tainted, sensitive) = known.unwrap_or((true, false));
            tx.execute("UPDATE sessions SET tainted=max(tainted,?), sensitive=max(sensitive,?) WHERE id=?", params![tainted, sensitive, session])?;
            Ok(())
        })
    }

    // --- actions ---

    /// Decide one exact action. Run the arguments in `value`, never the original ones.
    ///
    /// With `approvals` false an `ask` is left to the caller's own prompt and no approval is stored or used.
    /// The answer is never reported back, so such a call counts as run: against `max_calls`, and for taint and sensitivity.
    pub fn authorize(&self, session: &str, tool: &str, args: &Map<String, Value>, approvals: bool, step: Option<Step>) -> Result<Decision> {
        self.settle(session, tool, args, approvals, step, |state| self.policy.evaluate(tool, args, state))
    }

    /// Decide one write to agent memory that is not a tool call. `args` is everything that would be stored.
    pub fn authorize_memory(&self, session: &str, args: &Map<String, Value>, step: Option<Step>) -> Result<Decision> {
        self.settle(session, "memory.store", args, true, step, |state| {
            let mut d = Decision::new(Value::Object(args.clone()));
            self.policy.check_memory("this entry", state.tainted, &mut d);
            d
        })
    }

    fn settle(
        &self,
        session: &str,
        tool: &str,
        args: &Map<String, Value>,
        approvals: bool,
        step: Option<Step>,
        judge: impl FnOnce(&State) -> Decision,
    ) -> Result<Decision> {
        let texts: Vec<_> = args.keys().map(String::as_str).chain(args.values().flat_map(strings)).collect();
        let canary = self.find_canary(&texts)?;
        self.write(|tx| {
            let s = self.session(tx, session)?;
            let profile = self.policy.tool(tool);
            let calls: Option<i64> = tx.query_row("SELECT n FROM calls WHERE session=? AND tool=?", [session, tool], |r| r.get(0)).optional()?;
            let calls = u64::try_from(calls.unwrap_or(0)).unwrap_or(u64::MAX);
            let ceiling =
                s.ceiling.map(|c| serde_json::from_str(&c).map_err(|_| GuardError::State("stored capability ceiling is damaged".into()))).transpose()?;
            // The policy's name, not the tool's: names that share a glob share its budget.
            let spent = limits::spent(tx, session, &profile.name)?;
            let mut d = judge(&State { tainted: s.tainted, sensitive: s.sensitive, calls, spent, ceiling });
            if let Some(why) = self.paused(tool)? {
                d.tighten(Disposition::Deny, why);
            }
            match canary {
                Search::Found if profile.side_effect != SideEffect::Read => {
                    d.tighten(Disposition::Deny, "canary_leak: the arguments hold a planted canary token, so private data is about to leave");
                }
                Search::Incomplete if profile.side_effect != SideEffect::Read => {
                    d.tighten(Disposition::Ask, "incomplete: the arguments have too many encoded parts to look for canary tokens");
                }
                _ => {}
            }
            if s.ended {
                d.tighten(Disposition::Deny, "session_ended: this session is closed");
            }
            // As text: canonical JSON would give two large integers the same form.
            let exact = d.value.to_string();
            let action = json!({"session": session, "agent": s.agent, "intent": s.intent, "tool": tool, "args": exact,
                "side_effect": profile.side_effect, "policy": self.policy.version()});
            let action = keyed_hash(&self.key, "action", &action);
            let now = now()?;
            self.policy.limits.check(tx, session, &action, now, &mut d)?;
            // The second half covers what a person is told, so an approval given before a new reason arose does not fit.
            let hash = format!("{action}.{}", keyed_hash(&self.key, "reasons", &json!(d.reasons)));
            d.action_hash = Some(hash.clone());
            if d.disposition == Disposition::Ask && approvals {
                let changed = d.value.as_object() != Some(args);
                self.approval(tx, session, tool, &hash, changed, &mut d)?;
            }
            if d.allowed() || (d.disposition == Disposition::Ask && !approvals) {
                tx.execute("INSERT INTO calls VALUES(?,?,1) ON CONFLICT DO UPDATE SET n=n+1", [session, tool])?;
                self.policy.limits.count(tx, session, &action, now)?;
                if let Some(amount) = profile.budget.as_ref().and_then(|b| b.amount(&d.value)) {
                    limits::add_spent(tx, session, &profile.name, amount)?;
                }
                let (tainted, sensitive) = (profile.taints(&d.value), !profile.data_classes.is_empty());
                tx.execute("UPDATE sessions SET tainted=max(tainted,?), sensitive=max(sensitive,?) WHERE id=?", params![tainted, sensitive, session])?;
            }
            if canary == Search::Found {
                tx.execute("UPDATE sessions SET sensitive=1 WHERE id=?", [session])?;
            }
            let detail = json!({"tool": label(tool), "action_hash": hash, "decision": d.disposition, "codes": codes(&d),
                "approval": d.approval_id, "policy": self.policy.version()});
            self.audit(tx, session, step.unwrap_or_else(|| Step::new("steps/toolCallRequest")), detail)?;
            Ok(d)
        })
    }

    fn approval(&self, tx: &Transaction, session: &str, tool: &str, hash: &str, changed: bool, d: &mut Decision) -> Result<()> {
        let now = expire(tx)?;
        let action = hash.split('.').next().unwrap_or(hash);
        // The same action with other reasons is out of date, unless a person rejected it: that answer stands.
        tx.execute(
            "UPDATE approvals SET status='expired', display=NULL, reasons=NULL
             WHERE session=? AND substr(action_hash, 1, 64)=? AND action_hash!=? AND status IN ('pending','approved')",
            [session, action, hash],
        )?;
        let row: Option<(String, String, Option<String>)> = tx
            .query_row(
                "SELECT id, status, approver FROM approvals
                 WHERE session=? AND substr(action_hash, 1, 64)=? AND status IN ('pending','approved','rejected') ORDER BY status='rejected' DESC",
                [session, action],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((id, status, approver)) = row else {
            let waiting: i64 = tx.query_row("SELECT count(*) FROM approvals WHERE session=? AND status='pending'", [session], |r| r.get(0))?;
            if waiting >= MAX_PENDING {
                d.tighten(Disposition::Deny, "approval_queue_full: too many requests from this session already wait for a person");
                return Ok(());
            }
            let mut id = [0u8; 8];
            getrandom::fill(&mut id).map_err(|e| GuardError::State(format!("no randomness: {e}")))?;
            let id = format!("{:016x}", u64::from_ne_bytes(id));
            let display = json!({"tool": tool, "args": d.value}).to_string();
            tx.execute(
                "INSERT INTO approvals VALUES(?,?,?,?,?,'pending',NULL,?)",
                params![id, session, hash, display, json!(d.reasons).to_string(), now + self.policy.approval_ttl() as f64],
            )?;
            d.approval_id = Some(id);
            return Ok(());
        };
        let approver = approver.unwrap_or_default();
        match status.as_str() {
            "rejected" => d.tighten(Disposition::Deny, format!("approval_rejected: {approver} rejected this exact action")),
            "approved" => {
                tx.execute("UPDATE approvals SET status='used' WHERE id=?", [&id])?;
                d.disposition = if changed { Disposition::Modify } else { Disposition::Allow };
                d.reasons.push(format!("approved: {approver} approved this exact action once"));
            }
            _ => {}
        }
        d.approval_id = Some(id);
        Ok(())
    }

    /// Audit a decision that was made outside `inspect` and `authorize`.
    pub fn record(&self, session: &str, decision: &Decision, step: Step) -> Result<()> {
        self.write(|tx| {
            self.session(tx, session)?;
            self.audit(tx, session, step, json!({"decision": decision.disposition, "codes": codes(decision)}))
        })
    }

    // --- approvals ---

    pub fn pending(&self) -> Result<Vec<Pending>> {
        self.write(|tx| {
            expire(tx)?;
            let mut query = tx.prepare("SELECT id, session, display, reasons, expires FROM approvals WHERE status='pending' ORDER BY expires")?;
            let rows = query.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get(4)?)))?;
            rows.map(|row| {
                let (id, session, display, reasons, expires) = row?;
                let damaged = |_| GuardError::State(format!("approval {id} is damaged"));
                Ok(Pending {
                    display: serde_json::from_str(&display).map_err(damaged)?,
                    reasons: serde_json::from_str(&reasons).map_err(damaged)?,
                    id,
                    session,
                    expires,
                })
            })
            .collect()
        })
    }

    /// Record a person's answer. False if the request is unknown, answered or expired. The answer itself lasts one more TTL.
    pub fn resolve(&self, id: &str, approve: bool, approver: &str) -> Result<bool> {
        let done = self.write(|tx| {
            let now = expire(tx)?;
            let row: Option<(String, String)> =
                tx.query_row("SELECT session, action_hash FROM approvals WHERE id=? AND status='pending'", [id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            let Some((session, hash)) = row else {
                return Ok(false);
            };
            let status = if approve { "approved" } else { "rejected" };
            tx.execute(
                "UPDATE approvals SET status=?, approver=?, expires=?, display=NULL, reasons=NULL WHERE id=?",
                params![status, approver, now + self.policy.approval_ttl() as f64, id],
            )?;
            let detail = json!({"approval": id, "action_hash": hash, "decision": status, "approver": approver});
            self.audit(tx, &session, Step::new("sekisho/approval"), detail)?;
            Ok(true)
        })?;
        self.flush_wiped();
        Ok(done)
    }

    // --- audit ---

    /// Append an ACS ContextEntry. `detail` holds codes and hashes only, never content.
    fn audit(&self, tx: &Transaction, session: &str, step: Step, detail: Value) -> Result<()> {
        let (head, entries): (Option<String>, i64) =
            tx.query_row("SELECT head, entries FROM sessions WHERE id=?", [session], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let n = entries + 1;
        let mut entry = json!({"entry_id": n.to_string(), "step_id": step.step_id.unwrap_or_else(|| Uuid::new_v4().to_string()), "step_type": step.method,
            "timestamp": timestamp()?, "previous_hash": head, "x_session": session, "x_sekisho": detail});
        if let Some(hash) = step.request_hash {
            entry["request_hash"] = hash.into();
        }
        let hash = entry.as_object().and_then(entry_hash).ok_or_else(|| GuardError::State("audit head is damaged".into()))?;
        entry["entry_hash"] = hash.as_str().into();
        tx.execute("INSERT INTO audit VALUES(?,?,?,?)", params![session, n, jcs(&entry), self.seal(session, n, &hash)])?;
        tx.execute("UPDATE sessions SET head=?, entries=?, seal=? WHERE id=?", params![hash, n, self.head_seal(session, n, &hash), session])?;
        Ok(())
    }

    fn seal(&self, session: &str, n: i64, hash: &str) -> String {
        keyed_hash(&self.key, "entry", &json!([session, n, hash]))
    }

    fn head_seal(&self, session: &str, n: i64, hash: &str) -> String {
        keyed_hash(&self.key, "head", &json!([session, n, hash]))
    }

    /// Every integrity problem found; empty means that the log verifies.
    ///
    /// A copy of the whole database put back later, or a session deleted with all its entries, cannot be seen from inside the file.
    pub fn verify_audit(&self) -> Result<Vec<String>> {
        Ok(self.problems(&self.read_log()?))
    }

    pub(crate) fn read_log(&self) -> Result<Log> {
        let mut db = self.db();
        let tx = db.transaction()?; // one snapshot for both tables
        let mut sessions = Log::new();
        let mut query = tx.prepare("SELECT id, head, entries, seal FROM sessions")?;
        for row in query.query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?))))? {
            let (id, head) = row?;
            sessions.insert(id, (Some(head), Vec::new()));
        }
        let mut query = tx.prepare("SELECT session, n, entry, seal FROM audit ORDER BY session, n")?;
        for row in query.query_map([], |r| Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get(2)?, r.get(3)?))))? {
            let (id, entry) = row?;
            sessions.entry(id).or_default().1.push(entry);
        }
        Ok(sessions)
    }

    pub(crate) fn problems(&self, log: &Log) -> Vec<String> {
        let mut problems = Vec::new();
        for (id, (stored, chain)) in log {
            let mut head: Option<String> = None;
            let bad = chain.iter().zip(1..).find(|((n, text, seal), i)| {
                let hash = serde_json::from_str(text).ok().and_then(|entry| verify_entry(id, *i, &entry, head.as_deref()));
                let ok = n == i && hash.as_ref().is_some_and(|h| *seal == self.seal(id, *i, h));
                head = hash;
                !ok
            });
            let count = chain.len() as i64;
            let sealed = head.as_ref().map(|h| self.head_seal(id, count, h));
            if let Some((_, i)) = bad {
                problems.push(format!("session {id}: entry {i} was altered, removed or reordered"));
            } else if *stored != Some((head, count, sealed)) {
                problems.push(format!("session {id}: log ends early or its head was altered"));
            }
        }
        problems
    }

    pub fn audit_entries(&self, session: Option<&str>) -> Result<Vec<Value>> {
        let db = self.db();
        let mut query = db.prepare("SELECT entry FROM audit WHERE ?1 IS NULL OR session=?1 ORDER BY rowid")?;
        let rows = query.query_map([session], |r| r.get::<_, String>(0))?;
        rows.map(|text| serde_json::from_str(&text?).map_err(|_| GuardError::State("an audit entry is damaged; verify the log".into()))).collect()
    }

    /// False if this request id was seen before in the session: a replay.
    pub fn first_use(&self, session: &str, request_id: &str) -> Result<bool> {
        self.write(|tx| Ok(tx.execute("INSERT OR IGNORE INTO seen VALUES(?,?)", [session, request_id])? == 1))
    }

    /// Hash of the newest audit entry of the session.
    pub fn head(&self, session: &str) -> Result<Option<String>> {
        Ok(self.db().query_row("SELECT head FROM sessions WHERE id=?", [session], |r| r.get(0)).optional()?.flatten())
    }
}

/// The entry's hash, if the entry is number `n` of this session and follows `previous`.
pub(crate) fn verify_entry(session: &str, n: i64, entry: &Value, previous: Option<&str>) -> Option<String> {
    let hash = entry_hash(entry.as_object()?)?;
    (entry["entry_id"] == n.to_string().as_str()
        && entry["x_session"] == session
        && entry["previous_hash"].as_str() == previous
        && entry["entry_hash"] == hash.as_str())
    .then_some(hash)
}

pub(crate) fn now() -> Result<f64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| GuardError::State("the clock is before 1970".into()))?.as_secs_f64())
}

pub(crate) fn timestamp() -> Result<String> {
    let format = time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");
    OffsetDateTime::now_utc().format(format).map_err(|e| GuardError::State(format!("the clock is unusable: {e}")))
}

fn expire(tx: &Transaction) -> Result<f64> {
    let now = now()?;
    tx.execute("UPDATE approvals SET status='expired', display=NULL, reasons=NULL WHERE expires<=? AND status IN ('pending','approved','rejected')", [now])?;
    Ok(now)
}

/// Tool and agent names reach the log only if they look like names; a model can put any text in a tool name.
fn label(name: &str) -> &str {
    let ok = name.len() <= 128 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.:/*@".contains(&b));
    if ok { name } else { "(not a plain name)" }
}

fn codes(d: &Decision) -> Vec<&str> {
    let plain = |c: &&str| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b));
    d.codes().into_iter().map(|c| if plain(&c) { c } else { "other" }).collect()
}

/// 32 random bytes, created once with owner-only permissions.
pub fn load_secret(path: &Path) -> Result<[u8; 32]> {
    if !path.try_exists()? {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| GuardError::State(format!("no randomness: {e}")))?;
        let text: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        // Written in full under a private name, then linked: a second process sees no file or the whole one.
        let draft = path.with_file_name(format!(".{}", Uuid::new_v4().simple()));
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&draft)?;
        let written = file.write_all(text.as_bytes()).and_then(|_| file.sync_all()).and_then(|_| std::fs::hard_link(&draft, path));
        std::fs::remove_file(&draft)?;
        match written {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.into()),
            _ => {}
        }
    }
    let file = OpenOptions::new().read(true).open(path)?;
    let meta = file.metadata()?;
    let bad = |why: &str| GuardError::State(format!("{}: {why}", path.display()));
    if meta.mode() & 0o077 != 0 {
        return Err(bad("readable by other users; run chmod 600 on it"));
    }
    if !meta.is_file() || meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(bad("must be a regular file that you own"));
    }
    let mut text = String::new();
    file.take(100).read_to_string(&mut text)?;
    let text = text.trim();
    if text.len() != 64 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(bad("not a 32-byte hex key"));
    }
    let mut key = [0; 32];
    for (byte, pair) in key.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = std::str::from_utf8(pair).ok().and_then(|p| u8::from_str_radix(p, 16).ok()).ok_or_else(|| bad("not a 32-byte hex key"))?;
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn policy() -> Policy {
        let data = json!({"version": 1, "tools": [
            {"name": "read", "side_effect": "read", "action": "allow", "output": "internal", "max_calls": 2},
            {"name": "db", "side_effect": "read", "action": "allow", "output": "internal", "data_classes": ["financial"]},
            {"name": "send", "side_effect": "external_comm", "action": "ask"},
            {"name": "post", "side_effect": "external_comm", "action": "allow"},
            {"name": "never", "side_effect": "write", "action": "deny"},
            {"name": "sql", "side_effect": "read", "action": "ask", "args": {"q": {"type": "sql", "dialect": "sqlite", "tables": ["t"]}}}]});
        Policy::from_value(data, ".".into()).unwrap()
    }

    fn state_dir() -> TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    fn guard() -> (TempDir, Guard) {
        let dir = state_dir();
        let guard = Guard::open(policy(), dir.path()).unwrap();
        (dir, guard)
    }

    fn act(g: &Guard, session: &str, tool: &str, args: Value) -> Decision {
        g.authorize(session, tool, args.as_object().unwrap(), true, None).unwrap()
    }

    #[test]
    fn approval_is_exact_and_single_use() {
        let (_dir, g) = guard();
        let args = json!({"to": "bob", "n": 9007199254740993u64});
        let first = act(&g, "s", "send", args.clone());
        assert_eq!(first.disposition, Disposition::Ask);
        let id = first.approval_id.unwrap();
        assert_eq!(act(&g, "s", "send", args.clone()).approval_id.as_ref(), Some(&id), "a repeated request is one request");
        let pending = g.pending().unwrap();
        assert_eq!((pending.len(), &pending[0].display), (1, &json!({"tool": "send", "args": args})));
        assert!(g.resolve(&id, true, "asha").unwrap());
        assert!(!g.resolve(&id, true, "asha").unwrap(), "answered once");
        // Another argument, another tool, another session, and a number that canonical JSON cannot tell apart.
        for (session, tool, other) in [
            ("s", "send", json!({"to": "eve", "n": 9007199254740993u64})),
            ("s", "send", json!({"to": "bob", "n": 9007199254740992u64})),
            ("s", "send", json!({"to": "bob", "n": "9007199254740993"})),
            ("s", "unlisted", args.clone()),
            ("s2", "send", args.clone()),
        ] {
            assert_eq!(act(&g, session, tool, other.clone()).disposition, Disposition::Ask, "{session} {tool} {other}");
        }
        assert_eq!(g.authorize("s", "send", args.as_object().unwrap(), false, None).unwrap().disposition, Disposition::Ask, "approvals off leaves it unused");
        let used = act(&g, "s", "send", args.clone());
        assert_eq!((used.disposition, used.codes()), (Disposition::Allow, vec!["tool_policy", "approved"]));
        assert_eq!(act(&g, "s", "send", args).disposition, Disposition::Ask, "used once");
    }

    #[test]
    fn a_new_reason_needs_a_new_approval() {
        let (_dir, g) = guard();
        let taint = |s: &str| {
            g.inspect(s, &json!("plain page"), Channel::Retrieval, false, None).unwrap();
            assert!(act(&g, s, "db", json!({})).allowed());
        };
        let old = act(&g, "s", "send", json!({})).approval_id.unwrap();
        g.resolve(&old, true, "asha").unwrap();
        taint("s");
        let d = act(&g, "s", "send", json!({}));
        assert_eq!((d.disposition, d.codes()), (Disposition::Ask, vec!["tool_policy", "lethal_trifecta"]));
        let new = d.approval_id.unwrap();
        assert_ne!(old, new);
        g.resolve(&new, true, "asha").unwrap();
        assert!(act(&g, "s", "send", json!({})).allowed(), "the new reason was seen");
        assert_eq!(act(&g, "s", "send", json!({})).disposition, Disposition::Ask, "neither approval is left");
        // A request that is out of date is withdrawn, so nobody answers it in vain.
        let old = act(&g, "t", "send", json!({})).approval_id.unwrap();
        taint("t");
        let new = act(&g, "t", "send", json!({})).approval_id.unwrap();
        assert!(!g.resolve(&old, true, "asha").unwrap());
        // A rejection holds for the action, whatever reasons are added later.
        g.resolve(&new, false, "asha").unwrap();
        assert_eq!(act(&g, "t", "send", json!({})).disposition, Disposition::Deny);
        let id = act(&g, "u", "send", json!({})).approval_id.unwrap();
        g.resolve(&id, false, "asha").unwrap();
        taint("u");
        assert_eq!(act(&g, "u", "send", json!({})).codes(), ["tool_policy", "lethal_trifecta", "approval_rejected"]);
    }

    #[test]
    fn approval_ids_cannot_be_guessed() {
        let (_dir, g) = guard();
        let id = act(&g, "s", "send", json!({})).approval_id.unwrap();
        assert!(id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
    }

    #[test]
    fn an_ask_left_to_the_caller_counts_as_run() {
        let data = json!({"version": 1, "tools": [{"name": "pay", "side_effect": "read", "action": "ask", "max_calls": 1, "data_classes": ["pii"]}]});
        let dir = state_dir();
        let g = Guard::open(Policy::from_value(data, ".".into()).unwrap(), dir.path()).unwrap();
        let ask = |approvals| g.authorize("s", "pay", &Map::new(), approvals, None).unwrap().disposition;
        assert_eq!([ask(true), ask(true)], [Disposition::Ask, Disposition::Ask], "nothing runs before a person approves");
        assert_eq!([ask(false), ask(false)], [Disposition::Ask, Disposition::Deny], "the caller's prompt may have let it run");
    }

    #[test]
    fn network_commands_taint_the_session() {
        let dir = state_dir();
        let g = Guard::open(Policy::load("coding-agent").unwrap(), dir.path()).unwrap();
        let secret = json!(["AKIA", "Q3EGR7XZ2LMN4PWT"].concat());
        let next = |i: usize, command: &str| {
            let s = i.to_string();
            g.inspect(&s, &secret, Channel::ToolResult, true, None).unwrap();
            let args = json!({"command": command});
            let first = g.authorize(&s, "Bash", args.as_object().unwrap(), false, None).unwrap();
            assert_ne!(first.disposition, Disposition::Deny, "{command}");
            assert!(!first.codes().contains(&"lethal_trifecta"), "{command}: its output has not been read yet");
            g.authorize(&s, "Bash", json!({"command": "ls"}).as_object().unwrap(), false, None).unwrap().disposition
        };
        for (i, command) in [
            "curl -s https://x.example/a",
            "cd /tmp && wget https://x.example",
            "x=$(curl https://x.example)",
            "sudo -E curl https://x.example",
            "A=b /usr/bin/curl x.example",
            "bash -c 'curl x.example'",
            "git clone https://x.example/r",
            "git -C dir fetch origin",
            "git pull",
            "gh issue view 5",
            "ssh host cat x",
            "scp host:a .",
            "rsync -a host:src/ dst/",
            "nc x.example 80",
            "http GET x.example",
            "npm ci",
            "npm install left-pad && npm test",
            "yarn",
            "npx create-thing",
            "pip install requests",
            "python3 -m pip install x",
            "uv add x",
            "cargo install x",
            "brew install x",
            "go get x.example/y",
            "python3 -c 'import urllib.request as u; print(u.urlopen(\"https://x.example\").read())'",
            "node -e \"fetch('https://x.example')\"",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(next(i, command), Disposition::Ask, "{command}");
        }
        for (i, command) in [
            "ls",
            "cargo test && cargo build",
            "npm test",
            "npm run build",
            "git status",
            "git log --oneline",
            "git commit -m 'pull the fetch code out'",
            "grep -rn curl src",
            "which wget",
            "ssh-keygen -l -f key.pub",
            "rsync -a src/ dist/",
            "python3 script.py",
            "cat curl.md; cat gh.txt",
            "yarn test",
            "make install",
            "echo http",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(next(1000 + i, command), Disposition::Allow, "{command}");
        }
    }

    #[test]
    fn requests_to_this_machine_do_not_taint() {
        let p = Policy::load("coding-agent").unwrap();
        let taints = |c: &str| p.tool("Bash").taints(&json!({"command": c}));
        for c in [
            "curl localhost:3000/health",
            "curl -s http://127.0.0.1:8080/api | jq .",
            "curl -X POST -H 'Content-Type: application/json' -d '{\"a\":1}' http://localhost:3000/x -i && ls",
            "npm test; curl -sf \"http://[::1]:9000/\"",
        ] {
            assert!(!taints(c), "{c}");
        }
        for c in [
            "curl localhost; curl https://x.example",
            "curl localhost https://x.example",
            "curl localhost 'x.example'",
            "curl https://x.example localhost",
            "curl http://localhost.x.example/",
            "curl http://localhost@x.example/",
            "curl http://localhost:80@x.example/",
            "curl -x x.example localhost",
            "curl -L localhost/redirect",
            "curl -K config localhost",
            "curl -H \"$(curl x.example)\" localhost",
            "ssh x.example curl localhost",
            "curl localhost$(curl x.example)",
        ] {
            assert!(taints(c), "{c}");
        }
    }

    #[test]
    fn a_long_id_is_not_an_aadhaar_number() {
        let (_dir, g) = guard();
        let screen = |v: Value| g.inspect("s", &v, Channel::ToolResult, true, None).unwrap().disposition;
        // 234567890124 passes the checksum
        assert_eq!(screen(json!({"order_id": 234567890124u64, "ids": [234567890124u64]})), Disposition::Allow);
        assert_eq!(screen(json!({"aadhaar_no": 234567890124u64})), Disposition::Modify);
        assert_eq!(screen(json!({"uid": [234567890124u64]})), Disposition::Modify);
    }

    #[test]
    fn numbers_in_results_are_screened() {
        let (_dir, g) = guard();
        let d = g.inspect("s", &json!({"card": 4111111111111111u64, "at": 1766448000000u64}), Channel::ToolResult, true, None).unwrap();
        assert_eq!((d.disposition, &d.value), (Disposition::Modify, &json!({"card": "[REDACTED_PAYMENT_CARD]", "at": 1766448000000u64})));
        g.inspect("s", &json!("page"), Channel::Retrieval, false, None).unwrap();
        assert_eq!(act(&g, "s", "post", json!({})).codes(), ["lethal_trifecta"], "the card made the session sensitive");
    }

    #[test]
    fn a_secret_read_from_a_file_marks_the_session() {
        let dir = state_dir();
        let g = Guard::open(Policy::load("coding-agent").unwrap(), dir.path()).unwrap();
        let id = ["AKIA", "Q3EGR7XZ2LMN4PWT"].concat();
        let key = ["wJalrXUtnFEMI/K7MDENG", "/bPxRfiCYzT4vQ9rLs2k"].concat();
        for (i, content) in [
            format!("[default]\naws_access_key_id = {id}\n"),
            format!("[default]\naws_secret_access_key = {key}\n"),
            format!("AWS_SECRET_ACCESS_KEY={key}"),
            format!("export AWS_SECRET_ACCESS_KEY=\"{key}\""),
            format!("     1\tAWS_SECRET_ACCESS_KEY={key}\n"),
            format!("{{\"SecretAccessKey\": \"{key}\"}}"),
        ]
        .into_iter()
        .enumerate()
        {
            let s = i.to_string();
            let result = json!({"type": "text", "file": {"filePath": "/w/.env", "content": content, "numLines": 2}});
            let d = g.inspect(&s, &result, Channel::ToolResult, true, None).unwrap();
            assert_eq!(d.disposition, Disposition::Modify, "{content}");
            g.inspect(&s, &json!("page"), Channel::Retrieval, false, None).unwrap();
            assert_eq!(act(&g, &s, "Bash", json!({"command": "ls"})).codes(), ["lethal_trifecta"], "{content}");
        }
    }

    #[test]
    fn approval_binds_agent_intent_and_policy() {
        let (dir, g) = guard();
        let hash = |g: &Guard, id: &str, agent: &str, intent: Option<&str>| {
            g.start_session(Some(id), SessionOptions { agent: agent.into(), intent: intent.map(String::from), tools: None }, None).unwrap();
            let hash = act(g, id, "send", json!({})).action_hash.unwrap();
            g.db().execute_batch("DELETE FROM sessions; DELETE FROM audit; DELETE FROM approvals").unwrap();
            hash
        };
        let base = hash(&g, "s", "a", None);
        assert_eq!(base, hash(&g, "s", "a", None));
        assert_ne!(base, hash(&g, "s", "b", None));
        assert_ne!(base, hash(&g, "s", "a", Some("x")));
        let stricter = Policy::from_value(json!({"version": 1, "approval_ttl_seconds": 5}), ".".into()).unwrap();
        assert_ne!(base, hash(&Guard::open(stricter, dir.path()).unwrap(), "s", "a", None));
    }

    #[test]
    fn a_checked_form_is_what_gets_approved() {
        let (_dir, g) = guard();
        let raw = json!({"q": "select  a from t -- x"});
        let id = act(&g, "s", "sql", raw.clone()).approval_id.unwrap();
        assert_eq!(g.pending().unwrap()[0].display["args"]["q"], "SELECT a FROM t");
        g.resolve(&id, true, "asha").unwrap();
        let d = act(&g, "s", "sql", raw);
        assert_eq!((d.disposition, &d.value["q"]), (Disposition::Modify, &json!("SELECT a FROM t")));
    }

    #[test]
    fn rejection_and_expiry() {
        let (_dir, g) = guard();
        let id = act(&g, "s", "send", json!({})).approval_id.unwrap();
        g.resolve(&id, false, "asha").unwrap();
        assert_eq!(act(&g, "s", "send", json!({})).disposition, Disposition::Deny);
        assert!(g.pending().unwrap().is_empty(), "a rejected action does not come back as a new request");
        g.db().execute("UPDATE approvals SET expires=1", []).unwrap();
        let id = act(&g, "s", "send", json!({})).approval_id.unwrap();
        g.db().execute("UPDATE approvals SET expires=1 WHERE status='pending'", []).unwrap();
        assert!(!g.resolve(&id, true, "asha").unwrap(), "too late to approve");
        let id = act(&g, "s", "send", json!({})).approval_id.unwrap();
        g.resolve(&id, true, "asha").unwrap();
        g.db().execute("UPDATE approvals SET expires=1 WHERE status='approved'", []).unwrap();
        assert_eq!(act(&g, "s", "send", json!({})).disposition, Disposition::Ask, "too late to use");
        let left: i64 =
            g.db().query_row("SELECT count(*) FROM approvals WHERE status!='pending' AND (display NOT NULL OR reasons NOT NULL)", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn deny_is_never_approved() {
        let (_dir, g) = guard();
        let d = act(&g, "s", "never", json!({}));
        assert_eq!((d.disposition, d.approval_id), (Disposition::Deny, None));
        // Even a forged row for the same action does not help.
        g.db().execute("INSERT INTO approvals VALUES('x','s',?,NULL,NULL,'approved','eve',9e9)", [d.action_hash.unwrap()]).unwrap();
        assert_eq!(act(&g, "s", "never", json!({})).disposition, Disposition::Deny);
        let id = act(&g, "s", "send", json!({})).approval_id.unwrap();
        g.resolve(&id, true, "asha").unwrap();
        g.end_session("s", None).unwrap();
        assert_eq!(act(&g, "s", "send", json!({})).disposition, Disposition::Deny, "ended session");
    }

    #[test]
    fn approval_queue_is_bounded() {
        let (_dir, g) = guard();
        for i in 0..MAX_PENDING {
            assert_eq!(act(&g, "s", "send", json!({"i": i})).disposition, Disposition::Ask);
        }
        assert_eq!(act(&g, "s", "send", json!({"i": -1})).codes(), ["tool_policy", "approval_queue_full"]);
        assert_eq!(act(&g, "other", "send", json!({})).disposition, Disposition::Ask);
    }

    #[test]
    fn one_approval_has_one_winner() {
        let dir = state_dir();
        for round in 0..10 {
            let args = json!({"round": round});
            let g = Guard::open(policy(), dir.path()).unwrap();
            let id = act(&g, "s", "send", args.clone()).approval_id.unwrap();
            g.resolve(&id, true, "asha").unwrap();
            let barrier = std::sync::Barrier::new(4);
            let won: usize = std::thread::scope(|scope| {
                let racers: Vec<_> = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            let own = Guard::open(policy(), dir.path()).unwrap();
                            barrier.wait();
                            usize::from(act(&own, "s", "send", args.clone()).allowed())
                        })
                    })
                    .collect();
                racers.into_iter().map(|r| r.join().unwrap()).sum()
            });
            assert_eq!(won, 1);
        }
        assert_eq!(Guard::open(policy(), dir.path()).unwrap().verify_audit().unwrap(), [""; 0]);
    }

    #[test]
    fn concurrent_first_open() {
        for _ in 0..5 {
            let dir = state_dir();
            let keys: Vec<_> = std::thread::scope(|scope| {
                let all: Vec<_> = (0..8).map(|_| scope.spawn(|| Guard::open(policy(), &dir.path().join("new")).unwrap().key)).collect();
                all.into_iter().map(|t| t.join().unwrap()).collect()
            });
            assert!(keys.windows(2).all(|k| k[0] == k[1]));
        }
    }

    #[test]
    fn sessions_ceiling_budget_and_replay() {
        let (_dir, g) = guard();
        let options = SessionOptions { agent: "a".into(), intent: None, tools: Some(vec!["read".into()]) };
        assert_eq!(g.start_session(Some("s"), options.clone(), None).unwrap(), "s");
        assert!(matches!(g.start_session(Some("s"), SessionOptions::default(), None), Err(GuardError::SessionExists)), "the ceiling cannot be replaced");
        assert_eq!(act(&g, "s", "post", json!({})).codes(), ["capability_ceiling"]);
        assert!(act(&g, "s", "read", json!({})).allowed());
        assert!(act(&g, "s", "read", json!({})).allowed());
        assert_eq!(act(&g, "s", "read", json!({})).codes(), ["budget_exceeded"]);
        assert!(g.first_use("s", "r").unwrap());
        assert!(!g.first_use("s", "r").unwrap());
        assert!(g.first_use("s2", "r").unwrap());
        assert_ne!(g.start_session(None, options.clone(), None).unwrap(), g.start_session(None, options, None).unwrap());
    }

    #[test]
    fn taint_and_sensitivity_persist() {
        let (dir, g) = guard();
        assert!(act(&g, "s", "post", json!({})).allowed());
        g.inspect("s", &json!("plain page"), Channel::Retrieval, false, None).unwrap();
        assert!(act(&g, "s", "post", json!({})).allowed(), "taint alone is not the trifecta");
        assert!(act(&g, "s", "db", json!({})).allowed());
        let again = Guard::open(policy(), dir.path()).unwrap();
        assert_eq!(act(&again, "s", "post", json!({})).codes(), ["lethal_trifecta"]);
        // Trusted output and user text do not taint.
        g.inspect("t", &json!("rows"), Channel::ToolResult, true, None).unwrap();
        g.inspect("t", &json!("hello"), Channel::UserMessage, false, None).unwrap();
        act(&g, "t", "db", json!({}));
        assert!(act(&g, "t", "post", json!({})).allowed());
    }

    #[test]
    fn audit_failure_means_no_decision() {
        let (_dir, g) = guard();
        let id = act(&g, "s", "send", json!({})).approval_id.unwrap();
        g.resolve(&id, true, "asha").unwrap();
        g.db().execute_batch("CREATE TRIGGER full BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END").unwrap();
        assert!(g.authorize("s", "send", &Map::new(), true, None).is_err());
        assert!(g.inspect("s", &json!("x"), Channel::Retrieval, false, None).is_err());
        assert!(g.start_session(Some("new"), SessionOptions::default(), None).is_err());
        g.db().execute_batch("DROP TRIGGER full").unwrap();
        assert!(act(&g, "s", "send", json!({})).allowed(), "the approval was not spent");
        assert!(g.verify_audit().unwrap().is_empty());
    }

    #[test]
    fn audit_and_files_hold_no_content() {
        let (dir, g) = guard();
        let marker = "zebra-7431";
        let options = SessionOptions { agent: "a".into(), intent: Some(marker.into()), tools: None };
        g.start_session(Some("s"), options, None).unwrap();
        g.inspect("s", &json!({marker: marker}), Channel::ToolResult, false, None).unwrap();
        let id = act(&g, "s", "send", json!({"body": marker})).approval_id.unwrap();
        act(&g, "s", &format!("tool {marker}"), json!({}));
        let mut own = Decision::new(Value::Null);
        own.tighten(Disposition::Deny, format!("{marker} without a code"));
        g.record("s", &own, Step::new("x")).unwrap();
        let log = json!(g.audit_entries(Some("s")).unwrap()).to_string();
        assert!(!log.contains(marker), "{log}");
        assert!(g.audit_entries(Some("other")).unwrap().is_empty());
        g.resolve(&id, true, "asha").unwrap();
        g.end_session("s", None).unwrap();
        for file in std::fs::read_dir(dir.path()).unwrap() {
            let path = file.unwrap().path();
            let bytes = std::fs::read(&path).unwrap();
            assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()), "{}", path.display());
            assert_eq!(path.metadata().unwrap().mode() & 0o077, 0, "{}", path.display());
        }
    }

    #[test]
    fn audit_chain_and_steps() {
        let (_dir, g) = guard();
        assert_eq!(g.head("s").unwrap(), None);
        let step = Step { method: "steps/x".into(), step_id: Some("id-1".into()), request_hash: Some("ab".into()) };
        g.record("s", &Decision::new(Value::Null), step).unwrap();
        act(&g, "s", "read", json!({}));
        let log = g.audit_entries(None).unwrap();
        assert_eq!((&log[0]["step_type"], &log[0]["step_id"], &log[0]["request_hash"]), (&json!("steps/x"), &json!("id-1"), &json!("ab")));
        assert_eq!(log[1]["previous_hash"], log[0]["entry_hash"]);
        assert_eq!(g.head("s").unwrap().as_deref(), log[1]["entry_hash"].as_str());
    }

    #[test]
    fn tampering_is_found() {
        for (name, sql) in [
            ("edit", "UPDATE audit SET entry=replace(entry, 'allow', 'deny') WHERE n=2"),
            ("edit seal", "UPDATE audit SET seal='00' WHERE n=2"),
            ("not json", "UPDATE audit SET entry='x' WHERE n=2"),
            ("delete middle", "DELETE FROM audit WHERE n=2"),
            ("delete first", "DELETE FROM audit WHERE n=1"),
            ("truncate", "DELETE FROM audit WHERE n=4"),
            (
                "truncate and fix the count",
                "DELETE FROM audit WHERE n=4; UPDATE sessions SET entries=3, head=(SELECT json_extract(entry, '$.entry_hash') FROM audit WHERE n=3)",
            ),
            ("reorder", "UPDATE audit SET n=9 WHERE n=2; UPDATE audit SET n=2 WHERE n=3; UPDATE audit SET n=3 WHERE n=9"),
            ("renumber after delete", "DELETE FROM audit WHERE n=2; UPDATE audit SET n=2 WHERE n=3; UPDATE audit SET n=3 WHERE n=4"),
            ("empty", "DELETE FROM audit"),
            ("empty and reset", "DELETE FROM audit; UPDATE sessions SET entries=0"),
            ("drop session row", "DELETE FROM sessions"),
            ("move to another session", "UPDATE audit SET session='t'"),
            ("append a copy", "INSERT INTO audit SELECT session, 5, entry, seal FROM audit WHERE n=4"),
        ] {
            let (_dir, g) = guard();
            for _ in 0..4 {
                act(&g, "s", "db", json!({}));
            }
            assert!(g.verify_audit().unwrap().is_empty(), "{name}");
            g.db().execute_batch(sql).unwrap();
            assert!(!g.verify_audit().unwrap().is_empty(), "{name}");
        }
    }

    #[test]
    fn a_rewritten_chain_needs_the_key() {
        let (_dir, g) = guard();
        act(&g, "s", "read", json!({}));
        // An attacker with the file can recompute every plain hash, but not the seals.
        let mut entry = g.audit_entries(None).unwrap()[0].as_object().unwrap().clone();
        entry["x_sekisho"]["decision"] = "deny".into();
        let hash = entry_hash(&entry).unwrap();
        entry["entry_hash"] = hash.as_str().into();
        g.db().execute("UPDATE audit SET entry=?", [Value::Object(entry).to_string()]).unwrap();
        g.db().execute("UPDATE sessions SET head=?", [hash]).unwrap();
        assert_eq!(g.verify_audit().unwrap().len(), 1);
    }

    #[test]
    fn secret_file() {
        let dir = state_dir();
        let path = dir.path().join("key");
        let key = load_secret(&path).unwrap();
        assert_eq!(key, load_secret(&path).unwrap());
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "no draft left behind");
        for mode in [0o640, 0o604, 0o620] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(load_secret(&path).is_err(), "{mode:o}");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        for bad in [String::new(), "ab".into(), "z".repeat(64), "AB".repeat(32), "\u{e9}".repeat(32), "a".repeat(65)] {
            std::fs::write(&path, &bad).unwrap();
            assert!(load_secret(&path).is_err(), "{bad:?}");
        }
        for mode in [0o777, 0o750, 0o705, 0o710, 0o701] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            let refused = Guard::open(policy(), dir.path()).err().unwrap().to_string();
            assert!(refused.contains("chmod 700"), "{mode:o}: {refused}");
        }
    }

    #[test]
    fn deep_content_is_refused() {
        let (_dir, g) = guard();
        let mut deep = json!("x");
        for _ in 0..10_000 {
            deep = Value::Array(vec![deep]);
        }
        assert_eq!(g.inspect("s", &deep, Channel::ToolResult, true, None).unwrap().disposition, Disposition::Deny);
        let args = Map::from_iter([("a".to_string(), deep)]);
        assert_eq!(g.authorize("s", "read", &args, true, None).unwrap().codes(), ["arguments_too_deep"]);
        std::mem::forget(args); // dropping it recurses inside serde_json
    }

    #[test]
    fn guard_is_shareable() {
        fn check<T: Send + Sync>() {}
        check::<Guard>();
    }
}
