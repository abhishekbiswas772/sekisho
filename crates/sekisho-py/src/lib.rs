//! Python SDK: the guard and the sinks, for agents written in Python.

use pyo3::exceptions::{PyException, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyString};
use sekisho_core::sense::{self, Channel};
use sekisho_guard::{Decision, Disposition, Output, Policy, SessionOptions, sinks};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::os::fd::IntoRawFd;
use std::path::Path;
use std::time::Duration;

pyo3::create_exception!(sekisho, Denied, PyException, "Policy refused the action. The decision is in `.decision`.");
pyo3::create_exception!(sekisho, ApprovalRequired, Denied, "A person must approve `.decision['approval_id']`; then repeat the identical call.");
pyo3::create_exception!(sekisho, SinkViolation, PyException, "The value may not reach the sink.");

fn bad(e: impl std::fmt::Display) -> PyErr {
    PyValueError::new_err(e.to_string())
}

fn sink(e: impl std::fmt::Display) -> PyErr {
    SinkViolation::new_err(e.to_string())
}

/// Python to JSON through json.dumps, so anything JSON cannot represent is an error and not a guess.
fn from_py(value: &Bound<'_, PyAny>) -> PyResult<Value> {
    let options = PyDict::new(value.py());
    options.set_item("allow_nan", false)?;
    let text: String = value.py().import("json")?.call_method("dumps", (value,), Some(&options))?.extract()?;
    serde_json::from_str(&text).map_err(bad)
}

fn to_py<'py>(py: Python<'py>, value: &Value) -> PyResult<Bound<'py, PyAny>> {
    if let Value::String(s) = value {
        return Ok(PyString::new(py, s).into_any());
    }
    py.import("json")?.call_method1("loads", (value.to_string(),))
}

fn arguments(value: &Bound<'_, PyAny>) -> PyResult<Map<String, Value>> {
    match from_py(value)? {
        Value::Object(map) => Ok(map),
        _ => Err(bad("args must be a dict")),
    }
}

fn channel(name: &str) -> PyResult<Channel> {
    serde_json::from_value(Value::from(name)).map_err(|_| bad(format!("unknown channel {name:?}")))
}

fn decision<'py>(py: Python<'py>, d: &Decision) -> PyResult<Bound<'py, PyAny>> {
    let value = serde_json::json!({
        "disposition": d.disposition, "allowed": d.allowed(), "reasons": d.reasons, "value": d.value,
        "signals": d.signals, "action_hash": d.action_hash, "approval_id": d.approval_id,
    });
    to_py(py, &value)
}

#[pyclass(frozen)]
struct Guard {
    inner: sekisho_guard::Guard,
}

#[pymethods]
impl Guard {
    /// policy is a file path or a built-in name; state_dir holds keys, approvals and the audit log.
    #[new]
    fn new(policy: &str, state_dir: &str) -> PyResult<Self> {
        sekisho_guard::rules::load().map_err(bad)?;
        Ok(Self { inner: sekisho_guard::Guard::open(Policy::load(policy).map_err(bad)?, Path::new(state_dir)).map_err(bad)? })
    }

    /// tools, if given, is a ceiling for the whole session.
    #[pyo3(signature = (session=None, *, agent="agent", intent=None, tools=None))]
    fn start_session(&self, session: Option<&str>, agent: &str, intent: Option<String>, tools: Option<Vec<String>>) -> PyResult<String> {
        self.inner.start_session(session, SessionOptions { agent: agent.into(), intent, tools }, None).map_err(bad)
    }

    fn end_session(&self, session: &str) -> PyResult<()> {
        self.inner.end_session(session, None).map_err(bad)
    }

    /// Screen text or JSON-like content. Forward decision["value"], never the original.
    #[pyo3(signature = (session, content, channel, *, trusted=false))]
    fn inspect<'py>(&self, py: Python<'py>, session: &str, content: &Bound<'py, PyAny>, channel: &str, trusted: bool) -> PyResult<Bound<'py, PyAny>> {
        let (content, channel) = (from_py(content)?, self::channel(channel)?);
        let d = py.detach(|| self.inner.inspect(session, &content, channel, trusted, None)).map_err(bad)?;
        decision(py, &d)
    }

    /// Decide one exact action. Run decision["value"], never the original arguments.
    fn authorize<'py>(&self, py: Python<'py>, session: &str, tool: &str, args: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let args = arguments(args)?;
        let d = py.detach(|| self.inner.authorize(session, tool, &args, true, None)).map_err(bad)?;
        let out = decision(py, &d)?;
        out.set_item("trusted_output", matches!(self.inner.policy().tool(tool).output, Output::Internal))?;
        Ok(out)
    }

    /// Authorize, run fn(**checked_args), and return the screened result.
    fn call<'py>(&self, py: Python<'py>, session: &str, tool: &str, args: &Bound<'py, PyAny>, r#fn: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let args = arguments(args)?;
        let d = py.detach(|| self.inner.authorize(session, tool, &args, true, None)).map_err(bad)?;
        if !d.allowed() {
            let message = d.reasons.join("; ");
            let error = if d.disposition == Disposition::Ask { ApprovalRequired::new_err(message) } else { Denied::new_err(message) };
            error.value(py).setattr("decision", decision(py, &d)?)?;
            return Err(error);
        }
        let checked = to_py(py, &d.value)?;
        let trusted = matches!(self.inner.policy().tool(tool).output, Output::Internal);
        let result = match r#fn.call((), Some(checked.cast::<PyDict>()?)) {
            Ok(result) => from_py(&result)?,
            Err(error) => {
                // The caller gets the exception unchanged, but its text still counts as seen.
                let text = Value::from(error.to_string());
                py.detach(|| self.inner.inspect(session, &text, Channel::ToolResult, trusted, None)).map_err(bad)?;
                return Err(error);
            }
        };
        let screened = py.detach(|| self.inner.inspect(session, &result, Channel::ToolResult, trusted, None)).map_err(bad)?;
        to_py(py, &screened.value)
    }

    /// Integrity problems in the audit log; empty means it verifies.
    fn verify_audit(&self) -> PyResult<Vec<String>> {
        self.inner.verify_audit().map_err(bad)
    }
}

/// Signals for one text, as a list of dicts. `people` adds names and postal addresses, which are guesses.
#[pyfunction]
#[pyo3(signature = (text, channel="tool_result", *, people=false))]
fn scan<'py>(py: Python<'py>, text: &str, channel: &str, people: bool) -> PyResult<Bound<'py, PyAny>> {
    sekisho_guard::rules::load().map_err(bad)?;
    let mut signals = sense::scan(text, self::channel(channel)?);
    if people {
        signals.extend(sense::find_people(text));
    }
    to_py(py, &serde_json::to_value(signals).map_err(bad)?)
}

/// Marker read statically by `sekisho scan p2x`: this function returns model output.
#[pyfunction]
fn taint_source(function: Py<PyAny>) -> Py<PyAny> {
    function
}

/// Return the checked SQL to execute in place of the input. Pair it with a read-only role.
#[pyfunction]
#[pyo3(signature = (sql, *, tables, dialect))]
fn check_sql(sql: &str, tables: Vec<String>, dialect: &str) -> PyResult<String> {
    let dialect = serde_json::from_value(Value::from(dialect)).map_err(|_| bad("dialect must be sqlite, postgres or mysql"))?;
    sinks::check_sql(sql, &tables, dialect).map_err(sink)
}

/// allow maps an executable name to patterns; every argument must fully match one. Returns (exit code, output bytes).
#[pyfunction]
#[pyo3(signature = (argv, allow, *, cwd=None, timeout=30.0, max_output=1_000_000))]
fn run_command(
    py: Python<'_>,
    argv: Vec<String>,
    allow: BTreeMap<String, Vec<String>>,
    cwd: Option<String>,
    timeout: f64,
    max_output: usize,
) -> PyResult<(Option<i32>, Vec<u8>)> {
    let (rules, timeout) = (sinks::CommandRules::try_from(allow).map_err(bad)?, Duration::try_from_secs_f64(timeout).map_err(bad)?);
    let (status, output) = py.detach(|| sinks::run_command(&argv, &rules, cwd.as_deref().map(Path::new), timeout, max_output)).map_err(sink)?;
    Ok((status.code(), output))
}

/// Open a regular file below root as a binary file object, refusing every symlink. mode is r, w, x or a.
#[pyfunction]
#[pyo3(signature = (root, relative, mode="r"))]
fn open_in_root<'py>(py: Python<'py>, root: &str, relative: &str, mode: &str) -> PyResult<Bound<'py, PyAny>> {
    let open = match mode {
        "r" => sinks::OpenMode::Read,
        "w" => sinks::OpenMode::Write,
        "x" => sinks::OpenMode::Create,
        "a" => sinks::OpenMode::Append,
        _ => return Err(bad("mode must be r, w, x or a")),
    };
    let file = sinks::open_in_root(Path::new(root), relative, open).map_err(sink)?;
    py.import("os")?.call_method1("fdopen", (file.into_raw_fd(), if mode == "r" { "rb" } else { "wb" }))
}

/// GET over https from an allowed host, connecting to the address that was checked. Returns (status, body).
#[pyfunction]
#[pyo3(signature = (url, hosts, *, timeout=10.0, max_bytes=5_000_000, max_redirects=3))]
fn fetch(py: Python<'_>, url: &str, hosts: Vec<String>, timeout: f64, max_bytes: usize, max_redirects: u32) -> PyResult<(u16, Vec<u8>)> {
    let timeout = Duration::try_from_secs_f64(timeout).map_err(bad)?;
    py.detach(|| sinks::fetch(url, &hosts, timeout, max_bytes, max_redirects)).map_err(sink)
}

/// Escape raw HTML and disable every image, link and URL outside hosts.
#[pyfunction]
#[pyo3(signature = (text, hosts=Vec::new()))]
fn safe_markdown(text: &str, hosts: Vec<String>) -> String {
    sinks::safe_markdown(text, &hosts)
}

/// Remove escape sequences, control characters and hidden text.
#[pyfunction]
fn safe_terminal(text: &str) -> String {
    sinks::safe_terminal(text)
}

/// allow holds full addresses, or "@domain" for a whole domain.
#[pyfunction]
fn check_email(recipients: Vec<String>, subject: &str, allow: Vec<String>) -> PyResult<()> {
    sinks::check_email(&recipients, subject, &allow).map_err(sink)
}

#[pymodule]
mod _native {
    #[pymodule_export]
    use super::{
        ApprovalRequired, Denied, Guard, SinkViolation, check_email, check_sql, fetch, open_in_root, run_command, safe_markdown, safe_terminal, scan,
        taint_source,
    };
}
