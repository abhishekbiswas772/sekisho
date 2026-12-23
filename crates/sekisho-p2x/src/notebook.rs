//! The Python in a Jupyter notebook, as one source text.
//! shortcut: `!command {variable}` lines are left out, so model output that reaches a shell this way is missed.

use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

/// The code cells joined in order, None if the notebook's language is not Python, or why it cannot be read.
pub fn code(text: &str) -> Result<Option<String>, String> {
    if text.trim().is_empty() {
        return Ok(Some(String::new()));
    }
    let book: Value = serde_json::from_str(text).map_err(|_| "notebook is not valid JSON, not analysed".to_string())?;
    let meta = &book["metadata"];
    let language = [&meta["kernelspec"]["language"], &meta["language_info"]["name"]].into_iter().find_map(Value::as_str);
    if language.is_some_and(|l| !l.to_lowercase().contains("python")) {
        return Ok(None);
    }
    // Format 3 keeps the cells in worksheets and calls the source "input".
    let sheets = book["worksheets"].as_array().into_iter().flatten().filter_map(|s| s["cells"].as_array());
    let cells = book["cells"].as_array().into_iter().chain(sheets).flatten().filter(|c| c["cell_type"] == "code");
    Ok(Some(cells.map(|c| python(&source(if c["source"].is_null() { &c["input"] } else { &c["source"] }))).collect()))
}

fn source(value: &Value) -> String {
    match value {
        Value::Array(lines) => lines.iter().filter_map(Value::as_str).collect(),
        other => other.as_str().unwrap_or_default().to_string(),
    }
}

/// One cell without what only IPython understands. The number of lines stays the same.
fn python(cell: &str) -> String {
    // These run the rest of the line, or the cell, as Python.
    static TIMED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(\s*)%{1,2}(?:time|timeit|prun|capture)\b(?:\s+-\w+(?:\s+\d+)?)*[ \t]*").expect("static pattern"));
    static MAGIC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)(?:([\w.,\[\] ]+=\s*)[!%]|[!%?]|[\w.]+\?{1,2}\s*$)").expect("static pattern"));
    let first = cell.trim_start();
    let foreign = first.starts_with("%%") && !TIMED.is_match(first);
    let mut out = String::new();
    let mut continued = false;
    for line in cell.lines() {
        let (skip, magic) = (foreign || continued, MAGIC.captures(line));
        if skip {
            continued = line.ends_with('\\');
        } else if let Some(timed) = TIMED.captures(line) {
            let rest = &line[timed[0].len()..];
            // `%%capture name` holds a variable name there, which is harmless as an expression.
            out += &format!("{}{}", &timed[1], if rest.trim().is_empty() { "pass" } else { rest });
        } else if let Some(magic) = magic {
            out += &format!("{}{}", &magic[1], magic.get(2).map_or("pass".to_string(), |target| format!("{}None", target.as_str())));
            continued = line.ends_with('\\');
        } else {
            out += line;
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipython_syntax_becomes_python() {
        for (cell, wanted) in [
            ("a = 1\nb = a % 2", "a = 1\nb = a % 2\n"),
            ("!pip install \\\n  x\nif a:\n    %matplotlib inline", "pass\n\nif a:\n    pass\n"),
            ("files = !ls\ndf?\n?df", "files = None\npass\npass\n"),
            ("%time run(x)\n%timeit -n 10 run(y)", "run(x)\nrun(y)\n"),
            ("%%time\nrun(x)", "pass\nrun(x)\n"),
            ("%%bash\nrm x", "\n\n"),
        ] {
            assert_eq!(python(cell), wanted, "{cell}");
        }
    }
}
