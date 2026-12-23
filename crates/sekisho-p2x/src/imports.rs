//! Which LLM SDKs Python code imports, for the inventory.

use crate::files::{self, Skips};
use crate::{NO_PYTHON, STACK, catalog, incomplete, parse};
use ruff_python_ast::statement_visitor::{StatementVisitor, walk_stmt};
use ruff_python_ast::{ModModule, Stmt};
use sekisho_core::finding::Finding;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

#[derive(Default)]
pub struct Imports {
    /// SDK name to the files that import it.
    pub sdks: BTreeMap<String, BTreeSet<String>>,
    /// What could not be read.
    pub gaps: Vec<Finding>,
}

/// Import statements only: `importlib` and `__import__` are not followed. Nothing is imported or run.
pub fn sdk_imports(root: &Path, skips: Skips) -> Imports {
    let (mut files, unwalked) = files::collect(root, skips, &files::PYTHON);
    files.follow(unwalked);
    let gaps: Vec<_> = files.findings.into_iter().filter(|f| f.incomplete && f.message != NO_PYTHON).collect();
    let sources = &files.sources;
    let found = std::thread::scope(|scope| match std::thread::Builder::new().stack_size(STACK).spawn_scoped(scope, || read(sources)) {
        Ok(handle) => handle.join().ok(),
        Err(_) => None,
    });
    let mut found = found.unwrap_or_else(|| Imports { gaps: vec![incomplete("", 0, "analysis failed, no imports read")], ..Default::default() });
    found.gaps.extend(gaps);
    found
}

fn read(sources: &BTreeMap<String, String>) -> Imports {
    let mut out = Imports::default();
    for (path, text) in sources {
        match catch_unwind(AssertUnwindSafe(|| parse(text.strip_prefix('\u{feff}').unwrap_or(text)))) {
            Ok(Ok((ModModule { body, .. }, error))) => {
                let mut names = Names::default();
                names.visit_body(&body);
                for sdk in names.0 {
                    out.sdks.entry(sdk).or_default().insert(path.clone());
                }
                if error.is_some() {
                    out.gaps.push(incomplete(path, 0, "file does not parse, only partly read"));
                }
            }
            Ok(Err(why)) => out.gaps.push(incomplete(path, 0, why)),
            Err(_) => out.gaps.push(incomplete(path, 0, "parser failed, not read")),
        }
    }
    out
}

#[derive(Default)]
struct Names(BTreeSet<String>);

impl Names {
    fn add(&mut self, module: &str) {
        self.0.extend(catalog::SDK.find(&format!("{module}.")).map(|m| m.as_str().trim_end_matches('.').to_string()));
    }
}

impl<'a> StatementVisitor<'a> for Names {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::Import(import) => import.names.iter().for_each(|n| self.add(n.name.as_str())),
            // `from google import genai` names the package only together with what it imports.
            Stmt::ImportFrom(import) if import.level == 0 => {
                let module = import.module.as_ref().map_or("", |m| m.as_str());
                import.names.iter().for_each(|n| self.add(&format!("{module}.{}", n.name.as_str())));
            }
            _ => walk_stmt(self, stmt),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_are_found_wherever_they_are() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write(
            "a.py",
            "import os, openai as o\nfrom google import genai\ndef f():\n    try:\n        from langchain_core.prompts import X\n    except E: pass\n",
        );
        write("b.py", "\"\"\"\nimport cohere\n\"\"\"\nfrom .anthropic import x\nimport openai_like, google.cloud\n# import groq\n");
        let found = sdk_imports(dir.path(), Skips::Default);
        assert_eq!(found.sdks.keys().collect::<Vec<_>>(), ["google.genai", "langchain_core", "openai"]);
        assert!(found.gaps.is_empty() && found.sdks["openai"].iter().all(|f| f.ends_with("a.py")));
        write("c.py", "import mistralai\ndef (");
        let found = sdk_imports(dir.path(), Skips::Default);
        assert_eq!((found.gaps.len(), found.sdks.contains_key("mistralai")), (1, true));
    }
}
