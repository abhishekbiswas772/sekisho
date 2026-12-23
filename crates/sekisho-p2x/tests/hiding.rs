//! Ways for the author of a tree to keep vulnerable Python out of the scan.
#![cfg(unix)]

use sekisho_core::Severity;
use sekisho_core::finding::{Finding, Verdict, verdict};
use sekisho_p2x::{Skips, scan_path, scan_path_with};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

const BAD: &str = "import os\nfrom openai import OpenAI\ndef run(q):\n    os.system(OpenAI().responses.create(model='m', input=q).output_text)\nrun(input())\n";

fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (path, text) in files {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    dir
}

/// Paths below the root of the findings that `keep` accepts.
fn paths(root: &Path, found: &[Finding], keep: impl Fn(&Finding) -> bool) -> Vec<String> {
    let mut out: Vec<_> = found.iter().filter(|f| keep(f)).map(|f| Path::new(&f.path).strip_prefix(root).unwrap().display().to_string()).collect();
    out.sort();
    out
}

fn sinks(root: &Path, skips: Skips) -> Vec<String> {
    paths(root, &scan_path_with(root, skips), |f| f.rule == "SEK-P2X-CMD-001")
}

fn gaps(root: &Path) -> Vec<String> {
    paths(root, &scan_path(root), |f| f.incomplete)
}

#[test]
fn a_directory_name_alone_hides_nothing() {
    for name in ["venv", ".venv", "build", "dist", "node_modules", ".tox", ".nox", "site-packages", "__pycache__", ".mypy_cache", ".hg", ".git"] {
        let file = format!("{name}/app.py");
        let dir = tree(&[("main.py", "print(1)\n"), (&file, BAD)]);
        assert_eq!(sinks(dir.path(), Skips::Default), [file.as_str()]);
        assert_eq!(sinks(dir.path(), Skips::None), [file.as_str()]);
    }
    let dir = tree(&[("main.py", "print(1)\n"), ("venv/pyvenv.cfg", ""), ("venv/app.py", BAD)]);
    assert_eq!(sinks(dir.path(), Skips::Default), ["venv/app.py"], "no environment has Python at its top");
}

#[test]
fn files_in_a_skipped_directory_are_read_when_scanned_code_names_them() {
    let start = [("venv/pyvenv.cfg", ""), ("venv/pkg/app.py", BAD), ("venv/pkg/__init__.py", "")];
    for main in [
        "from venv.pkg.app import run\n",
        "from venv.pkg import (  # )\n    app,\n)\n",
        "from .venv.pkg import app\n",
        "import importlib\nimportlib.import_module('venv.pkg.app')\n",
        "import subprocess\nsubprocess.run(['python', 'venv/pkg/app.py'])\n",
        "import sys\nsys.path.insert(0, 'venv')\nimport pkg.app\n",
    ] {
        let dir = tree(&start);
        fs::write(dir.path().join("main.py"), main).unwrap();
        assert_eq!(sinks(dir.path(), Skips::Default), ["venv/pkg/app.py"], "{main}");
    }
    let dir = tree(&start);
    fs::write(dir.path().join("main.py"), "import venv.pkg.first\n").unwrap();
    fs::write(dir.path().join("venv/pkg/first.py"), "from . import app\n").unwrap();
    assert_eq!(sinks(dir.path(), Skips::Default), ["venv/pkg/app.py"], "through a file that was itself followed");
}

#[test]
fn real_environments_stay_clean_and_a_gate_reads_them() {
    let installed = [
        ".venv/lib/python3.12/site-packages/dep/run.py",
        "node_modules/node-gyp/gyp/run.py",
        ".tox/py312/lib/python3.12/site-packages/dep/run.py",
        "build/lib/app/run.py",
        "vendor/site-packages/dep/run.py",
    ];
    let mut files = vec![
        ("main.py", "import dep, venv\nfrom dep import run\nprint('build')\n"),
        (".venv/pyvenv.cfg", ""),
        ("node_modules/.package-lock.json", "{}"),
        (".tox/py312/pyvenv.cfg", ""),
        ("vendor/site-packages/dep-1.dist-info/METADATA", ""),
        (".git/HEAD", ""),
        (".git/hooks/run.py", BAD),
        ("__pycache__/main.cpython-312.pyc", "\0\0\0\0\0\0\0\0"),
    ];
    files.extend(installed.map(|p| (p, BAD)));
    let dir = tree(&files);
    let found = scan_path(dir.path());
    assert_eq!(verdict(&found, Severity::High), Verdict::Clean, "{found:?}");
    let skipped = [".git", ".tox/py312", ".venv", "build", "node_modules", "vendor/site-packages"];
    assert_eq!(paths(dir.path(), &found, |f| f.category == "skipped"), skipped);
    let mut all = installed;
    all.sort();
    assert_eq!(sinks(dir.path(), Skips::None), all);
}

#[test]
fn an_encoding_that_changes_the_code_is_reported() {
    let gap = |head: &str| !gaps(tree(&[("a.py", &format!("{head}print(1)\n"))]).path()).is_empty();
    for head in [
        "# -*- coding: utf-7 -*-\n",
        "#!/usr/bin/python\n# vim: set fileencoding=UTF_7 :\n",
        "\n\x0c # coding=rot13\n",
        "\u{feff}# coding: utf-16\n",
        "#\r# coding: utf-7\r",
        "# coding: raw_unicode_escape\n",
    ] {
        assert!(gap(head), "{head:?}");
    }
    for head in [
        "# coding: utf-8\n",
        "# -*- coding: UTF_8-unix -*-\n",
        "# coding=latin-1\n",
        "# coding: us-ascii\n",
        "x = 1\n# coding: utf-7\n",
        "#\n#\n# coding: utf-7\n",
    ] {
        assert!(!gap(head), "{head:?}");
    }
}

#[test]
fn scripts_without_a_suffix_are_read_by_their_first_line() {
    let script = |line: &str| format!("{line}\n{BAD}");
    let dir = tree(&[
        ("bin/env", &script("#!/usr/bin/env python3")),
        ("bin/uv", &script("#!/usr/bin/env -S uv run --script")),
        ("bin/sh", &script("#!/bin/sh")),
        ("LICENSE", "python\n"),
        ("Upper.PY", BAD),
    ]);
    assert_eq!(sinks(dir.path(), Skips::Default), ["Upper.PY", "bin/env", "bin/uv"]);
    assert_eq!(gaps(dir.path()), [""; 0]);
}

#[test]
fn notebooks_are_read_and_do_not_stop_a_scan() {
    let code = serde_json::json!({"cells": [{"cell_type": "markdown", "source": "x"},
        {"cell_type": "code", "source": ["!pip install openai\n", "%matplotlib inline"]}, {"cell_type": "code", "source": BAD}]});
    let other = serde_json::json!({"metadata": {"kernelspec": {"language": "R"}}, "cells": [{"cell_type": "code", "source": "x <- 1"}]});
    let dir = tree(&[("bad.ipynb", &code.to_string()), ("empty.ipynb", ""), ("new.ipynb", "{\"cells\": []}"), ("r.ipynb", &other.to_string())]);
    assert_eq!(sinks(dir.path(), Skips::Default), ["bad.ipynb"]);
    assert_eq!(gaps(dir.path()), [""; 0]);
}

#[test]
fn python_that_cannot_be_read_is_reported() {
    let dir = tree(&[
        ("ok.py", "print(1)\n"),
        ("null.py", "x = 1  # \0\n"),
        ("nb.ipynb", "{"),
        ("tool.pyz", "PK"),
        ("lone.pyc", ""),
        ("ok.pyc", ""),
        ("types.pyi", "x: int\n"),
        ("__pycache__/ok.cpython-312.pyc", "\0\0\0\0\x01\0\0\0"),
        ("__pycache__/checked.cpython-312.pyc", "\0\0\0\0\x03\0\0\0"),
    ]);
    assert_eq!(gaps(dir.path()), ["__pycache__/ok.cpython-312.pyc", "lone.pyc", "nb.ipynb", "null.py", "tool.pyz"]);
}

#[test]
fn code_behind_a_form_feed_or_a_bare_return_is_read() {
    let body = BAD.replace("\nrun(", "\nif 0:\n    pass\n  \x0crun(");
    let dir = tree(&[("feed.py", &body), ("mac.py", &BAD.replace('\n', "\r"))]);
    assert_eq!(sinks(dir.path(), Skips::Default), ["feed.py", "mac.py"]);
}

#[test]
fn a_flow_through_a_linked_directory_is_found() {
    let ask = "from openai import OpenAI\nfrom helpers.shell import go\ngo(OpenAI().responses.create(model='m', input=input()).output_text)\n";
    let dir = tree(&[("main.py", ask), ("impl/shell.py", "import os\ndef go(c):\n    os.system(c)\n")]);
    symlink("impl", dir.path().join("helpers")).unwrap();
    symlink(".", dir.path().join("impl/helpers")).unwrap();
    let found = sinks(dir.path(), Skips::None);
    assert!(found.contains(&"helpers/shell.py".to_string()), "{found:?}");
}
