//! One behaviour per test, with a near miss next to each hit.

use sekisho_core::Severity;
use sekisho_core::finding::{Confidence, Finding};
use std::collections::BTreeMap;

const ASK: &str = "import os, json, subprocess\nfrom openai import OpenAI\ndef ask(q):\n    return OpenAI().responses.create(model='m', input=q).output_text\n";

fn scan(files: &[(&str, &str)]) -> Vec<Finding> {
    sekisho_p2x::scan_sources(&files.iter().map(|(p, s)| (p.to_string(), s.to_string())).collect())
}

/// Families with their confidence for a body placed after `ask`.
fn found(body: &str) -> Vec<(String, Confidence)> {
    scan(&[("app.py", &format!("{ASK}{body}"))]).into_iter().map(|f| (f.category.trim_start_matches("P2").to_string(), f.confidence)).collect()
}

fn high(family: &str, body: &str) {
    assert_eq!(found(body), [(family.to_string(), Confidence::High)], "{body}");
}

fn medium(family: &str, body: &str) {
    assert_eq!(found(body), [(family.to_string(), Confidence::Medium)], "{body}");
}

fn clean(body: &str) {
    assert_eq!(found(body), [], "{body}");
}

#[test]
fn taint_survives_expressions() {
    for body in [
        "async def f(q):\n    x = await ask(q)\n    os.system(x)\n",
        "def f(q):\n    os.system(f'run {ask(q)!s:>{4}}')\n",
        "def f(q):\n    os.system('run {}'.format(ask(q)))\n",
        "def f(q):\n    os.system('run %s' % ask(q))\n",
        "def f(q):\n    os.system(' '.join(['a', ask(q)]))\n",
        "def f(q):\n    d = {'a': {'b': [ask(q)]}}\n    os.system(d['a']['b'][0])\n",
        "def f(q):\n    d = {}\n    d['x'] = ask(q)\n    os.system(d.get('x', 'ls'))\n",
        "def f(q):\n    d = {}\n    d[q] = ask(q)\n    os.system(d['x'])\n",
        "def f(q):\n    d = dict(x=ask(q))\n    for k, v in d.items():\n        os.system(v)\n",
        "def f(q):\n    l = []\n    l.append(ask(q))\n    os.system(l[0])\n",
        "def f(q):\n    for c in [x.strip() for x in ask(q).splitlines() if x]:\n        os.system(c)\n",
        "def f(q):\n    a, (b, *c) = 1, (2, ask(q))\n    os.system(c[0])\n",
        "def f(q):\n    a, b = 'x', ask(q)\n    a, b = b, a\n    os.system(a)\n",
        "def f(q):\n    if (x := ask(q)):\n        os.system(x)\n",
        "def f(q):\n    x = 'a' if q else ask(q)\n    os.system(x or 'ls')\n",
        "def f(q):\n    os.system((lambda s: s + ' -l')(ask(q)))\n",
        "def f(q):\n    x = json.loads(ask(q))\n    x = x['a'].encode().decode()[1:]\n    os.system(x)\n",
    ] {
        high("CMD", body);
    }
    clean("def f(q):\n    d = {'a': ask(q), 'b': 'ls'}\n    os.system(d['b'])\n");
    clean("def f(q):\n    d = {}\n    d['x'] = ask(q)\n    d['x'] = 'ls'\n    os.system(d['x'])\n");
    clean("def f(q):\n    a, b = ask(q), 'ls'\n    os.system(b)\n");
    clean("def f(q):\n    os.system('ls' if ask(q) == 'x' else 'pwd')\n");
}

#[test]
fn taint_survives_control_flow() {
    for body in [
        "def f(q):\n    x = ''\n    while q:\n        os.system(x)\n        x = ask(q)\n",
        "def f(q):\n    x = ''\n    for i in range(3):\n        if i:\n            x = ask(q)\n            break\n    os.system(x)\n",
        "def f(q):\n    x = 'ls'\n    for i in q:\n        if i:\n            x = ask(q)\n            continue\n        x = 'ls'\n    os.system(x)\n",
        "def f(q):\n    x = ask(q)\n    try:\n        x = int(x)\n    except ValueError:\n        os.system(x)\n",
        "def f(q):\n    try:\n        x = ask(q)\n    finally:\n        os.system(x)\n",
        "def f(q):\n    try:\n        pass\n    except* OSError:\n        pass\n    else:\n        os.system(ask(q))\n",
        "def f(q):\n    with open('a') as h:\n        os.system(ask(q))\n",
        "def f(q):\n    match json.loads(ask(q)):\n        case {'run': cmd, **rest}:\n            os.system(cmd)\n",
        "def f(q):\n    match json.loads(ask(q)):\n        case [_, *more]:\n            os.system(more[0])\n",
        "def g(q):\n    yield from (ask(x) for x in q)\ndef f(q):\n    for c in g(q):\n        os.system(c)\n",
        "async def g(q):\n    yield ask(q)\nasync def f(q):\n    async for c in g(q):\n        os.system(c)\n",
    ] {
        high("CMD", body);
    }
    clean("def f(q):\n    x = ask(q)\n    return\n    os.system(x)\n");
}

#[test]
fn taint_crosses_functions_and_classes() {
    for body in [
        "def run(a, *rest, **kw):\n    os.system(kw['c'])\ndef f(q):\n    run(1, c=ask(q))\n",
        "def run(a, b='x'):\n    os.system(b)\ndef f(q):\n    run(*[1, ask(q)])\n",
        "def pair(q):\n    return 1, ask(q)\ndef f(q):\n    n, c = pair(q)\n    os.system(c)\n",
        "def f(q):\n    c = ask(q)\n    def inner():\n        os.system(c)\n    inner()\n",
        "def f(q):\n    def inner(x):\n        os.system(x)\n    list(map(inner, ask(q).split()))\n",
        "class A:\n    def load(self, q):\n        self.c = ask(q)\n    def go(self):\n        os.system(self.c)\n",
        "class A:\n    def __init__(self, c):\n        self.c = c\n    def go(self):\n        os.system(self.c)\ndef f(q):\n    A(ask(q)).go()\n",
        "class B:\n    def run(self, c):\n        os.system(c)\nclass A(B):\n    def f(self, q):\n        self.run(ask(q))\n",
        "from dataclasses import dataclass\n@dataclass\nclass P:\n    n: int\n    c: str\ndef f(q):\n    p = P(1, ask(q))\n    os.system(p.c)\n",
        "from dataclasses import dataclass\n@dataclass\nclass P:\n    c: str\n    def go(self):\n        os.system(self.c)\ndef f(q):\n    P(c=ask(q)).go()\n",
        "class A:\n    @property\n    def c(self):\n        return ask('x' + str(self))\n    def go(self):\n        os.system(self.c)\n",
        "import functools\n@functools.lru_cache\ndef c(q):\n    return ask(q)\ndef f(q):\n    os.system(c(q))\n",
        "from functools import partial\ndef run(flag, c):\n    os.system(c)\ndef f(q):\n    p = partial(run, True)\n    p(ask(q))\n",
        "from functools import partial\ndef run(c, flag=0):\n    os.system(c)\ndef f(q):\n    return partial(run, ask(q))\n",
        "import threading\ndef run(c):\n    os.system(c)\ndef f(q):\n    threading.Thread(target=run, args=[ask(q)]).start()\n",
        "def run(c):\n    os.system(c)\ndef f(q, pool):\n    pool.submit(run, ask(q))\n",
        "import asyncio\ndef run(c):\n    os.system(c)\nasync def f(q):\n    await asyncio.to_thread(run, ask(q))\n",
        "LAST = []\ndef a(q):\n    LAST.append(ask(q))\ndef b():\n    os.system(LAST[-1])\n",
        "LAST = None\ndef a(q):\n    global LAST\n    LAST = ask(q)\ndef b():\n    os.system(LAST)\n",
        "STATE = {}\ndef a(q):\n    STATE['c'] = ask(q)\ndef b():\n    os.system(STATE['c'])\n",
    ] {
        high("CMD", body);
    }
    clean("def run(a, b):\n    os.system(b)\ndef f(q):\n    run(ask(q), 'ls')\n");
    clean("LAST = []\ndef a(q):\n    LAST = []\n    LAST.append(ask(q))\ndef b():\n    os.system(LAST[-1])\n");
}

#[test]
fn imports_are_followed_across_modules() {
    let ask = ASK;
    let sink = "import os\ndef run(c):\n    os.system(c)\n";
    let one = |files: &[(&str, &str)]| {
        let found = scan(files);
        assert_eq!(found.iter().map(|f| f.rule).collect::<Vec<_>>(), ["SEK-P2X-CMD-001"], "{found:?}");
        found.into_iter().next().unwrap()
    };
    one(&[("pkg/llm.py", ask), ("pkg/sh.py", sink), ("pkg/main.py", "from .llm import ask\nfrom . import sh\ndef f(q):\n    sh.run(ask(q))\n")]);
    one(&[
        ("src/pkg/__init__.py", "from .llm import ask as question\n"),
        ("src/pkg/llm.py", ask),
        ("src/pkg/sh.py", sink),
        ("src/main.py", "from pkg import question\nimport pkg.sh\ndef f(q):\n    pkg.sh.run(question(q))\n"),
    ]);
    one(&[("a/b/__init__.py", ""), ("a/llm.py", ask), ("a/b/m.py", "from ..llm import *\nimport os\nos.system(ask(input()))\n")]);
    one(&[("llm.py", ask), ("store.py", "from llm import ask\nCMD = ask(input())\n"), ("m.py", "import os, store\nos.system(store.CMD)\n")]);
    let f = one(&[("llm.py", ask), ("sh.py", sink), ("m.py", "import llm, sh\ndef f(q):\n    c = llm.ask(q)\n    sh.run(c)\n")]);
    assert_eq!((f.path.as_str(), f.line), ("sh.py", 3));
    assert_eq!(
        f.trace,
        ["source llm.py:4 openai.OpenAI().responses.create", "step   m.py:3 returned by ask()", "step   m.py:4 passed to run()", "sink   sh.py:3 os.system"]
    );
    // The SDK called `agents` is not the project's own package of that name.
    let sdk = "from agents import Runner\nimport os\nasync def f(a, q):\n    r = await Runner.run(a, q)\n    os.system(r.final_output)\n";
    one(&[("agents/__init__.py", ""), ("agents/x.py", "y = 1\n"), ("m.py", sdk)]);
}

#[test]
fn sources_need_a_model_behind_them() {
    high(
        "CMD",
        "from langchain_openai import ChatOpenAI\nfrom langchain_core.prompts import PromptTemplate\nc = PromptTemplate.from_template('x') | ChatOpenAI()\ndef f(q):\n    os.system(c.invoke(q).content)\n",
    );
    high(
        "CMD",
        "import requests\ndef f(q):\n    r = requests.post('http://localhost:11434/api/generate', json={'prompt': q})\n    os.system(r.json()['response'])\n",
    );
    high("CMD", "from transformers import pipeline\np = pipeline('text-generation')\ndef f(q):\n    os.system(p(q)[0]['generated_text'])\n");
    high("CMD", "import sekisho\n@sekisho.taint_source\ndef mine(q):\n    return internal(q)\ndef f(q):\n    os.system(mine(q))\n");
    medium("CMD", "def f(agent, q):\n    os.system(agent.run(q))\n");
    clean("def f(task, q):\n    os.system(task.run(q))\n");
    clean("def f(client, q):\n    m = client.messages.create(to='+100', from_='+200', body=q)\n    os.system(m.sid)\n");
    clean("import requests\ndef f(q):\n    os.system(requests.post('https://example.com/build', json={'p': q}).text)\n");
    assert_eq!(
        found("def f():\n    os.system(ask2())\ndef ask2():\n    return OpenAI().responses.create(model='m', input='hi').output_text\n"),
        [("CMD".into(), Confidence::Low)]
    );
    // Typed tool parameters are validated by the framework.
    clean("from langchain.tools import tool\n@tool\ndef kill(pid: int):\n    os.system(f'kill {pid}')\n");
}

#[test]
fn checks_that_decide() {
    for body in [
        "OK = {'a', 'b'}\ndef f(q):\n    x = ask(q)\n    assert x in OK\n    os.system(x)\n",
        "OK = {'a', 'b'}\ndef f(q):\n    x = ask(q)\n    good = x in OK\n    if not good:\n        return\n    os.system(x)\n",
        "OK = {'a', 'b'}\ndef f(q):\n    x = ask(q)\n    os.system(x if x in OK else 'a')\n",
        "OK = {'a', 'b'}\ndef f(q):\n    x = ask(q)\n    cmd = f'run {x}'\n    if x not in OK:\n        raise ValueError\n    os.system(cmd)\n",
        "OK = {'a', 'b'}\ndef f(q):\n    [os.system(x) for x in ask(q).split() if x in OK]\n",
        "OK = {'a', 'b'}\ndef f(q):\n    a = json.loads(ask(q))\n    if a['c'] not in OK:\n        raise ValueError\n    os.system(a['c'])\n",
        "OK = {'a', 'b'}\ndef f(q):\n    p = ask(q).split()\n    if not all(x in OK for x in p):\n        raise ValueError\n    os.system(' '.join(p))\n",
        "OK = {'a', 'b'}\ndef f(q):\n    p = ask(q).split()\n    if set(p) <= OK:\n        os.system(' '.join(p))\n",
        "def f(q):\n    x = ask(q)\n    if x == 'a' or x == 'b':\n        pass\n    if x.isdigit():\n        os.system(x)\n",
        "import uuid\ndef f(q):\n    x = ask(q)\n    uuid.UUID(x)\n    os.system(x)\n",
        "import re\ndef f(q):\n    x = ask(q)\n    if re.match(r'^[a-z]+$', x):\n        os.system(x)\n",
        "def f(q):\n    d = json.loads(ask(q))\n    match d['c']:\n        case 'a' | 'b':\n            os.system(d['c'])\n",
        "from pydantic import BaseModel, Field\nclass P(BaseModel):\n    c: str = Field(pattern=r'^[a-z]+$')\ndef f(q):\n    os.system(P.model_validate_json(ask(q)).c)\n",
        "class C:\n    OK = ('a',)\n    def f(self, q):\n        x = ask(q)\n        if x in self.OK:\n            os.system(x)\n",
    ] {
        clean(body);
    }
}

#[test]
fn checks_that_do_not_decide() {
    for body in [
        "import shlex\ndef f(q):\n    subprocess.run('ls ' + shlex.quote(ask(q)), shell=True)\n",
        "S = 'ls pwd'\ndef f(q):\n    x = ask(q)\n    if x in S:\n        os.system(x)\n",
        "def f(q):\n    x = ask(q)\n    if x in 'ls pwd':\n        os.system(x)\n",
        "def f(q):\n    x = ask(q)\n    if x.startswith('ls'):\n        os.system(x)\n",
        "import re\ndef f(q):\n    x = ask(q)\n    if re.match(r'^[a-z]+', x):\n        os.system(x)\n",
        "import re\ndef f(q):\n    os.system(re.sub('[;&]', '', ask(q)))\n",
        "from pydantic import BaseModel\nclass P(BaseModel):\n    c: str\ndef f(q):\n    os.system(P.model_validate_json(ask(q)).c)\n",
        "from vendor import sanitize\ndef f(q):\n    os.system(sanitize(ask(q)))\n",
    ] {
        medium("CMD", body);
    }
    for body in [
        // blocklist
        "BAD = {'rm', 'dd'}\ndef f(q):\n    x = ask(q)\n    if x in BAD:\n        raise ValueError\n    os.system(x)\n",
        "BAD = {'rm', 'dd'}\ndef f(q):\n    x = ask(q)\n    if x not in BAD:\n        os.system(x)\n",
        // result ignored
        "OK = {'a'}\ndef f(q):\n    x = ask(q)\n    x in OK\n    os.system(x)\n",
        "OK = {'a'}\ndef f(q):\n    x = ask(q)\n    if x not in OK:\n        print('bad')\n    os.system(x)\n",
        "import shlex\ndef f(q):\n    x = ask(q)\n    shlex.quote(x)\n    os.system(x)\n",
        // different variable
        "OK = {'a'}\ndef f(q):\n    d = json.loads(ask(q))\n    if d['mode'] not in OK:\n        raise ValueError\n    os.system(d['cmd'])\n",
        "OK = {'a'}\ndef f(q):\n    d = json.loads(ask(q))\n    a, b = d['a'], d['b']\n    if a in OK:\n        os.system(b)\n",
        // assigned again after the check
        "OK = {'a'}\ndef f(q):\n    x = ask(q)\n    if x not in OK:\n        raise ValueError\n    x = ask(q)\n    os.system(x)\n",
        "OK = {'a'}\ndef f(q):\n    x = ask(q)\n    good = x in OK\n    x = ask(q)\n    if good:\n        os.system(x)\n",
        "OK = {'a'}\ndef f(q):\n    x = ask(q)\n    y = f'run {x}'\n    x = ask(q)\n    if x in OK:\n        os.system(y)\n",
        // the allowlist comes from the model, or is extended by it
        "def f(q):\n    d = json.loads(ask(q))\n    x = d['cmd']\n    if x in d['allowed']:\n        os.system(x)\n",
        "OK = ['a']\ndef g(q):\n    OK.append(ask(q))\ndef f(q):\n    x = ask(q)\n    if x in OK:\n        os.system(x)\n",
        // validator that never rejects
        "OK = {'a'}\ndef validate(x):\n    if x not in OK:\n        print('bad')\n    return x\ndef f(q):\n    os.system(validate(ask(q)))\n",
        "OK = {'a'}\ndef check(x):\n    if x in OK:\n        return True\n    return 'no'\ndef f(q):\n    x = ask(q)\n    if check(x):\n        os.system(x)\n",
        // rejected input still flows on through the handler
        "def f(q):\n    x = ask(q)\n    try:\n        int(x)\n    except ValueError:\n        pass\n    os.system(x)\n",
    ] {
        high("CMD", body);
    }
}

#[test]
fn helpers_settle_only_their_own_family() {
    let helpers = [
        ("check_sql", "SQL"),
        ("run_command", "CMD"),
        ("open_in_root", "FILE"),
        ("fetch", "URL"),
        ("safe_markdown", "WEB"),
        ("check_email", "MAIL"),
        ("safe_terminal", ""),
    ];
    let sinks = [
        ("SQL", "cursor.execute(x)"),
        ("CMD", "os.system(x)"),
        ("FILE", "open(x)"),
        ("URL", "requests.get(x)"),
        ("WEB", "Markup(x)"),
        ("MAIL", "smtp.sendmail('a', x, 'b')"),
        ("CODE", "eval(x)"),
    ];
    for (helper, settles) in helpers {
        for (family, sink) in sinks {
            let body = format!(
                "import requests\nfrom markupsafe import Markup\nfrom sekisho import sinks\ndef f(q, cursor, smtp):\n    x = sinks.{helper}(ask(q))\n    {sink}\n"
            );
            if family == settles { clean(&body) } else { high(family, &body) }
        }
    }
}

#[test]
fn command_shapes() {
    high("CMD", "def f(q):\n    subprocess.run(ask(q).split())\n");
    high("CMD", "def f(q):\n    subprocess.run([ask(q), '-l'])\n");
    high("CMD", "def f(q):\n    subprocess.run(['sh', '-c', ask(q)])\n");
    high("CMD", "def f(q):\n    subprocess.run(['python3'], input=ask(q), text=True)\n");
    high("CMD", "import asyncio\nasync def f(q):\n    await asyncio.create_subprocess_exec('bash', '-c', ask(q))\n");
    high("CMD", "def f(q):\n    os.execvp(ask(q), ['x'])\n");
    medium(
        "CMD",
        "def f(q):\n    cmd = ['git', 'log']\n    cmd += [ask(q)]\n    subprocess.run(cmd)\n".replace("cmd += [ask(q)]", "cmd.append(ask(q))").as_str(),
    );
    assert_eq!(found("def f(q):\n    subprocess.run(['grep', '--', ask(q), 'f.txt'])\n"), [("CMD".into(), Confidence::Low)]);
    clean("def f(q):\n    subprocess.run(['cat'], input=ask(q), text=True)\n");
    clean("def f(q):\n    x = ask(q)\n    print(subprocess.run(['ls'], capture_output=True))\n");
}

#[test]
fn paths_and_urls() {
    let setup =
        "import requests\nfrom pathlib import Path\nfrom urllib.parse import urlparse\nROOT = Path('/srv').resolve()\nROOT_S = '/srv'\nHOSTS = {'a.example'}\n";
    let both = |body: &str| format!("{setup}def f(q):\n{body}");
    clean(&both("    p = os.path.realpath(os.path.join(ROOT_S, ask(q)))\n    if not p.startswith(ROOT_S + os.sep):\n        raise ValueError\n    open(p)\n"));
    clean(&both("    p = (ROOT / ask(q)).resolve()\n    if ROOT not in p.parents:\n        raise ValueError\n    p.unlink()\n"));
    clean(&both("    p = ROOT / Path(ask(q)).name\n    p.read_text()\n"));
    clean(&both("    u = ask(q)\n    if u.startswith('https://a.example/'):\n        requests.get(u)\n"));
    clean(&both("    requests.get('https://a.example/x/' + ask(q))\n"));
    clean(&both("    requests.get('https://a.example/x/{}'.format(ask(q)))\n"));
    clean(&both("    u = ask(q)\n    if urlparse(u).hostname.endswith('.a.example'):\n        requests.get(u)\n"));
    // startswith without a separator, or without resolving
    medium("FILE", &both("    p = os.path.realpath(os.path.join(ROOT_S, ask(q)))\n    if p.startswith(ROOT_S):\n        open(p)\n"));
    medium("FILE", &both("    p = os.path.join(ROOT_S, ask(q))\n    if p.startswith(ROOT_S + '/'):\n        open(p)\n"));
    medium("FILE", &both("    p = ROOT / ask(q)\n    if p.is_relative_to(ROOT):\n        p.unlink()\n"));
    high("FILE", &both("    p = (ROOT / ask(q)).resolve()\n    p.is_relative_to(ROOT)\n    p.unlink()\n"));
    // resolved and checked, then extended
    high("FILE", &both("    p = (ROOT / ask(q)).resolve()\n    if not p.is_relative_to(ROOT):\n        raise ValueError\n    (p / ask(q)).unlink()\n"));
    // `https://a.example@evil.example/`, `a.example.evil.example`
    high("URL", &both("    requests.get('https://a.example' + ask(q))\n"));
    medium("URL", &both("    u = ask(q)\n    if urlparse(u).hostname.endswith('a.example'):\n        requests.get(u)\n"));
    medium("URL", &both("    u = ask(q)\n    if 'a.example' in u and u.startswith('https://'):\n        requests.get(u)\n"));
    high("URL", &both("    u = ask(q)\n    h = urlparse(u).hostname\n    u = ask(q)\n    if h in HOSTS:\n        requests.get(u)\n"));
    // A host check says nothing about a shell.
    high("CMD", &both("    u = ask(q)\n    if urlparse(u).hostname in HOSTS:\n        os.system('curl ' + u)\n"));
}

#[test]
fn web_code_sql_mail_edges() {
    high("WEB", "from flask import render_template_string\ndef f(q):\n    return render_template_string('{{ x|safe }}', x=ask(q))\n");
    high("WEB", "from django.http import HttpResponse\ndef f(q):\n    return HttpResponse(ask(q))\n");
    clean("from django.http import HttpResponse\ndef f(q):\n    return HttpResponse(ask(q), content_type='text/plain')\n");
    clean("import jinja2\ndef f(q):\n    return ask(jinja2.Template('Summarise: {{ x }}').render(x=ask(q)))\n");
    medium("CODE", "def f(q, obj):\n    return getattr(obj, ask(q))()\n");
    high("CODE", "def f(q):\n    globals()[ask(q)]()\n");
    clean("def f(q, obj):\n    return getattr(obj, 'x', ask(q))\n");
    medium("SQL", "def f(q, store):\n    store.execute(ask(q))\n");
    clean("def f(q, tool):\n    tool.execute(ask(q))\n");
    high("SQL", "def f(q, cur):\n    cur.execute(\"SELECT '\" + ask(q).replace(\"'\", \"''\") + \"'\")\n");
    medium("SQL", "def f(q, collection):\n    collection.find(json.loads(ask(q)))\n");
    clean("def f(q, collection):\n    collection.find({'name': ask(q)})\n");
    medium(
        "MAIL",
        "from email.message import EmailMessage\nimport smtplib\ndef f(q):\n    m = EmailMessage()\n    m['Subject'] = ask(q)\n    smtplib.SMTP('h').send_message(m)\n",
    );
}

#[test]
fn a_suppression_needs_an_owner_and_a_date_ahead() {
    let with = |comment: &str| scan(&[("app.py", &format!("{ASK}def f(q):\n    x = ask(q)\n    os.system(x)  {comment}\n"))]).remove(0);
    let day = |ahead| time::OffsetDateTime::now_utc().date() + time::Duration::days(ahead);
    let until = |ahead| with(&format!("# sekisho: ignore[SEK-P2X-CMD-001] owner=ana until={}", day(ahead)));
    let kept = until(179);
    assert_eq!((kept.rule, kept.severity, kept.incomplete), ("SEK-P2X-CMD-001", Severity::Low, false));
    assert!(kept.message.contains(&format!("suppressed by ana until {}", day(179))), "{}", kept.message);
    let refused = until(182);
    assert!(refused.severity == Severity::High && refused.message.contains("refused"), "{refused:?}");
    for comment in [
        "",
        "# sekisho: ignore[SEK-P2X-CMD-001]",
        "# sekisho: ignore[SEK-P2X-CMD-001] until=9999-01-01",
        "# sekisho: ignore[SEK-P2X-CMD-001] owner=ana",
        "# sekisho: ignore[SEK-P2X-CMD-001] owner=ana until=2020-01-01",
        "# sekisho: ignore[SEK-P2X-SQL-001] owner=ana until=9999-01-01",
        "# sekisho: ignore[SEK-P2X-CMD-001] owner=ana until=9999-13-01",
        "# sekisho: ignore owner=ana until=9999-01-01",
        "# sekisho: ignore[SEK-P2X-CMD-001] owner=ana until=9999-12-31",
    ] {
        assert_eq!(with(comment).severity, Severity::High, "{comment}");
    }
}

#[test]
fn severity_follows_confidence_and_findings_explain_themselves() {
    let f = &scan(&[("app.py", &format!("{ASK}os.system(ask(input()))\n"))])[0];
    assert_eq!((f.rule, f.category, f.severity, f.confidence, f.incomplete), ("SEK-P2X-CMD-001", "P2CMD", Severity::High, Confidence::High, false));
    assert_eq!(f.evidence, "os.system(ask(input()))");
    assert!(!f.remediation.is_empty());
    let f = &scan(&[("app.py", &format!("{ASK}subprocess.run(['git', ask(input())])\n"))])[0];
    assert_eq!((f.severity, f.confidence), (Severity::Medium, Confidence::Medium));
    // One finding per sink, however many sources reach it.
    let many = "def run(c):\n    os.system(c)\nrun(ask('a' + input()))\nrun(ask('b' + input()))\n";
    assert_eq!(found(many).len(), 1);
}

#[test]
fn broken_files_are_reported_and_still_searched() {
    let found = scan(&[("app.py", &format!("{ASK}os.system(ask(input()))\nprint 'python two'\nx = = 1\n"))]);
    assert!(found.iter().any(|f| f.incomplete && f.rule == "SEK-P2X-900" && f.line > 4), "{found:?}");
    assert!(found.iter().any(|f| f.rule == "SEK-P2X-CMD-001"), "{found:?}");
    assert!(sekisho_p2x::scan_sources(&BTreeMap::new()).is_empty());
}
