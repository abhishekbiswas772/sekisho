<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <img src="docs/assets/banner-light.svg" alt="Sekisho, the checkpoint for AI agents" width="720">
  </picture>
</p>

<p align="center">
  <b>Scan agent skills, MCP servers and LLM code for injection. Limit what a fooled agent can do.</b><br>
  One Rust binary. Runs on your machine.
</p>

<p align="center">
  <a href="https://github.com/abhishekbiswas772/sekisho/actions/workflows/ci.yml"><img src="https://github.com/abhishekbiswas772/sekisho/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/abhishekbiswas772/sekisho/releases/latest"><img src="https://img.shields.io/github/v/release/abhishekbiswas772/sekisho?color=e5432d" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache-2.0"></a>
</p>

<p align="center">
  <a href="https://abhishekbiswas772.github.io/sekisho/">Developer guide</a> ·
  <a href="docs/policy.md">Policy reference</a> ·
  <a href="docs/threat-model.md">Threat model</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center"><img src="docs/assets/scan.svg" alt="sekisho scan all finds a skill that steals credentials, a command injection and an unpinned MCP server" width="760"></p>

<p align="center"><sub>Real findings, shortened. In old Japan, a <i>sekisho</i> was the checkpoint where travellers were inspected.</sub></p>

## Quick start

```sh
cargo install --locked --git https://github.com/abhishekbiswas772/sekisho sekisho

cd your-project
sekisho scan all
```

No Rust? Download a binary for Linux or macOS from [Releases](https://github.com/abhishekbiswas772/sekisho/releases/latest).
Windows works only through WSL.

## What it does

An agent reads web pages, files and skills. Any of them can carry instructions from an attacker, and a model cannot reliably tell them
from yours. Sekisho checks what goes in, and puts rules around what comes out.

```mermaid
flowchart LR
    S[Skills, MCP configs, code] -->|sekisho scan| P[Pre-push and PR gate]
    P --> A((Agent))
    W[Web pages, files, tool results] -->|screened| A
    A -->|every tool call| G{Sekisho guard}
    G -->|allow or modify| T[Tools]
    G -->|ask| H[You]
    G -->|deny| X[Stopped]
```

| | |
|---|---|
| **Skill scanner** | Hidden instructions, credential theft, bundled loaders. A lockfile refuses a skill that changed after review. |
| **Code scanner** | Follows model output through Python into shells, SQL, files, URLs, HTML and `eval`, and shows the path. |
| **MCP checks** | Unpinned packages and insecure servers. The proxy refuses a tool whose definition changed. |
| **Runtime guard** | A YAML policy decides each call: allow, modify, ask or deny. Works with Claude Code, MCP, Python and OWASP ACS. |
| **Data protection** | Redacts keys, cards, emails, Aadhaar, PAN, GSTIN, UPI and more. |
| **Audit log** | Hash-chained, holds no content. |

## Add it to your project

**Pull requests.** Add this job, then make the `sekisho` check required for `main`:

```yaml
jobs:
  sekisho:
    name: sekisho
    runs-on: ubuntu-latest
    permissions: {contents: read}
    steps:
      - uses: actions/checkout@v7
        with: {persist-credentials: false}
      - uses: abhishekbiswas772/sekisho@v0.2.0
```

**Before each push.** If you already have a `pre-push` hook, call this script from it instead:

```sh
curl -fsSLo .git/hooks/pre-push https://raw.githubusercontent.com/abhishekbiswas772/sekisho/v0.2.0/examples/pre-push
chmod +x .git/hooks/pre-push
```

**Claude Code.** Merge the output into `.claude/settings.json`:

```sh
sekisho hook --print-settings
```

**Python agents.** Install the wheel from [Releases](https://github.com/abhishekbiswas772/sekisho/releases/latest):

```python
from sekisho import Guard

guard = Guard("policy.yaml", "/var/lib/my-agent/sekisho")
session = guard.start_session()
page = guard.call(session, "docs.search", {"q": "refund"}, search)  # raises Denied or ApprovalRequired
```

The [developer guide](https://abhishekbiswas772.github.io/sekisho/) covers the MCP proxy, approvals, policies and SARIF.

## How well it works

`sekisho eval` runs every suite. The development sets were written alongside the detectors. The blind sets were written separately, and
these are the first results on them.

| | Development | Blind |
|---|---|---|
| Python flaws found | 54 of 54 | **30 of 30** |
| Personal data and secrets found | 56 of 56 | **48 of 49** |
| Malicious skills blocked | 28 of 28 | **10 of 20** |
| Injection texts caught | 73 of 73 | **12 of 60** |
| False alarms: Python / data / skills / texts | 0 of 52 / 0 of 41 / 0 of 27 / 0 of 70 | 0 of 30 / 1 of 40 / 1 of 20 / 4 of 60 |

> [!IMPORTANT]
> Sekisho does not prevent prompt injection, and a clean scan is not proof that a skill is safe. Text detection misses most attacks it was
> not written for. That is why the guard, the lockfile and MCP pinning do not depend on it.

## Privacy

Scans open no socket and start no program; CI traces a scan to check this. One command sends data out, and only when you ask:
`sekisho triage --send-to-typesafe` sends redacted findings to a hosted model that can reorder your review queue and nothing else.

## Contributing

Missed attacks and false alarms are the most useful reports. See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for
vulnerabilities.

Licensed under [Apache-2.0](LICENSE). The schemas in `crates/sekisho/tests/acs_schema` come from the OWASP Agent Control Standard under the
same license.
