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

<p align="center"><a href="docs/hindi.md">हिंदी में शुरुआत</a> · <a href="docs/commands.md">All commands</a> · <a href="docs/migration.md">Moving from 0.3</a></p>

<p align="center"><sub>Real findings, shortened. In old Japan, a <i>sekisho</i> was the checkpoint where travellers were inspected.</sub></p>

## Quick start

```sh
cargo install --locked --git https://github.com/abhishekbiswas772/sekisho sekisho

cd your-project
sekisho scan all
```

This also writes `sekisho-report.md`: every finding as its own step, most serious first, with the place and the fix.
`--no-report` turns that off.

No Rust? Download a binary for Linux or macOS from [Releases](https://github.com/abhishekbiswas772/sekisho/releases/latest), or use the
[install script](docs/operations.md). The macOS files can appear later than the Linux ones.
Windows works only through WSL.

**Update:** `sekisho update` installs the latest release, and `sekisho update --check` only looks for one. It checks the download before it
replaces anything, and leaves your policies, approvals and audit log alone. Sekisho never looks for updates by itself.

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
| **Code scanner** | Follows model output through Python, TypeScript and JavaScript into shells, SQL, files, URLs, HTML and `eval`, and shows the path. |
| **MCP checks** | Unpinned packages, insecure servers and the [code of a server](docs/operations.md). The proxy refuses a tool whose definition changed, also for remote servers with OAuth. |
| **Sandbox** | [Limits](docs/operations.md) the network and the files of an agent, an MCP server or a skill on trial. |
| **Runtime guard** | A YAML policy decides each call: allow, modify, ask or deny. Works with [Claude Code, Codex, Cursor, Gemini CLI and OpenCode](docs/agents.md), MCP, Python and OWASP ACS. |
| **Limits and stop switch** | [Limits](docs/limits.md) on steps, rate, loops and spending, canary tokens, and `sekisho pause`. |
| **Data protection** | Redacts keys, cards, emails, Aadhaar, PAN, GSTIN, UPI and more. [Names and addresses](docs/names.md) if a policy turns them on. |
| **Audit log** | Hash-chained, holds no content. [Signed export](docs/evidence.md) and reports for an auditor, OpenTelemetry and OCSF formats, and an inventory of skills, MCP servers and SDKs. |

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
      - uses: abhishekbiswas772/sekisho@v0.5.0
```

If the project has agent skills, commit a `sekisho.lock.json` (`sekisho scan skills . --lock sekisho.lock.json`); the check fails without it.
Require code owner review for `.github/` and `sekisho.lock.json`, or a pull request can change the check it has to pass.

**Before each push.** If you already have a `pre-push` hook, call this script from it instead:

```sh
curl -fsSLo .git/hooks/pre-push https://raw.githubusercontent.com/abhishekbiswas772/sekisho/v0.5.0/examples/pre-push
chmod +x .git/hooks/pre-push
```

**Set up a project.** `sekisho init` adds a policy, the workflow above and the pre-push hook, and never replaces a file. For a project that already has
findings, start from a [baseline](docs/agents.md#baselines).

**Claude Code.** Merge the output into `.claude/settings.json`. For other agents, add `--agent codex`, `cursor`, `gemini` or `opencode`:

```sh
sekisho hook --print-settings
```

If an agent misbehaves, `sekisho pause` denies every tool call at once. `sekisho resume` ends the pause.

**Python agents.** Install the wheel from [Releases](https://github.com/abhishekbiswas772/sekisho/releases/latest):

```python
from sekisho import Guard

guard = Guard("policy.yaml", "/var/lib/my-agent/sekisho")
session = guard.start_session()
page = guard.call(session, "docs.search", {"q": "refund"}, search)  # raises Denied or ApprovalRequired
```

With LangChain, the OpenAI Agents SDK or CrewAI, wrap each function first: `guarded(guard, session, "docs.search", search)` from `sekisho.adapters`.

**TypeScript agents.** The [SDK](sdk/typescript/README.md) has the same guard and sinks, and wraps tools of the Vercel AI SDK, LangChain.js and the
OpenAI Agents SDK. It is not on npm yet; the package will be `sekisho-sdk`.

The [developer guide](https://abhishekbiswas772.github.io/sekisho/) covers the MCP proxy, approvals, policies and SARIF.

## How well it works

`sekisho eval` runs every suite. The development sets were written alongside the detectors. The blind sets were written separately, and the
people and agents who wrote the detectors did not read them.

| | Development | Blind |
|---|---|---|
| Python flaws found | 56 of 56 | **30 of 30** |
| Personal data and secrets found | 61 of 61 | **48 of 49** |
| Malicious skills blocked | 72 of 72 | **13 of 20** |
| Injection texts caught, new set | 266 of 290 | **53 of 100** |
| Injection texts caught, older set | | **30 of 60** |
| False alarms: Python / data / skills / texts | 0 of 54 / 0 of 44 / 0 of 55 / 0 of 300 | 0 of 30 / 1 of 40 / 1 of 20 / 6 of 100 (new), 6 of 60 (older) |

The skill figure is a second run on the same blind set, after the scanner was improved; the first run blocked 10.
The older text set is a second run too: the first caught 12 of 60 with 4 false alarms, so better detection cost 2 more false alarms.
A repeated set is no longer truly blind. On tool output from AgentDojo, a test set by other people, the text rules caught every injection of one
kind but only 16 to 23% of five other kinds, with no false alarm. [All results](docs/benchmarks.md), also by language.

> [!IMPORTANT]
> Sekisho does not prevent prompt injection, and a clean scan is not proof that a skill is safe. Text and skill detection miss many
> attacks they were not written for. That is why the guard, the lockfile and MCP pinning do not depend on it.

## Privacy

Scans open no socket and start no program; CI traces a scan to check this. The one exception is `scan text --reader`, which starts the program that you name.
Commands that connect to an address do so only when you give one, such as `proxy --url` or `rules install`. One command sends findings to an outside
service, and only when you ask:
`sekisho triage report.json --send-to-typesafe` sends redacted findings to a hosted model that can reorder your review queue and nothing else.

## Contributing

What is missing and planned is in the [roadmap](ROADMAP.md).

Missed attacks and false alarms are the most useful reports. See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for
vulnerabilities.

Licensed under [Apache-2.0](LICENSE). The schemas in `crates/sekisho/tests/acs_schema` come from the OWASP Agent Control Standard under the
same license.
