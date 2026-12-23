# Changelog

## 0.2.0

First public release.

- `sekisho scan all` finds and scans the Python code, agent skills and MCP configs of a project. Reports as a table, JSON or SARIF.
- Skill lockfile: a reviewed skill that changes is refused.
- Runtime guard: Claude Code hook, MCP stdio proxy, OWASP ACS v0.1.0 Guardian, one-time approvals and a hash-chained audit log.
- Python SDK with safe sinks for SQL, files, URLs, commands and Markdown.
- GitHub Action and pre-push hook.
- Optional, off by default: review-queue order from TypeSafe Jev.

Known limits: phrase detection caught 12 of 60 texts and the skill scan blocked 10 of 20 malicious skills on blind test sets.
Runs on Linux and macOS.
