# Changelog

## 0.2.1

- `sekisho policy test POLICY CASES.yaml` runs scripted scenarios against your policy.
- `sekisho update` also verifies the build attestation when the GitHub CLI is signed in.
- The GitHub Action uses the attested release binary for a version tag, and builds from source otherwise.
- `--quiet` on scans, and `--session` on `approvals list`.
- `--accept-until` refuses a date that has passed.
- Each release has a CycloneDX SBOM.
- New pages: benchmark results by language, and a comparison of the built-in policies.

## 0.2.0

First public release.

- `sekisho scan all` finds and scans the Python code, agent skills and MCP configs of a project. It writes
  `sekisho-report.md`, a list of fixes in order, and can report as JSON or SARIF.
- Skill lockfile: a reviewed skill that changes is refused.
- Runtime guard: Claude Code hook, MCP stdio proxy, OWASP ACS v0.1.0 Guardian, one-time approvals and a hash-chained audit log.
- Python SDK with safe sinks for SQL, files, URLs, commands and Markdown.
- GitHub Action and pre-push hook.
- `sekisho pause` denies every tool call at once, until `sekisho resume`.
- Jupyter notebooks are scanned.
- `--accept-until` gives the acceptance of a blocked skill an end date.
- `sekisho update` installs the latest release after checking the download.
- Optional, off by default: review-queue order from TypeSafe Jev.

Known limits: on blind test sets, text detection caught 53 of 100 attacks and the skill scan blocked 13 of 20 malicious skills.
Runs on Linux and macOS.
