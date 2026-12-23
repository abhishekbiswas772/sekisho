# Security

Please report a vulnerability privately with
[GitHub's private reporting form](https://github.com/abhishekbiswas772/sekisho/security/advisories/new), not in a public issue.
Only the latest release gets fixes.

**In scope:** running a denied tool, reusing or forging an approval, changing the audit log without detection, code execution or network
access by a scanner, escaping a safe sink, a secret in a log or report.

**Not a vulnerability:** an injection text or malicious skill that the detectors miss. Detection is incomplete by design; open a normal
issue with a sample. See the [threat model](docs/threat-model.md).

The benchmarks and tests contain attack strings and made-up credentials. None of them is real, and nothing executes them.
