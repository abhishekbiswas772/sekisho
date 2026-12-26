# Changelog

## 0.5.0

- Remote MCP servers: messages that a server sends on its own, such as a changed tool list, are fetched and checked.
- A2A streaming. A stream is passed on when it has ended, so that text spread over several pieces is judged as a whole.
- The Python package loads signed rule bundles too.
- macOS sandbox: a program can no longer start jobs through launchd, change preferences, type into
  your terminal, or stop the programs that were started together with it.
- Linux sandbox: **a program that ran as root could change kernel settings such as `core_pattern`, and so get out.** These are read-only now. Update if
  you run `sekisho sandbox`, `proxy --sandbox` or `skill try` as root, for example in a container.
- The sandbox is attacked on purpose in CI, on Ubuntu, Debian, Fedora, Arch, Alpine and macOS.
- Six new benchmark gates, for MCP tool definitions, documents and MCP server code.
- A real classifier model was measured. It finds more attacks and refuses a third of harmless texts; see the [results](docs/benchmarks.md).
- A container image at `ghcr.io/abhishekbiswas772/sekisho`, and a Homebrew tap in this repository.
- The TypeScript package is now called `sekisho-sdk`: another project owns `sekisho` on npm.

## 0.4.0

- `sekisho inbox`: a terminal window that shows each approval request with a notification and takes your answer. For agents that cannot ask by themselves.
- `sekisho scan installed` scans the skills, plugins and MCP servers in your home directory.
- `sekisho skill install` fetches, scans, locks and installs one skill. `sekisho mcp wrap` puts the servers of a config behind the proxy.
- `scan mcp` also reads a saved answer to `tools/list`.
- Policy packs: `coding-agent-untrusted`, `bfsi-starter` and `healthcare`.
- Personal data: US Social Security numbers, UK National Insurance numbers and health identifiers.
- Signed policies can expire, `SEKISHO_POLICY_KEY` takes several keys, and `sekisho policy pull` and `rollback` replace a policy safely.
  Version 0.3 cannot read a policy that this version signs.
- `sekisho audit report` sorts the log by the topics of DPDP, RBI, the EU AI Act or OWASP. `audit show --format otel` and `ocsf`.
- A TypeScript SDK in `sdk/typescript`, and `sekisho.adapters.guarded` for Python frameworks. `sekisho stdio` serves SDKs in other languages.
- `sekisho proxy --url` for remote MCP servers, with OAuth through `sekisho mcp login`. `sekisho a2a` guards requests to a remote A2A agent.
- The Guardian has a time limit for each request, a key for each client with `--client`, and TLS.
- `sekisho scan text` checks text files, PDFs, and the metadata of pictures and sound; `--reader` adds a program for the words in them.
- `sekisho scan server` checks the source of an MCP server. Low-level MCP handlers and resources count as model output.
- `sekisho rules`: signed bundles of extra text rules. `classifier` in a policy asks a model on your machine. Both can only make a decision stricter.
- `sekisho lsp` shows findings in an editor.
- `sekisho inventory` takes several projects and `--installed`. `audit report` has `--framework atlas` and can add a scan, an inventory, a policy and a benchmark.
- Addresses in the UK, Ireland, Canada, Australia, Germany, Austria and France, for policies that turn `postal_address` on.
- Adapters for AgentDojo, garak and promptfoo, and results on test sets by other people.
- A quick start in Hindi, a command reference and migration notes.
- `sekisho status` and `sekisho watch`.
- `sekisho egress`, `sekisho sandbox`, `sekisho proxy --sandbox` and `sekisho skill try` limit the network and the files of a program.
- `sekisho update --version`, `--rollback` and `--changelog`.
- JSON Schemas, an install script, a Dockerfile, a Homebrew formula, a GitLab job, a pre-commit hook, and service files for the Guardian.
- Cursor: a refusal by Sekisho no longer comes back with a warning that it is an injection.

Not proven yet: the sandbox was not tested against deliberate escapes, and OAuth and A2A were tested only against servers written for the tests.
The state directory of 0.3 keeps working. See [Moving from 0.3](docs/migration.md).

## 0.3.0

- Hooks for Codex, Cursor, Gemini CLI and OpenCode: `sekisho hook --agent NAME`. Only OpenCode was tested in the live tool.
- `sekisho init` adds a policy, the pull request workflow and the pre-push hook to a project. It never replaces a file.
- Baselines: `scan all --write-baseline FILE` and `--baseline FILE`, so that only new findings count.
- Limits for a session: steps, calls per minute, repeated calls and spending.
- `sekisho pause` for one tool or for a set time.
- Canary tokens: `sekisho canary new`. A tool call that carries one is denied.
- Policy packs: `support-agent`, `data-analyst` and `mcp-client`.
- `sekisho audit export` and `audit check`: signed evidence that can be verified on another machine.
- Signed policies: `sekisho policy sign`, and `SEKISHO_POLICY_KEY` to require the signer.
- `sekisho inventory` lists skills, MCP servers and model SDKs as a CycloneDX file.
- Writes to an agent's memory need approval once the session has seen untrusted content.
- The Guardian also serves the ACS hooks for turns, compaction, the end of a subagent and unloading a skill. Storing a memory no longer marks the
  session as tainted by itself; reading one still does.
- TypeScript and JavaScript are scanned for model output that reaches dangerous code.
- Names and postal addresses can be redacted. Off unless a policy names them.

The state directory of 0.2 keeps working.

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
