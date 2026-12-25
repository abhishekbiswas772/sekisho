# Command reference

Made from the program itself by `sekisho reference`. Each command also has `--help`.

## `sekisho scan`

Static scans; nothing is executed or fetched.


## `sekisho scan all`

Everything below, wherever it is in a project; also checks skills against sekisho.lock.json if there is one.

| Argument | Required | Meaning |
|---|---|---|
| `<PATH>` |  | Default: `.` |
| `--require-lock` |  | Fail when the project has skills but no sekisho.lock.json. For gates, where deleting the file must not pass |
| `--no-skip` |  | Also read virtual environments, node_modules and build output. For gates, where a checkout should hold none |
| `--no-report` |  | Do not write sekisho-report.md, the list of fixes in order, to the current directory |
| `--baseline <FILE>` |  | Show findings listed in this file as known; only others count for the exit code. Review changes to the file like code |
| `--write-baseline <FILE>` |  | Record the current findings in this file, replacing it |
| `--format <FORMAT>` |  | One of: table, json, sarif. Default: `table` |
| `--output <OUTPUT>` |  | Write the report to a file |
| `--fail-on <FAIL_ON>` |  | Lowest severity that exits 1. One of: medium, high, critical. Default: `high` |
| `--verbose` |  | Include info findings |
| `--quiet` |  | Print only the verdict in table format |

## `sekisho scan skills`

Agent skill packages.

| Argument | Required | Meaning |
|---|---|---|
| `<PATHS>` | yes |  |
| `--format <FORMAT>` |  | One of: table, json, sarif. Default: `table` |
| `--output <OUTPUT>` |  | Write the report to a file |
| `--fail-on <FAIL_ON>` |  | Lowest severity that exits 1. One of: medium, high, critical. Default: `high` |
| `--verbose` |  | Include info findings |
| `--quiet` |  | Print only the verdict in table format |
| `--lock <LOCK>` |  | Record hashes of accepted skills in this lockfile |
| `--accept <REASON>` |  | Also lock blocked or incomplete skills, recording why |
| `--accept-until <YYYY-MM-DD>` |  | Last day of that acceptance; after it, checks against the lockfile fail |

## `sekisho scan p2x`

Python code that uses model output.

| Argument | Required | Meaning |
|---|---|---|
| `<PATHS>` | yes |  |
| `--no-skip` |  | Also read virtual environments, node_modules and build output |
| `--format <FORMAT>` |  | One of: table, json, sarif. Default: `table` |
| `--output <OUTPUT>` |  | Write the report to a file |
| `--fail-on <FAIL_ON>` |  | Lowest severity that exits 1. One of: medium, high, critical. Default: `high` |
| `--verbose` |  | Include info findings |
| `--quiet` |  | Print only the verdict in table format |

## `sekisho scan js`

JavaScript and TypeScript code that uses model output.

| Argument | Required | Meaning |
|---|---|---|
| `<PATHS>` | yes |  |
| `--no-skip` |  | Also read node_modules, build output and minified files |
| `--format <FORMAT>` |  | One of: table, json, sarif. Default: `table` |
| `--output <OUTPUT>` |  | Write the report to a file |
| `--fail-on <FAIL_ON>` |  | Lowest severity that exits 1. One of: medium, high, critical. Default: `high` |
| `--verbose` |  | Include info findings |
| `--quiet` |  | Print only the verdict in table format |

## `sekisho scan installed`

The skills, plugins and MCP configs in your home directory that agents load in every project.

| Argument | Required | Meaning |
|---|---|---|
| `--format <FORMAT>` |  | One of: table, json, sarif. Default: `table` |
| `--output <OUTPUT>` |  | Write the report to a file |
| `--fail-on <FAIL_ON>` |  | Lowest severity that exits 1. One of: medium, high, critical. Default: `high` |
| `--verbose` |  | Include info findings |
| `--quiet` |  | Print only the verdict in table format |

## `sekisho scan text`

Text files, pictures, sound files and PDFs: hidden instructions and personal data. `-` is stdin.

| Argument | Required | Meaning |
|---|---|---|
| `<PATHS>` | yes |  |
| `--people` |  | Also names and postal addresses, which are guesses |
| `--reader <COMMAND>` |  | A program that prints the words of a picture or a recording, such as 'tesseract {} stdout'. {} is the file |
| `--format <FORMAT>` |  | One of: table, json, sarif. Default: `table` |
| `--output <OUTPUT>` |  | Write the report to a file |
| `--fail-on <FAIL_ON>` |  | Lowest severity that exits 1. One of: medium, high, critical. Default: `high` |
| `--verbose` |  | Include info findings |
| `--quiet` |  | Print only the verdict in table format |

## `sekisho scan server`

The source code of MCP servers: what model-written arguments can reach, and what the code does on its own.

| Argument | Required | Meaning |
|---|---|---|
| `<PATHS>` | yes |  |
| `--format <FORMAT>` |  | One of: table, json, sarif. Default: `table` |
| `--output <OUTPUT>` |  | Write the report to a file |
| `--fail-on <FAIL_ON>` |  | Lowest severity that exits 1. One of: medium, high, critical. Default: `high` |
| `--verbose` |  | Include info findings |
| `--quiet` |  | Print only the verdict in table format |

## `sekisho scan mcp`

MCP client config files, and saved answers to `tools/list`.

| Argument | Required | Meaning |
|---|---|---|
| `<PATHS>` | yes |  |
| `--format <FORMAT>` |  | One of: table, json, sarif. Default: `table` |
| `--output <OUTPUT>` |  | Write the report to a file |
| `--fail-on <FAIL_ON>` |  | Lowest severity that exits 1. One of: medium, high, critical. Default: `high` |
| `--verbose` |  | Include info findings |
| `--quiet` |  | Print only the verdict in table format |

## `sekisho triage`

Order the findings of a JSON scan report for review. Never changes a verdict.

| Argument | Required | Meaning |
|---|---|---|
| `<REPORT>` | yes |  |
| `--send-to-typesafe` |  | Ask TypeSafe Jev about ambiguous findings. Sends redacted finding text to api.typesafe.ai; needs TYPESAFE_API_KEY |
| `--exit-test` |  | The report's findings carry `confirmed` labels: test whether Jev beats the local order |
| `--state <STATE>` |  | Directory for the Jev log and exit-test result. Default: `~/.sekisho` |

## `sekisho verify`

Check installed skills against a lockfile.

| Argument | Required | Meaning |
|---|---|---|
| `<PATHS>` | yes |  |
| `--lock <LOCK>` |  | Default: `sekisho.lock.json` |

## `sekisho skill`

Install a skill after a scan.


## `sekisho skill install`

Fetch, scan, lock and install one skill. A blocked or incomplete one is not installed. Nothing in it is run.

| Argument | Required | Meaning |
|---|---|---|
| `<SOURCE>` | yes | An https:// git address or a local folder |
| `--skill <SKILL>` |  | Which skill, if there are several |
| `--to <TO>` |  | Folder for the skill. An existing skill is never replaced. Default: `.claude/skills` |
| `--lock <LOCK>` |  | Default: `sekisho.lock.json` |

## `sekisho skill try`

Run one command of a skill in the sandbox, on a copy and with decoy keys, and show what it did. Exits 1 if it tried to reach a host that is not allowed or copied a decoy.

| Argument | Required | Meaning |
|---|---|---|
| `<SKILL>` | yes |  |
| `--allow <HOST>` |  | Host that the program may reach over https; `*.example.com` covers subdomains. Without any, it has no network |
| `--read <PATH>` |  | Folder or file outside the current folder that the program may read |
| `--write <PATH>` |  | Folder that the program may change |
| `--seconds <SECONDS>` |  | Default: `60` |
| `<COMMAND>` | yes | The command, run in the skill's folder |

## `sekisho mcp`

Change an MCP config.


## `sekisho mcp login`

Sign in to a remote server with your browser (OAuth). The token stays in the state directory; the agent does not get it.

| Argument | Required | Meaning |
|---|---|---|
| `<URL>` | yes |  |
| `--client-id <CLIENT_ID>` |  | If the service does not register clients by itself |
| `--scope <SCOPE>` |  |  |
| `--state <STATE>` |  | Default: `~/.sekisho` |

## `sekisho mcp wrap`

Put `sekisho proxy` in front of the local servers of a config. Prints the new config unless --write is given.

| Argument | Required | Meaning |
|---|---|---|
| `<CONFIG>` |  | Default: `.mcp.json` |
| `--policy <POLICY>` |  | Policy file, or a built-in name. Default: `mcp-client` |
| `--state <STATE>` |  | Default: `~/.sekisho` |
| `--pins <PINS>` |  | Default: `sekisho.mcp.lock.json` |
| `--pin` |  | Accept the tools that each server lists now and later. A changed tool is still refused |
| `--write` |  | Change the file, and keep the old one next to it |

## `sekisho policy`

Validate a policy, or explain one action.


## `sekisho policy validate`

| Argument | Required | Meaning |
|---|---|---|
| `<POLICY>` | yes |  |

## `sekisho policy explain`

Read {"tool", "args", "tainted", "sensitive"} on stdin and show the decision.

| Argument | Required | Meaning |
|---|---|---|
| `<POLICY>` | yes |  |

## `sekisho policy sign`

Sign a policy file with the key in the state directory. To load it, set SEKISHO_POLICY_KEY to the fingerprint that is printed.

| Argument | Required | Meaning |
|---|---|---|
| `<POLICY>` | yes |  |
| `--output <OUTPUT>` | yes | Must end in .signed.json |
| `--expires <YYYY-MM-DD>` |  | Last day on which the policy loads. After it, everything that uses the policy is refused |
| `--state <STATE>` |  | Default: `~/.sekisho` |

## `sekisho policy pull`

Fetch a newer signed policy and keep the present one. Needs SEKISHO_POLICY_KEY.

| Argument | Required | Meaning |
|---|---|---|
| `<URL>` | yes | An https:// address |
| `--output <OUTPUT>` | yes | Must end in .signed.json |

## `sekisho policy rollback`

Go back to the policy before the last `pull`.

| Argument | Required | Meaning |
|---|---|---|
| `<POLICY>` | yes |  |

## `sekisho policy test`

Run scripted scenarios against a policy. Exits 1 if a step gets another decision than expected.

| Argument | Required | Meaning |
|---|---|---|
| `<POLICY>` | yes |  |
| `<CASES>` | yes |  |

## `sekisho guard`

Run the local ACS Guardian on loopback.

| Argument | Required | Meaning |
|---|---|---|
| `--policy <POLICY>` |  | Policy file, or a built-in name; `docs/policy.md` lists them. Default: `starter` |
| `--state <STATE>` |  | Directory for keys, approvals and the audit log. Default: `~/.sekisho` |
| `--port <PORT>` |  | Default: `8787` |
| `--listen <LISTEN>` |  | Address to listen on. Any but this machine needs TLS. Default: `127.0.0.1` |
| `--client <NAME>` |  | A further client with a key of its own, in clients/NAME of the state directory. It cannot use sessions of other clients |
| `--tls-cert <FILE>` |  | Certificate chain, as PEM |
| `--tls-key <FILE>` |  |  |

## `sekisho hook`

Hook for a coding agent; reads one event on stdin.

| Argument | Required | Meaning |
|---|---|---|
| `--agent <AGENT>` |  | One of: claude, codex, cursor, gemini, opencode. Default: `claude` |
| `--policy <POLICY>` |  | Policy file, or a built-in name; `docs/policy.md` lists them. Default: `coding-agent` |
| `--state <STATE>` |  | Default: `~/.sekisho` |
| `--print-settings` |  | Print the settings block to add to the agent; for OpenCode, the plugin file |
| `--event <EVENT>` |  | The event this hook is registered for |

## `sekisho init`

Set up Sekisho in the current project. Writes only files that do not exist yet, and never the agent's settings.

| Argument | Required | Meaning |
|---|---|---|
| `--agent <AGENT>` |  | One of: claude, codex, cursor, gemini, opencode. Default: `claude` |
| `--dry-run` |  | Only show what would be written |

## `sekisho proxy`

Run an MCP stdio server behind the guard.

| Argument | Required | Meaning |
|---|---|---|
| `--policy <POLICY>` |  | Policy file, or a built-in name; `docs/policy.md` lists them. Default: `starter` |
| `--state <STATE>` |  | Directory for keys, approvals and the audit log. Default: `~/.sekisho` |
| `--name <NAME>` | yes | Policy sees tools as mcp.<name>.<tool> |
| `--pins <PINS>` |  | Default: `sekisho.mcp.lock.json` |
| `--session <SESSION>` |  | Session to share with other proxies, so untrusted data seen by one makes all of them careful. Use a new ID for each agent run |
| `--pin` |  | Accept and record tools that are not pinned yet |
| `--env <NAME>` |  | Pass this environment variable to the server |
| `--sandbox` |  | Run the server in a sandbox: no network except --allow, no access to your home folder, and changes only below --write |
| `--allow <HOST>` |  | Host that the program may reach over https; `*.example.com` covers subdomains. Without any, it has no network |
| `--read <PATH>` |  | Folder or file outside the current folder that the program may read |
| `--write <PATH>` |  | Folder that the program may change |
| `--url <ADDRESS>` |  | A remote server (Streamable HTTP) in place of a command |
| `--bearer-env <NAME>` |  | Environment variable that holds the bearer token for --url. Without it, the sign-in of `sekisho mcp login` is used |
| `<SERVER>` |  |  |

## `sekisho a2a`

A local address for a remote A2A agent: the policy decides each request, and each answer is screened.

| Argument | Required | Meaning |
|---|---|---|
| `--policy <POLICY>` |  | Policy file, or a built-in name; `docs/policy.md` lists them. Default: `starter` |
| `--state <STATE>` |  | Directory for keys, approvals and the audit log. Default: `~/.sekisho` |
| `--name <NAME>` | yes | Policy sees requests as a2a.<name>.<method> |
| `--bearer-env <NAME>` |  | Environment variable that holds the bearer token for the agent |
| `--port <PORT>` |  | Default: `8789` |
| `<URL>` | yes |  |

## `sekisho sandbox`

Run a program without network and without your home folder. Needs sandbox-exec (macOS) or bwrap (Linux).

| Argument | Required | Meaning |
|---|---|---|
| `--allow <HOST>` |  | Host that the program may reach over https; `*.example.com` covers subdomains. Without any, it has no network |
| `--read <PATH>` |  | Folder or file outside the current folder that the program may read |
| `--write <PATH>` |  | Folder that the program may change |
| `--env <NAME>` |  | Pass this environment variable to the program |
| `<COMMAND>` | yes |  |

## `sekisho egress`

A local proxy that lets https connections through to the listed hosts only.

| Argument | Required | Meaning |
|---|---|---|
| `--allow <HOST>` | yes |  |
| `--port <PORT>` |  | Default: `8788` |

## `sekisho stdio`

Serve an SDK over stdin and stdout, one JSON message per line. The TypeScript SDK starts this itself.

| Argument | Required | Meaning |
|---|---|---|
| `--policy <POLICY>` |  | Policy file, or a built-in name; `docs/policy.md` lists them. Default: `starter` |
| `--state <STATE>` |  | Directory for keys, approvals and the audit log. Default: `~/.sekisho` |

## `sekisho pause`

Stop every tool call that uses this state directory, at once, until `sekisho resume`. Pauses add up.

| Argument | Required | Meaning |
|---|---|---|
| `--tool <GLOB>` |  | Stop only tools with this name; `*` matches any characters |
| `--for <TIME>` |  | End by itself after this time, such as 10m or 2h |
| `--state <STATE>` |  | Default: `~/.sekisho` |

## `sekisho resume`

End all pauses. Needs an interactive terminal.

| Argument | Required | Meaning |
|---|---|---|
| `--state <STATE>` |  | Default: `~/.sekisho` |

## `sekisho canary`

Markers to plant in private data; a call that carries one is denied.


## `sekisho canary new`

Print a new marker.

| Argument | Required | Meaning |
|---|---|---|
| `--state <STATE>` |  | Default: `~/.sekisho` |

## `sekisho approvals`

List waiting approvals, or resolve one.


## `sekisho approvals list`

| Argument | Required | Meaning |
|---|---|---|
| `--policy <POLICY>` |  | Policy file, or a built-in name; `docs/policy.md` lists them. Default: `starter` |
| `--state <STATE>` |  | Directory for keys, approvals and the audit log. Default: `~/.sekisho` |
| `--session <SESSION>` |  |  |

## `sekisho approvals resolve`

| Argument | Required | Meaning |
|---|---|---|
| `<ID>` | yes |  |
| `--policy <POLICY>` |  | Policy file, or a built-in name; `docs/policy.md` lists them. Default: `starter` |
| `--state <STATE>` |  | Directory for keys, approvals and the audit log. Default: `~/.sekisho` |

## `sekisho inbox`

Keep this open in a terminal: it shows each new approval request, with a notification, and takes your answer.

| Argument | Required | Meaning |
|---|---|---|
| `--policy <POLICY>` |  | Policy file, or a built-in name; `docs/policy.md` lists them. Default: `starter` |
| `--state <STATE>` |  | Directory for keys, approvals and the audit log. Default: `~/.sekisho` |

## `sekisho watch`

Scan a project again each time a file in it changes, until Ctrl-C.

| Argument | Required | Meaning |
|---|---|---|
| `<PATH>` |  | Default: `.` |

## `sekisho status`

Pauses, waiting approvals, the latest sessions and the state of the audit log.

| Argument | Required | Meaning |
|---|---|---|
| `--state <STATE>` |  | Default: `~/.sekisho` |

## `sekisho audit`

Verify or show the audit log.


## `sekisho audit verify`

| Argument | Required | Meaning |
|---|---|---|
| `--policy <POLICY>` |  | Policy file, or a built-in name; `docs/policy.md` lists them. Default: `starter` |
| `--state <STATE>` |  | Directory for keys, approvals and the audit log. Default: `~/.sekisho` |

## `sekisho audit show`

| Argument | Required | Meaning |
|---|---|---|
| `--policy <POLICY>` |  | Policy file, or a built-in name; `docs/policy.md` lists them. Default: `starter` |
| `--state <STATE>` |  | Directory for keys, approvals and the audit log. Default: `~/.sekisho` |
| `--session <SESSION>` |  |  |
| `--format <FORMAT>` |  | jsonl: one entry per line. otel: OTLP JSON logs. ocsf: one OCSF event per line. One of: jsonl, otel, ocsf. Default: `jsonl` |

## `sekisho audit export`

Write a signed copy of the audit log that `sekisho audit check` can verify on another machine.

| Argument | Required | Meaning |
|---|---|---|
| `--policy <POLICY>` |  | Policy file, or a built-in name; `docs/policy.md` lists them. Default: `starter` |
| `--state <STATE>` |  | Directory for keys, approvals and the audit log. Default: `~/.sekisho` |
| `--session <SESSION>` |  | Only this session |
| `--output <OUTPUT>` | yes |  |

## `sekisho audit check`

Verify an exported file. Exits 1 if it is not valid, and 3 if it is but --key is missing, so the signer is unknown.

| Argument | Required | Meaning |
|---|---|---|
| `<FILE>` | yes |  |
| `--key <FINGERPRINT>` |  | Fingerprint of the key you expect. Get it from the exporter, not from the file |

## `sekisho audit report`

Turn an exported file into a Markdown report for a review. Exits as `audit check` does.

| Argument | Required | Meaning |
|---|---|---|
| `<FILE>` | yes |  |
| `--framework <FRAMEWORK>` | yes | One of: dpdp, rbi, eu-ai-act, owasp, atlas |
| `--key <FINGERPRINT>` |  | Fingerprint of the key you expect |
| `--inventory <FILE>` |  | Add the counts of a file from `sekisho inventory` |
| `--scan <FILE>` |  | Add the verdict of a JSON report from `sekisho scan` |
| `--benchmark <FILE>` |  | Add the gates of a JSON report from `sekisho eval --json` |
| `--policy <POLICY>` |  | Add the version of a policy, and whether it is the one of the export |
| `--output <OUTPUT>` |  |  |

## `sekisho inventory`

List agent skills, MCP servers and LLM SDKs as a CycloneDX 1.6 file. Nothing is started or fetched. Exits 3 if a part could not be read.

| Argument | Required | Meaning |
|---|---|---|
| `<PATHS>` |  | Default: `.` |
| `--installed` |  | Also what agents load from your home folder in every project |
| `--output <OUTPUT>` |  | Write the list to a file |

## `sekisho lsp`

Findings as diagnostics in an editor, over the Language Server Protocol.


## `sekisho rules`

Signed text rules that arrive without a new version of Sekisho. They can only add findings.


## `sekisho rules sign`

Check and sign a bundle with the key in the state directory.

| Argument | Required | Meaning |
|---|---|---|
| `<FILE>` | yes |  |
| `--output <OUTPUT>` | yes |  |
| `--state <STATE>` |  | Default: `~/.sekisho` |

## `sekisho rules install`

Install a signed bundle, or a newer version of it.

| Argument | Required | Meaning |
|---|---|---|
| `<SOURCE>` | yes | A file or an https:// address |
| `--key <FINGERPRINT>` |  | Fingerprint of the publisher's key. Kept, so later versions do not need it |

## `sekisho rules list`


## `sekisho rules remove`


## `sekisho update`

Replace this binary with the latest release from GitHub. Policies, approvals and the audit log stay as they are.

| Argument | Required | Meaning |
|---|---|---|
| `--check` |  | Only say whether a newer release exists |
| `--rollback` |  | Go back to the binary before the last update |
| `--changelog` |  | Show what is new since this version |

## `sekisho eval`

Run the benchmark suites and check the release gates.

| Argument | Required | Meaning |
|---|---|---|
| `--suite <SUITE>` |  | Default: `benchmarks` |
| `--json` |  |  |
| `--output <OUTPUT>` |  |  |
