# Evidence: exports, signed policies, inventory and memory

## Export the audit log

```sh
sekisho audit export --output log.json                 # everything
sekisho audit export --session ID --output log.json    # one session
```

The file holds the audit entries, the head of each chain, the version of the policy given with `--policy`, the Sekisho version, the time, and a
signature. Each decision in it also names the policy version that was used. It holds no arguments and no content, but it does hold session IDs,
agent and tool names, and the account name of whoever answered an approval.

The first export makes an Ed25519 key in `~/.sekisho/signing-key`, readable only by you, and prints its fingerprint.
A log that does not verify is not exported, because a signature would hide the damage.

Check the file on any machine. No state directory is needed:

```sh
sekisho audit check log.json --key FINGERPRINT
```

| Exit code | Meaning |
|---|---|
| 0 | The chains and the signature are intact, and the key is the one you named |
| 1 | The file was changed, or another key signed it |
| 3 | The file is intact, but you did not pass `--key`, so the signer is unknown |

Anyone can make a key and sign a made-up log. Get the fingerprint from the person who exported the log, not from the file.

What a check does not prove:

- That the log is complete. Whoever holds the state directory can leave out a session, or put back an old copy of the whole database.
- The time. It comes from the clock of the exporting machine.
- That the log is true, if the exporting account was taken over. That account can read the key.

## Reports for a review

```sh
sekisho audit report log.json --framework eu-ai-act --key FINGERPRINT --output report.md
```

`--framework` is `dpdp`, `rbi`, `eu-ai-act` or `owasp`. The report counts decisions, answers of people, reasons and tools, and puts them next to
topics of that text, together with what the log does not show. It is a list of facts for someone who knows the text. It is not legal advice and
never says that a rule is met.

## Send the log to other systems

```sh
sekisho audit show --format otel > logs.json     # OTLP JSON, for an OpenTelemetry collector
sekisho audit show --format ocsf > events.jsonl  # OCSF API Activity events, one per line
```

Sekisho sends nothing itself. These formats are not signed; use `audit export` as evidence.

## Signed policies

```sh
sekisho policy sign policy.yaml --output policy.signed.json
export SEKISHO_POLICY_KEY=FINGERPRINT
sekisho guard --policy policy.signed.json
```

`SEKISHO_POLICY_KEY` works for every command that takes a policy, for the hook and for the Python SDK. While it is set, a policy file must carry a
signature by that key; an unsigned file is refused. Built-in policies are part of the program and still load. A wrong key, a changed file or a
missing variable is an error, and nothing starts.

A relative `root` starts at the folder of the signed file. Keep it where the original would be, or use absolute paths.

- Sign on another machine or account than the one the agent runs on. An agent running as your user can read the key and sign its own policy.
  `coding-agent` asks before `sekisho policy sign`, but that is a pattern, not a boundary.
- An agent that can change the environment of the guard can also change `SEKISHO_POLICY_KEY`. For the Claude Code hook, set it where the agent
  cannot write.
- An older policy signed by the same key still loads if someone puts the file back by hand. Give each policy a last day to limit that.

### Expiry, new keys, updates and going back

```sh
sekisho policy sign policy.yaml --output policy.signed.json --expires 2027-06-30
sekisho policy pull https://example.com/policy.signed.json --output policy.signed.json
sekisho policy rollback policy.signed.json
```

- **Expiry.** After its last day (UTC) a policy no longer loads, so everything that uses it is refused. Sign a new one in time.
- **Replacing a key.** `SEKISHO_POLICY_KEY` takes several fingerprints with commas between them. Add the new key, sign again, then remove the old one.
- **Revoking.** Remove the fingerprint. Every policy signed by that key stops loading. A single policy cannot be revoked before its last day.
- **Pull** works only over `https`, needs `SEKISHO_POLICY_KEY`, and takes only a policy that was signed later than the one you have. Nothing pulls by
  itself; use cron or your device management.
- **Rollback** swaps the policy with the one before the last pull. Both must still be valid.

## Inventory

```sh
sekisho inventory . --output bom.json
```

This lists what it finds in a project as CycloneDX 1.6 JSON:

| Component | Facts |
|---|---|
| Agent skills | Name, path, package hash, capabilities, hosts |
| MCP servers in `.mcp.json`, `mcp.json` and `claude_desktop_config.json` | Name, program, package, whether an exact version is pinned, transport, address |
| LLM SDKs that Python code imports | Name, and the files that import them |

Nothing is started, imported or fetched. Environment values, headers and other arguments are never copied. Of an address only the scheme,
host and port are shown. A package that is given as a URL is shown as `(not a plain package name)`, because it may hold a password.

The command exits with 3, and marks the list `incomplete`, if something could not be read. Even a complete run is marked `unknown`, because it
does not see MCP servers configured elsewhere, SDKs loaded with `importlib`, other languages, installed SDK versions or models.
Virtual environments, `node_modules` and build output are left out.

## Writes to agent memory

What an agent stores in its memory is trusted in later sessions, so a web page that gets a sentence in there keeps working.
The policy key `memory_write` decides such writes:

| Value | Meaning |
|---|---|
| `allow` | No extra check. The default when the key is missing |
| `ask_if_tainted` | Ask once the session has seen untrusted content. The built-in policies use this |
| `ask` | Always ask |
| `deny` | Always deny |

It applies to the ACS step `memoryStore`, and to write and delete tools whose path is a memory location: `MEMORY.md`,
`.claude/projects/*/memory/`, `.claude/agent-memory/`, `.claude/agent-memory-local/`, `.codex/memories/`, `.codeium/windsurf/memories/`,
`.serena/memories/` and `memory-bank/`. It can only make a decision stricter: `MEMORY.md` and `.claude/` are also protected paths, so
`protected_action` holds for them whatever `memory_write` says.

For `memoryStore`, the approval shows the entry after redaction and covers exactly that entry, once. If the client puts a value that changes,
such as a time, into the payload, each resend is a new request.

Shell commands that write to these places, and memory kept by an MCP server, are not recognised as memory. List such MCP tools in the policy
with `action: ask`.
