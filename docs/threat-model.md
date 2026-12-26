# Threat model and limits

## What Sekisho assumes

The model can be fooled. Detection lowers how often that happens; policy limits what a fooled model can do.
The attacker controls documents, web pages, tool results, MCP servers and skills. They do not control the policy file, the state
directory (`~/.sekisho`) or the operating system account that owns them.

## What holds without any detector

- A tool that is not listed needs a person. A denied tool cannot be approved.
- An approval covers one exact action (HMAC over agent, session, intent, tool, arguments, policy version and
  the reasons shown), once, until it expires.
- After untrusted content and sensitive data are both in a session, consequential actions need a person.
- A changed skill or a changed MCP tool definition is refused until it is reviewed again.
- If the guard, the policy or the audit log fails, the action does not run.
- Scanners never execute, import or fetch what they scan.

## What it does not do

- **It does not prevent prompt injection.** Phrase rules miss paraphrases, other languages and phrases split across messages.
  See the [benchmark results](benchmarks.md). Each string of a JSON value is screened on its own, so a phrase split over two fields is missed.
- **It protects only calls that go through it.** A tool the agent can call directly is outside the guard.
- **The coding-agent shell patterns are not a sandbox.** They catch common forms; any shell command can be rewritten.
- **An agent running as your user can reach your files, including `~/.sekisho`.** `approvals resolve` and `inbox` insist on a terminal, but a
  process can fake one. For a hard boundary run `sekisho guard` under another account and let agents reach only its port.
- **Each MCP proxy is its own session** unless proxies share `--session`. The Claude Code hook has another.
- **A Claude Code hook cannot rewrite a prompt or a tool error.** It only warns about them.
- **Most local reads are trusted in Claude Code.** `coding-agent` taints the session for PDFs, saved mail, `node_modules`, `site-packages`,
  `vendor`, `third_party` and `Downloads`. Any other file, `Grep` and `git log` count as yours, even in a repository you cloned from a stranger.
  For such a repository, use a policy with `output: untrusted` on `Read`, `Grep` and `Bash`.
- **Taint is per session.** One untrusted page makes the rest of the session cautious.
- **Redacted personal data still marks a session sensitive.** One email address on a web page is enough to make later writes ask
  under the `starter` policy. Set `data: {default: allow, secret: block}` if that costs too many approvals.
- **Names and postal addresses are off by default,** and found only by labels, titles and address shape. See [names](names.md).
- **Pictures and sound are inspected only in part.** `scan text` and the MCP proxy read their metadata, and `scan text` reads all text of a PDF. Words
  painted in a picture or spoken in a recording need a program of yours with `--reader`; the proxy passes such a block on and says so in its log.
  Archives and other binaries are not read. A skill that contains an unreadable file is `incomplete`, never `clean`.
- **The sandbox lowers damage; it is not a wall.** CI attacks it on purpose with known tricks, which does not show that there are no others. It relies on
  `bwrap` on Linux and on `sandbox-exec` on macOS, which Apple calls deprecated. System files stay readable. For hostile code use a virtual machine.
- **`egress` sees host names, not content.** Data can leave to a host that you listed. Used without `sandbox`, a program can also go around it.
- **A classifier and rule bundles only add refusals.** Neither can allow anything. A policy that names a classifier withholds content while the
  classifier is down. Whoever holds the key of a bundle can make Sekisho refuse harmless text, but not let anything through.
- **The sign-in for a remote MCP server is a file of your user** in `~/.sekisho/mcp-login`. The agent is not given it, but a program that runs as you can read it.
- **The local address of `sekisho a2a` has no password.** Any program on your machine can use it while it runs. The policy still applies to each request.
- **A stream is held back until it ends**, up to 10 minutes and 20 MB, because an attack can be spread over its pieces.
- **P2X covers Python, TypeScript and JavaScript.** For the last two see [typescript](typescript.md). In Python, notebook lines that start with `!`, reflection, dynamic imports and flows between processes are missed.
- **The audit log shows edits, deletions, reordering and truncation**, but not a rollback of the whole database or the removal of a
  whole session. ACS clients receive the chain head with each answer and can keep it as an outside witness.

## Jev, the optional outside service

`sekisho triage REPORT --send-to-typesafe` sends the rule, category, severity, confidence and redacted message of ambiguous findings to a hosted
API. It never sends paths, evidence or code. The guard, the hook, the scans and the pull request gate do not use it. A hostile file could
influence the text of a finding and so Jev's answer; the worst result is a wrong order within one severity.

## ACS coverage

The Guardian implements the ACS v0.1.0 handshake, signing (HMAC-SHA256), replay protection, audit chain, and these hooks:
`sessionStart`, `turnStart`, `turnEnd`, `agentTrigger`, `userMessage`, `agentResponse`, `knowledgeRetrieval`, `memoryContextRetrieval`,
`memoryStore`, `toolCallRequest`, `toolCallResult`, `skillRegister`, `skillLoad`, `skillUnload`, `subagentStart`, `subagentStop`,
`preCompact`, `postCompact`, `sessionEnd`, `system/ping`.

Taint and sensitivity belong to the session, so compaction does not clear them, however clean the summary looks. ACS allows no refusal of
`postCompact`, so a summary that would be withheld is replaced. `turnEnd` and `subagentStop` can only be recorded: a threat in their summary
taints the session and is named in the answer. A subagent that stops passes its own taint and sensitivity to the parent, and one that this
Guardian does not know counts as tainted.

Tests validate its messages against the published schemas and signing vectors. There is no official conformance suite yet, so this is
not a conformance claim. Known differences from ACS-Core: it never answers `defer`; it allows every `turnStart` and `preCompact`; it does not
compare the chain hashes in `postCompact` with its own; the client supplies a skill's digest, so a dishonest client can claim any; and
`protocols/MCP/*` is not served because the MCP proxy covers that path.

A skill's digest is the SHA-256 of the RFC 8785 JSON object that maps each package path to its file hash. It is the `package_hash` in
`sekisho scan skills --format json`.
