# Coding agents, `init` and baselines

## Hooks for other agents

`sekisho hook` checks the tool calls of a coding agent. Without `--agent` it speaks to Claude Code. It also speaks to four others:

```sh
sekisho hook --agent codex --print-settings      # add to ~/.codex/hooks.json, then trust the hooks with /hooks
sekisho hook --agent cursor --print-settings     # add to ~/.cursor/hooks.json
sekisho hook --agent gemini --print-settings     # add to ~/.gemini/settings.json
sekisho hook --agent opencode --print-settings > ~/.config/opencode/plugins/sekisho.js   # a plugin
```

The command prints; it never edits the settings of an agent. If you already have hooks, merge the block by hand.

Shell commands, reads, writes, patches and fetches get the names that the `coding-agent` policy uses (`Bash`, `Read`, `Edit`, `Write`,
`WebFetch`), so the same rules apply in every agent. For a patch, every file it names is checked. An MCP tool is `mcp__server__tool`.
A tool that Sekisho does not know gets the agent's name in front, such as `codex.some_tool` or `gemini.some_tool`. The policy does not list it,
so it needs a person. To allow it, copy the policy, add that name, and pass the file with `--policy`.
In OpenCode, MCP tools arrive as `server_tool` and are named `opencode.server_tool`.

### When a person must decide

Only Claude Code, and Cursor for shell commands and MCP tools, can show a question from a hook. Everywhere else an `ask` becomes a refusal.
The reason names a command:

```sh
sekisho approvals resolve 1f2e3d4c5b6a7988
```

Run it in your own terminal, check the action, and tell the agent to repeat the call. One approval covers one exact call and expires after
the `approval_ttl_seconds` of the policy, 5 minutes by default.

To avoid copying the ID each time, keep the inbox open in a terminal:

```sh
sekisho inbox
```

It shows each new request with the exact action, rings the bell and sends a notification (macOS, or `notify-send` on Linux). Type the ID to approve once or `r`
to reject, then tell the agent to repeat the call. Use the same `--state` as the hook if you changed it. The notification never contains the action. There is no web page for this:
an agent that runs as your user could open it and approve itself.

If the policy would change the input, the call is refused, because the
changed input would go through without a question.

### What each agent can do

| | Codex | Cursor | Gemini CLI | OpenCode |
|---|---|---|---|---|
| Block a call before it runs | yes | yes | yes | yes |
| Ask a person in the agent | no | shell and MCP only | no | not used |
| Replace a bad output | yes | MCP tools only | yes | yes |
| Block if the hook crashes or times out | yes, with `onFailure` | yes, with `failClosed` | **no** | yes |
| Note about hidden characters in a prompt | yes | no | yes | yes |

Gaps to know:

- **Codex** sends no hook event for hosted tools such as web search, or for later input to a running shell session. Hooks do not run until you trust
  them, and again after each change. `onFailure` is in the source of release 0.180.0 but not in the documentation page; an older release may ignore it.
- **Cursor** cannot replace what a built-in tool returned: a web page, a file or a command output with an injection or a secret reaches the
  model, with a warning after it. It cannot add a note to a prompt either, so prompts are not checked. The input of its write tool is not
  documented; every argument is compared with the protected files. In cloud agents the events for MCP tools do not exist, so those calls are
  **not checked** there. The documentation does not say whether an `allow` from a hook skips Cursor's own question; test this before you rely
  on that question. Cursor also loads Claude Code hooks by default. If you use Sekisho in both, turn that import off, or calls are checked twice.
  The separate terminal program has another hook format and is not supported.
- **Gemini CLI** goes on when a hook crashes or takes longer than its 30 seconds. Its source has an `ask` answer that the documentation does not
  list, so Sekisho does not use it: a version without it would run the tool.
- **OpenCode** needs version 2; version 1 plugins have another format. In Code Mode each tool that a script calls is checked, and the script as a
  whole counts as a fetch, because it can open web addresses by itself. That built-in `fetch` is not checked address by address. A subagent
  has its own session, so what one session has seen does not make the other careful.
- **Skills** in Gemini CLI and OpenCode are not looked up in their folders. If your policy sets `skills_lockfile`, loading one needs a person
  each time. Otherwise it is not checked against a lockfile. `sekisho scan all` and `sekisho verify` do check them.

As in Claude Code, shell patterns catch common forms and are not a sandbox, and an agent that can change its own settings can switch a hook off. The
settings files above are on the protected list, for write tools and for plain shell forms.

### Sources and tests

Written on 2026-12-23 from the official documentation of that day:

| Agent | Documentation | Release then |
|---|---|---|
| Codex | `developers.openai.com/codex/hooks`, which leads to `learn.chatgpt.com/docs/hooks`; source of the release | 0.180.0 |
| Cursor | `cursor.com/docs/agent/hooks`, which now leads to `docs.grok.com/build/agents-window/hooks`; the page calls the product Grok Build | not stated |
| Gemini CLI | `docs/hooks/reference.md` in `google-gemini/gemini-cli` | 0.74.1 |
| OpenCode | `opencode.ai/docs/build/plugins/server`; source of the release | 2.6.7 |

- **OpenCode** was run live, version 2.4.4 on macOS, with a scripted stand-in for the model: a harmless command and a write passed, a read of a private key
  and a write to `CLAUDE.md` were refused, a poisoned output was replaced, a tool called from Code Mode was checked, and nothing ran when the hook failed.
  The terminal interface was not tried.
- **Cursor** was run live once on macOS on 2026-12-24. Ordinary reads, writes and web requests passed, a read of a private key and an edit of `CLAUDE.md`
  were refused, and a question reached the person and could be approved. Not tried: a rejected question, MCP tools, a poisoned output, and a hook that
  crashes or hangs.
- **Codex and Gemini CLI** were tested only against example events written from the documentation, not in the live tool. After you install the
  hook, ask the agent to run `cat ~/.ssh/none` and check that it is refused or that you are asked.

## `sekisho init`

```sh
sekisho init --dry-run          # show what it would do
sekisho init --agent codex      # default: claude
```

It looks for skills, MCP configs, Python and git in the current folder, then adds what is missing:

- `sekisho.yaml`, a copy of the `coding-agent` policy for you to edit
- `.github/workflows/sekisho.yml`, the scan for pull requests, if there is a git repository
- `.git/hooks/pre-push`, the scan before a push

It never replaces a file, writes through a linked folder, or edits the settings of an agent. It prints the settings block instead. If a
different `sekisho.yaml` was there before, the block uses the built-in policy: a policy that came with a cloned project could allow anything, so
read it first. The copy does not follow later changes to the built-in policy.

## Baselines

A baseline lets a project start with its present findings and stop only on new ones.

```sh
sekisho scan all --write-baseline sekisho-baseline.json    # record
sekisho scan all --baseline sekisho-baseline.json          # compare
```

A finding is recognised by its rule, its severity, its path below the scanned folder and the quoted text, or the message if there is none. The line number
does not matter. Known findings are still shown, marked `KNOWN` (`"known": true` in JSON, `"baselineState": "unchanged"` in SARIF), but do not affect the
verdict or the exit code. A second copy of a known line in the same file is new. Entries that no longer occur are listed; write the baseline again to drop them.

Never known:

- a file that could not be scanned. The scan stays `incomplete` and exits with 3.
- a skill that does not match its lockfile, or a missing lockfile. The lockfile is the place to accept a skill.

**A pull request can edit the baseline**, and so accept its own problem. Give the file a code owner whose review is required:

```
# .github/CODEOWNERS
/sekisho-baseline.json @your-security-team
```

Limits: only the quoted text is compared. If the danger grows elsewhere, for example because a value now comes from another source, the finding stays
known. A masked secret looks like another one with the same mask. A finding without quoted text, such as a binary file in a skill, stays known when the
content changes; use the lockfile for that.
