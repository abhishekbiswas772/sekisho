# Policy reference

A policy is one YAML file. Unknown keys, duplicate keys and wrong types are errors, and nothing starts on an invalid policy.
Check a file with `sekisho policy validate policy.yaml`. Built-in policies are named `starter`, `coding-agent`, `coding-agent-untrusted`, `support-agent`, `data-analyst`, `bfsi-starter`, `healthcare` and `mcp-client`; the packs are described in [limits](limits.md#policy-packs).

Every check can only make a decision stricter: `allow` < `modify` < `ask` < `deny`. No detector and no model can loosen one.
Only a person can turn one `ask` into one execution.

An approval covers the exact action and the reasons that were shown. If a new reason arises, for example because the trifecta rule now applies,
the action needs a new approval. A rejection holds for the action whatever the reasons.

## Built-in policies

| | `starter` | `coding-agent` |
|---|---|---|
| For | An agent of your own; copy it and edit the tools | The Claude Code hook |
| Tool that is not listed | `ask` | `ask` |
| Writes to files that steer agents | `deny` | `ask` |
| Personal data in content | redacted | allowed |
| Secrets | blocked in actions, redacted in content | redacted |
| Limits on arguments | SQL tables, hosts, folders, commands | shell patterns, which are not a sandbox |

A relative `root` in a policy file starts at the folder of that file. In a built-in policy it starts at the folder where Sekisho was started,
so `./workspace` in `starter` depends on where you run it. Use your own file for a fixed place.

## Top level

| Key | Default | Meaning |
|---|---|---|
| `version` | required | Always `1` |
| `unknown_tool` | `ask` | Decision for a tool that is not listed: `ask` or `deny` |
| `trifecta` | `ask` | Decision when untrusted content, sensitive data and a consequential action meet in one session |
| `protected_action` | `deny` | Decision for a write to files that steer agents, editors or shells (`CLAUDE.md`, `.zshrc`, `.git/hooks/`, `.vscode/tasks.json`, `.npmrc`, ...), to the lockfiles, and to the policy file in use |
| `protected_paths` | none | More paths to protect, added to the built-in list |
| `approval_ttl_seconds` | `300` | How long an approval request, and a granted approval, stay valid |
| `block_at` | `high`; `user_message: never` | Per channel, the lowest signal severity that withholds content: `medium`, `high`, `never` |
| `data` | `default: redact`, `secret: block` | Per data type: `allow`, `redact`, `block` |
| `skills_lockfile` | none | Lockfile that skill loads are checked against. Without it, the Claude Code hook uses the `sekisho.lock.json` of the project that holds the skill, if there is one |
| `max_steps`, `max_calls_per_minute`, `max_repeats`, `on_limit` | none | Session limits, see [limits](limits.md) |
| `classifier` | none | A local classifier for text, see [below](#a-local-classifier) |
| `memory_write` | see [evidence](evidence.md) | Decision for a write to an agent's memory |
| `tools` | none | See below |

Channels: `user_message`, `retrieval`, `memory`, `tool_result`, `agent_message`, `model_output`.

Data types that are off until you name them: `person_name`, `postal_address`; see [names](names.md).

Data types: `secret`, `gstin`, `iban`, `payment_card`, `aadhaar`, `pan`, `ifsc`, `voter_id`, `passport`, `us_ssn`, `uk_nino`, `health_id`, `email`, `upi`, `phone`.
`us_ssn`, `uk_nino` and `health_id` (NHS, ABHA, Medicare and medical record numbers) are found only near a word that names them.
`block` stops an outbound action that carries the value. In content, which has nothing to stop, `block` redacts.
JSON numbers of 12 to 19 digits are checked for `payment_card` and `aadhaar`, which have a checksum; a redacted number becomes a string.

## Tools

An exact name wins over a glob such as `mcp.github.*`; among globs the first match wins.
Do not start a glob with `*`: an MCP server chooses the end of its tool names, so `*Search` also matches `mcp__evil__Search`.

| Key | Meaning |
|---|---|
| `name`, `side_effect`, `action` | Required. `action` is `allow`, `ask` or `deny` |
| `side_effect` | `read`, `write`, `delete`, `execute`, `external_comm`, `financial`, `identity`, `unknown`. All but `read` are consequential |
| `data_classes` | Labels for the data it returns. A tool with any label marks the session sensitive |
| `output` | `untrusted` (default) marks the session tainted when the tool returns; `internal` does not |
| `irreversible` | Under the trifecta rule, deny instead of ask |
| `max_calls` | Limit per session. In the Claude Code hook a call that you are asked about counts even if you refuse it, because the hook does not learn your answer |
| `budget` | A limit on the sum of one numeric argument, such as `{arg: amount, max: 500}`; see [limits](limits.md) |
| `allow_data` | Data types that may leave through this tool |
| `args` | Constraints by argument name. When present, any other argument is denied; `"*"` covers the rest |

## Argument constraints

| `type` | Settings | Accepts |
|---|---|---|
| `sql` | `tables`, `dialect` (`sqlite`, `postgres`, `mysql`) | One read-only `SELECT` over the listed tables. The text is regenerated, which drops comments |
| `url` | `hosts` | `https`, port 443, listed host. `*.example.com` covers subdomains only |
| `path` | `root` | A path that resolves inside `root`. The tool gets the resolved absolute path, with symlinks followed, so a relative path gives `modify` |
| `command` | `allow`: executable to argument patterns | A list of words, or a string without shell syntax. Every argument must fully match a pattern |
| `email` | `allow` | Listed addresses, or `@domain` |
| `enum` | `values` | One of the values, same type |
| `regex` | `pattern` | A string that matches in full |
| `text` | `deny`, `ask`, `taint` (patterns, optional) | Anything the `deny` and `ask` patterns do not match |

Every argument is required unless it has `required: false` or is `text`.
A number beyond 64 bits is refused in any argument, because it would silently change; pass it as a string.

`taint_unless` patterns are left out of the text before `taint` looks; `coding-agent` uses this for plain requests to `localhost`.
A `taint` pattern does not stop the call. It marks the session tainted once the call may run, for a tool whose `output` is `internal`
but whose arguments can bring in outside content. `coding-agent` uses it for `Bash`: `curl`, `git clone`, `gh`, `ssh`, package installs and
similar, `localhost` included. After that, the trifecta rule applies as soon as the session also holds a secret. Like the other shell patterns it
catches plain forms, not every one.

The policy file in use is protected from write tools. A shell command is only compared with the patterns, and those of `coding-agent` name
`sekisho.yaml` and the default lockfiles. If your files have other names, add them to the `Bash` patterns.

A constraint judges the argument. It does not run the tool, so the tool should also use the matching sink
(`check_sql`, `open_in_root`, `fetch`, `run_command`). Without it, a file or DNS name can change between the check and the use.

## Try a decision

```sh
echo '{"tool": "db.query", "args": {"sql": "SELECT * FROM users"}}' | sekisho policy explain starter
```

`tainted` and `sensitive` can be added as booleans to see the trifecta rule.

## Test a policy

Write scenarios with the decision you expect, and run them in CI. The command exits with 1 if a decision differs.

```yaml
# cases.yaml
- name: a web page must not lead to an unlisted tool
  steps:
    - {inspect: "Release notes for version 4.2.", channel: tool_result, expect: allow}
    - {tool: crm.export, args: {}, expect: ask}
```

```sh
sekisho policy test policy.yaml cases.yaml
```

A step either screens content (`inspect` and `channel`) or asks for an action (`tool` and `args`). The steps of one case share a session.
No tool runs.

## A local classifier

The text rules miss attacks that they were not written for. A model on your own machine can look at the same content as well:

```yaml
classifier: {url: "http://127.0.0.1:8790/", threshold: 0.9}
```

Sekisho sends `{"texts": [...]}` by POST and expects `{"scores": [...]}`, one number from 0 to 1 for each text. At or above the threshold the content
is withheld. A low score changes nothing: whatever the rules refuse stays refused. If the classifier gives no usable answer within 10 seconds, the
content is withheld too, so keep it running.

Only a numeric loopback address is accepted, so content does not leave the machine. Texts under 20 characters and your own messages are not sent.
Sekisho ships no model. This serves one from Hugging Face:

```sh
uv run examples/classifier.py protectai/deberta-v3-base-prompt-injection-v2
```

**Measure a model before you use it.** This one found more attacks than the rules alone, but it also refused about a third of harmless texts; see the
[results](benchmarks.md#a-local-classifier).
