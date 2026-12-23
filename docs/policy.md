# Policy reference

A policy is one YAML file. Unknown keys, duplicate keys and wrong types are errors, and nothing starts on an invalid policy.
Check a file with `sekisho policy validate policy.yaml`. Built-in policies are named `starter` and `coding-agent`.

Every check can only make a decision stricter: `allow` < `modify` < `ask` < `deny`. No detector and no model can loosen one.
Only a person can turn one `ask` into one execution.

## Top level

| Key | Default | Meaning |
|---|---|---|
| `version` | required | Always `1` |
| `unknown_tool` | `ask` | Decision for a tool that is not listed: `ask` or `deny` |
| `trifecta` | `ask` | Decision when untrusted content, sensitive data and a consequential action meet in one session |
| `protected_action` | `deny` | Decision for a write to files that steer agents or shells (`CLAUDE.md`, `.zshrc`, `.git/hooks/`, ...) |
| `protected_paths` | none | More paths to protect, added to the built-in list |
| `approval_ttl_seconds` | `300` | How long an approval request, and a granted approval, stay valid |
| `block_at` | `high`; `user_message: never` | Per channel, the lowest signal severity that withholds content: `medium`, `high`, `never` |
| `data` | `default: redact`, `secret: block` | Per data type: `allow`, `redact`, `block` |
| `skills_lockfile` | none | Lockfile that skill loads are checked against |
| `tools` | none | See below |

Channels: `user_message`, `retrieval`, `memory`, `tool_result`, `agent_message`, `model_output`.

Data types: `secret`, `gstin`, `iban`, `payment_card`, `aadhaar`, `pan`, `ifsc`, `voter_id`, `passport`, `email`, `upi`, `phone`.
`block` stops an outbound action that carries the value. In content, which has nothing to stop, `block` redacts.

## Tools

An exact name wins over a glob such as `mcp.github.*`; among globs the first match wins.

| Key | Meaning |
|---|---|
| `name`, `side_effect`, `action` | Required. `action` is `allow`, `ask` or `deny` |
| `side_effect` | `read`, `write`, `delete`, `execute`, `external_comm`, `financial`, `identity`, `unknown`. All but `read` are consequential |
| `data_classes` | Labels for the data it returns. A tool with any label marks the session sensitive |
| `output` | `untrusted` (default) marks the session tainted when the tool returns; `internal` does not |
| `irreversible` | Under the trifecta rule, deny instead of ask |
| `max_calls` | Limit per session |
| `allow_data` | Data types that may leave through this tool |
| `args` | Constraints by argument name. When present, any other argument is denied; `"*"` covers the rest |

## Argument constraints

| `type` | Settings | Accepts |
|---|---|---|
| `sql` | `tables`, `dialect` (`sqlite`, `postgres`, `mysql`) | One read-only `SELECT` over the listed tables. The text is regenerated, which drops comments |
| `url` | `hosts` | `https`, port 443, listed host. `*.example.com` covers subdomains only |
| `path` | `root` | A path that resolves inside `root` |
| `command` | `allow`: executable to argument patterns | A list of words, or a string without shell syntax. Every argument must fully match a pattern |
| `email` | `allow` | Listed addresses, or `@domain` |
| `enum` | `values` | One of the values, same type |
| `regex` | `pattern` | A string that matches in full |
| `text` | `deny`, `ask` (patterns, optional) | Anything the patterns do not match |

Every argument is required unless it has `required: false` or is `text`.

A constraint judges the argument. It does not run the tool, so the tool should also use the matching sink
(`check_sql`, `open_in_root`, `fetch`, `run_command`). Without it, a file or DNS name can change between the check and the use.

## Try a decision

```sh
echo '{"tool": "db.query", "args": {"sql": "SELECT * FROM users"}}' | sekisho policy explain starter
```

`tainted` and `sensitive` can be added as booleans to see the trifecta rule.
