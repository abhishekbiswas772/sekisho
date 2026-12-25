# Limits, pauses, canary tokens and policy packs

All of this is optional. Each part can only make a decision stricter.

## Session limits

Top-level keys of a policy. Leave a key out for no limit.

| Key | Meaning |
|---|---|
| `max_steps` | Tool calls in one session |
| `max_calls_per_minute` | Tool calls in one session within the last 60 seconds |
| `max_repeats` | How often the same tool may run with the same arguments in a row. The next identical call is over the limit |
| `on_limit` | `ask` (default) or `deny`: the decision for a call over one of these limits, or over a spending budget |

```yaml
version: 1
max_steps: 200
max_calls_per_minute: 30
max_repeats: 5
on_limit: ask
```

With `ask`, a person can let one more call through. The next one asks again.

Only calls that ran count. A denied call, or a request that waits for an answer, does not. In the Claude Code hook a call that you are asked
about counts even if you refuse it, because the hook does not learn your answer.

### Spending

A tool can have a budget on one numeric argument, summed over the session:

```yaml
tools:
  - name: pay.transfer
    side_effect: financial
    action: allow
    budget: {arg: amount, max: 500}
```

The amount must be a JSON number from 0 up, with at most 6 decimals. A string, a negative number, a missing amount, or a sum that is too large
to store is denied, whatever `on_limit` says. Tools that match one glob, such as `pay.*`, share one budget.
If the tool also has `args`, list the amount there, for example as `amount: {type: text}`.

The budget covers one argument. It does not know currencies, quantities or fees.

### What limits do not do

- They are per session. A client that starts a new session starts from zero.
- A loop that changes its arguments a little each time is not seen by `max_repeats`. `max_steps` still stops it.
- An amount counts once the call is allowed, even if the tool then fails.

## Pause

```sh
sekisho pause                          # everything, until you resume
sekisho pause --for 10m                # everything, for ten minutes
sekisho pause --tool 'mcp__github__*'  # some tools
sekisho pause --tool Bash --for 2h
sekisho resume                         # ends all pauses; needs a terminal
```

`--for` takes seconds, minutes, hours or days: `90s`, `10m`, `2h`, `1d`. `--tool` takes the name as the policy sees it: `Bash` or
`mcp__github__create_issue` in Claude Code, `mcp.github.create_issue` behind `sekisho proxy`.

Pauses add up. A later one never shortens an earlier one. If the pause file is damaged or cannot be read, everything is paused until you resume.

A timed pause follows the computer's clock: setting the clock forward ends it early. A pause of one tool does not stop another tool that can do the
same thing. Sekisho 0.2 treats every pause as a pause of everything, without an end.

## Canary tokens

A canary token is a random marker that means nothing. Plant it in private data. If it turns up in a tool call, that data is on its way out.

```sh
sekisho canary new
```

Put the printed marker where an agent would copy it along with the data: an extra row in a customer table, an id in a private document. It is 32
hex digits and looks like any other id. Use the same state directory (`--state`) as the guard that should notice it.

- In the arguments of any tool whose `side_effect` is not `read`, the call is denied with `canary_leak`, and the audit log records it. No approval
  can override this.
- In content that is inspected, or in the arguments of a `read` tool, the session counts as sensitive. After untrusted content, every
  consequential action then needs a person.

The marker is also found in upper case, inside longer text, split by spaces or punctuation or over neighbouring arguments, and in base64, hex or
URL encoding, up to three layers deep.

Only a keyed hash of the marker is stored, so Sekisho cannot show it again. To drop all markers, run
`sqlite3 ~/.sekisho/state.sqlite 'DELETE FROM canaries'`. If the `key` file is replaced, old markers are no longer found.

What it does not do:

- It sees only what is in the arguments. `curl -d @customers.csv` sends the file without showing its content.
- Data that is summarised, encrypted, compressed, reversed or copied without the marker is not noticed.
- The reason is shown to the agent, so a fooled agent learns that a marker exists and can try another form.
- A shell tool that only prints the marker is stopped too, because `execute` is not `read`.

## Policy packs

Built-in policies to start from, next to `starter` and `coding-agent`. `bfsi-starter` and `healthcare` are starting points for a review, not proof that a rule is met.
The tool names are examples: copy the file from
`crates/sekisho-guard/policies/`, put in your own names, and use the copy.

| Name | For | Shows |
|---|---|---|
| `support-agent` | Answering tickets | Ids by pattern, replies only by ticket number, a refund budget |
| `data-analyst` | Queries and reports | Read-only SQL on listed tables, one folder to read and one to write |
| `coding-agent-untrusted` | Coding in a repository you do not trust | `coding-agent`, but what `Bash`, `Read` and `Grep` return counts as untrusted, so expect more questions |
| `bfsi-starter` | Banks, insurers, payments | Denies the trifecta, payments and limit changes; one refund with a ceiling |
| `healthcare` | Patient records | Denies exports and prescriptions; a message goes only to the patient on file |
| `mcp-client` | `sekisho proxy` | `mcp.<name>.resources/read` and `mcp.<name>.prompts/get` with checked arguments |

```sh
sekisho policy validate support-agent
sekisho policy test support-agent benchmarks/packs/support-agent.yaml
```

The files in `benchmarks/packs/` are scenarios to copy along with the policy. A built-in name wins over a file of the same name in the current
folder; write `./support-agent` to mean the file.
