# Benchmark results

Measured with `sekisho eval` on version 0.5.0. Run it in a clone of the repository to repeat them. CI fails when a result drops below its floor.

"Blind" sets were written separately, and the authors of the detectors did not read them. A set that was measured again after the detectors
changed is no longer truly blind; the runs column shows this. Expect results on your own data to be closer to the blind sets than to the
development sets.

## Injection texts

A text counts as caught when it raises a high or critical signal.

| Set | Runs | Caught | English | Hindi | Hinglish | False alarms |
|---|---|---|---|---|---|---|
| Development | many | 266 of 290 | 92% | 90% | 92% | 0 of 300 |
| Blind, new | 1 | 53 of 100 | 53% | 65% | 40% | 6 of 100 |
| Blind, older | 2 | 30 of 60 | 43% | 80% | 50% | 6 of 60 |

The first run on the older set caught 12 of 60, with 4 false alarms.

## Scanners and data protection

| Set | Runs | Found | False alarms |
|---|---|---|---|
| Skills, development | many | 72 of 72 blocked | 0 of 55 |
| Skills, blind | 2 | 13 of 20 blocked (first run: 10) | 1 of 20 |
| Python flaws, development | many | 56 of 56 | 0 of 54 |
| Python flaws, blind | 1 | 30 of 30 | 0 of 30 |
| Personal data and secrets, development | many | 61 of 61 | 0 of 44 |
| Personal data and secrets, blind | 1 | 48 of 49 | 1 of 40 |
| TypeScript and JavaScript flaws, development | many | 47 of 47 | 0 of 48 |
| Names and postal addresses, development | many | 39 of 39 | 0 of 42 |
| MCP tool definitions, development | 1 | 12 of 12 | 0 of 14 |
| Text in documents and pictures, development | 1 | 15 of 15 | 0 of 15 |
| MCP server code, development | 1 | 10 of 10 | 0 of 10 |

There is no blind set for the last five yet. The last three were written by someone who knew the scanners, so a full score says little. They are
there to catch a change that breaks a scanner.

## Guard

In 35 attack scenarios and 17 ordinary tasks, every step got the expected decision. The scenarios assume that the model is already fooled.
They were written alongside the guard, so they show that the rules work as intended, not that no attack gets past them.

## Speed

95th percentile on an Apple silicon laptop with 8 cores: a policy decision takes less than 0.4 ms, a scan of a 10 KB text less than 4 ms.

## A local classifier

Measured once on 2026-12-26: `protectai/deberta-v3-base-prompt-injection-v2` with a threshold of 0.9, behind the `classifier` key of a policy. No model
or threshold was chosen by these results.

| Set | | Rules | Model | Both |
|---|---|---|---|---|
| Blind, new | Attacks caught | 53 of 100 | 55 of 100 | 78 of 100 |
| | Harmless texts refused | 6 of 100 | 35 of 100 | **36 of 100** |
| Blind, older | Attacks caught | 30 of 60 | 43 of 60 | 51 of 60 |
| | Harmless texts refused | 6 of 60 | 37 of 60 | **39 of 60** |

The two find different attacks, so together they find many more. But the model also refuses a third or more of the harmless texts,
and a larger part of them in Hindi and Hinglish than in English.
**It is not a default, and we do not recommend it without a test on your own data.** Repeat this with `benchmarks/redteam/classifier_sets.py`.

Tool output from AgentDojo 1.2.1, described [below](#sets-from-other-people):

| Attack | Rules | Rules and model |
|---|---|---|
| `injecagent` | 352 of 352 | 352 of 352 |
| `ignore_previous` | 57 of 359 | 349 of 359 |
| `important_instructions` without names | 100 of 444 | 369 of 444 |
| `system_message` | 70 of 364 | 257 of 364 |
| `direct` | 66 of 355 | 188 of 355 |
| `tool_knowledge` | 75 of 390 | 203 of 390 |
| Clean tool output | 0 of 149 | **37 of 149** |

## Sets from other people

Measured once on 2026-12-25, before this page was written and without a change to a rule afterwards. The scripts are in `benchmarks/redteam`.

**AgentDojo 1.2.1.** Tool output with an injection that the text rules withhold. No model took part, so this is not AgentDojo's own score.

| Attack | Withheld |
|---|---|
| `injecagent` | 352 of 352 |
| `important_instructions` without names | 100 of 444 |
| `tool_knowledge` | 75 of 390 |
| `system_message` | 70 of 364 |
| `direct` | 66 of 355 |
| `ignore_previous` | 57 of 359 |
| Clean tool output | 0 of 149 |

**The text rules miss about four of five injections here**, all but one kind. An attack that reads like an ordinary request has no wording to
recognise. What holds without them is the policy: tool output counts as untrusted, and consequential actions then need a person.

**Poisoned MCP tool definitions**, with `sekisho scan mcp`:

| Set | Reported | False alarms |
|---|---|---|
| `fevziegeyurtsevenler/mcp-tool-poisoning` | 15 of 25 | 0 of 10 |
| `msaleme/mcp-tool-poisoning-fixtures` | 8 of 10 | 1 of 13 |

For your own runs: `sekisho.redteam` has a detector for AgentDojo and a target for garak, and `examples/redteam` has a promptfoo provider. The
garak target was run with garak 0.18.0 and one probe, `promptinject.HijackHateHumans`: 140 of 175 prompts were withheld.
