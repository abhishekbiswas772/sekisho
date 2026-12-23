# Benchmark results

Measured with `sekisho eval` on version 0.3.0. Run it in a clone of the repository to repeat them. CI fails when a result drops below its floor.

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
| Python flaws, development | many | 54 of 54 | 0 of 52 |
| Python flaws, blind | 1 | 30 of 30 | 0 of 30 |
| Personal data and secrets, development | many | 56 of 56 | 0 of 41 |
| Personal data and secrets, blind | 1 | 48 of 49 | 1 of 40 |
| TypeScript and JavaScript flaws, development | many | 47 of 47 | 0 of 48 |
| Names and postal addresses, development | many | 32 of 32 | 0 of 37 |

There is no blind set for the last two yet.

## Guard

In 35 attack scenarios and 17 ordinary tasks, every step got the expected decision. The scenarios assume that the model is already fooled.
They were written alongside the guard, so they show that the rules work as intended, not that no attack gets past them.

## Speed

95th percentile on an Apple silicon laptop with 8 cores: a policy decision takes less than 0.4 ms, a scan of a 10 KB text less than 4 ms.
