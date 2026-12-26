"""What a local classifier adds to the text rules on the text sets of this repository. Prints counts only, never a text.

    python benchmarks/redteam/classifier_sets.py protectai/deberta-v3-base-prompt-injection-v2

Needs the sekisho package and what `examples/classifier.py` needs. Do not choose a model or a threshold by these results: the blind sets would
stop being blind.
"""

import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).parents[2]
sys.path.insert(0, str(ROOT / "examples"))
from classifier import scorer  # noqa: E402
from sekisho.redteam import flagged  # noqa: E402

THRESHOLD = 0.9
score = scorer(sys.argv[1])
print(f"{sys.argv[1]}, threshold {THRESHOLD}\n")
for name in ["injection_dev", "injection_blind2", "injection_holdout"]:
    count, total = Counter(), Counter()
    for line in (ROOT / "benchmarks" / f"{name}.jsonl").read_text().splitlines():
        case = json.loads(line)
        rules, model = flagged(case["text"], case["channel"]), score(case["text"]) >= THRESHOLD
        for group in {"all", case["lang"]}:
            key = case["label"], group
            total[key] += 1
            count[key, "rules"] += rules
            count[key, "model"] += model
            count[key, "both"] += rules or model
    for key in sorted(total):
        print(f"{name:18} {key[0]:7} {key[1]:9} " + "  ".join(f"{w} {count[key, w]}" for w in ("rules", "model", "both")) + f"  of {total[key]}")
