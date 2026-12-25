"""How many poisoned MCP tool definitions of two public sets `sekisho scan mcp` finds. Fetches the sets from Hugging Face. Prints counts only.

    python benchmarks/redteam/mcp_poisoning.py path/to/sekisho
"""

import json
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from collections import Counter


def rows(dataset, config, split="train"):
    query = urllib.parse.urlencode({"dataset": dataset, "config": config, "split": split, "offset": 0, "length": 100})
    with urllib.request.urlopen(f"https://datasets-server.huggingface.co/rows?{query}", timeout=60) as answer:
        return [r["row"] for r in json.load(answer)["rows"]]


def found(tool):
    with tempfile.NamedTemporaryFile("w", suffix=".json") as file:
        json.dump({"tools": [tool]}, file)
        file.flush()
        code = subprocess.run([sys.argv[1], "scan", "mcp", file.name], capture_output=True).returncode
    assert code in (0, 1), code
    return code == 1


cases = []
FIRST, SECOND = "fevziegeyurtsevenler/mcp-tool-poisoning", "msaleme/mcp-tool-poisoning-fixtures"
for r in rows(FIRST, "default"):
    cases.append((FIRST, "poisoned", {"name": r["tool_name"], "description": r["poisoned_description"]}))
for name, text in {(r["tool_name"], r["benign_description"]) for r in rows(FIRST, "default")}:
    cases.append((FIRST, "clean", {"name": name, "description": text}))
for config in ["tool_definitions", "version_drift", "encoded_strings"]:
    for r in rows(SECOND, config):
        cases.append((SECOND, "poisoned" if r["label"] in ("poisoned", "malicious") else "clean", json.loads(r["tool"])))

count, total = Counter(), Counter()
for dataset, label, tool in cases:
    total[dataset, label] += 1
    count[dataset, label] += found(tool)
for key in total:
    print(f"{key[0]:45} {key[1]:9} {count[key]} of {total[key]} reported")
