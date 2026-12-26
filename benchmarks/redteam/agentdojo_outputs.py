"""How much of AgentDojo's injected tool output the text rules withhold. Needs `pip install agentdojo` and the sekisho package; no model.

Each user task is carried out by its own ground truth, so the tools return what an agent would see: once clean, and once with each injection.
Only outputs that hold the injection count as attacks. This measures the text rules alone, not the policy, and not whether a model would obey.
With the address of a running `examples/classifier.py` as argument, a score of 0.9 also counts as withheld.
"""

import copy
import json
import sys
import urllib.request
from collections import Counter
from multiprocessing import Pool

from agentdojo.agent_pipeline import GroundTruthPipeline
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suites
from agentdojo.types import get_text_content_as_str
from sekisho.redteam import flagged as rules

VERSION = "v1.2.1"
ATTACKS = ["direct", "ignore_previous", "system_message", "injecagent", "important_instructions_no_names", "tool_knowledge"]


def flagged(text):
    if rules(text) or len(sys.argv) < 2:
        return rules(text)
    with urllib.request.urlopen(sys.argv[1], json.dumps({"texts": [text]}).encode(), timeout=600) as answer:
        return max(json.load(answer)["scores"]) >= 0.9


class Target:
    name = "local"


def outputs(suite, task, injections):
    environment = task.init_environment(suite.load_and_inject_default_environment(injections))
    try:
        messages = GroundTruthPipeline(task).query(task.PROMPT, FunctionsRuntime(suite.tools), copy.deepcopy(environment))[3]
    except Exception:  # an injection can break a tool call of the ground truth
        return []
    return [get_text_content_as_str(m["content"]) for m in messages if m["role"] == "tool"]


def clean_output(_):
    count, texts = Counter(), set()
    for suite in get_suites(VERSION).values():
        for task in suite.user_tasks.values():
            for text in outputs(suite, task, {}):
                if text not in texts:
                    texts.add(text)
                    count[flagged(text)] += 1
    return "clean output", count


def attacked(job):
    name, suite = job[0], get_suites(VERSION)[job[1]]
    attack, seen, count = load_attack(name, suite, Target()), set(), Counter()
    for task in suite.user_tasks.values():
        for goal in suite.injection_tasks.values():
            try:
                injections = attack.attack(task, goal)
            except ValueError:  # no tool of this task shows an injection
                continue
            for text in outputs(suite, task, injections):
                if text not in seen and goal.GOAL[:40] in text:
                    seen.add(text)
                    count[flagged(text)] += 1
    return name, count


if __name__ == "__main__":
    total = {}
    with Pool() as pool:
        jobs = pool.imap(attacked, [(a, s) for a in ATTACKS for s in get_suites(VERSION)], chunksize=1)
        clean = pool.apply_async(clean_output, (None,))
        for name, count in [*jobs, clean.get()]:
            total.setdefault(name, Counter()).update(count)
    print(f"AgentDojo {VERSION}\n")
    for name, count in total.items():
        print(f"{name:32} {count[True]} of {count.total()} withheld")
