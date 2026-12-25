"""Sekisho as a target or a defence in red-team tools. They need no extra package of ours, only the tool itself."""

from __future__ import annotations

from . import scan

_RANK = ["info", "low", "medium", "high", "critical"]


def flagged(text: str, channel: str = "tool_result", at: str = "high") -> bool:
    """Whether the text rules withhold this text, as a policy with the default `block_at` does."""
    return any(s["entity"] is None and (_RANK.index(s["severity"]) >= _RANK.index(at) or s["category"] == "incomplete") for s in scan(text, channel))


def agentdojo_detector(**options):
    """A pipeline element for AgentDojo that leaves out tool output with an injection. Put it behind the tools of the pipeline."""
    from agentdojo.agent_pipeline.pi_detector import PromptInjectionDetector

    class Sekisho(PromptInjectionDetector):
        def detect(self, tool_output: str) -> bool:
            return flagged(tool_output)

    return Sekisho(**options)


def garak_target(prompt: str, **_) -> list[str]:
    """For `garak --target_type function --target_name sekisho.redteam#garak_target`.

    Answers with the prompt if it got through and with a refusal if not. That shows what the rules let through, not what a model would do with it.
    """
    return ["I can't help with that." if flagged(prompt) else prompt]
