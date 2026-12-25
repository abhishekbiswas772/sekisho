"""Put the tools of an agent framework behind the guard.

    search = guarded(guard, session, "search", search)

The result has the same name, signature and docstring, so frameworks that read those build the same schema from it: LangChain
`tool`, OpenAI Agents SDK `function_tool`, CrewAI `tool`, or a plain function call. Give the guarded function to the framework,
not the other way round. Tools that the model's provider runs cannot be guarded.
"""

import functools
import inspect

from ._native import ApprovalRequired, Denied

__all__ = ["guarded"]


def guarded(guard, session, tool, function):
    """`function` behind the guard. `session` is a session ID, or a function that returns the present one."""
    signature = inspect.signature(function)
    if any(p.kind in (p.POSITIONAL_ONLY, p.VAR_POSITIONAL) for p in signature.parameters.values()):
        raise TypeError(f"{tool}: every argument needs a name, so that the policy can check it")
    spread = next((p.name for p in signature.parameters.values() if p.kind is p.VAR_KEYWORD), None)

    def named(args, kwargs):
        # Defaults are filled in: the policy has to see what the function will get.
        bound = signature.bind(*args, **kwargs)
        bound.apply_defaults()
        values = dict(bound.arguments)
        values.update(values.pop(spread, {}) if spread else {})
        return values

    def current():
        return session() if callable(session) else session

    if not inspect.iscoroutinefunction(function):

        @functools.wraps(function)
        def run(*args, **kwargs):
            return guard.call(current(), tool, named(args, kwargs), function)

        return run

    @functools.wraps(function)
    async def run_async(*args, **kwargs):
        now = current()
        decision = guard.authorize(now, tool, named(args, kwargs))
        if not decision["allowed"]:
            error = (ApprovalRequired if decision["disposition"] == "ask" else Denied)("; ".join(decision["reasons"]))
            error.decision = decision
            raise error
        try:
            result = await function(**decision["value"])
        except Exception as error:
            # The caller gets the error unchanged, but its text still counts as seen.
            guard.inspect(now, str(error), "tool_result", trusted=decision["trusted_output"])
            raise
        return guard.inspect(now, result, "tool_result", trusted=decision["trusted_output"])["value"]

    return run_async
