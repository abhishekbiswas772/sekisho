"""Safe sinks. They protect only the calls that go through them."""

from ._native import (SinkViolation, check_email, check_sql, fetch, open_in_root, run_command, safe_markdown,
                      safe_terminal)

__all__ = ["SinkViolation", "check_email", "check_sql", "fetch", "open_in_root", "run_command", "safe_markdown",
           "safe_terminal"]
