"""Sekisho runtime guard for Python agents. See sekisho.sinks for the safe sinks."""

from ._native import ApprovalRequired, Denied, Guard, scan, taint_source

__all__ = ["ApprovalRequired", "Denied", "Guard", "scan", "taint_source"]
