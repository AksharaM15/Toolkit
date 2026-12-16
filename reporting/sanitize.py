"""Output escaping for untrusted evidence strings."""

from __future__ import annotations

import re

_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")


def terminal_safe(value: object) -> str:
    """Strip ANSI sequences and terminal control characters from text."""
    text = _ANSI_RE.sub("", str(value))
    return "".join(char if char >= " " and char != "\x7f" else " " for char in text)
