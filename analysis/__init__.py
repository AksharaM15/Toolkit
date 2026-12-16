"""Workstation forensic analysis modules for timelines, diffs, and cross-artifact correlation."""

from .correlate import correlate_findings
from .diff import diff_snapshots
from .timeline import build_timeline

__all__ = [
    "build_timeline",
    "diff_snapshots",
    "correlate_findings",
]
