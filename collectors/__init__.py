"""Host artifact collectors for persistence mechanisms, logs/files, and packages."""

from .logs_and_files import collect_logs_and_files
from .packages import collect_packages
from .persistence import collect_persistence

__all__ = [
    "collect_persistence",
    "collect_logs_and_files",
    "collect_packages",
]
