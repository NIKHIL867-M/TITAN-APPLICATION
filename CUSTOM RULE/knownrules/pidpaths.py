"""Fill in full program paths for events that only carry a program name.

The Files and Network endpoints record which process did something by PID and
program name only; the Process endpoint records each process's full image path.
Public rules test full paths ("Image ends with \\Temp\\x.exe", "unless Image
starts with C:\\Windows\\System32\\"), so this module remembers PID -> path from
Process records and fills the path into a name-only view field.

Safety: a PID can be reused by a different program, so a remembered path is only
used when its file name equals the name the event itself carries. Memory is
bounded (oldest PIDs are forgotten first).
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from typing import Any

MAX_PIDS = 8192

# view field holding a program -> view field holding that program's PID
_PAIRS = (("image", "processid"), ("parentimage", "parentprocessid"))


def _basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _is_name_only(value: str) -> bool:
    return value[:1] == "\\" and "\\" not in value[1:] and "/" not in value


class PidPaths:
    def __init__(self, max_pids: int = MAX_PIDS) -> None:
        self._paths: OrderedDict[int, str] = OrderedDict()
        self._max = max_pids
        self._lock = threading.Lock()
        self.filled = 0

    def observe(self, event: dict[str, Any]) -> None:
        """Learn PID -> full path from a Process endpoint record (no-op for anything else)."""
        raw = event.get("raw")
        if not isinstance(raw, dict) or "canonical_path" not in raw:
            return
        self._remember(raw.get("pid"), raw.get("image_path_raw") or raw.get("canonical_path"))
        self._remember(raw.get("parent_pid"), raw.get("parent_canonical_path"))

    def _remember(self, pid: Any, path: Any) -> None:
        if not isinstance(pid, int) or pid <= 4 or not isinstance(path, str) or "\\" not in path:
            return
        with self._lock:
            self._paths[pid] = path
            self._paths.move_to_end(pid)
            while len(self._paths) > self._max:
                self._paths.popitem(last=False)

    def fill(self, view: dict[str, str], lower: dict[str, str]) -> None:
        """Replace name-only program fields with the remembered full path, in place."""
        for field, pid_field in _PAIRS:
            value = view.get(field, "")
            if not value or not _is_name_only(value):
                continue
            try:
                pid = int(view.get(pid_field) or 0)
            except ValueError:
                continue
            with self._lock:
                path = self._paths.get(pid)
            if path and _basename(path) == value[1:].lower():
                view[field] = path
                lower[field] = path.lower()
                self.filled += 1

    def __len__(self) -> int:
        return len(self._paths)
