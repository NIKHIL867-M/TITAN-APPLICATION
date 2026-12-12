"""Volume behaviours that no single-event rule can express (ransomware-style bursts).

One program doing many file operations of the same kind in a few seconds is the signal, not any one
file. This keeps a small sliding window per process id and reports a synthetic rule once per window
when a threshold is crossed:

  * many files renamed or created with the SAME uncommon extension          (encryption in progress)
  * many files whose extension changed on rename                            (bulk re-labelling)
  * very many files deleted                                                 (wiping / cleaning up)

Memory is bounded (MAX_PIDS processes x MAX_EVENTS each). Cost per event is a dict lookup and a deque
append; events that are not file create/rename/delete return immediately.
"""
from __future__ import annotations

import os
import time
from collections import OrderedDict, deque

from knownrules import model as m

WINDOW_S = 20.0
EXT_SAME_MIN = 20          # files given the same uncommon extension inside the window
EXT_CHANGED_MIN = 30       # files whose extension changed on rename inside the window
DELETE_MIN = 100           # files deleted inside the window
MAX_PIDS = 512
MAX_EVENTS = 400
REARM_S = 60.0             # the same burst is not reported again for this long

# Extensions that normal bulk work (copying photos, unzipping, building) produces in volume.
COMMON_EXT = frozenset("""txt log json xml csv md ini cfg conf yml yaml html htm css js ts map py pyc java class c cpp h hpp cs obj o
dll exe lib pdb jar png jpg jpeg gif bmp ico svg webp tif tiff mp3 mp4 wav avi mov mkv zip rar 7z gz tar cab msi msu
doc docx xls xlsx ppt pptx pdf tmp temp bak db dat bin lock part crdownload partial sql cache etl evtx mui nupkg whl""".split())

# Programs that legitimately rename or delete in bulk (updaters, sync clients, antivirus, package tools).
BENIGN_IMAGES = frozenset(("msmpeng.exe", "trustedinstaller.exe", "tiworker.exe", "msiexec.exe", "onedrive.exe", "dropbox.exe",
                           "searchindexer.exe", "svchost.exe", "git.exe", "node.exe", "npm.exe", "wuauclt.exe", "setup.exe",
                           "mpcmdrun.exe", "devenv.exe", "msbuild.exe", "dotnet.exe", "cl.exe", "link.exe", "cmake.exe"))


def _rule(rule_id: str, title: str, tags: tuple[str, ...], description: str) -> m.CompiledRule:
    leaf = m.Leaf(field="targetfilename", fn=lambda _v: True, text="volume behaviour")
    return m.CompiledRule(rule_id=rule_id, source="titan", pack="titan", title=title, level="high", severity="high",
                          predicate=leaf, event_types=("file.create",), description=description, tags=tags,
                          file="knownrules/bursts.py")


RULE_SAME_EXT = _rule("titan:burst-same-extension", "Many files given the same unusual extension in seconds (possible ransomware)",
                      ("attack.impact", "attack.t1486"),
                      "One program created or renamed many files so they share one uncommon extension within a few seconds, "
                      "which is what ransomware does while encrypting.")
RULE_EXT_CHANGED = _rule("titan:burst-extension-changed", "Many files had their extension changed in seconds (possible ransomware)",
                         ("attack.impact", "attack.t1486"),
                         "One program renamed many files to a different extension within a few seconds.")
RULE_MASS_DELETE = _rule("titan:burst-mass-delete", "Very many files deleted in seconds",
                         ("attack.impact", "attack.t1485"),
                         "One program deleted a large number of files within a few seconds.")


def _ext(path: str) -> str:
    return os.path.splitext(path.replace("\\", "/").rsplit("/", 1)[-1])[1].lstrip(".").lower()


class BurstDetector:
    def __init__(self) -> None:
        self._by_pid: OrderedDict[str, deque] = OrderedDict()
        self._armed_until: dict[tuple[str, str], float] = {}

    def observe(self, event: dict) -> list[tuple[m.CompiledRule, dict[str, str]]]:
        action = event.get("action")
        if action not in ("create", "rename", "delete"):
            return []
        proc = event.get("process") if isinstance(event.get("process"), dict) else {}
        pid = str(proc.get("pid") or "")
        image = str(proc.get("name") or "").lower()
        path = str(event.get("path") or "")
        if not pid or not path or image in BENIGN_IMAGES:
            return []
        now = time.monotonic()
        ev = self._by_pid.get(pid)
        if ev is None:
            ev = self._by_pid[pid] = deque(maxlen=MAX_EVENTS)
            if len(self._by_pid) > MAX_PIDS:
                self._by_pid.popitem(last=False)
        else:
            self._by_pid.move_to_end(pid)
        new_ext = _ext(path)
        old_ext = _ext(str(event.get("old_path") or "")) if action == "rename" else ""
        ev.append((now, action, new_ext, old_ext))
        while ev and now - ev[0][0] > WINDOW_S:
            ev.popleft()

        fired: list[m.CompiledRule] = []
        same = sum(1 for _t, a, e, _o in ev if a in ("create", "rename") and e == new_ext) if (
            action in ("create", "rename") and new_ext and new_ext not in COMMON_EXT) else 0
        if same >= EXT_SAME_MIN and self._arm(pid, "ext", now):
            fired.append(RULE_SAME_EXT)
        if action == "rename" and old_ext != new_ext:
            changed = sum(1 for _t, a, e, o in ev if a == "rename" and e != o)
            if changed >= EXT_CHANGED_MIN and self._arm(pid, "chg", now):
                fired.append(RULE_EXT_CHANGED)
        if action == "delete" and sum(1 for _t, a, _e, _o in ev if a == "delete") >= DELETE_MIN and self._arm(pid, "del", now):
            fired.append(RULE_MASS_DELETE)
        if not fired:
            return []
        view = {"image": image, "targetfilename": path, "processid": pid}
        return [(r, view) for r in fired]

    def _arm(self, pid: str, kind: str, now: float) -> bool:
        key = (pid, kind)
        if self._armed_until.get(key, 0.0) > now:
            return False
        if len(self._armed_until) > 5000:
            self._armed_until = {k: v for k, v in self._armed_until.items() if v > now}
        self._armed_until[key] = now + REARM_S
        return True
