"""KnownRuleEngine: runs installed Sigma / Wazuh / TITAN-format rules on live events.

The watcher calls ``rules_for(event)`` once per event, exactly like the OpenCTI
bridge; hits go through the watcher's normal alert path as *quiet* alerts (no
toast, distinct colour in the GUI), because a known-rule match is context for
TITAN's behaviour view, not an alarm on its own.

Cost control:
- rules are indexed by event type; an event only meets rules for its type;
- each rule has anchor literals, and is skipped unless one occurs in the event;
- a cooldown per (rule, program) and a per-minute cap stop alert floods
  (suppressed matches are still counted and shown in the status file);
- compiling packs happens on a background thread, never blocking detection.
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections import Counter, OrderedDict, defaultdict
from pathlib import Path
from typing import Any

from knownrules import model as m
from knownrules import packs
from knownrules.bursts import BurstDetector
from knownrules.pidpaths import PidPaths
from knownrules.views import build_view

logger = logging.getLogger(__name__)

COOLDOWN_S = 1800.0            # same rule + same program: at most one alert per 30 min
MAX_ALERTS_PER_MINUTE = 60
MAX_CONTEXT_HITS_PER_MINUTE = 300      # cooldown-held matches still recorded for the incident join
SLOW_RULE_MS = 1.0             # a rule averaging more than this per event is switched off (listed in status)
HITS_FILE_MAX_BYTES = 2_000_000
_RELOAD_CHECK_S = 15.0
_STATUS_INTERVAL_S = 5.0
MEMO_MAX = 4096          # remembered answers for repeated events (bounded, oldest dropped first)


class _Index:
    """Rules for one event type, with the anchor pre-filter.

    Anchors are bucketed by their first three characters, so an event only
    tests the anchors that share a trigram with it (a few dozen, not thousands)."""

    def __init__(self, rules: list[m.CompiledRule]) -> None:
        self.always: list[m.CompiledRule] = [r for r in rules if not r.anchor_set]
        by_anchor: dict[str, list[m.CompiledRule]] = defaultdict(list)
        for r in rules:
            for a in r.anchor_set or ():
                by_anchor[a].append(r)
        self.by_anchor = dict(by_anchor)
        by_tri: dict[str, list[str]] = defaultdict(list)
        for a in self.by_anchor:
            by_tri[a[:3]].append(a)
        self.by_trigram = dict(by_tri)
        self.count = len(rules)

    def candidates(self, haystack: str) -> list[m.CompiledRule]:
        found: dict[str, m.CompiledRule] = {}
        by_tri, by_anchor = self.by_trigram, self.by_anchor
        for tri in {haystack[i:i + 3] for i in range(len(haystack) - 2)}:
            for anchor in by_tri.get(tri, ()):
                if anchor in haystack:
                    for r in by_anchor[anchor]:
                        found[r.rule_id] = r
        return [r for r in self.always if not r.disabled] + [r for r in found.values() if not r.disabled]


class KnownRuleEngine:
    def __init__(self, data_dir: Path, titan_root: Path | None = None) -> None:
        self.data_dir = Path(data_dir)
        self.root = packs.packs_dir(self.data_dir)
        root = Path(titan_root) if titan_root else self.data_dir.parent.parent
        self._self_prefix = str(root).lower().rstrip("\\") + "\\"
        self._index: dict[str, _Index] = {}
        self._rules_by_id: dict[str, m.CompiledRule] = {}
        self._signature: tuple = ()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._cooldown: dict[tuple[str, str], float] = {}
        self._minute_start = time.monotonic()
        self._minute_count = 0
        self._context_count = 0
        self._match_counts: Counter = Counter()
        self._pid_paths = PidPaths()
        self._bursts = BurstDetector()
        self._memo: OrderedDict = OrderedDict()
        self._key_fields: dict[str, tuple[str, ...] | None] = {}
        self.status: dict[str, Any] = {
            "state": "loading", "rules_loaded": 0, "files": 0, "by_source": {}, "by_pack": {},
            "by_event_type": {}, "rejected": {}, "matches": 0, "alerts": 0, "suppressed_cooldown": 0,
            "suppressed_rate": 0, "events_checked": 0, "rules_evaluated": 0, "eval_us_avg": 0.0,
            "last_reload_at": None, "reload_seconds": None, "last_error": None, "last_import": None,
            "top_rules": [], "rescued_from_drops": 0, "memo_hits": 0,
        }

    # ── lifecycle ────────────────────────────────────────────────────
    def start(self) -> None:
        for d in ("inbox", "user"):
            (self.root / d).mkdir(parents=True, exist_ok=True)
        t = threading.Thread(target=self._maintenance_loop, name="knownrules-maint", daemon=True)
        t.start()
        self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=5)
        self._write_status()

    def reload(self) -> None:
        started = time.monotonic()
        sig = packs.signature(self.data_dir)
        result = packs.compile_all(self.data_dir)
        by_type: dict[str, list[m.CompiledRule]] = defaultdict(list)
        for r in result.rules:
            for et in r.event_types:
                by_type[et].append(r)
        slow = _screen_slow_rules(result.rules)
        index = {et: _Index(rs) for et, rs in by_type.items()}
        # Per event type, the view fields some rule actually reads. Two events that agree on those fields
        # get the same answer, so only they form the memo key (a rule that searches every field, "*",
        # keeps them all). Ephemeral ports, PIDs and the like never split the key unless a rule reads them.
        used: dict[str, set[str]] = defaultdict(set)
        for r in result.rules:
            fields = m.fields_used(r.predicate)
            for et in r.event_types:
                used[et] |= fields
        key_fields = {et: (None if "*" in fs else tuple(sorted(fs))) for et, fs in used.items()}
        with self._lock:
            self._index = index
            self._memo.clear()
            self._key_fields = key_fields
            self._rules_by_id = {r.rule_id: r for r in result.rules}
            self._signature = sig
            self.status.update({
                "state": "ready", "rules_loaded": len(result.rules), "files": result.files,
                "by_source": dict(Counter(r.source for r in result.rules)),
                "by_pack": dict(Counter(r.pack for r in result.rules)),
                "by_event_type": {et: ix.count for et, ix in index.items()},
                "rejected": dict(Counter(r.kind for r in result.rejected)),
                "last_reload_at": _now_iso(), "reload_seconds": round(time.monotonic() - started, 2),
                "last_error": None, "disabled_slow": slow})
        logger.info("[knownrules] %d rules ready (%s) in %.1fs; %d not applicable/unsupported",
                    len(result.rules), self.status["by_source"], time.monotonic() - started,
                    len(result.rejected))

    def _maintenance_loop(self) -> None:
        try:
            self.reload()
        except Exception as exc:  # a bad pack must never stop the watcher
            logger.exception("[knownrules] load failed")
            self.status.update({"state": "error", "last_error": str(exc)})
        last_check = time.monotonic()
        while not self._stop.wait(_STATUS_INTERVAL_S):
            try:
                report = packs.drain_inbox(self.data_dir)
                if report is not None:
                    self.status["last_import"] = {k: report[k] for k in
                                                  ("imported_at", "loaded", "not_applicable", "unsupported", "invalid")}
                if report is not None or time.monotonic() - last_check >= _RELOAD_CHECK_S:
                    last_check = time.monotonic()
                    if packs.signature(self.data_dir) != self._signature:
                        self.reload()
            except Exception as exc:  # noqa: BLE001 -- maintenance must survive any bad pack or disk error
                logger.warning("[knownrules] maintenance error: %s", exc)
                self.status["last_error"] = str(exc)
            self._write_status()

    # ── matching ─────────────────────────────────────────────────────
    def match(self, event: dict[str, Any]) -> list[tuple[m.CompiledRule, dict[str, str]]]:
        """Every installed rule that matches this event (no cooldown/caps), plus any volume behaviour
        (ransomware-style bursts) this event completes."""
        extra = []
        if event.get("action") in ("create", "rename", "delete") and self._self_prefix not in str(event.get("path") or "").lower():
            extra = self._bursts.observe(event)
        hits = self._match_rules(event)
        return hits + extra if extra else hits

    def _match_rules(self, event: dict[str, Any]) -> list[tuple[m.CompiledRule, dict[str, str]]]:
        self._pid_paths.observe(event)
        index = self._index.get(event.get("event_type", ""))
        if index is None:
            return []
        built = build_view(event)
        if built is None:
            return []
        view, lower = built
        self._pid_paths.fill(view, lower)
        if self._is_self(lower) or _benign_artefact(lower):
            return []
        # Repeats: the exact same program/command/user seen again gets the same answer, so remember it
        # (89% of real process starts are repeats). The key leaves out PIDs, which differ every time,
        # unless some rule actually reads them. Disabled rules are re-filtered on every use.
        key = self._memo_key(event.get("event_type", ""), view)
        with self._lock:
            memo = self._memo.get(key)
            if memo is not None:
                self._memo.move_to_end(key)
                memo[1] += 1
        st = self.status
        if memo is not None:
            st["events_checked"] += 1
            st["memo_hits"] += 1
            return [(r, view) for r in memo[0] if not r.disabled]
        started = time.perf_counter()
        haystack = "\x00".join(lower.values())
        candidates = index.candidates(haystack)
        hits = []
        for r in candidates:
            t0 = time.perf_counter()
            if m.evaluate(r.predicate, view, lower):
                hits.append((r, view))
            self._account(r, time.perf_counter() - t0)
        elapsed = (time.perf_counter() - started) * 1e6
        with self._lock:
            self._memo[key] = [[r for r, _ in hits], 1]
            while len(self._memo) > MEMO_MAX:
                self._memo.popitem(last=False)
        st["events_checked"] += 1
        st["rules_evaluated"] += len(candidates)
        st["eval_us_avg"] = round(st["eval_us_avg"] * 0.99 + elapsed * 0.01, 1)
        return hits

    def _account(self, rule: m.CompiledRule, seconds: float) -> None:
        """Adaptive CPU guard: a rule averaging over SLOW_RULE_MS after 50 runs is switched off and listed."""
        rule.runs += 1
        rule.cost_s += seconds
        if rule.runs >= 50 and rule.cost_s / rule.runs * 1000 > SLOW_RULE_MS and not rule.disabled:
            rule.disabled = True
            self.status.setdefault("disabled_slow", []).append(
                {"rule_id": rule.rule_id, "title": rule.title, "avg_ms": round(rule.cost_s / rule.runs * 1000, 2)})
            logger.warning("[knownrules] disabled slow rule %s (%.1f ms/event)", rule.rule_id,
                           rule.cost_s / rule.runs * 1000)

    def _memo_key(self, event_type: str, view: dict[str, str]) -> tuple:
        fields = self._key_fields.get(event_type)
        if fields is None:
            return (event_type, tuple(sorted(view.items())))
        return (event_type, tuple(view.get(f, "") for f in fields))

    def _is_self(self, lower: dict[str, str]) -> bool:
        """TITAN's own programs and helper scripts are not what the user wants rules on."""
        image = lower.get("image", "")
        return image.startswith(self._self_prefix) or self._self_prefix in lower.get("commandline", "")

    def rules_for(self, event: dict[str, Any], rescued: bool = False) -> list[tuple[dict, dict]]:
        """(synthetic rule record, annotated event) pairs, after cooldown and rate cap."""
        if not self._index:
            return []
        raw = event.get("raw")
        rescued = rescued or (isinstance(raw, dict) and raw.get("rescued_from_drop") is True)
        hits = self.match(event)
        if not hits:
            return []
        now = time.monotonic()
        out = []
        context_only = []
        identity = _match_key(event)
        has_identity = bool(identity.get("content_hash") or (identity.get("session_id") and identity.get("record_id")))
        with self._lock:
            if now - self._minute_start >= 60:
                self._minute_start, self._minute_count, self._context_count = now, 0, 0
            if len(self._cooldown) > 20_000:
                self._cooldown = {k: v for k, v in self._cooldown.items() if v > now}
            for rule, view in hits:
                self.status["matches"] += 1
                self._match_counts[rule.rule_id] += 1
                # Who/what the alert is about. Never the script block id: it is unique per script, so
                # every interactive command would alert again. Script file, else one per rule.
                actor = (view.get("image", "") or view.get("path", "") or view.get("servicename", "")
                         or view.get("threatname", ""))
                key = (rule.rule_id, actor.lower())
                held = None
                if self._cooldown.get(key, 0.0) > now:
                    held = "suppressed_cooldown"
                elif self._minute_count >= MAX_ALERTS_PER_MINUTE:
                    held = "suppressed_rate"
                if held:
                    self.status[held] += 1
                    # No alert -- but the incident view still needs to know this exact native record
                    # matched (e.g. WMI saw the start first and took the alert). Bounded per minute.
                    if has_identity and self._context_count < MAX_CONTEXT_HITS_PER_MINUTE:
                        self._context_count += 1
                        context_only.append((rule, view))
                    continue
                self._cooldown[key] = now + COOLDOWN_S
                self._minute_count += 1
                self.status["alerts"] += 1
                if rescued:
                    self.status["rescued_from_drops"] += 1
                out.append(self._alert_pair(rule, view, event, rescued))
        for record, annotated in out:
            self._append_hit(annotated["known_rule"], annotated)
        for rule, view in context_only:
            _, annotated = self._alert_pair(rule, view, event, rescued)
            self._append_hit(annotated["known_rule"], annotated, alerted=False)
        return out

    def _alert_pair(self, rule: m.CompiledRule, view: dict, event: dict, rescued: bool) -> tuple[dict, dict]:
        title = re.sub(r"\$\(([^)]+)\)", lambda mt: view.get(mt.group(1).split(".")[-1].lower(), "?"), rule.title)
        info = {"rule_id": rule.rule_id, "source": rule.source, "pack": rule.pack, "title": title,
                "level": rule.level, "tags": list(rule.tags), "file": rule.file,
                "description": rule.description[:600], "references": list(rule.references[:5]),
                "notes": rule.notes, "matched_fields": _matched_fields(rule.predicate, view),
                "rescued_from_drop": rescued, "match_key": _match_key(event)}
        annotated = dict(event)
        annotated["known_rule"] = info
        label = {"sigma": "Sigma", "wazuh": "Wazuh", "titan": "Imported"}.get(rule.source, rule.source)
        record = {
            "id": rule.rule_id,
            "rule_text": f"[{label}] {title}",
            "quiet": True,
            "alert_extra": {"rule_source": rule.source, "rule_level": rule.level, "rule_pack": rule.pack,
                            "rule_tags": list(rule.tags), "match_key": info["match_key"],
                            "rescued_from_drop": rescued},
            "ir": {"ir": {"severity": rule.severity, "conditions": [], "response_actions": [],
                          "suggested_action": [], "suggested_action_reason": ""},
                   "explanation": {"source": f"{label} rule ({rule.pack} pack)", "rule_file": rule.file,
                                   "level": rule.level, "notes": rule.notes}},
        }
        return record, annotated

    # ── outputs ──────────────────────────────────────────────────────
    def _append_hit(self, info: dict, event: dict, alerted: bool = True) -> None:
        path = self.data_dir / "known_rule_hits.jsonl"
        rule = self._rules_by_id.get(info["rule_id"])
        line = json.dumps({"t": _now_iso(), "event_type": event.get("event_type"),
                           "severity": rule.severity if rule else "medium", "alerted": alerted,
                           **{k: info[k] for k in ("rule_id", "source", "title", "level", "tags",
                                                   "match_key", "rescued_from_drop")}}, default=str) + "\n"
        try:
            if path.exists() and path.stat().st_size > HITS_FILE_MAX_BYTES:
                os.replace(path, path.with_name("known_rule_hits.1.jsonl"))
            with open(path, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError as exc:
            logger.debug("[knownrules] hit write failed: %s", exc)

    def _write_status(self) -> None:
        with self._lock:
            self.status["top_rules"] = [{"rule_id": rid, "title": self._rules_by_id[rid].title if rid in
                                         self._rules_by_id else rid, "matches": n}
                                        for rid, n in self._match_counts.most_common(10)]
            self.status["paths_filled_by_pid"] = self._pid_paths.filled
            self.status["memo_size"] = len(self._memo)
            self.status["updated_at"] = _now_iso()
            payload = json.dumps(self.status, indent=1, default=str)
        path = self.data_dir / "known_rules_status.json"
        try:
            tmp = path.with_suffix(".tmp")
            tmp.write_text(payload, encoding="utf-8")
            os.replace(tmp, path)
        except OSError:
            pass


_SYNTHETIC = ("powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand "
              + "JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0ACAAUwB5AHMAdABlAG0ALgBOAGUAdAAu" * 22
              + r" C:\Users\Public\Documents\x`y`z (a) [b] {c} & | ^ ; 'q' %TEMP% $env:APPDATA")


def _screen_slow_rules(rules: list[m.CompiledRule]) -> list[dict]:
    """Load-time CPU check: time each rule on a long, awkward command line. A rule that needs more
    than SLOW_RULE_MS there would be a burden on every busy event, so it starts switched off."""
    out = []
    for r in rules:
        fields = {f for f in m.fields_of(r.predicate) if f != "*"} or {"commandline"}
        view = {f: _SYNTHETIC for f in fields}
        lower = {f: _SYNTHETIC.lower() for f in fields}
        t0 = time.perf_counter()
        m.evaluate(r.predicate, view, lower)
        cost_ms = (time.perf_counter() - t0) * 1000
        if cost_ms > SLOW_RULE_MS:
            r.disabled = True
            out.append({"rule_id": r.rule_id, "title": r.title, "avg_ms": round(cost_ms, 2),
                        "reason": "too slow for live use (load-time check)"})
    return out


def _matched_fields(predicate, view: dict[str, str]) -> dict[str, str]:
    """The event fields the rule looked at, with their values (shortened), for the evidence view."""
    out = {}
    for f in sorted(m.fields_of(predicate)):
        if f != "*" and view.get(f):
            v = view[f]
            out[f] = v if len(v) <= 300 else v[:300] + "..."
    return out


_PS_POLICY_TEST = re.compile(r"\\__psscriptpolicytest_[^\\]+\.ps1$")


def _benign_artefact(lower: dict[str, str]) -> bool:
    r"""Files Windows itself writes on every program start, which some community rules read as attacks.
    Narrow on purpose: one exact artefact from its one real creator. Today: PowerShell's execution-policy
    probe (Temp\__PSScriptPolicyTest_<random>.ps1), written on every PowerShell start."""
    target = lower.get("targetfilename", "")
    return (bool(target) and lower.get("image", "").endswith(("\\powershell.exe", "\\pwsh.exe"))
            and _PS_POLICY_TEST.search(target) is not None)


def _match_key(event: dict) -> dict[str, Any]:
    """Identity of the native record behind this event, so the GUI can find it in a Correlator incident."""
    raw = event.get("raw") if isinstance(event.get("raw"), dict) else {}
    proc = event.get("process") if isinstance(event.get("process"), dict) else {}
    # The Process endpoint writes "session_id" twice per line: the record identity ("process-<pid>-<ms>")
    # and later the Windows logon session (an int). JSON parsers keep the last, the Correlator keeps the
    # first, so only a string session is the record identity; otherwise the content hash does the join.
    session = raw.get("session_id")
    return {"session_id": session if isinstance(session, str) else None, "record_id": raw.get("record_id"),
            "content_hash": raw.get("content_hash"), "t_unix_ms": raw.get("t_unix_ms"),
            "pid": proc.get("pid"), "process": proc.get("name")}


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())
