"""IntelBridge -- the only object the watcher talks to.

Threads (both idle-cheap; nothing runs when the bridge is disabled):
  intel-stream   OpenCTI Live Stream -> IocStore. Reconnects with backoff and
                 resumes from the last event id (persisted), so a restart or a
                 network drop replays what was missed instead of losing it.
  intel-push     Tails alerts.jsonl (cursor persisted, follows rotation into
                 alerts.1.jsonl), converts new alerts to STIX and pushes them to
                 the TAXII Push collection in batches. On failure the cursor does
                 not advance, so nothing is skipped -- it is retried with backoff.

Status for the GUI is written to data/intel_status.json every few seconds.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from intel.ioc_store import IocStore
from intel.opencti import OpenCtiClient
from intel.settings import IntelSettings
from intel.stix_out import alert_to_objects

logger = logging.getLogger(__name__)

_STATUS_INTERVAL_S = 3.0
_SNAPSHOT_INTERVAL_S = 30.0
_PUSH_POLL_S = 5.0
_PUSH_BATCH_ALERTS = 50
_MAX_BACKOFF_S = 60.0


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


class IntelBridge:
    def __init__(self, settings: IntelSettings, data_dir: Path, client: OpenCtiClient | None = None) -> None:
        self.settings = settings
        self.data_dir = data_dir
        self.state_dir = data_dir / "intel"
        self.status_path = data_dir / "intel_status.json"
        self.alerts_file = data_dir / "alerts.jsonl"
        self.client = client or OpenCtiClient(settings.opencti_url, settings.opencti_token,
                                              settings.opencti_verify_tls)
        self.store = IocStore(settings.opencti_min_score, settings.opencti_max_indicators)
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._cooldown: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()
        self.status: dict[str, Any] = {
            "enabled": True, "inbound_enabled": settings.inbound_enabled,
            "outbound_enabled": settings.outbound_enabled, "opencti_url": settings.opencti_url,
            "stream_state": "disabled" if not settings.inbound_enabled else "starting",
            "push_state": "disabled" if not settings.outbound_enabled else "starting",
            "indicators": 0, "stream_events": 0, "last_stream_event_at": None, "last_event_id": None,
            "matches": 0, "alerts_pushed": 0, "objects_pushed": 0, "push_batches": 0,
            "last_push_at": None, "last_error": None, "unsupported_patterns": 0,
        }

    @classmethod
    def from_env(cls, data_dir: Path) -> IntelBridge | None:
        settings = IntelSettings()
        if not settings.enabled:
            return None
        return cls(settings, data_dir)

    # ── lifecycle ───────────────────────────────────────────────────
    def start(self) -> None:
        loaded = self.store.load(self.state_dir / "indicators.json")
        if loaded:
            logger.info("[intel] Restored %d indicators from local cache", loaded)
        self.status["last_event_id"] = _read_json(self.state_dir / "stream_cursor.json").get("last_event_id")
        if self.settings.inbound_enabled:
            self._spawn("intel-stream", self._stream_loop)
        if self.settings.outbound_enabled:
            self._spawn("intel-push", self._push_loop)
        self._spawn("intel-status", self._status_loop)
        logger.info("[intel] OpenCTI bridge started (inbound=%s outbound=%s) -> %s",
                    self.settings.inbound_enabled, self.settings.outbound_enabled, self.settings.opencti_url)

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=5.0)
        self._save_snapshot()
        self.status["stream_state"] = "stopped" if self.settings.inbound_enabled else "disabled"
        self.status["push_state"] = "stopped" if self.settings.outbound_enabled else "disabled"
        self._write_status()

    def _spawn(self, name: str, target) -> None:
        t = threading.Thread(target=target, name=name, daemon=True)
        t.start()
        self._threads.append(t)

    # ── watcher hook (hot path) ─────────────────────────────────────
    def rules_for(self, event: dict[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        """(synthetic rule record, annotated event) pairs for indicator hits on this event.

        The watcher feeds these through its normal _process_event path, so an
        OpenCTI match gets the same evidence, dry-run safety and alert as any
        custom rule. A cooldown per (indicator, process) prevents alert storms
        from one chatty connection.
        """
        hits = self.store.match(event)
        if not hits:
            return []
        proc = event.get("process") if isinstance(event.get("process"), dict) else {}
        actor = f"{proc.get('name', '')}:{proc.get('pid', '')}"
        now = time.monotonic()
        fresh = []
        with self._lock:
            if len(self._cooldown) > 10_000:
                self._cooldown = {k: v for k, v in self._cooldown.items() if v > now}
            for hit in hits:
                key = (hit["indicator_id"], actor)
                if self._cooldown.get(key, 0.0) > now:
                    continue
                self._cooldown[key] = now + self.settings.opencti_alert_cooldown_s
                fresh.append(hit)
            self.status["matches"] += len(fresh)
        out = []
        for hit in fresh:
            score = hit.get("score")
            severity = "high" if (score or 0) >= 80 else "medium" if (score or 50) >= 50 else "low"
            annotated = dict(event)
            annotated["threat_intel"] = [hit]
            record = {
                "id": f"opencti:{hit['indicator_id']}",
                "rule_text": f"OpenCTI indicator matched: {hit['name']} "
                             f"({hit['observable_type']} {hit['observable_value']})",
                "ir": {"ir": {"severity": severity, "conditions": [], "response_actions": [],
                              "suggested_action": [], "suggested_action_reason": ""},
                       "explanation": {"source": "OpenCTI live stream", "pattern": hit["pattern"],
                                       "score": score}},
            }
            out.append((record, annotated))
        return out

    # ── inbound ─────────────────────────────────────────────────────
    def _stream_loop(self) -> None:
        backoff = 2.0
        last_snapshot = time.monotonic()
        while not self._stop.is_set():
            try:
                self.status["stream_state"] = "connecting"
                for name, ev_id, payload in self.client.stream(self.settings.opencti_stream_id,
                                                               self.status["last_event_id"], self._stop):
                    backoff = 2.0
                    self.status["stream_state"] = "connected"
                    self._handle_stream_event(name, ev_id, payload)
                    if time.monotonic() - last_snapshot >= _SNAPSHOT_INTERVAL_S:
                        self._save_snapshot()
                        last_snapshot = time.monotonic()
                if self._stop.is_set():
                    break
                self.status["stream_state"] = "reconnecting"
            except Exception as exc:  # network, HTTP, parse -- never kill the watcher
                self.status["stream_state"] = "error"
                self.status["last_error"] = f"stream: {exc}"
                logger.warning("[intel] Live stream error (retry in %.0fs): %s", backoff, exc)
            if self._stop.wait(backoff):
                break
            backoff = min(_MAX_BACKOFF_S, backoff * 2)

    def _handle_stream_event(self, name: str, ev_id: str | None, payload: dict[str, Any] | None) -> None:
        if name in ("create", "update", "merge", "delete") and payload:
            obj = payload.get("data") if isinstance(payload.get("data"), dict) else None
            if obj and obj.get("type") == "indicator":
                if name == "delete":
                    self.store.remove(obj.get("id", ""))
                else:
                    self.store.upsert(obj)
                self.status["indicators"] = len(self.store)
                self.status["unsupported_patterns"] = self.store.unsupported
            self.status["stream_events"] += 1
            self.status["last_stream_event_at"] = _now_iso()
        elif name == "heartbeat":
            self.status["last_heartbeat_at"] = _now_iso()
        if ev_id:
            self.status["last_event_id"] = ev_id

    def _save_snapshot(self) -> None:
        if not self.settings.inbound_enabled:
            return
        try:
            self.store.save(self.state_dir / "indicators.json")
            _write_json(self.state_dir / "stream_cursor.json", {"last_event_id": self.status["last_event_id"]})
        except OSError as exc:
            logger.warning("[intel] Could not save indicator snapshot: %s", exc)

    # ── outbound ────────────────────────────────────────────────────
    def _push_loop(self) -> None:
        cursor_path = self.state_dir / "push_cursor.json"
        cursor = _read_json(cursor_path)
        if not cursor:  # first run: start from "now", don't flood OpenCTI with history
            cursor = self._end_cursor()
            _write_json(cursor_path, cursor)
        backoff = _PUSH_POLL_S
        self.status["push_state"] = "idle"
        while not self._stop.wait(backoff):
            try:
                new_cursor, alerts = self._read_new_alerts(cursor)
                objects, pushed_alerts = [], 0
                for alert in alerts:
                    event = self._alert_event(alert)
                    objs = alert_to_objects(alert, event, self.settings.opencti_push_scope)
                    if objs:
                        objects.extend(objs)
                        pushed_alerts += 1
                if objects:
                    self.status["push_state"] = "sending"
                    self.client.push_objects(self.settings.opencti_push_collection_id, _dedupe(objects))
                    self.status["alerts_pushed"] += pushed_alerts
                    self.status["objects_pushed"] += len(objects)
                    self.status["push_batches"] += 1
                    self.status["last_push_at"] = _now_iso()
                cursor = new_cursor
                _write_json(cursor_path, cursor)
                self.status["push_state"] = "idle"
                backoff = _PUSH_POLL_S
            except Exception as exc:  # cursor not advanced -> retried, nothing skipped
                self.status["push_state"] = "error"
                self.status["last_error"] = f"push: {exc}"
                logger.warning("[intel] Push failed (retry in %.0fs): %s", backoff, exc)
                backoff = min(_MAX_BACKOFF_S, backoff * 2)

    def _end_cursor(self) -> dict[str, Any]:
        try:
            st = os.stat(self.alerts_file)
            return {"file_id": st.st_ino, "offset": st.st_size}
        except OSError:
            return {"file_id": None, "offset": 0}

    def _read_new_alerts(self, cursor: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Read whole new lines after cursor; follow one rotation (alerts.jsonl -> alerts.1.jsonl)."""
        alerts: list[dict[str, Any]] = []
        try:
            st = os.stat(self.alerts_file)
        except OSError:
            return cursor, alerts
        file_id, offset = cursor.get("file_id"), int(cursor.get("offset") or 0)
        if file_id is not None and file_id != st.st_ino:
            rotated = self.alerts_file.with_name("alerts.1.jsonl")
            try:
                if os.stat(rotated).st_ino == file_id:
                    alerts.extend(self._read_lines(rotated, offset, 10**9)[1])  # finish it whole: <= 5 MB
            except OSError:
                pass
            offset = 0
        elif offset > st.st_size:  # truncated / replaced in place
            offset = 0
        room = max(0, _PUSH_BATCH_ALERTS - len(alerts))
        new_offset, more = self._read_lines(self.alerts_file, offset, room)
        alerts.extend(more)
        return {"file_id": st.st_ino, "offset": new_offset}, alerts

    @staticmethod
    def _read_lines(path: Path, offset: int, limit: int) -> tuple[int, list[dict[str, Any]]]:
        out: list[dict[str, Any]] = []
        with open(path, "rb") as fh:
            fh.seek(offset)
            while len(out) < limit:
                line = fh.readline()
                if not line or not line.endswith(b"\n"):
                    break  # partial line still being written -> next poll
                offset = fh.tell()
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    out.append(rec)
        return offset, out

    @staticmethod
    def _alert_event(alert: dict[str, Any]) -> dict[str, Any]:
        path = alert.get("evidence_path")
        if not path:
            return {}
        ev = _read_json(Path(path))
        raw = ev.get("raw_event")
        return raw if isinstance(raw, dict) else {}

    # ── status ──────────────────────────────────────────────────────
    def _status_loop(self) -> None:
        while not self._stop.wait(_STATUS_INTERVAL_S):
            self._write_status()

    def _write_status(self) -> None:
        self.status["indicators"] = len(self.store)
        self.status["updated_at"] = _now_iso()
        try:
            _write_json(self.status_path, self.status)
        except OSError:
            pass


def _dedupe(objects: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for obj in objects:
        seen[obj["id"]] = obj
    return list(seen.values())
