"""In-memory index of OpenCTI indicators and matching against watcher events.

Only simple STIX patterns are indexed: one or more equality comparisons joined
by OR, e.g. [ipv4-addr:value = '1.2.3.4'] or
[file:hashes.'SHA-256' = 'ab..'] OR [file:hashes.MD5 = 'cd..'].
Anything with AND, FOLLOWEDBY, MATCHES, LIKE, <, > ... is counted as
unsupported and skipped -- a wrong partial match would be worse than none.

Lookups are O(1) set/dict hits per observable, so the per-event cost stays a
few microseconds no matter how many indicators are loaded.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

OPENCTI_EXT = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"

_COMPARISON = re.compile(
    r"\[\s*([a-z0-9-]+):([A-Za-z0-9_.'-]+)\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]"
)
_UNSUPPORTED = re.compile(r"\b(AND|FOLLOWEDBY|MATCHES|LIKE|IN|ISSUBSET|ISSUPERSET|WITHIN|REPEATS|START|STOP)\b|!=|<|>")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_HASH_KIND = {"sha-256": "sha256", "sha256": "sha256", "sha-1": "sha1", "sha1": "sha1", "md5": "md5"}


def _norm_domain(v: str) -> str:
    return v.strip().lower().rstrip(".")


def parse_pattern(pattern: str) -> list[tuple[str, str]] | None:
    """Return [(kind, value), ...] for an indexable pattern, or None if unsupported."""
    if not pattern or _UNSUPPORTED.search(_strip_literals(pattern)):
        return None
    out: list[tuple[str, str]] = []
    for obj_type, prop, raw in _COMPARISON.findall(pattern):
        value = raw.replace("\\'", "'").replace("\\\\", "\\").strip()
        if not value:
            continue
        prop_l = prop.lower()
        if obj_type in ("ipv4-addr", "ipv6-addr") and prop_l == "value":
            out.append(("ip", value.lower()))
        elif obj_type == "domain-name" and prop_l == "value":
            out.append(("domain", _norm_domain(value)))
        elif obj_type == "url" and prop_l == "value":
            out.append(("url", value.strip()))
        elif obj_type == "file" and prop_l.startswith("hashes."):
            kind = _HASH_KIND.get(prop_l.split(".", 1)[1].strip("'").lower())
            if kind and _HEX.match(value):
                out.append((kind, value.lower()))
        else:
            return None  # a comparison we cannot evaluate -> skip whole indicator
    return out or None


def _strip_literals(pattern: str) -> str:
    """Pattern text with quoted literals removed, so keywords inside values don't count."""
    return re.sub(r"'(?:[^'\\]|\\.)*'", "''", pattern)


def _indicator_score(obj: dict[str, Any]) -> int | None:
    score = obj.get("x_opencti_score")
    if score is None:
        score = (obj.get("extensions") or {}).get(OPENCTI_EXT, {}).get("score")
    try:
        return int(score) if score is not None else None
    except (TypeError, ValueError):
        return None


def _parse_time(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def event_observables(event: dict[str, Any]) -> list[tuple[str, str]]:
    """Observable (kind, value) pairs carried by a normalized watcher event."""
    obs: list[tuple[str, str]] = []
    net = event.get("network") if isinstance(event.get("network"), dict) else None
    if net:
        for key in ("dest_ip", "src_ip"):
            ip = str(net.get(key) or "").strip().lower()
            if ip and ip not in ("0.0.0.0", "::"):
                obs.append(("ip", ip))
    q = event.get("query_name")
    if q:
        obs.append(("domain", _norm_domain(str(q))))
    host = event.get("http_host")
    if host:
        h = _norm_domain(str(host).split(":")[0])
        obs.append(("domain", h))
        target = str(event.get("http_target") or "/")
        obs.append(("url", f"http://{h}{target if target.startswith('/') else '/' + target}"))
    sha = event.get("sha256")
    if sha and _HEX.match(str(sha)) and len(str(sha)) == 64:
        obs.append(("sha256", str(sha).lower()))
    proc = event.get("process") if isinstance(event.get("process"), dict) else None
    if proc and proc.get("hash"):
        # Sysmon "SHA256=..,MD5=.." or a bare hex digest.
        for token in re.split(r"[,;\s]+", str(proc["hash"])):
            token = token.split("=", 1)[-1].strip()
            if _HEX.match(token):
                kind = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(token))
                if kind:
                    obs.append((kind, token.lower()))
    return obs


class IocStore:
    """Thread-safe indicator index (stream thread writes, watcher loop reads)."""

    def __init__(self, min_score: int = 0, max_indicators: int = 500_000) -> None:
        self._lock = threading.Lock()
        self._min_score = min_score
        self._max = max_indicators
        self._by_value: dict[tuple[str, str], set[str]] = {}
        self._networks: dict[str, list] = {}  # indicator id -> CIDR networks (rare)
        self._meta: dict[str, dict[str, Any]] = {}
        self.unsupported = 0
        self.rejected_full = 0

    # ── updates ─────────────────────────────────────────────────────
    def upsert(self, obj: dict[str, Any]) -> bool:
        """Index (or re-index) one STIX indicator. Returns True if it is now active."""
        ind_id = obj.get("id")
        if obj.get("type") != "indicator" or not ind_id:
            return False
        self.remove(ind_id)
        if obj.get("revoked") or obj.get("pattern_type", "stix") != "stix":
            return False
        valid_until = _parse_time(obj.get("valid_until"))
        if valid_until and valid_until <= datetime.now(timezone.utc):
            return False
        score = _indicator_score(obj)
        if score is not None and score < self._min_score:
            return False
        pairs = parse_pattern(str(obj.get("pattern", "")))
        if not pairs:
            self.unsupported += 1
            return False
        with self._lock:
            if len(self._meta) >= self._max:
                self.rejected_full += 1
                return False
            nets = []
            for kind, value in pairs:
                if kind == "ip" and "/" in value:
                    try:
                        net = ipaddress.ip_network(value, strict=False)
                    except ValueError:
                        continue
                    if net.num_addresses == 1:
                        self._by_value.setdefault(("ip", str(net.network_address)), set()).add(ind_id)
                    else:
                        nets.append(net)
                    continue
                self._by_value.setdefault((kind, value), set()).add(ind_id)
            if nets:
                self._networks[ind_id] = nets
            self._meta[ind_id] = {
                "id": ind_id,
                "name": obj.get("name") or obj.get("pattern", "")[:120],
                "pattern": obj.get("pattern", ""),
                "score": score,
                "valid_until": obj.get("valid_until"),
                "pairs": pairs,
            }
        return True

    def remove(self, ind_id: str) -> None:
        with self._lock:
            meta = self._meta.pop(ind_id, None)
            self._networks.pop(ind_id, None)
            if not meta:
                return
            for kind, value in meta["pairs"]:
                key = (kind, value)
                if kind == "ip" and "/" in value:
                    try:
                        key = ("ip", str(ipaddress.ip_network(value, strict=False).network_address))
                    except ValueError:
                        continue
                ids = self._by_value.get(key)
                if ids:
                    ids.discard(ind_id)
                    if not ids:
                        del self._by_value[key]

    # ── queries ─────────────────────────────────────────────────────
    def __len__(self) -> int:
        with self._lock:
            return len(self._meta)

    def match(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        observables = event_observables(event)
        if not observables:
            return []
        now = datetime.now(timezone.utc)
        hits: list[dict[str, Any]] = []
        seen: set[str] = set()
        with self._lock:
            if not self._meta:
                return []
            for kind, value in observables:
                ids = set(self._by_value.get((kind, value), ()))
                if kind == "ip" and self._networks:
                    try:
                        addr = ipaddress.ip_address(value)
                        for ind_id, nets in self._networks.items():
                            for net in nets:
                                if addr.version == net.version and addr in net:
                                    ids.add(ind_id)
                    except ValueError:
                        pass
                for ind_id in ids:
                    if ind_id in seen:
                        continue
                    meta = self._meta.get(ind_id)
                    if not meta:
                        continue
                    vu = _parse_time(meta.get("valid_until"))
                    if vu and vu <= now:
                        continue
                    seen.add(ind_id)
                    hits.append({"indicator_id": ind_id, "name": meta["name"], "pattern": meta["pattern"],
                                 "score": meta["score"], "observable_type": kind, "observable_value": value})
        return hits

    # ── persistence (survives restarts without a full stream replay) ─
    def save(self, path: Path) -> None:
        with self._lock:
            items = [{k: v for k, v in m.items() if k != "pairs"} for m in self._meta.values()]
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(items), encoding="utf-8")
        os.replace(tmp, path)

    def load(self, path: Path) -> int:
        try:
            items = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return 0
        n = 0
        for m in items if isinstance(items, list) else []:
            obj = {"type": "indicator", "id": m.get("id"), "pattern": m.get("pattern"), "name": m.get("name"),
                   "valid_until": m.get("valid_until"), "x_opencti_score": m.get("score")}
            n += bool(self.upsert(obj))
        return n
