"""Minimal OpenCTI HTTP client (standard library only -- no pycti / RabbitMQ).

  stream()       Live Stream, Server-Sent Events: GET /stream/<id>
                 events: connected, create, update, delete, merge, heartbeat
                 (STIX object at data.data); resumes with Last-Event-ID.
  push_objects() TAXII 2.1 Push ingestion:
                 POST /taxii2/root/collections/<id>/objects/
"""
from __future__ import annotations

import json
import ssl
import threading
import urllib.error
import urllib.request
from typing import Any, Iterator

TAXII_CT = "application/taxii+json;version=2.1"


class OpenCtiError(RuntimeError):
    pass


class OpenCtiClient:
    def __init__(self, base_url: str, token: str, verify_tls: bool = True, timeout_s: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token
        self._timeout = timeout_s
        self._ctx = None
        if self.base_url.startswith("https") and not verify_tls:
            self._ctx = ssl._create_unverified_context()  # lab instances with self-signed certs

    def _request(self, url: str, method: str = "GET", body: bytes | None = None,
                 headers: dict[str, str] | None = None, timeout: float | None = None):
        req = urllib.request.Request(url, data=body, method=method)
        req.add_header("Authorization", f"Bearer {self._token}")
        req.add_header("User-Agent", "TITAN-Endpoint-IntelBridge/1.0")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        return urllib.request.urlopen(req, timeout=timeout or self._timeout, context=self._ctx)

    # ── inbound ─────────────────────────────────────────────────────
    def stream(self, stream_id: str, last_event_id: str | None,
               stop: threading.Event) -> Iterator[tuple[str, str | None, dict[str, Any] | None]]:
        """Yield (event_name, event_id, payload) until the connection ends or stop is set.

        The read timeout is longer than OpenCTI's 5 s heartbeat, so a silent dead
        connection raises instead of hanging forever.
        """
        headers = {"Accept": "text/event-stream", "Cache-Control": "no-cache"}
        if last_event_id:
            headers["Last-Event-ID"] = last_event_id
        url = f"{self.base_url}/stream/{stream_id}"
        try:
            resp = self._request(url, headers=headers, timeout=60.0)
        except urllib.error.HTTPError as exc:
            raise OpenCtiError(f"stream HTTP {exc.code}: {exc.reason}") from exc
        with resp:
            name, ev_id, data_lines = "message", None, []
            for raw in resp:
                if stop.is_set():
                    return
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line:  # dispatch
                    if data_lines or name != "message":
                        payload = None
                        text = "\n".join(data_lines)
                        if text:
                            try:
                                payload = json.loads(text)
                            except ValueError:
                                payload = {"raw": text}
                        yield name, ev_id, payload if isinstance(payload, dict) else {"raw": payload}
                    name, ev_id, data_lines = "message", None, []
                    continue
                if line.startswith(":"):
                    continue
                field, _, value = line.partition(":")
                value = value[1:] if value.startswith(" ") else value
                if field == "event":
                    name = value
                elif field == "id":
                    ev_id = value
                elif field == "data":
                    data_lines.append(value)

    # ── outbound ────────────────────────────────────────────────────
    def push_objects(self, collection_id: str, objects: list[dict[str, Any]]) -> dict[str, Any]:
        if not objects:
            return {"status": "skipped", "reason": "no objects"}
        body = json.dumps({"objects": objects}).encode("utf-8")
        url = f"{self.base_url}/taxii2/root/collections/{collection_id}/objects/"
        try:
            with self._request(url, "POST", body, {"Content-Type": TAXII_CT, "Accept": TAXII_CT}) as resp:
                text = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300] if exc.fp else ""
            raise OpenCtiError(f"push HTTP {exc.code}: {detail or exc.reason}") from exc
        try:
            return json.loads(text) if text else {}
        except ValueError:
            return {"raw": text[:300]}
