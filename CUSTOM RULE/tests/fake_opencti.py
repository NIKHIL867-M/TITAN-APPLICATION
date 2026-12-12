"""A tiny stand-in for an OpenCTI platform, for tests and local demos.

Implements just the two endpoints the TITAN intel bridge uses:
  GET  /stream/<id>                               Live Stream (SSE)
  POST /taxii2/root/collections/<id>/objects/     TAXII Push ingestion

Run standalone:  python tests/fake_opencti.py [port]
then POST indicators to it with  /admin/indicator  (JSON body = STIX indicator).
"""
from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "test-token"


class FakeOpenCti:
    def __init__(self, port: int = 0) -> None:
        self.events: list[tuple[str, str, dict]] = []   # (id, name, data)
        self.pushed: list[dict] = []
        self.push_requests: list[dict] = []
        self.fail_pushes = 0
        self._new = threading.Condition()
        self._seq = 0
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _auth_ok(self) -> bool:
                if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                    self.send_response(401); self.send_header("Content-Length", "0"); self.end_headers()
                    return False
                return True

            def do_GET(self):
                if not self.path.startswith("/stream/") or not self._auth_ok():
                    if self.path.startswith("/stream/"):
                        return
                    self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers(); return
                last = self.headers.get("Last-Event-ID")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                try:
                    self.wfile.write(b"event: connected\ndata: {}\n\n"); self.wfile.flush()
                    idx = 0
                    if last:
                        ids = [e[0] for e in owner.events]
                        idx = ids.index(last) + 1 if last in ids else 0
                    while True:
                        with owner._new:
                            if idx >= len(owner.events):
                                owner._new.wait(timeout=1.0)
                            pending = owner.events[idx:]
                        if not pending:
                            self.wfile.write(f"event: heartbeat\ndata: {time.time()}\n\n".encode()); self.wfile.flush()
                            continue
                        for ev_id, name, data in pending:
                            payload = json.dumps({"version": "4", "type": name, "data": data})
                            self.wfile.write(f"id: {ev_id}\nevent: {name}\ndata: {payload}\n\n".encode())
                            idx += 1
                        self.wfile.flush()
                except (ConnectionError, OSError):
                    return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length)
                if self.path == "/admin/indicator":
                    owner.publish("create", json.loads(body))
                    self.send_response(204); self.send_header("Content-Length", "0"); self.end_headers(); return
                if not (self.path.startswith("/taxii2/root/collections/") and self.path.endswith("/objects/")):
                    self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers(); return
                if not self._auth_ok():
                    return
                if owner.fail_pushes > 0:
                    owner.fail_pushes -= 1
                    self.send_response(503); self.send_header("Content-Length", "0"); self.end_headers(); return
                envelope = json.loads(body)
                owner.push_requests.append({"content_type": self.headers.get("Content-Type"), "path": self.path})
                owner.pushed.extend(envelope.get("objects", []))
                resp = json.dumps({"id": "status-1", "status": "pending",
                                   "total_count": len(envelope.get("objects", []))}).encode()
                self.send_response(202)
                self.send_header("Content-Type", "application/taxii+json;version=2.1")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def publish(self, name: str, data: dict) -> str:
        with self._new:
            self._seq += 1
            ev_id = f"{1700000000000 + self._seq}-0"
            self.events.append((ev_id, name, data))
            self._new.notify_all()
        return ev_id

    def start(self) -> "FakeOpenCti":
        self._thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18080
    fake = FakeOpenCti(port).start()
    print(f"Fake OpenCTI on {fake.url}  token={TOKEN}  stream id: any  push collection: any", flush=True)
    out = sys.argv[2] if len(sys.argv) > 2 else None
    try:
        while True:
            time.sleep(2)
            if out:
                with open(out, "w", encoding="utf-8") as fh:
                    json.dump({"pushed": fake.pushed, "events": len(fake.events)}, fh)
    except KeyboardInterrupt:
        fake.stop()
