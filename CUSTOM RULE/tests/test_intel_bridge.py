"""TITAN <-> OpenCTI live bridge: pattern parsing, matching, live stream, push."""
from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from intel.bridge import IntelBridge
from intel.ioc_store import IocStore, event_observables, parse_pattern
from intel.opencti import OpenCtiClient
from intel.settings import IntelSettings
from intel.stix_out import alert_to_objects
from tests.fake_opencti import TOKEN, FakeOpenCti

SHA = "a" * 64


def _ind(i: str, pattern: str, **kw) -> dict:
    return {"type": "indicator", "id": f"indicator--{i}", "pattern": pattern, "pattern_type": "stix",
            "name": f"ind {i}", **kw}


def _wait(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


# ── patterns ─────────────────────────────────────────────────────────
@pytest.mark.parametrize("pattern,expected", [
    ("[ipv4-addr:value = '1.2.3.4']", [("ip", "1.2.3.4")]),
    ("[domain-name:value = 'Evil.Example.']", [("domain", "evil.example")]),
    ("[url:value = 'http://x.test/a']", [("url", "http://x.test/a")]),
    (f"[file:hashes.'SHA-256' = '{SHA.upper()}']", [("sha256", SHA)]),
    ("[file:hashes.MD5 = '" + "b" * 32 + "'] OR [ipv6-addr:value = '2001:db8::1']",
     [("md5", "b" * 32), ("ip", "2001:db8::1")]),
    ("[domain-name:value = 'and.or.example']", [("domain", "and.or.example")]),  # keyword inside literal
])
def test_parse_supported_patterns(pattern, expected):
    assert parse_pattern(pattern) == expected


@pytest.mark.parametrize("pattern", [
    "[ipv4-addr:value = '1.2.3.4' AND network-traffic:dst_port = 443]",
    "[domain-name:value MATCHES '^evil']",
    "[process:name = 'x.exe']",
    "[ipv4-addr:value != '1.2.3.4']",
    "",
])
def test_parse_rejects_what_it_cannot_evaluate(pattern):
    assert parse_pattern(pattern) is None


# ── store ────────────────────────────────────────────────────────────
def test_store_matches_event_observables_and_honours_lifecycle():
    store = IocStore(min_score=40)
    assert store.upsert(_ind("1", "[ipv4-addr:value = '203.0.113.9']", x_opencti_score=90))
    assert store.upsert(_ind("2", "[domain-name:value = 'bad.test']"))
    assert store.upsert(_ind("3", f"[file:hashes.'SHA-256' = '{SHA}']"))
    assert store.upsert(_ind("4", "[ipv4-addr:value = '198.51.100.0/24']"))
    assert not store.upsert(_ind("5", "[ipv4-addr:value = '9.9.9.9']", x_opencti_score=10))  # below min score
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    assert not store.upsert(_ind("6", "[ipv4-addr:value = '8.8.8.8']", valid_until=past))   # expired
    assert not store.upsert(_ind("7", "[ipv4-addr:value = '7.7.7.7']", revoked=True))

    net_event = {"network": {"dest_ip": "203.0.113.9", "src_ip": "10.0.0.2"}, "process": {"name": "x.exe"}}
    assert [h["indicator_id"] for h in store.match(net_event)] == ["indicator--1"]
    assert store.match({"query_name": "BAD.test."})[0]["indicator_id"] == "indicator--2"
    assert store.match({"sha256": SHA})[0]["indicator_id"] == "indicator--3"
    assert store.match({"network": {"dest_ip": "198.51.100.77"}})[0]["indicator_id"] == "indicator--4"
    assert store.match({"network": {"dest_ip": "1.1.1.1"}}) == []

    store.remove("indicator--1")
    assert store.match(net_event) == []
    assert len(store) == 3


def test_store_snapshot_round_trip(tmp_path):
    store = IocStore()
    store.upsert(_ind("1", "[domain-name:value = 'bad.test']", x_opencti_score=70))
    store.save(tmp_path / "ind.json")
    other = IocStore()
    assert other.load(tmp_path / "ind.json") == 1
    assert other.match({"query_name": "bad.test"})[0]["score"] == 70


def test_event_observables_cover_titan_event_shapes():
    obs = event_observables({"http_host": "Site.test:8080", "http_target": "/p?q=1",
                             "process": {"hash": "SHA256=" + SHA.upper() + ",MD5=" + "c" * 32}})
    assert ("domain", "site.test") in obs and ("url", "http://site.test/p?q=1") in obs
    assert ("sha256", SHA) in obs and ("md5", "c" * 32) in obs


# ── outbound conversion ──────────────────────────────────────────────
def test_alert_to_objects_sighting_scope_and_determinism():
    alert = {"id": "al-1", "fired_at": "2026-12-10T12:00:00+00:00", "rule_text": "r", "severity": "high"}
    hit = {"indicator_id": "indicator--1", "observable_type": "ip", "observable_value": "203.0.113.9"}
    event = {"event_type": "network.connect", "network": {"dest_ip": "203.0.113.9"},
             "process": {"name": "x.exe"}, "threat_intel": [hit]}
    objs = alert_to_objects(alert, event)
    types = sorted(o["type"] for o in objs)
    assert types == ["identity", "ipv4-addr", "observed-data", "sighting"]
    sighting = next(o for o in objs if o["type"] == "sighting")
    assert sighting["sighting_of_ref"] == "indicator--1" and sighting["first_seen"].endswith("Z")
    assert alert_to_objects(alert, event) == objs                      # deterministic ids
    plain = {"event_type": "process.start", "process": {"name": "p.exe"}}
    assert alert_to_objects(alert, plain) == []                         # intel scope: rule alerts not sent
    assert any(o["type"] == "incident" for o in alert_to_objects(alert, plain, scope="all"))


# ── live: stream + push against a fake OpenCTI ──────────────────────
@pytest.fixture
def fake():
    srv = FakeOpenCti().start()
    yield srv
    srv.stop()


def _bridge(fake, tmp_path, **overrides) -> IntelBridge:
    values = {"opencti_url": fake.url, "opencti_token": TOKEN, "opencti_stream_id": "s1",
              "opencti_push_collection_id": "c1", **overrides}
    settings = IntelSettings(_env_file=None, **values)
    return IntelBridge(settings, tmp_path)


def test_live_stream_feeds_matches_and_resumes_after_restart(fake, tmp_path):
    fake.publish("create", _ind("1", "[ipv4-addr:value = '203.0.113.9']", x_opencti_score=85))
    bridge = _bridge(fake, tmp_path)
    bridge.start()
    try:
        assert _wait(lambda: len(bridge.store) == 1)
        event = {"event_type": "network.connect", "network": {"dest_ip": "203.0.113.9"},
                 "process": {"name": "x.exe", "pid": 5}}
        pairs = bridge.rules_for(event)
        assert len(pairs) == 1
        rule, annotated = pairs[0]
        assert rule["ir"]["ir"]["severity"] == "high" and annotated["threat_intel"][0]["score"] == 85
        assert bridge.rules_for(event) == []                     # cooldown: no alert storm
        fake.publish("delete", {"type": "indicator", "id": "indicator--1"})
        assert _wait(lambda: len(bridge.store) == 0)
    finally:
        bridge.stop()
    status = json.loads((tmp_path / "intel_status.json").read_text())
    assert status["last_event_id"] and status["stream_events"] >= 2

    # Restart: an indicator published while TITAN was down is still received
    fake.publish("create", _ind("2", "[domain-name:value = 'later.test']"))
    again = _bridge(fake, tmp_path)
    again.start()
    try:
        assert _wait(lambda: again.store.match({"query_name": "later.test"}) != [])
        assert again.store.match({"network": {"dest_ip": "203.0.113.9"}}) == []   # delete not lost
    finally:
        again.stop()


def _write_alert(alerts_file: Path, evidence_dir: Path, n: int, intel: bool = True) -> None:
    evidence_dir.mkdir(exist_ok=True)
    ev_path = evidence_dir / f"e{n}.json"
    event = {"event_type": "network.connect", "network": {"dest_ip": "203.0.113.9"}, "process": {"name": "x.exe"}}
    if intel:
        event["threat_intel"] = [{"indicator_id": "indicator--1", "observable_type": "ip",
                                  "observable_value": "203.0.113.9"}]
    ev_path.write_text(json.dumps({"raw_event": event}))
    with open(alerts_file, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"id": f"a{n}", "fired_at": "2026-12-10T12:00:00+00:00",
                             "evidence_path": str(ev_path)}) + "\n")


def test_push_sends_new_alerts_retries_and_follows_rotation(fake, tmp_path, monkeypatch):
    import intel.bridge as bridge_mod
    monkeypatch.setattr(bridge_mod, "_PUSH_POLL_S", 0.1)
    alerts = tmp_path / "alerts.jsonl"
    _write_alert(alerts, tmp_path / "evidence", 0)                 # history before start: not re-sent
    bridge = _bridge(fake, tmp_path, opencti_stream_id="")
    fake.fail_pushes = 1                                           # first attempt fails -> retried
    bridge.start()
    try:
        time.sleep(0.3)
        _write_alert(alerts, tmp_path / "evidence", 1)
        _write_alert(alerts, tmp_path / "evidence", 2, intel=False)  # plain rule alert: out of scope
        assert _wait(lambda: any(o["type"] == "sighting" for o in fake.pushed))
        # rotate exactly like notifier.py, with one unsent line left in the old file
        _write_alert(alerts, tmp_path / "evidence", 3)
        os.replace(alerts, tmp_path / "alerts.1.jsonl")
        _write_alert(alerts, tmp_path / "evidence", 4)
        assert _wait(lambda: bridge.status["alerts_pushed"] >= 3)
    finally:
        bridge.stop()
    sightings = [o for o in fake.pushed if o["type"] == "sighting"]
    sent_ids = {s["id"] for s in sightings}
    assert len(sent_ids) == 3                                       # alerts 1, 3, 4 -- not 0, not 2
    assert fake.push_requests[0]["content_type"].startswith("application/taxii+json")
    assert fake.push_requests[0]["path"] == "/taxii2/root/collections/c1/objects/"


def test_bad_token_reports_error_without_raising(fake, tmp_path):
    settings = IntelSettings(opencti_url=fake.url, opencti_token="wrong", opencti_stream_id="s1",
                             _env_file=None)
    bridge = IntelBridge(settings, tmp_path)
    bridge.start()
    try:
        assert _wait(lambda: bridge.status["stream_state"] == "error")
        assert "401" in bridge.status["last_error"]
    finally:
        bridge.stop()


def test_disabled_without_config(tmp_path, monkeypatch):
    for k in ("OPENCTI_URL", "OPENCTI_TOKEN", "OPENCTI_STREAM_ID", "OPENCTI_PUSH_COLLECTION_ID"):
        monkeypatch.delenv(k, raising=False)
    assert not IntelSettings(_env_file=None).enabled


def test_client_stream_parses_sse(fake):
    fake.publish("create", _ind("9", "[ipv4-addr:value = '1.1.1.1']"))
    stop = threading.Event()
    client = OpenCtiClient(fake.url, TOKEN)
    got = []
    for name, ev_id, payload in client.stream("s", None, stop):
        got.append((name, ev_id, payload))
        if name == "create":
            break
    assert got[0][0] == "connected"
    assert got[-1][2]["data"]["id"] == "indicator--9" and got[-1][1].endswith("-0")


def test_indicator_hit_flows_through_normal_alert_pipeline(tmp_path):
    """OpenCTI match -> watcher._process_event -> alert + evidence carrying the indicator,
    and that alert converts back into an OpenCTI sighting."""
    from types import SimpleNamespace
    from watcher.action_engine import ActionEngine
    from watcher.aggregation_store import AggregationStore
    from watcher.correlation import CorrelationStore
    from watcher.main import _process_event
    from watcher.state_manager import StateManager

    settings = IntelSettings(_env_file=None, opencti_url="http://unused", opencti_token="t",
                             opencti_stream_id="s")
    bridge = IntelBridge(settings, tmp_path)          # not started: index fed directly
    bridge.store.upsert(_ind("1", "[ipv4-addr:value = '203.0.113.9']", x_opencti_score=90))
    event = {"event_type": "network.connect", "host": "test", "source_collector": "titan_sensors",
             "process": {"pid": 7, "name": "beacon.exe"},
             "network": {"dest_ip": "203.0.113.9", "dest_port": 443, "src_ip": "10.0.0.2", "src_port": 5}}
    [(rule, annotated)] = bridge.rules_for(event)
    alerts, evidence = tmp_path / "alerts.jsonl", tmp_path / "evidence"
    _process_event(event=annotated, rules=[rule], agg_store=AggregationStore(), state_mgr=StateManager(),
                   correlation_store=CorrelationStore(), action_engine=ActionEngine(True, 5),
                   cfg=SimpleNamespace(watcher_dry_run=True), data_dir=tmp_path,
                   alerts_file=alerts, evidence_dir=evidence)
    [alert] = [json.loads(line) for line in alerts.read_text(encoding="utf-8").splitlines()]
    assert alert["severity"] == "high" and "OpenCTI indicator matched" in alert["rule_text"]
    raw = json.loads(Path(alert["evidence_path"]).read_text(encoding="utf-8"))["raw_event"]
    assert raw["threat_intel"][0]["indicator_id"] == "indicator--1"
    objs = alert_to_objects(alert, raw)
    assert any(o["type"] == "sighting" and o["sighting_of_ref"] == "indicator--1" for o in objs)
