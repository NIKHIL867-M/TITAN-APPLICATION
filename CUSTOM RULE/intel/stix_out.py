"""Turn one TITAN alert (+ its evidence event) into STIX 2.1 objects for OpenCTI.

IDs are deterministic (uuid5 of the alert id), so re-sending the same alert
after a crash or retry updates the same objects in OpenCTI instead of
duplicating them. Only what TITAN actually observed is sent: observables,
observed-data, a sighting of the OpenCTI indicator that matched, and (scope
"all") an incident for custom-rule alerts. TITAN never sends indicators of
its own -- judging maliciousness stays OpenCTI's job.
"""
from __future__ import annotations

import ipaddress
import socket
import uuid
from typing import Any

from intel.ioc_store import event_observables

_NS = uuid.UUID("6f1e1a52-6b8f-4f6e-9b1a-71a7a1c0e5d1")  # TITAN bridge namespace (fixed)
_SCO_NS = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # STIX 2.1 SCO namespace (spec)


def _id(kind: str, *parts: str) -> str:
    return f"{kind}--{uuid.uuid5(_NS, '|'.join(parts))}"


def _sco_id(kind: str, contributing: str) -> str:
    return f"{kind}--{uuid.uuid5(_SCO_NS, contributing)}"


def host_identity() -> dict[str, Any]:
    host = socket.gethostname()
    return {"type": "identity", "spec_version": "2.1", "id": _id("identity", "titan-host", host.lower()),
            "name": f"TITAN Endpoint ({host})", "identity_class": "system",
            "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z"}


def _observable_objects(event: dict[str, Any]) -> list[dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for kind, value in event_observables(event):
        if kind == "ip":
            try:
                ver = ipaddress.ip_address(value).version
            except ValueError:
                continue
            t = "ipv4-addr" if ver == 4 else "ipv6-addr"
            obj = {"type": t, "spec_version": "2.1", "id": _sco_id(t, f'{{"value":"{value}"}}'), "value": value}
        elif kind == "domain":
            obj = {"type": "domain-name", "spec_version": "2.1",
                   "id": _sco_id("domain-name", f'{{"value":"{value}"}}'), "value": value}
        elif kind == "url":
            obj = {"type": "url", "spec_version": "2.1", "id": _sco_id("url", f'{{"value":"{value}"}}'), "value": value}
        else:  # md5 / sha1 / sha256
            algo = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}[kind]
            obj = {"type": "file", "spec_version": "2.1",
                   "id": _sco_id("file", f'{{"hashes":{{"{algo}":"{value}"}}}}'), "hashes": {algo: value}}
            path = str(event.get("path") or "")
            if path:
                obj["name"] = path.replace("/", "\\").rsplit("\\", 1)[-1]
        out[obj["id"]] = obj
    return list(out.values())


def alert_to_objects(alert: dict[str, Any], event: dict[str, Any], scope: str = "intel") -> list[dict[str, Any]]:
    """STIX objects for one alert, or [] if this alert is out of the push scope."""
    hits = event.get("threat_intel") if isinstance(event.get("threat_intel"), list) else []
    if not hits and scope != "all":
        return []
    when = alert.get("fired_at") or ""
    when = when.replace("+00:00", "Z") if when else None
    if not when:
        return []
    alert_id = str(alert.get("id") or alert.get("instance_id") or "")
    identity = host_identity()
    observables = _observable_objects(event)
    objects: list[dict[str, Any]] = [identity, *observables]

    observed = None
    if observables:
        observed = {"type": "observed-data", "spec_version": "2.1", "id": _id("observed-data", alert_id),
                    "created": when, "modified": when, "first_observed": when, "last_observed": when,
                    "number_observed": 1, "object_refs": [o["id"] for o in observables],
                    "created_by_ref": identity["id"]}
        objects.append(observed)

    for hit in hits:
        sighting = {"type": "sighting", "spec_version": "2.1",
                    "id": _id("sighting", alert_id, hit["indicator_id"]),
                    "created": when, "modified": when, "first_seen": when, "last_seen": when, "count": 1,
                    "sighting_of_ref": hit["indicator_id"], "where_sighted_refs": [identity["id"]],
                    "created_by_ref": identity["id"],
                    "description": f"Seen by TITAN Endpoint: {hit.get('observable_type')} "
                                   f"{hit.get('observable_value')} (process "
                                   f"{(event.get('process') or {}).get('name', '?')}, "
                                   f"event {event.get('event_type', '?')})"}
        if observed:
            sighting["observed_data_refs"] = [observed["id"]]
        objects.append(sighting)

    if scope == "all" and not hits:
        incident = {"type": "incident", "spec_version": "2.1", "id": _id("incident", alert_id),
                    "created": when, "modified": when,
                    "name": f"TITAN: {str(alert.get('rule_text') or 'custom rule alert')[:120]}",
                    "description": str(alert.get("summary") or ""), "created_by_ref": identity["id"],
                    "labels": ["titan-endpoint", f"severity-{alert.get('severity', 'medium')}"]}
        objects.append(incident)
        if observed:
            objects.append({"type": "relationship", "spec_version": "2.1",
                            "id": _id("relationship", alert_id, "related-to"),
                            "created": when, "modified": when, "relationship_type": "related-to",
                            "source_ref": incident["id"], "target_ref": observed["id"],
                            "created_by_ref": identity["id"]})
    return objects
