"""How a TITAN event looks to an imported rule.

Sigma and Wazuh rules are written against Windows/Sysmon event fields
(``Image``, ``CommandLine``, ``win.eventdata.targetFilename`` ...). TITAN's
own sensors produce richer but differently named events. This module is the
one place that translates: each supported TITAN event type gets a *view*, a
flat dict of lower-case Sysmon-style field names.

``VIEWS`` is also the truth about what TITAN watches. The importer checks every
rule against it and reports rules that need a field TITAN never sees, and the
GUI shows it as the "what TITAN watches" list.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

SYSMON = "microsoft-windows-sysmon/operational"
POWERSHELL = "microsoft-windows-powershell/operational"
DEFENDER = "microsoft-windows-windows defender/operational"


@dataclass(frozen=True)
class View:
    event_type: str
    label: str                               # plain words for the GUI
    origin: str                              # which TITAN component produces it
    constants: dict[str, str]                # fields fixed for this event type (lower-case values)
    fields: dict[str, str]                   # view field -> what it holds (plain words)
    build: Callable[[dict], dict[str, str]]  # TITAN event -> view values (constants excluded)


def _s(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _as_image(value: str) -> str:
    """Sigma/Wazuh match images by full path (``endswith '\\cmd.exe'``). When TITAN only has the
    file name, prefix a backslash so suffix tests still work without inventing a folder."""
    value = _s(value)
    if value.lower() in ("unknown", "-", "n/a"):      # sensor placeholder, not a program name
        return ""
    return value if not value or "\\" in value or "/" in value else "\\" + value


def _proc(event: dict) -> dict:
    p = event.get("process")
    return p if isinstance(p, dict) else {}


def _net(event: dict) -> dict:
    n = event.get("network")
    return n if isinstance(n, dict) else {}


def _raw(event: dict) -> dict:
    r = event.get("raw")
    return r if isinstance(r, dict) else {}


def _process_start(e: dict) -> dict[str, str]:
    p, raw = _proc(e), _raw(e)
    image = raw.get("image_path_raw") or e.get("executable_path") or p.get("name", "")
    return {
        "image": _as_image(image),
        "commandline": _s(p.get("command_line")),
        "parentimage": _as_image(raw.get("parent_canonical_path") or p.get("parent_name", "")),
        "originalfilename": _s(raw.get("original_file_name")),
        "hashes": f"SHA256={raw['image_sha256'].upper()}" if raw.get("image_sha256") else "",
        "user": _s(e.get("user")),
        "integritylevel": _s(e.get("integrity")),
        "processid": _s(p.get("pid")),
        "parentprocessid": _s(p.get("ppid")),
    }


def _network(e: dict) -> dict[str, str]:
    p, n, raw = _proc(e), _net(e), _raw(e)
    direction = _s(raw.get("direction")).upper()
    proto = {6: "tcp", 17: "udp"}.get(raw.get("transport_protocol"), "")
    return {
        "image": _as_image(p.get("name", "")),
        "destinationip": _s(n.get("dest_ip")),
        "destinationport": _s(n.get("dest_port")),
        "sourceip": _s(n.get("src_ip")),
        "sourceport": _s(n.get("src_port")),
        "protocol": proto,
        "initiated": "true" if direction == "OUTBOUND" else "false" if direction == "INBOUND" else "",
        "destinationhostname": _s(raw.get("tls_sni") or raw.get("http_host")),
        "processid": _s(p.get("pid")),
    }


def _dns(e: dict) -> dict[str, str]:
    p = _proc(e)
    return {"image": _as_image(p.get("name", "")), "queryname": _s(e.get("query_name")),
            "queryresults": _s(e.get("query_results")), "processid": _s(p.get("pid"))}


def _file(e: dict) -> dict[str, str]:
    p = _proc(e)
    return {"image": _as_image(p.get("name", "")), "targetfilename": _s(e.get("path")),
            "processid": _s(p.get("pid"))}


def _script(e: dict) -> dict[str, str]:
    return {"scriptblocktext": _s(e.get("script_text")), "path": _s(e.get("path")),
            "scriptblockid": _s(e.get("script_block_id"))}


def _channel_fields(e: dict) -> dict[str, str]:
    """Windows event-log collectors keep every EventData field in ``raw``; expose them all,
    normalized the way Wazuh's decoder does (spaces removed, lower-case names)."""
    out = {}
    for key, value in _raw(e).items():
        if isinstance(value, (str, int, float, bool)):
            out[str(key).replace(" ", "").replace("_", "").lower()] = _s(value)
    return out


def _service(e: dict) -> dict[str, str]:
    out = _channel_fields(e)
    out.setdefault("servicename", _s(e.get("service_name") or e.get("name")))
    out.setdefault("imagepath", _s(e.get("image_path")))
    return out


def _defender(e: dict) -> dict[str, str]:
    out = _channel_fields(e)
    out["eventid"] = _s(e.get("event_id") or out.get("eventid"))
    for key in ("threat_name", "severity", "category", "path", "action", "status"):
        if e.get(key):
            out.setdefault(key.replace("_", ""), _s(e[key]))
    return out


_PROC_FIELDS = {"image": "program path (full path from the Process endpoint)",
                "commandline": "full command line", "parentimage": "parent program path",
                "originalfilename": "name the program was built as (from its version info)",
                "hashes": "SHA256=<hash of the program file> (files up to 16 MB)",
                "user": "user account", "integritylevel": "integrity level (low/medium/high/system)",
                "processid": "PID", "parentprocessid": "parent PID"}

VIEWS: dict[str, View] = {v.event_type: v for v in (
    View("process.start", "Program started", "Process endpoint",
         {"eventid": "1", "channel": SYSMON, "providername": "microsoft-windows-sysmon",
          "severityvalue": "information"}, _PROC_FIELDS, _process_start),
    View("network.connect", "Network connection", "Network endpoint",
         {"eventid": "3", "channel": SYSMON, "providername": "microsoft-windows-sysmon",
          "severityvalue": "information"},
         {"image": "program path (from the Process endpoint by PID; name only if unknown)", "destinationip": "remote IP", "destinationport": "remote port",
          "sourceip": "local IP", "sourceport": "local port", "protocol": "tcp/udp",
          "initiated": "true when this machine opened the connection",
          "destinationhostname": "TLS SNI / HTTP host when the packet shows it", "processid": "PID"}, _network),
    View("dns.query", "DNS lookup", "Network endpoint",
         {"eventid": "22", "channel": SYSMON, "providername": "microsoft-windows-sysmon",
          "severityvalue": "information"},
         {"image": "program path (from the Process endpoint by PID; name only if unknown)", "queryname": "name looked up", "queryresults": "answers",
          "processid": "PID"}, _dns),
    View("file.create", "File created", "Files endpoint",
         {"eventid": "11", "channel": SYSMON, "providername": "microsoft-windows-sysmon",
          "severityvalue": "information"},
         {"image": "program path (from the Process endpoint by PID; name only if unknown)", "targetfilename": "file path", "processid": "PID"}, _file),
    View("file.delete", "File deleted", "Files endpoint",
         {"eventid": "23", "channel": SYSMON, "providername": "microsoft-windows-sysmon",
          "severityvalue": "information"},
         {"image": "program path (from the Process endpoint by PID; name only if unknown)", "targetfilename": "file path", "processid": "PID"}, _file),
    View("powershell.script_block", "PowerShell script run", "Windows PowerShell log",
         {"eventid": "4104", "channel": POWERSHELL, "providername": "microsoft-windows-powershell",
          "severityvalue": "verbose"},
         {"scriptblocktext": "script text (first 4 KB)", "path": "script file", "scriptblockid": "block id"},
         _script),
    View("service.install", "Service installed", "Windows System log",
         {"eventid": "7045", "channel": "system", "providername": "service control manager",
          "severityvalue": "information"},
         {"servicename": "service name", "imagepath": "service program / command",
          "accountname": "run-as account", "servicetype": "type", "starttype": "start type"}, _service),
    View("defender.detection", "Defender found a threat", "Windows Defender log",
         {"eventid": "1116", "channel": DEFENDER, "providername": "microsoft-windows-windows defender",
          "severityvalue": "warning"},
         {"threatname": "threat name", "severity": "Defender severity", "category": "category",
          "path": "file path", "status": "status"}, _defender),
    View("defender.remediation", "Defender acted on a threat", "Windows Defender log",
         {"eventid": "1117", "channel": DEFENDER, "providername": "microsoft-windows-windows defender",
          "severityvalue": "information"},
         {"threatname": "threat name", "severity": "Defender severity", "category": "category",
          "path": "file path", "action": "action taken", "status": "status"}, _defender),
    View("defender.event", "Defender status change", "Windows Defender log",
         {"channel": DEFENDER, "providername": "microsoft-windows-windows defender"},
         {"eventid": "Defender event ID (e.g. 5001 real-time protection off)",
          "errorcode": "error code", "errordescription": "error text"}, _defender),
)}


def build_view(event: dict) -> tuple[dict[str, str], dict[str, str]] | None:
    """(view, lower-cased view) for a TITAN event, or None when no imported rule can apply."""
    spec = VIEWS.get(event.get("event_type", ""))
    if spec is None:
        return None
    view = dict(spec.constants)
    view.update({k: v for k, v in spec.build(event).items() if v != ""})
    return view, {k: v.lower() for k, v in view.items()}


def all_field_names(event_types=None) -> set[str]:
    out: set[str] = set()
    for et, v in VIEWS.items():
        if event_types is None or et in event_types:
            out |= set(v.constants) | set(v.fields)
    return out


def view_has_field(event_type: str, name: str) -> bool:
    v = VIEWS[event_type]
    return name in v.constants or name in v.fields or event_type.startswith(("defender.", "service."))


def watched_catalog() -> list[dict[str, Any]]:
    """Everything an imported rule can use, for the GUI's "what TITAN watches" list."""
    return [{"event_type": v.event_type, "label": v.label, "origin": v.origin,
             "fields": [{"name": k, "meaning": m} for k, m in v.fields.items()],
             "fixed": v.constants} for v in VIEWS.values()]
