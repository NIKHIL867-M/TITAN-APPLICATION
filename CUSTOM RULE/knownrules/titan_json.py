"""TITAN's own simple bulk rule format (.json / .jsonl) -> CompiledRule.

For people who want to drop in many rules without writing Sigma or Wazuh:

    {"rules": [
      {"id": "my-001", "title": "Certutil downloading a file", "level": "high",
       "event_type": "process.start",
       "match": "all",                       # all (default) | any
       "conditions": [
         {"field": "image", "op": "endswith", "value": "\\\\certutil.exe"},
         {"field": "commandline", "op": "contains", "value": ["urlcache", "verifyctl"]}
       ],
       "exclude": [ {"field": "user", "op": "contains", "value": "SYSTEM"} ],
       "tags": ["attack.t1105"]}
    ]}

A top-level list, or one rule per line (.jsonl), also works. Field names are the
view names from views.py ("what TITAN watches"), or TITAN's custom-rule names
(name, command_line, parent_name, dest_ip, dest_port, path, query_name, script_text).
A list value means "any of these".
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from knownrules import model as m
from knownrules.views import VIEWS, view_has_field

ALIASES = {"name": "image", "process_name": "image", "command_line": "commandline",
           "parent_name": "parentimage", "dest_ip": "destinationip", "dest_port": "destinationport",
           "src_ip": "sourceip", "src_port": "sourceport", "path": "targetfilename",
           "query_name": "queryname", "script_text": "scriptblocktext", "service_name": "servicename",
           "image_path": "imagepath", "threat_name": "threatname", "event_id": "eventid"}
SEVERITY = {"informational": "low", "info": "low", "low": "low", "medium": "medium",
            "high": "high", "critical": "high"}
OPS = {"equals": "eq", "==": "eq", "eq": "eq", "contains": "contains", "startswith": "startswith",
       "starts_with": "startswith", "endswith": "endswith", "ends_with": "endswith", "regex": "regex",
       "cidr": "cidr", "exists": "exists", "gt": "gt", "gte": "gte", "lt": "lt", "lte": "lte",
       ">": "gt", ">=": "gte", "<": "lt", "<=": "lte"}


def load_documents(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".jsonl":
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    data = json.loads(text)
    if isinstance(data, dict) and isinstance(data.get("rules"), list):
        return data["rules"]
    return data if isinstance(data, list) else [data]


def compile_file(path: Path, pack: str) -> tuple[list[m.CompiledRule], list[m.Rejected]]:
    try:
        docs = load_documents(path)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return [], [m.Rejected(path.stem, path.name, path.name, f"not valid JSON: {exc}", "invalid")]
    ok, bad = [], []
    for i, doc in enumerate(docs):
        result = compile_rule(doc, pack, path.name, i) if isinstance(doc, dict) else \
            m.Rejected(f"{path.stem}#{i}", "?", path.name, "rule is not an object", "invalid")
        (ok if isinstance(result, m.CompiledRule) else bad).append(result)
    return ok, bad


def _condition(c: dict, event_types, missing: set[str]):
    field = str(c.get("field", "")).strip()
    name = ALIASES.get(field.lower(), field.replace("_", "").lower())
    op = OPS.get(str(c.get("op", c.get("operator", "equals"))).lower())
    if op is None:
        raise ValueError(f"unknown op '{c.get('op')}'")
    if not any(view_has_field(et, name) for et in event_types):
        missing.add(field)
        return m.FALSE
    values = c.get("value")
    values = values if isinstance(values, list) else [values]
    leaves = []
    for v in values:
        if op == "exists":
            leaves.append(m.exists(name, bool(v)))
        elif op in ("gt", "gte", "lt", "lte"):
            leaves.append(m.compare(name, op, float(v)))
        elif op == "regex":
            import re
            leaves.append(m.regex(name, str(v), re.IGNORECASE))
        elif op == "cidr":
            leaves.append(m.cidr(name, str(v)))
        else:
            leaves.append({"eq": m.eq, "contains": m.contains, "startswith": m.startswith,
                           "endswith": m.endswith}[op](name, str(v)))
    return m.Or(tuple(leaves))


def compile_rule(doc: dict, pack: str, file_name: str, index: int = 0) -> m.CompiledRule | m.Rejected:
    rule_id = str(doc.get("id") or f"{Path(file_name).stem}-{index + 1}")
    title = str(doc.get("title") or rule_id)
    ets = doc.get("event_type") or doc.get("event_types") or []
    ets = [ets] if isinstance(ets, str) else list(ets)
    unknown = [e for e in ets if e not in VIEWS]
    if not ets or unknown:
        return m.Rejected(f"titan:{rule_id}", title, file_name,
                          f"event type {', '.join(unknown) or '(none given)'} is not one TITAN watches",
                          "not_applicable")
    missing: set[str] = set()
    try:
        conds = [_condition(c, ets, missing) for c in doc.get("conditions") or []]
        excl = [_condition(c, ets, missing) for c in doc.get("exclude") or []]
    except (ValueError, TypeError) as exc:
        return m.Rejected(f"titan:{rule_id}", title, file_name, str(exc), "invalid")
    if not conds:
        return m.Rejected(f"titan:{rule_id}", title, file_name, "rule has no conditions", "invalid")
    body = m.Or(tuple(conds)) if str(doc.get("match", "all")).lower() == "any" else m.And(tuple(conds))
    pred = m.simplify(m.And((body, m.Not(m.Or(tuple(excl))))) if excl else body)
    if pred == m.FALSE:
        return m.Rejected(f"titan:{rule_id}", title, file_name,
                          "needs " + ", ".join(sorted(missing)) + ", which TITAN does not observe",
                          "not_applicable", tuple(sorted(missing)))
    level = str(doc.get("level", "medium")).lower()
    rule = m.CompiledRule(rule_id=f"titan:{rule_id}", source="titan", pack=pack, title=title, level=level,
                          severity=SEVERITY.get(level, "medium"), predicate=pred, event_types=tuple(ets),
                          description=str(doc.get("description", "")), tags=tuple(doc.get("tags") or ()),
                          file=file_name)
    if missing:
        rule.notes.append("uses " + ", ".join(sorted(missing)) + " which TITAN does not observe")
    return rule.finalize()


def example() -> dict[str, Any]:
    return {"rules": [{"id": "example-001", "title": "Certutil used to download a file", "level": "high",
                       "event_type": "process.start",
                       "conditions": [{"field": "image", "op": "endswith", "value": "\\certutil.exe"},
                                      {"field": "commandline", "op": "contains",
                                       "value": ["urlcache", "verifyctl"]}],
                       "tags": ["attack.t1105"]}]}
