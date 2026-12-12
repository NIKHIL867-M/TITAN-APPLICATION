"""Sigma rule (YAML) -> CompiledRule.

Supports the detection grammar real Windows Sigma rules use: named selections
(maps = AND of fields, lists of maps = OR), keyword lists, conditions with
and / or / not / parentheses / "1 of x*" / "all of x*" / "them", and the value
modifiers contains, startswith, endswith, all, re (+i/m/s), cidr, windash,
base64, base64offset, utf16le/utf16/wide, exists, gt/gte/lt/lte, cased.

Anything else (aggregations "| count()", "near", expand placeholders,
fieldref) is reported as unsupported rather than half-applied.
"""
from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Any

import yaml

from knownrules import model as m
from knownrules.views import VIEWS, view_has_field

LOGSOURCE_EVENT_TYPES: dict[str, tuple[str, ...]] = {
    "process_creation": ("process.start",),
    "network_connection": ("network.connect",),
    "dns_query": ("dns.query",),
    "dns": ("dns.query",),
    "file_event": ("file.create",),
    "file_delete": ("file.delete",),
    "ps_script": ("powershell.script_block",),
    "service:windefend": ("defender.detection", "defender.remediation", "defender.event"),
    "service:system": ("service.install",),
}

SEVERITY = {"informational": "low", "low": "low", "medium": "medium", "high": "high", "critical": "high"}
SKIP_STATUS = {"deprecated", "unsupported"}


class Unsupported(Exception):
    pass


def logsource_key(logsource: dict) -> str:
    if logsource.get("category"):
        return str(logsource["category"]).lower()
    if logsource.get("service"):
        return "service:" + str(logsource["service"]).lower()
    return ""


def compile_file(path: Path, pack: str) -> tuple[list[m.CompiledRule], list[m.Rejected]]:
    try:
        docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8-sig")) if isinstance(d, dict)]
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        return [], [m.Rejected(path.stem, path.name, path.name, f"not valid YAML: {exc}", "invalid")]
    ok, bad = [], []
    base: dict[str, Any] = {}
    for doc in docs:
        if doc.get("action") == "global":          # Sigma v1 multi-document collections
            base = {k: v for k, v in doc.items() if k != "action"}
            continue
        if base:
            doc = _merge(base, doc)
        result = compile_rule(doc, pack, path.name)
        (ok if isinstance(result, m.CompiledRule) else bad).append(result)
    return ok, bad


def _merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def compile_rule(doc: dict, pack: str, file_name: str) -> m.CompiledRule | m.Rejected:
    rule_id = str(doc.get("id") or Path(file_name).stem)
    title = str(doc.get("title") or rule_id)

    def reject(reason: str, kind: str = "not_applicable", missing=()) -> m.Rejected:
        return m.Rejected(f"sigma:{rule_id}", title, file_name, reason, kind, tuple(missing))

    if str(doc.get("status", "")).lower() in SKIP_STATUS:
        return reject(f"rule status is {doc.get('status')}", "unsupported")
    logsource = doc.get("logsource") or {}
    product = str(logsource.get("product", "windows")).lower()
    if product != "windows":
        return reject(f"written for {product}, TITAN watches Windows")
    key = logsource_key(logsource)
    event_types = LOGSOURCE_EVENT_TYPES.get(key)
    if not event_types:
        return reject(f"needs '{key or 'unknown'}' events, which TITAN does not collect")
    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        return reject("no detection/condition section", "invalid")

    missing: set[str] = set()
    try:
        selections = {name: _selection(value, event_types, missing)
                      for name, value in detection.items() if name not in ("condition", "timeframe")}
        conditions = detection["condition"]
        if isinstance(conditions, str):
            conditions = [conditions]
        predicate = m.Or(tuple(_parse_condition(str(c), selections) for c in conditions))
    except Unsupported as exc:
        return reject(str(exc), "unsupported")
    except (re.error, ValueError) as exc:
        return reject(f"bad value in rule: {exc}", "invalid")

    predicate = m.simplify(predicate)
    if predicate == m.FALSE:
        return reject("needs " + ", ".join(sorted(missing)) + ", which TITAN does not observe"
                      if missing else "can never match", missing=sorted(missing))
    applicable = tuple(et for et in event_types if m.partial_eval(predicate, VIEWS[et].constants) is not False)
    if not applicable:
        return reject("its fixed fields (event ID / channel) never occur in what TITAN collects")

    level = str(doc.get("level", "medium")).lower()
    tags = tuple(str(t) for t in doc.get("tags") or ())
    rule = m.CompiledRule(
        rule_id=f"sigma:{rule_id}", source="sigma", pack=pack, title=title, level=level,
        severity=SEVERITY.get(level, "medium"), predicate=predicate, event_types=applicable,
        description=str(doc.get("description") or "").strip(), tags=tags,
        references=tuple(str(r) for r in doc.get("references") or ()),
        author=str(doc.get("author") or ""), file=file_name)
    if missing:
        rule.notes.append("parts of this rule use " + ", ".join(sorted(missing))
                          + " which TITAN does not observe; those parts never match")
    return rule.finalize()


# ── selections ───────────────────────────────────────────────────────────

def _selection(value: Any, event_types, missing: set[str]):
    if isinstance(value, dict):
        return m.And(tuple(_field(k, v, event_types, missing) for k, v in value.items()))
    if isinstance(value, list):
        if all(isinstance(v, dict) for v in value):
            return m.Or(tuple(_selection(v, event_types, missing) for v in value))
        return m.Or(tuple(_keyword(v) for v in value))
    return _keyword(value)


def _keyword(value: Any):
    if isinstance(value, (dict, list)):
        raise Unsupported("nested keyword lists are not supported")
    text = str(value)
    return m.glob("*", "*" + text + "*") if m.has_wildcard(text) else m.contains("*", m.unescape(text))


def _norm_field(name: str) -> str:
    return name.replace("_", "").replace(" ", "").lower()


def _field(spec: str, value: Any, event_types, missing: set[str]):
    name, *mods = spec.split("|")
    field_name = _norm_field(name)
    if not any(view_has_field(et, field_name) for et in event_types):
        missing.add(name)
        return m.FALSE
    mods = [x.lower() for x in mods]
    for bad in ("expand", "fieldref"):
        if bad in mods:
            raise Unsupported(f"uses the '{bad}' modifier")
    values = value if isinstance(value, list) else [value]
    if "exists" in mods:
        return m.exists(field_name, bool(values[0]))
    leaves = [_value_leaf(field_name, v, mods) for v in values]
    return m.And(tuple(leaves)) if "all" in mods else m.Or(tuple(leaves))


_ENCODINGS = ("utf16le", "utf16", "utf16be", "wide")


def _value_leaf(field_name: str, value: Any, mods: list[str]):
    if value is None or value == "":
        return m.exists(field_name, False)
    if isinstance(value, bool):
        value = "true" if value else "false"
    for op in ("gt", "gte", "lt", "lte"):
        if op in mods:
            return m.compare(field_name, op, float(value))
    text = str(value)
    if "re" in mods:
        flags = (re.IGNORECASE if "i" in mods else 0) | (re.MULTILINE if "m" in mods else 0) \
            | (re.DOTALL if "s" in mods else 0)
        return m.regex(field_name, text, flags)
    if "cidr" in mods:
        return m.cidr(field_name, text)
    cased = "cased" in mods
    variants = [text]
    if "windash" in mods:
        variants = _windash(text)
    if "base64" in mods or "base64offset" in mods:
        variants = [e for v in variants for e in _encode_b64(m.unescape(v), mods)]
        cased = True                 # base64 is case-sensitive
        mode = "contains" if "base64offset" in mods or "contains" in mods else "eq"
    else:
        mode = next((x for x in ("contains", "startswith", "endswith") if x in mods), "eq")
    leaves = [_string_leaf(field_name, v, mode, cased) for v in variants]
    return leaves[0] if len(leaves) == 1 else m.Or(tuple(leaves))


def _string_leaf(field_name: str, v: str, mode: str, cased: bool):
    if m.has_wildcard(v):
        pre = "*" if mode in ("contains", "endswith") else ""
        post = "*" if mode in ("contains", "startswith") else ""
        return m.glob(field_name, pre + v + post, cased)
    v = m.unescape(v)
    return {"eq": m.eq, "contains": m.contains, "startswith": m.startswith,
            "endswith": m.endswith}[mode](field_name, v, cased)


def _windash(text: str) -> list[str]:
    if "-" not in text and "/" not in text:
        return [text]
    # pySigma's windash: a dash/slash that starts an option word, swapped for each Windows dash form.
    return list(dict.fromkeys(re.sub(r"\B[-/]\b", d, text) for d in ("-", "/", "–", "—", "―")))


def _encode_b64(text: str, mods: list[str]) -> list[str]:
    if any(e in mods for e in _ENCODINGS):
        raw = text.encode("utf-16-be" if "utf16be" in mods else "utf-16-le")
    else:
        raw = text.encode("utf-8")
    if "base64offset" not in mods:
        return [base64.b64encode(raw).decode()]
    out = []
    starts, ends = (0, 2, 3), (None, -3, -2)  # pySigma's SigmaBase64OffsetModifier, verbatim
    for i in range(3):
        enc = base64.b64encode(b" " * i + raw).decode()
        out.append(enc[starts[i]:ends[(len(raw) + i) % 3]])
    return [o for o in out if o]


# ── condition ────────────────────────────────────────────────────────────

_TOKEN = re.compile(r"\(|\)|[^\s()]+")


def _parse_condition(text: str, selections: dict[str, Any]):
    if "|" in text:
        raise Unsupported("uses an aggregation (count / near), which needs a time window")
    tokens = _TOKEN.findall(text)
    pos = 0

    def peek():
        return tokens[pos].lower() if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def expr():
        items = [term()]
        while peek() == "or":
            take()
            items.append(term())
        return m.Or(tuple(items)) if len(items) > 1 else items[0]

    def term():
        items = [factor()]
        while peek() == "and":
            take()
            items.append(factor())
        return m.And(tuple(items)) if len(items) > 1 else items[0]

    def factor():
        tok = peek()
        if tok is None:
            raise ValueError("condition ends early")
        if tok == "not":
            take()
            return m.Not(factor())
        if tok == "(":
            take()
            node = expr()
            if peek() != ")":
                raise ValueError("missing ')'")
            take()
            return node
        if tok in ("1", "any", "all") and pos + 1 < len(tokens) and tokens[pos + 1].lower() == "of":
            quant = take().lower()
            take()
            target = take()
            names = list(selections) if target.lower() == "them" else m.wildcard_names(target, selections)
            if not names:
                raise ValueError(f"no selection matches '{target}'")
            items = tuple(selections[n] for n in names)
            return m.And(items) if quant == "all" else m.Or(items)
        name = take()
        if name not in selections:
            raise ValueError(f"unknown selection '{name}'")
        return selections[name]

    node = expr()
    if pos != len(tokens):
        raise ValueError(f"unexpected '{tokens[pos]}' in condition")
    return node
