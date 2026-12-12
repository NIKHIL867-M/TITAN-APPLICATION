"""Wazuh ruleset (XML) -> CompiledRule.

A Wazuh rule only fires when one of its parents (``if_sid`` / ``if_group``)
fired, so each rule compiles to: its own conditions AND (any parent's chain).
The base chain (60000 decoded Windows event -> 60004 Sysmon channel -> 61603
event ID 1 ...) is evaluated against the constant fields of every TITAN view,
which tells us which TITAN event types the rule can ever see.

Supported: field (pcre2 / osregex / osmatch, negate), match / regex on the
whole event, if_sid, if_group, group, description, mitre, decoded_as.
Not supported (reported, never half-run): frequency/timeframe correlations,
if_matched_*, same_*/different_*, CDB lists, if_level.

Matching is case-insensitive: Windows paths and command lines are, and TITAN
normalizes channel/provider constants to lower case.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from knownrules import model as m
from knownrules.views import VIEWS, view_has_field

MIN_ALERT_LEVEL = 3
_UNSUPPORTED_TAGS = {"if_matched_sid": "correlates with an earlier alert (if_matched_sid)",
                     "if_matched_group": "correlates with an earlier alert (if_matched_group)",
                     "if_level": "depends on alert level chaining (if_level)",
                     "list": "uses a CDB lookup list",
                     "same_field": "compares fields across events", "different_field": "compares fields across events",
                     "same_srcip": "compares fields across events", "same_user": "compares fields across events",
                     "not_same_field": "compares fields across events"}
_IGNORED_TAGS = {"description", "options", "group", "mitre", "info", "category", "if_sid", "if_group",
                 "field", "match", "regex", "decoded_as", "check_if_ignored", "compliance", "pci_dss",
                 "gdpr", "hipaa", "nist_800_53", "tsc", "gpg13"}


def severity_for(level: int) -> str:
    return "high" if level >= 12 else "medium" if level >= 7 else "low"


@dataclass
class _Raw:
    rule_id: str
    level: int
    file: str
    groups: list[str]
    parents: list[str] = field(default_factory=list)
    parent_groups: list[str] = field(default_factory=list)
    conditions: list = field(default_factory=list)
    description: str = ""
    mitre: list[str] = field(default_factory=list)
    problem: str = ""
    fields: set[str] = field(default_factory=set)


def norm_field(name: str) -> str:
    return name.split(".")[-1].replace("_", "").lower()


def _osregex(pattern: str) -> str:
    out, i = [], 0
    classes = {"w": r"[\w@\-]", "W": r"[^\w@\-]", "d": r"\d", "D": r"\D", "s": r"\s", "S": r"\S",
               "p": r"[!-/:-@\[-`{-~]", ".": "."}
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            n = pattern[i + 1]
            out.append(classes.get(n, re.escape(n)))
            i += 2
            continue
        out.append(c if c in "^$|()+*" else re.escape(c))
        i += 1
    return "".join(out)


def _osmatch(pattern: str) -> str:
    alts = []
    for alt in pattern.split("|"):
        start, end = alt.startswith("^"), alt.endswith("$") and not alt.endswith("\\$")
        core = alt[1 if start else 0: -1 if end else None]
        alts.append(("^" if start else "") + re.escape(core) + ("$" if end else ""))
    return "|".join(alts)


def _leaf(field_name: str, pattern: str, kind: str):
    kind = (kind or "osregex").lower()
    if kind == "pcre2":
        rx = pattern
    elif kind == "osmatch":
        rx = _osmatch(pattern)
    else:
        rx = _osregex(pattern)
    return m.regex(field_name, rx, re.IGNORECASE | re.DOTALL, label=f"~{kind}")


def parse_file(path: Path) -> tuple[list[_Raw], str]:
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    try:
        root = ET.fromstring(f"<root>{text}</root>")
    except ET.ParseError as exc:
        return [], f"not valid XML: {exc}"
    rules = []
    for group in root.iter("group"):
        group_names = [g.strip() for g in (group.get("name") or "").split(",") if g.strip()]
        for el in group.findall("rule"):
            rules.append(_parse_rule(el, group_names, path.name))
    return rules, ""


def _parse_rule(el: ET.Element, group_names: list[str], file_name: str) -> _Raw:
    raw = _Raw(rule_id=el.get("id", "?"), level=int(el.get("level", "0") or 0), file=file_name,
               groups=list(group_names))
    if el.get("frequency") or el.get("timeframe"):
        raw.problem = "counts repeated events over a time window (frequency/timeframe)"
    for child in el:
        try:
            _apply_child(raw, child)
        except re.error as exc:
            if not raw.problem:
                raw.problem = f"pattern Python cannot run ({exc}): {(child.text or '').strip()[:80]}"
    return raw


def _apply_child(raw: _Raw, child: ET.Element) -> None:
    if True:
        tag, text = child.tag, (child.text or "").strip()
        if tag in _UNSUPPORTED_TAGS and not raw.problem:
            raw.problem = _UNSUPPORTED_TAGS[tag]
        elif tag == "if_sid":
            raw.parents += [p for p in re.split(r"[,\s]+", text) if p]
        elif tag == "if_group":
            raw.parent_groups += [g for g in re.split(r"[,\s]+", text) if g]
        elif tag == "group":
            raw.groups += [g.strip() for g in text.split(",") if g.strip()]
        elif tag == "description":
            raw.description = text
        elif tag == "mitre":
            raw.mitre += [(i.text or "").strip() for i in child.iter("id") if (i.text or "").strip()]
        elif tag == "field":
            name = norm_field(child.get("name", ""))
            raw.fields.add(child.get("name", ""))
            node = _leaf(name, text, child.get("type", "osregex"))
            raw.conditions.append(m.Not(node) if child.get("negate") == "yes" else node)
        elif tag in ("match", "regex"):
            node = _leaf("*", text, child.get("type", "osmatch" if tag == "match" else "osregex"))
            raw.conditions.append(m.Not(node) if child.get("negate") == "yes" else node)
        elif tag not in _IGNORED_TAGS and not raw.problem:
            raw.problem = f"uses <{tag}>, which TITAN does not support yet"


def compile_files(paths: list[Path], pack: str) -> tuple[list[m.CompiledRule], list[m.Rejected]]:
    """Compile a set of Wazuh rule files together, so chains across files resolve."""
    raws: dict[str, _Raw] = {}
    rejected: list[m.Rejected] = []
    for p in paths:
        rules, err = parse_file(p)
        if err:
            rejected.append(m.Rejected(p.name, p.name, p.name, err, "invalid"))
        for r in rules:
            raws[r.rule_id] = r                      # later definition (overwrite="yes") wins
    by_group: dict[str, list[str]] = {}
    for r in raws.values():
        for g in r.groups:
            by_group.setdefault(g, []).append(r.rule_id)

    memo: dict[str, object] = {}

    def chain(rule_id: str, depth: int = 0):
        if rule_id in memo:
            return memo[rule_id]
        r = raws.get(rule_id)
        if r is None or depth > 40:
            return None
        if r.problem:
            memo[rule_id] = None
            return None
        memo[rule_id] = m.FALSE                      # cycle guard
        parent_ids = list(r.parents) + [pid for g in r.parent_groups for pid in by_group.get(g, [])]
        parent_preds = [chain(pid, depth + 1) for pid in parent_ids if pid != rule_id]
        parent_preds = [p for p in parent_preds if p is not None]
        if parent_ids and not parent_preds:
            memo[rule_id] = None
            return None
        own = m.And(tuple(r.conditions))
        pred = m.And((own, m.Or(tuple(parent_preds)))) if parent_ids else own
        memo[rule_id] = m.simplify(pred)
        return memo[rule_id]

    # Wazuh reports the most specific rule an event reaches: if any child of X matches (often a
    # level-0 "legitimate parent" child), X itself does not alert. So X fires only when no child does.
    children: dict[str, list[_Raw]] = {}
    for r in raws.values():
        for pid in r.parents:
            children.setdefault(pid, []).append(r)
        for g in r.parent_groups:
            for pid in by_group.get(g, []):
                children.setdefault(pid, []).append(r)

    def child_override(rule_id: str):
        preds = [m.And(tuple(c.conditions)) for c in children.get(rule_id, ())
                 if not c.problem and c.conditions and c.rule_id != rule_id]
        return m.Or(tuple(preds)) if preds else None

    compiled = []
    for r in raws.values():
        if r.level < MIN_ALERT_LEVEL:
            continue                                  # level 0-2 rules only group/silence; they never alert
        title = r.description or f"Wazuh rule {r.rule_id}"

        def reject(reason, kind="not_applicable", missing=(), r=r, title=title):
            rejected.append(m.Rejected(f"wazuh:{r.rule_id}", title, r.file, reason, kind, tuple(missing)))

        if r.problem:
            reject(r.problem, "unsupported")
            continue
        pred = chain(r.rule_id)
        if pred is None:
            missing_parents = [p for p in r.parents if p not in raws]
            reject("depends on Wazuh rule(s) " + ", ".join(missing_parents or r.parents or r.parent_groups)
                   + " that are missing or unsupported")
            continue
        override = child_override(r.rule_id)
        if override is not None:
            pred = m.simplify(m.And((pred, m.Not(override))))
        all_fields = {f for f in m.fields_of(pred) if f != "*"}
        applicable = []
        for et, view in VIEWS.items():
            usable = {f for f in all_fields if view_has_field(et, f)}
            known = {k: v for k, v in view.constants.items()}
            # fields this view never has are empty for it: decide with them known-missing
            for f in all_fields - usable:
                known.setdefault(f, None)
            if m.partial_eval(pred, known) is not False:
                applicable.append(et)
        if not applicable:
            needed = sorted(f for f in all_fields if not any(view_has_field(et, f) for et in VIEWS))
            reject(("needs " + ", ".join(needed) + ", which TITAN does not observe") if needed
                   else "its event channel / event ID is not one TITAN collects", missing=needed)
            continue
        rule = m.CompiledRule(
            rule_id=f"wazuh:{r.rule_id}", source="wazuh", pack=pack, title=title, level=str(r.level),
            severity=severity_for(r.level), predicate=pred, event_types=tuple(applicable),
            tags=tuple(f"attack.{t.lower()}" for t in r.mitre), file=r.file)
        compiled.append(rule.finalize())
    return compiled, rejected
