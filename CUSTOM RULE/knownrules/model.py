"""Compiled rule model shared by every rule dialect (Sigma, Wazuh, TITAN JSON).

A rule compiles to a small predicate tree over *view fields* (see views.py):
lower-cased, Sysmon-style names such as ``image`` or ``commandline``. Leaves
hold a pre-built matcher, so matching an event is plain string work with no
parsing at run time.

Two helpers make the engine cheap and honest:
- ``anchors()`` gives literal substrings at least one of which must appear in
  the event for the rule to possibly match. The engine skips every rule whose
  anchors are absent, so most rules cost one substring test per event.
- ``partial_eval()`` evaluates a tree with only some fields known (3-valued:
  True / False / None=unknown). It decides at load time which TITAN event
  types a rule can ever match, from constant fields like ``eventid``.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

# ── predicate nodes ──────────────────────────────────────────────────────

MatchFn = Callable[[str], bool]


@dataclass(frozen=True)
class Leaf:
    field: str                       # view field name, lower-case; "*" = any field (keyword search)
    fn: MatchFn                      # value (lower-cased unless cased) -> bool
    literal: str = ""                # a substring that must be present for fn to be True ("" = none known)
    cased: bool = False              # True: compare against the original-case value
    exists: bool | None = None       # set for "field exists" / "field is null" tests
    text: str = ""                   # human-readable form, for reports
    alts: tuple = ()                 # merged leaf: one of these literals must be present (for anchors)


@dataclass(frozen=True)
class And:
    items: tuple


@dataclass(frozen=True)
class Or:
    items: tuple


@dataclass(frozen=True)
class Not:
    item: Any
    # Fields the negated part reads. If the event lacks any of them, TITAN cannot tell whether the
    # exclusion applies, so the NOT is False: a gap in what TITAN saw never turns into an alert.
    need: frozenset = frozenset()


TRUE = And(())     # empty AND is True
FALSE = Or(())     # empty OR is False


def simplify(node):
    """Constant-fold TRUE/FALSE and flatten nested AND/OR."""
    if isinstance(node, Leaf):
        return node
    if isinstance(node, Not):
        inner = simplify(node.item)
        if inner == TRUE:
            return FALSE
        if inner == FALSE:
            return TRUE
        return Not(inner, frozenset(fields_of(inner) - {"*"}))
    kind = type(node)
    out = []
    for item in node.items:
        item = simplify(item)
        if kind is And:
            if item == FALSE:
                return FALSE
            if item == TRUE:
                continue
        else:
            if item == TRUE:
                return TRUE
            if item == FALSE:
                continue
        if type(item) is kind:
            out.extend(item.items)
        else:
            out.append(item)
    if len(out) == 1:
        return out[0]
    return kind(tuple(out))


# ── evaluation ───────────────────────────────────────────────────────────

def evaluate(node, view: dict[str, str], lower: dict[str, str]) -> bool:
    if isinstance(node, Leaf):
        if node.exists is not None:
            present = bool(view.get(node.field))
            return present if node.exists else not present
        if node.field == "*":
            src = view if node.cased else lower
            return any(node.fn(v) for v in src.values() if v)
        value = (view if node.cased else lower).get(node.field)
        if value is None:
            return False
        return node.fn(value)
    if isinstance(node, And):
        return all(evaluate(i, view, lower) for i in node.items)
    if isinstance(node, Or):
        return any(evaluate(i, view, lower) for i in node.items)
    for f in node.need:
        if not view.get(f):
            return False
    for f in _folder_tested_fields(node):
        if _name_only(view.get(f, "")):
            return False
    return not evaluate(node.item, view, lower)


def fields_used(node) -> set[str]:
    """Every view field a predicate reads ("*" when it searches all fields)."""
    if isinstance(node, Leaf):
        return {node.field}
    if isinstance(node, (And, Or)):
        out: set[str] = set()
        for item in node.items:
            out |= fields_used(item)
        return out
    return set(node.need) | fields_used(node.item)


def _name_only(image: str) -> bool:
    """'\\conhost.exe': TITAN knew the program's name but not its folder (always so for parent images
    and for file/network events)."""
    return image[:1] == "\\" and "\\" not in image[1:] and "/" not in image


_FOLDER_FIELDS: dict[int, frozenset] = {}


def _folder_tested_fields(node: Not) -> frozenset:
    """Image fields this exclusion tests against a folder ("unless Image starts with C:\\Windows\\System32\\").
    Such a test cannot be decided from a bare program name, so -- like a missing field -- it must not let
    the rule fire. Name tests ("unless ParentImage ends with \\services.exe") stay decidable. Cached per
    compiled node (rules live for the whole run)."""
    key = id(node)
    hit = _FOLDER_FIELDS.get(key)
    if hit is None:
        out = set()

        def walk(n):
            if isinstance(n, Leaf):
                if n.field.endswith("image"):
                    lits = n.alts or (n.literal,)
                    if any(isinstance(x, str) and ("\\" in x.lstrip("\\") or ":" in x or "/" in x) for x in lits):
                        out.add(n.field)
            elif isinstance(n, Not):
                walk(n.item)
            else:
                for i in n.items:
                    walk(i)
        walk(node.item)
        hit = _FOLDER_FIELDS[key] = frozenset(out)
    return hit


def partial_eval(node, known: dict[str, str | None]):
    """3-valued evaluation with only ``known`` fields defined (lower-case values).

    A field known to be absent is given as None: like ``evaluate``, its tests are False."""
    if isinstance(node, Leaf):
        if node.field == "*" or node.field not in known:
            return None
        if known[node.field] is None:
            return (node.exists is False) if node.exists is not None else False
        if node.exists is not None:
            present = bool(known[node.field])
            return present if node.exists else not present
        return node.fn(known[node.field])
    if isinstance(node, And):
        result = True
        for item in node.items:
            r = partial_eval(item, known)
            if r is False:
                return False
            if r is None:
                result = None
        return result
    if isinstance(node, Or):
        result = False
        for item in node.items:
            r = partial_eval(item, known)
            if r is True:
                return True
            if r is None:
                result = None
        return result
    if any(f in known and known[f] is None for f in node.need):
        return False
    r = partial_eval(node.item, known)
    return None if r is None else not r


def fields_of(node) -> set[str]:
    if isinstance(node, Leaf):
        return {node.field}
    if isinstance(node, Not):
        return fields_of(node.item)
    out: set[str] = set()
    for item in node.items:
        out |= fields_of(item)
    return out


def anchors(node) -> frozenset[str] | None:
    """Literals of which at least one must occur for ``node`` to be True; None = cannot tell."""
    if isinstance(node, Leaf):
        if node.cased:
            return None
        if node.alts:
            return frozenset(node.alts) if all(len(a) >= 3 for a in node.alts) else None
        return frozenset([node.literal]) if len(node.literal) >= 3 else None
    if isinstance(node, Not):
        return None
    if isinstance(node, Or):
        out: set[str] = set()
        for item in node.items:
            a = anchors(item)
            if a is None:
                return None
            out |= a
        return frozenset(out) if out else None
    best = None
    for item in node.items:                       # AND: any one child's anchors suffice; keep the smallest set
        a = anchors(item)
        if a is not None and (best is None or len(a) < len(best)
                              or (len(a) == len(best) and min(map(len, a)) > min(map(len, best)))):
            best = a
    return best


# ── leaf builders (all comparisons lower-case unless cased) ──────────────

def _longest_literal(parts: Iterable[str]) -> str:
    return max(parts, key=len, default="")


def eq(field_name: str, value: str, cased: bool = False) -> Leaf:
    v = value if cased else value.lower()
    return Leaf(field_name, lambda s, v=v: s == v, v, cased, text=f"{field_name} == {value!r}")


def contains(field_name: str, value: str, cased: bool = False) -> Leaf:
    v = value if cased else value.lower()
    return Leaf(field_name, lambda s, v=v: v in s, v, cased, text=f"{field_name} contains {value!r}")


def startswith(field_name: str, value: str, cased: bool = False) -> Leaf:
    v = value if cased else value.lower()
    return Leaf(field_name, lambda s, v=v: s.startswith(v), v, cased, text=f"{field_name} starts with {value!r}")


def endswith(field_name: str, value: str, cased: bool = False) -> Leaf:
    v = value if cased else value.lower()
    return Leaf(field_name, lambda s, v=v: s.endswith(v), v, cased, text=f"{field_name} ends with {value!r}")


def glob(field_name: str, pattern: str, cased: bool = False) -> Leaf:
    """Sigma-style wildcard match (* and ?, backslash escapes them); whole-value match."""
    p = pattern if cased else pattern.lower()
    regex, literals = _glob_to_regex(p)
    rx = re.compile(regex, re.DOTALL)
    return Leaf(field_name, lambda s, rx=rx: rx.fullmatch(s) is not None,
                _longest_literal(literals), cased, text=f"{field_name} like {pattern!r}")


def regex(field_name: str, pattern: str, flags: int = 0, label: str = "matches") -> Leaf:
    rx = re.compile(pattern, flags)
    cased = not (flags & re.IGNORECASE)
    return Leaf(field_name, lambda s, rx=rx: rx.search(s) is not None, "", cased,
                text=f"{field_name} {label} /{pattern}/")


def cidr(field_name: str, network: str) -> Leaf:
    net = ipaddress.ip_network(network, strict=False)

    def fn(s: str, net=net) -> bool:
        try:
            return ipaddress.ip_address(s) in net
        except ValueError:
            return False
    return Leaf(field_name, fn, text=f"{field_name} in {network}")


def compare(field_name: str, op: str, number: float) -> Leaf:
    ops = {"gt": float.__gt__, "gte": float.__ge__, "lt": float.__lt__, "lte": float.__le__}
    cmp = ops[op]

    def fn(s: str, cmp=cmp, number=number) -> bool:
        try:
            return cmp(float(s), number)
        except ValueError:
            return False
    return Leaf(field_name, fn, text=f"{field_name} {op} {number}")


def exists(field_name: str, present: bool = True) -> Leaf:
    return Leaf(field_name, lambda s: True, exists=present,
                text=f"{field_name} {'exists' if present else 'is empty'}")


def _glob_to_regex(p: str) -> tuple[str, list[str]]:
    out, literals, cur = [], [], []
    i = 0
    while i < len(p):
        c = p[i]
        if c == "\\" and i + 1 < len(p) and p[i + 1] in "*?\\":
            cur.append(p[i + 1])
            out.append(re.escape(p[i + 1]))
            i += 2
            continue
        if c in "*?":
            literals.append("".join(cur))
            cur = []
            out.append(".*" if c == "*" else ".")
        else:
            cur.append(c)
            out.append(re.escape(c))
        i += 1
    literals.append("".join(cur))
    return "".join(out), literals


def has_wildcard(value: str) -> bool:
    i = 0
    while i < len(value):
        if value[i] == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            i += 2
            continue
        if value[i] in "*?":
            return True
        i += 1
    return False


def unescape(value: str) -> str:
    return re.sub(r"\\([*?\\])", r"\1", value)


def merge_contains(node, minimum: int = 6):
    """OR of many plain ``contains`` tests on one field -> one compiled alternation (C speed)."""
    if isinstance(node, Leaf):
        return node
    if isinstance(node, Not):
        return Not(merge_contains(node.item, minimum), node.need)
    items = tuple(merge_contains(i, minimum) for i in node.items)
    if isinstance(node, Or):
        groups: dict[str, list[Leaf]] = {}
        rest = []
        for i in items:
            if isinstance(i, Leaf) and i.text.startswith(f"{i.field} contains") and not i.cased \
                    and i.exists is None and i.literal and not i.alts:
                groups.setdefault(i.field, []).append(i)
            else:
                rest.append(i)
        merged = []
        for fname, leaves in groups.items():
            if len(leaves) < minimum:
                merged += leaves
                continue
            lits = tuple(sorted({lf.literal for lf in leaves}, key=len, reverse=True))
            rx = re.compile("|".join(map(re.escape, lits)))
            merged.append(Leaf(fname, lambda s, rx=rx: rx.search(s) is not None, "", False,
                               text=f"{fname} contains any of {len(lits)} values", alts=lits))
        return Or(tuple(rest + merged))
    return And(items)


# ── compiled rule ────────────────────────────────────────────────────────

SEVERITIES = ("low", "medium", "high")


@dataclass
class CompiledRule:
    rule_id: str                     # "sigma:<uuid>", "wazuh:<id>", "titan:<id>"
    source: str                      # sigma | wazuh | titan
    pack: str                        # pack folder name, e.g. "sigma", "wazuh", "user"
    title: str
    level: str                       # the dialect's own level text, shown as-is
    severity: str                    # low | medium | high (TITAN alert scale)
    predicate: Any
    event_types: tuple[str, ...] = ()
    description: str = ""
    tags: tuple[str, ...] = ()       # e.g. attack.t1059.001
    references: tuple[str, ...] = ()
    author: str = ""
    file: str = ""
    notes: list[str] = field(default_factory=list)   # load-time caveats, e.g. "filter needs OriginalFileName"
    anchor_set: frozenset[str] | None = None
    runs: int = 0                    # live cost accounting (engine's adaptive CPU guard)
    cost_s: float = 0.0
    disabled: bool = False

    def finalize(self) -> CompiledRule:
        self.predicate = merge_contains(simplify(self.predicate))
        self.anchor_set = anchors(self.predicate)
        return self

    def to_summary(self) -> dict[str, Any]:
        return {"rule_id": self.rule_id, "source": self.source, "pack": self.pack, "title": self.title,
                "level": self.level, "severity": self.severity, "event_types": list(self.event_types),
                "tags": list(self.tags), "file": self.file, "notes": self.notes}


@dataclass
class Rejected:
    """A rule that was read but cannot run on this machine, with the reason in plain words."""
    rule_id: str
    title: str
    file: str
    reason: str
    kind: str = "not_applicable"     # not_applicable | unsupported | invalid
    missing_fields: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"rule_id": self.rule_id, "title": self.title, "file": self.file, "reason": self.reason,
                "kind": self.kind, "missing_fields": list(self.missing_fields)}


def wildcard_names(pattern: str, names: Iterable[str]) -> list[str]:
    return [n for n in names if fnmatch.fnmatchcase(n, pattern)]
