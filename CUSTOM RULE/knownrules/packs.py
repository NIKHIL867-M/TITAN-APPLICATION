"""Rule packs on disk, and the "universal connector" importer.

Layout under data/rule_packs/:
    sigma/      downloaded SigmaHQ Windows rules (fetch.py)
    wazuh/      downloaded Wazuh Windows rule files (fetch.py)
    user/       everything imported by people (GUI "Import rules", or the inbox)
    inbox/      drop files or folders here; the watcher imports them within seconds
    settings.json   {"disabled_rules": ["sigma:<id>", ...]}
    import_report.json  the last import's result, for the GUI

Every pack is compiled the same way: *.yml/*.yaml = Sigma, *.xml = Wazuh
(compiled together so parent chains resolve), *.json/*.jsonl = TITAN format.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from knownrules import model as m
from knownrules import sigma, titan_json, wazuh
from knownrules.views import watched_catalog

SIGMA_EXT = {".yml", ".yaml"}
WAZUH_EXT = {".xml"}
TITAN_EXT = {".json", ".jsonl"}
RULE_EXT = SIGMA_EXT | WAZUH_EXT | TITAN_EXT
_RESERVED = {"inbox", "_rejected"}


@dataclass
class CompileResult:
    rules: list[m.CompiledRule] = field(default_factory=list)
    rejected: list[m.Rejected] = field(default_factory=list)
    files: int = 0


def packs_dir(data_dir: Path) -> Path:
    return data_dir / "rule_packs"


def compile_paths(paths: list[Path], pack: str) -> CompileResult:
    out = CompileResult()
    xml_files = []
    for p in sorted(paths):
        ext = p.suffix.lower()
        if ext in SIGMA_EXT:
            ok, bad = sigma.compile_file(p, pack)
        elif ext in TITAN_EXT:
            ok, bad = titan_json.compile_file(p, pack)
        elif ext in WAZUH_EXT:
            xml_files.append(p)
            continue
        else:
            continue
        out.files += 1
        out.rules += ok
        out.rejected += bad
    if xml_files:
        ok, bad = wazuh.compile_files(xml_files, pack)
        out.files += len(xml_files)
        out.rules += ok
        out.rejected += bad
    return out


def _rule_files(folder: Path) -> list[Path]:
    return [p for p in folder.rglob("*") if p.is_file() and p.suffix.lower() in RULE_EXT
            and not p.name.startswith(".")]


def compile_all(data_dir: Path) -> CompileResult:
    """Every installed pack (not the inbox), minus rules disabled in settings.json."""
    root = packs_dir(data_dir)
    total = CompileResult()
    if not root.exists():
        return total
    disabled = set(load_settings(data_dir).get("disabled_rules", []))
    seen: set[str] = set()
    for pack_dir in sorted(p for p in root.iterdir() if p.is_dir() and p.name not in _RESERVED):
        res = compile_paths(_rule_files(pack_dir), pack_dir.name)
        total.files += res.files
        total.rejected += res.rejected
        for r in res.rules:
            if r.rule_id in disabled or r.rule_id in seen:
                continue
            seen.add(r.rule_id)
            total.rules.append(r)
    return total


def signature(data_dir: Path) -> tuple:
    """Cheap change detector: folder mtimes + settings mtime (adding/removing files bumps the folder)."""
    root = packs_dir(data_dir)
    if not root.exists():
        return ()
    sig = []
    for d in [root, *sorted(p for p in root.rglob("*") if p.is_dir() and "inbox" not in p.parts)]:
        try:
            sig.append((str(d), d.stat().st_mtime_ns))
        except OSError:
            pass
    settings = root / "settings.json"
    if settings.exists():
        sig.append(("settings", settings.stat().st_mtime_ns))
    return tuple(sig)


def load_settings(data_dir: Path) -> dict[str, Any]:
    try:
        return json.loads((packs_dir(data_dir) / "settings.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


# ── importer ("universal connector") ─────────────────────────────────────

def _expand(sources: list[Path], work: Path) -> list[tuple[Path, str]]:
    """(rule file, display name) for every rule file in the given files/folders/zips."""
    out = []
    for src in sources:
        if src.is_dir():
            out += [(p, str(p.relative_to(src.parent))) for p in _rule_files(src)]
        elif src.suffix.lower() == ".zip":
            target = work / f"zip_{len(out)}_{src.stem}"
            with zipfile.ZipFile(src) as z:
                for info in z.infolist():
                    name = Path(info.filename)
                    if info.is_dir() or name.suffix.lower() not in RULE_EXT or ".." in name.parts:
                        continue
                    dest = target / name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with z.open(info) as fin, open(dest, "wb") as fout:
                        shutil.copyfileobj(fin, fout)
                    out.append((dest, f"{src.name}/{info.filename}"))
        elif src.is_file() and src.suffix.lower() in RULE_EXT:
            out.append((src, src.name))
    return out


def import_sources(data_dir: Path, sources: list[Path], pack: str = "user") -> dict[str, Any]:
    """Check every rule in ``sources`` against what TITAN watches; install the files that hold at
    least one usable rule into rule_packs/<pack>/; report everything in plain words."""
    root = packs_dir(data_dir)
    dest_dir = root / pack
    report: dict[str, Any] = {"imported_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "pack": pack,
                              "files": [], "loaded": 0, "not_applicable": 0, "unsupported": 0,
                              "invalid": 0, "skipped_files": []}
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        expanded = _expand(sources, work)
        known_ext = {p for p, _ in expanded}
        for src in sources:
            if src.is_file() and src.suffix.lower() not in RULE_EXT | {".zip"}:
                report["skipped_files"].append({"file": src.name, "reason": "not a rule file "
                                                "(use .yml/.yaml Sigma, .xml Wazuh, .json/.jsonl TITAN, or .zip)"})
        wazuh_group = [p for p in known_ext if p.suffix.lower() in WAZUH_EXT]
        # Wazuh children often need base chains already installed: compile with the installed wazuh pack too.
        installed_wazuh = _rule_files(root / "wazuh") if (root / "wazuh").exists() else []
        wazuh_ok, wazuh_bad = wazuh.compile_files(wazuh_group + installed_wazuh, pack) if wazuh_group else ([], [])
        for path, display in expanded:
            ext = path.suffix.lower()
            if ext in WAZUH_EXT:
                ok = [r for r in wazuh_ok if r.file == path.name]
                bad = [r for r in wazuh_bad if r.file == path.name]
            else:
                res = compile_paths([path], pack)
                ok, bad = res.rules, res.rejected
            entry = {"file": display, "format": {**{e: "sigma" for e in SIGMA_EXT}, **{e: "wazuh" for e in WAZUH_EXT},
                                                 **{e: "titan" for e in TITAN_EXT}}[ext],
                     "loaded": [r.to_summary() for r in ok], "rejected": [r.to_dict() for r in bad]}
            report["files"].append(entry)
            report["loaded"] += len(ok)
            for r in bad:
                report[r.kind if r.kind in ("not_applicable", "unsupported", "invalid") else "invalid"] += 1
            if ok:
                dest = dest_dir / path.name
                if dest.exists() and dest.read_bytes() != path.read_bytes():
                    dest = dest_dir / f"{path.stem}_{int(time.time())}{path.suffix}"
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, dest)
                entry["installed_as"] = str(dest.relative_to(root))
    report["missing_fields"] = sorted({f for fe in report["files"] for r in fe["rejected"]
                                       for f in r.get("missing_fields", [])})
    report["watched"] = watched_catalog()
    write_report(data_dir, report)
    return report


def write_report(data_dir: Path, report: dict[str, Any]) -> None:
    root = packs_dir(data_dir)
    root.mkdir(parents=True, exist_ok=True)
    tmp = root / "import_report.json.tmp"
    tmp.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    os.replace(tmp, root / "import_report.json")


def drain_inbox(data_dir: Path) -> dict[str, Any] | None:
    """Import whatever was dropped into rule_packs/inbox/, then clear it. None when empty.
    A file still being written (changed in the last 2 s) waits for the next pass."""
    inbox = packs_dir(data_dir) / "inbox"
    if not inbox.exists():
        return None
    items = [p for p in inbox.iterdir() if not p.name.startswith(".")]
    now = time.time()
    if not items or any(now - p.stat().st_mtime < 2 for p in items):
        return None
    report = import_sources(data_dir, items)
    for p in items:
        shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink(missing_ok=True)
    report["source"] = "inbox"
    write_report(data_dir, report)
    return report
