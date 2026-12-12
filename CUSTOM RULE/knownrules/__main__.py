"""Command line for rule packs. The GUI's "Import rules" button runs ``import`` and shows the JSON.

    python -m knownrules import <file|folder|zip> [...] [--pack user]
    python -m knownrules fetch [sigma|wazuh|all]
    python -m knownrules watched          # what TITAN watches, as JSON
    python -m knownrules stats            # installed packs: loaded / not applicable counts
    python -m knownrules example          # a TITAN-format example rule file
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from knownrules import fetch, packs, titan_json
from knownrules.views import watched_catalog

DEFAULT_DATA = Path(__file__).resolve().parent.parent / "data"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="knownrules")
    ap.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    sub = ap.add_subparsers(dest="cmd", required=True)
    imp = sub.add_parser("import")
    imp.add_argument("paths", nargs="+", type=Path)
    imp.add_argument("--pack", default="user")
    fe = sub.add_parser("fetch")
    fe.add_argument("which", nargs="?", default="all", choices=["sigma", "wazuh", "all"])
    sub.add_parser("watched")
    sub.add_parser("stats")
    sub.add_parser("example")
    a = ap.parse_args(argv)

    if a.cmd == "import":
        missing = [str(p) for p in a.paths if not p.exists()]
        if missing:
            print(json.dumps({"error": "not found: " + ", ".join(missing)}))
            return 2
        report = packs.import_sources(a.data_dir, a.paths, a.pack)
        print(json.dumps(report, default=str))
        return 0
    if a.cmd == "fetch":
        out = []
        if a.which in ("sigma", "all"):
            out.append(fetch.fetch_sigma(a.data_dir))
        if a.which in ("wazuh", "all"):
            out.append(fetch.fetch_wazuh(a.data_dir))
        print(json.dumps(out, indent=1))
        return 0
    if a.cmd == "watched":
        print(json.dumps(watched_catalog(), indent=1))
        return 0
    if a.cmd == "stats":
        res = packs.compile_all(a.data_dir)
        print(json.dumps({
            "loaded": len(res.rules), "files": res.files,
            "by_pack": Counter(r.pack for r in res.rules),
            "by_event_type": Counter(et for r in res.rules for et in r.event_types),
            "by_severity": Counter(r.severity for r in res.rules),
            "rejected": Counter(r.kind for r in res.rejected),
            "top_reject_reasons": Counter(r.reason for r in res.rejected).most_common(15),
        }, indent=1))
        return 0
    if a.cmd == "example":
        print(json.dumps(titan_json.example(), indent=1))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
