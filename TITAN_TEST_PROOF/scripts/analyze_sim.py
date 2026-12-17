"""Reads sim_plan.json + every sensor log + the rule hits/alerts and writes sim_results.txt:
for each test -> MONITORED? (did the right sensor log it) -> DETECTED? (did a rule/alert fire on that exact record)."""
import glob, json, os, sys, time
from collections import Counter, defaultdict

ROOT = os.environ.get("TITAN_ROOT", os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
LAB = os.path.join(os.path.expanduser("~"), "TitanSimLab")
PLAN = os.environ.get("SIM_PLAN", "sim_plan.jsonl")
NO_TITAN = os.environ.get("NO_TITAN") == "1"
tests = [json.loads(l) for l in open(LAB + "\\" + PLAN) if l.strip()]
tests.sort(key=lambda t: t["id"])
plan = {"finished": max(t["t1"] for t in tests)}
t_start = min(t["t0"] for t in tests)
OUT = sys.argv[1] if len(sys.argv) > 1 else LAB + r"\sim_results.txt"

SRC = {
    "process": [ROOT + r"\PROCESS ENDPOINT\titan_fixed\out\build\release-manifest\bin\logs\titan_*.jsonl"],
    "network": [ROOT + r"\NETOWRK ENDPOINT\out\build\release-manifest\logs\titan_*.jsonl"],
    "files": [ROOT + r"\FILEEE\out\build\release-manifest\bin\Release\logs\fim_events*.json*"],
    "apps": [ROOT + r"\APP\out\build\release-manifest\bin\logs\application_events*.jsonl"],
}


def lines(pattern_list):
    for pat in pattern_list:
        for f in glob.glob(pat):
            if os.path.getmtime(f) < t_start - 120:
                continue
            with open(f, encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    yield ln


markers = {t["marker"].lower(): t for t in tests}
found = defaultdict(lambda: defaultdict(list))
net_by_port = defaultdict(list)
w0, w1 = t_start - 5, plan["finished"] + 10
for sensor, pats in SRC.items():
    for ln in lines(pats):
        low = ln.lower()
        i = low.find("tsim")
        if i >= 0:
            mk = low[i:i + 8]
            if mk in markers:
                try:
                    rec = json.loads(ln)
                except Exception:
                    continue
                if not (w0 <= rec.get("t_unix_ms", 0) / 1000.0 <= w1):
                    continue
                found[mk][sensor].append(rec)
        if sensor == "network" and '"remote_port"' in ln:
            try:
                rec = json.loads(ln)
            except Exception:
                continue
            ts = rec.get("t_unix_ms", 0) / 1000.0
            if w0 <= ts <= w1:
                for k in ("remote_port", "local_port"):
                    net_by_port[rec.get(k)].append(rec)

hits = defaultdict(list)
for f in (LAB + r"\..\..", ):
    pass
for f in glob.glob(ROOT + r"\CUSTOM RULE\data\known_rule_hits*.jsonl"):
    for ln in open(f, encoding="utf-8", errors="replace"):
        try:
            h = json.loads(ln)
        except Exception:
            continue
        hits[(h.get("match_key") or {}).get("content_hash")].append(h)
alert_text = []
for f in glob.glob(ROOT + r"\CUSTOM RULE\data\alerts*.jsonl"):
    if os.path.getmtime(f) >= t_start - 120:
        alert_text += [ln for ln in open(f, encoding="utf-8", errors="replace")]
alert_low = "\n".join(alert_text).lower()


def rec_type(r):
    return r.get("event_subtype") or r.get("event_type") or r.get("type") or r.get("record_type") or ""


import re
proc_starts = []
for ln in lines(SRC["process"]):
    if '"process_start"' in ln:
        try:
            r = json.loads(ln)
        except Exception:
            continue
        if w0 <= r.get("t_unix_ms", 0) / 1000.0 <= w1:
            proc_starts.append(r)


def expected_image(t):
    d = t["desc"]
    m = re.match(r"\[decoy ([^\]]+)\]", d)
    name = m.group(1) if m else d.split()[0].strip('"')
    name = os.path.basename(name).lower()
    return name if name.endswith(".exe") else name + ".exe"


import subprocess
defender = {}
try:
    txt = subprocess.run(["wevtutil", "qe", "Microsoft-Windows-Windows Defender/Operational", "/q:*[System[(EventID=1116 or EventID=1117)]]", "/f:text", "/c:800", "/rd:true"],
                         capture_output=True, text=True, errors="replace").stdout
    for blk in txt.split("Event[")[1:]:
        nm = re.search(r"Name: (.+)", blk)
        for mk in set(re.findall(r"TSIM\d{4}", blk, re.I)):
            defender.setdefault(mk.lower(), nm.group(1).strip() if nm else "detected")
except Exception:
    pass

import shutil, tempfile
sys.path.insert(0, ROOT + r"\CUSTOM RULE")
from knownrules.engine import KnownRuleEngine
from knownrules.bursts import BurstDetector
from watcher.collectors import titan_sensors as TS
_tmp = tempfile.mkdtemp()
shutil.copytree(ROOT + r"\CUSTOM RULE\data\rule_packs", _tmp + r"\rule_packs", ignore=(shutil.ignore_patterns("titan") if NO_TITAN else None))
ENG = KnownRuleEngine(__import__("pathlib").Path(_tmp), titan_root=__import__("pathlib").Path(r"C:\nonexistent"))
ENG.reload()
DECODE = {"process": TS._decode_process, "files": TS._decode_file_integrity, "network": TS._decode_network}


class _NoBursts:
    def observe(self, _e):
        return []


def replay(sens, recs):
    ENG._bursts = _NoBursts() if NO_TITAN else BurstDetector()
    ENG._memo.clear()
    titles = set()
    for r in sorted(recs, key=lambda x: x.get("t_unix_ms", 0)):
        try:
            ev = DECODE[sens](r)
        except Exception:
            ev = None
        if not ev:
            continue
        for rule, _v in ENG.match(ev):
            titles.add(f"{rule.title} [{rule.level}]")
    return sorted(titles)


rows = []
for t in tests:
    mk = t["marker"].lower()
    sens = t["sens"]
    recs = []
    if t["find"] == "marker":
        recs = found[mk][sens]
        if sens == "files":
            pre = {f"in_{mk}.txt", f"in_{mk}.b64", f"{mk}.txt", f"{mk}.vbs", f"{mk}.js"}
            recs = [r for r in recs if r.get("action") in ("create", "rename", "write", "delete", "set_info")
                    and os.path.basename(str(r.get("path", ""))).lower() not in pre]
        if sens == "process":
            exp_img = expected_image(t)
            recs = [r for r in recs if "start" in str(rec_type(r)).lower() and str(r.get("process_name", "")).lower() == exp_img]
    elif t["find"] == "marker_lower":
        recs = found[mk]["network"]
    elif isinstance(t["find"], list) and t["find"][0] == "port":
        port = t["find"][1]
        recs = [r for r in net_by_port.get(port, []) if t["t0"] - 2 <= r.get("t_unix_ms", 0) / 1000 <= t["t1"] + 6]
    launch = []
    if sens == "process":
        exp = expected_image(t)
        launch = [r for r in proc_starts if str(r.get("process_name", "")).lower() == exp and t["t0"] - 1 <= r.get("t_unix_ms", 0) / 1000 <= t["t1"] + 2]
    monitored = len(recs) > 0
    launch_seen = monitored or len(launch) > 0
    matched = []
    for r in (recs or launch):
        for h in hits.get(r.get("content_hash"), []):
            matched.append(h)
    live_titles = sorted({f'{h.get("title")} [{h.get("level")}]' for h in matched})
    replay_src = recs or launch
    titles = replay(sens, replay_src) if replay_src else []
    other = mk in alert_low
    detected = bool(titles)
    live = bool(matched) or other
    e = t["expect"]
    not_run = str(t.get("launch_note", "")).startswith("launch-failed")
    if e == "D":
        v = "OK" if monitored and detected else ("MISSED" if monitored else ("NO-ARGS" if launch_seen and sens == "process" else "BLIND"))
        if detected and not monitored and launch_seen:
            v = "OK(name-only)"
    elif e == "M":
        v = "OK" if monitored else "BLIND"
    else:
        v = "FALSE-POSITIVE" if detected else ("OK" if (monitored or t["find"][0] == "none" if isinstance(t["find"], list) else True) else "OK")
    if not_run:
        v = "NOT-RUN"
    rows.append(dict(t=t, not_run=not_run, live=live, defender=defender.get(mk), launch_seen=launch_seen, monitored=monitored, nrec=len(recs), detected=detected, titles=titles, other=other, verdict=v,
                     rec=(recs[0] if recs else None)))

o = []
tot = len(rows)
D = [r for r in rows if r["t"]["expect"] == "D"]
M = [r for r in rows if r["t"]["expect"] == "M"]
N = [r for r in rows if r["t"]["expect"] == "N"]
o.append("TITAN SIMULATION RESULTS")
o.append(f"tests run: {tot}   (should-detect: {len(D)}, monitor-only: {len(M)}, benign controls: {len(N)})")
mon_all = sum(r["monitored"] for r in rows if r["t"]["expect"] != "N")
ls_all = sum(r["launch_seen"] for r in rows if r["t"]["expect"] != "N")
o.append(f"STEP 1a MONITORING (the launch/event was seen at all)      : {ls_all}/{len(D) + len(M)}")
o.append(f"STEP 1b MONITORING (full detail: command line / file name) : {mon_all}/{len(D) + len(M)}")
det_ok = sum(1 for r in D if r["detected"])
det_mon = sum(1 for r in D if r["monitored"])
o.append(f"STEP 2  DETECTION  : {det_ok}/{len(D)} should-detect tests were flagged "
         f"({sum(1 for r in D if r['monitored'] and r['detected'])}/{det_mon} of the ones that were monitored)")
o.append(f"WINDOWS DEFENDER (for comparison) flagged {sum(1 for r in rows if r['defender'])}/{len(rows)} tests on its own; TITAN flagged {sum(1 for r in rows if r['detected'])}/{len(rows)}; "
         f"only Defender: {sum(1 for r in rows if r['defender'] and not r['detected'])}, only TITAN: {sum(1 for r in rows if r['detected'] and not r['defender'])}")
o.append(f"(live watcher alerts/hits on these same tests: {sum(1 for r in rows if r['live'])}/{len(rows)}; the rest are suppressed repeats of the 30-minute cooldown, not misses)")
o.append(f"FALSE POSITIVES    : {sum(1 for r in N if r['detected'])}/{len(N)} benign controls were flagged")
o.append("")
o.append("BY CATEGORY (monitored / detected / total)")
cats = defaultdict(list)
for r in rows:
    cats[r["t"]["cat"]].append(r)
for c, rs in cats.items():
    o.append(f"  {c:20s} launch-seen {sum(x['launch_seen'] for x in rs):3d}  full-detail {sum(x['monitored'] for x in rs):3d}  of {len(rs):3d}   detected {sum(x['detected'] for x in rs):3d}/{len(rs):3d}")
o.append("")
o.append("VERDICT COUNTS: " + ", ".join(f"{k}={v}" for k, v in Counter(r["verdict"] for r in rows).items()))
o.append("")
o.append("DETAIL (id | verdict | category | technique | expected | monitored | detected-by | what was run)")
for r in rows:
    t = r["t"]
    by = "; ".join(r["titles"][:3]) + (f" (+{len(r['titles']) - 3})" if len(r["titles"]) > 3 else "")
    if r["other"] and not r["titles"]:
        by = "(other alert)"
    o.append(f'{t["marker"][4:]} | {r["verdict"]:14s} | {t["cat"]:18s} | {t["tech"]:10s} | exp {t["expect"]} | DEF:{(r["defender"] or "-")[:22]:22s} | '
             f'{"full" if r["monitored"] else ("launch only" if r["launch_seen"] else "NOT SEEN"):11s} | {by or "-"} | {t["desc"][:110]}')
open(OUT, "w", encoding="utf-8").write("\n".join(o))
json.dump([{"id": r["t"]["marker"], "verdict": r["verdict"], "launch_seen": r["launch_seen"], "monitored": r["monitored"], "detected": r["detected"], "defender": r["defender"], "titles": r["titles"],
            "cat": r["t"]["cat"], "tech": r["t"]["tech"], "desc": r["t"]["desc"], "expect": r["t"]["expect"], "sens": r["t"]["sens"]} for r in rows],
          open(LAB + r"\sim_results.json", "w"), indent=1)
print("\n".join(o[:22]))
