"""Known detection rules: Sigma / Wazuh / TITAN-format compile, match, import and the watcher path."""
from __future__ import annotations

import json
import time
import zipfile
from pathlib import Path

import pytest

from knownrules import model as m
from knownrules import packs, sigma, titan_json, wazuh
from knownrules.engine import KnownRuleEngine
from knownrules.views import build_view


def proc_event(image=r"C:\Windows\System32\cmd.exe", cmd="cmd.exe /c whoami", parent="explorer.exe",
               user="HOST\\alice", pid=100, **raw):
    return {"event_type": "process.start", "host": "localhost", "user": user,
            "process": {"pid": pid, "ppid": 1, "name": Path(image).name, "command_line": cmd,
                        "parent_name": parent},
            "executable_path": image.lower(), "integrity": "medium",
            "raw": {"image_path_raw": image, "session_id": "process-1-2", "record_id": 7,
                    "content_hash": "abc", "t_unix_ms": 1234, **raw}}


def sigma_rule(detection: dict, category="process_creation", **extra) -> dict:
    return {"title": "t", "id": "11111111-1111-1111-1111-111111111111", "status": "test", "level": "high",
            "logsource": {"category": category, "product": "windows"}, "detection": detection, **extra}


def matches(rule, event) -> bool:
    view, lower = build_view(event)
    return m.evaluate(rule.predicate, view, lower)


# â”€â”€ Sigma â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def test_sigma_selection_filter_and_modifiers():
    rule = sigma.compile_rule(sigma_rule({
        "selection_img": {"Image|endswith": ["\\certutil.exe", "\\certreq.exe"]},
        "selection_cli": {"CommandLine|contains|all": ["urlcache", "http"]},
        "filter": {"ParentImage|endswith": "\\trusted.exe"},
        "condition": "all of selection_* and not filter"}), "p", "f.yml")
    assert isinstance(rule, m.CompiledRule) and rule.event_types == ("process.start",)
    bad = proc_event(r"C:\Windows\System32\certutil.exe", "certutil -urlcache -f http://x/a.exe a.exe")
    assert matches(rule, bad)
    assert not matches(rule, proc_event(r"C:\Windows\System32\certutil.exe", "certutil -urlcache -f a"))
    assert not matches(rule, proc_event(r"C:\Windows\System32\certutil.exe",
                                        "certutil -urlcache http://x", parent="trusted.exe"))


def test_sigma_wildcards_keywords_windash_re_cidr():
    # Sigma escaping: a doubled backslash then * is "backslash + wildcard"; a single \* is a literal star.
    r1 = sigma.compile_rule(sigma_rule({"sel": {"CommandLine": "*\\temp\\\\*.ps1*"}, "condition": "sel"}), "p", "f")
    lit = sigma.compile_rule(sigma_rule({"sel": {"CommandLine": "*a\\*b*"}, "condition": "sel"}), "p", "f")
    assert matches(lit, proc_event(cmd="x a*b y")) and not matches(lit, proc_event(cmd="x aXb y"))
    assert matches(r1, proc_event(cmd=r"powershell -f C:\Users\a\AppData\Local\Temp\x.ps1"))
    assert not matches(r1, proc_event(cmd="powershell -f C:\\x.ps1"))
    r2 = sigma.compile_rule(sigma_rule({"sel": {"CommandLine|windash|contains": " -enc "}, "condition": "sel"}),
                            "p", "f")
    assert matches(r2, proc_event(cmd="powershell /enc AAAA")) and matches(r2, proc_event(cmd="powershell -enc A"))
    r3 = sigma.compile_rule(sigma_rule({"sel": {"CommandLine|re": r"-e(nc)?\s+[A-Za-z0-9+/]{20}"},
                                        "condition": "sel"}), "p", "f")
    assert matches(r3, proc_event(cmd="powershell -enc AAAAAAAAAAAAAAAAAAAAAAAA"))
    r4 = sigma.compile_rule(sigma_rule({"sel": {"DestinationIp|cidr": "10.0.0.0/8"}, "condition": "sel"},
                                       category="network_connection"), "p", "f")
    net = {"event_type": "network.connect", "process": {"name": "a.exe", "pid": 1},
           "network": {"dest_ip": "10.1.2.3", "dest_port": 445}, "raw": {"direction": "OUTBOUND"}}
    assert matches(r4, net)
    r5 = sigma.compile_rule(sigma_rule({"keywords": ["mimikatz", "sekurlsa"], "condition": "keywords"}), "p", "f")
    assert matches(r5, proc_event(cmd="x.exe sekurlsa::logonpasswords"))


def test_sigma_base64offset_finds_encoded_command():
    import base64
    rule = sigma.compile_rule(sigma_rule({"sel": {"CommandLine|base64offset|contains": "IEX"},
                                          "condition": "sel"}), "p", "f")
    for prefix in ("", "a", "ab"):
        enc = base64.b64encode(f"{prefix}IEX (New-Object Net.WebClient)".encode()).decode()
        assert matches(rule, proc_event(cmd=f"powershell -e {enc}")), prefix


def test_sigma_rejections_are_explained():
    agg = sigma.compile_rule(sigma_rule({"sel": {"Image": "a"}, "condition": "sel | count() > 5"}), "p", "f")
    assert isinstance(agg, m.Rejected) and agg.kind == "unsupported"
    linux = sigma.compile_rule({**sigma_rule({"sel": {"Image": "a"}, "condition": "sel"}),
                                "logsource": {"product": "linux", "category": "process_creation"}}, "p", "f")
    assert isinstance(linux, m.Rejected) and "linux" in linux.reason
    reg = sigma.compile_rule(sigma_rule({"sel": {"TargetObject": "x"}, "condition": "sel"},
                                        category="registry_set"), "p", "f")
    assert isinstance(reg, m.Rejected) and "registry_set" in reg.reason
    missing = sigma.compile_rule(sigma_rule({"sel": {"Imphash": "abc"}, "condition": "sel"}), "p", "f")
    assert isinstance(missing, m.Rejected) and missing.missing_fields == ("Imphash",)
    ofn = sigma.compile_rule(sigma_rule({"sel": {"OriginalFileName": "x.exe"}, "condition": "sel"}), "p", "f")
    assert not isinstance(ofn, m.Rejected)                 # collected by the Process endpoint now


def test_negated_test_on_missing_field_never_fires():
    """A filter on a field this event lacks means 'unknown', not 'filter passed'."""
    rule = sigma.compile_rule(sigma_rule({"sel": {"Image|endswith": "\\svchost.exe"},
                                          "filter": {"ParentImage|endswith": "\\services.exe"},
                                          "condition": "sel and not filter"}), "p", "f")
    assert matches(rule, proc_event(r"C:\Windows\System32\svchost.exe", parent="evil.exe"))
    assert not matches(rule, proc_event(r"C:\Windows\System32\svchost.exe", parent="services.exe"))
    assert not matches(rule, proc_event(r"C:\Windows\System32\svchost.exe", parent=""))


# â”€â”€ Wazuh â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

WAZUH_BASE = """<group name="windows,">
  <rule id="60000" level="0"><decoded_as>windows_eventchannel</decoded_as>
    <field name="win.system.providerName">\\.+</field></rule>
  <rule id="60004" level="0"><if_sid>60000</if_sid>
    <field name="win.system.channel">^Microsoft-Windows-Sysmon/Operational$</field></rule>
  <rule id="60005" level="0"><if_sid>60000</if_sid>
    <field name="win.system.channel">^Microsoft-Windows-Windows Defender/Operational$</field></rule>
</group>
<group name="sysmon,">
  <rule id="61603" level="0"><if_sid>60004</if_sid><field name="win.system.eventID">^1$</field>
    <group>sysmon_event1,</group></rule>
  <rule id="61618" level="12"><if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image">svchost.exe</field>
    <description>Suspicious svchost $(win.eventdata.image)</description><mitre><id>T1055</id></mitre></rule>
  <rule id="61619" level="0"><if_sid>61618</if_sid>
    <field name="win.eventdata.parentImage">\\\\services.exe</field></rule>
  <rule id="92004" level="4"><if_group>sysmon_event1</if_group>
    <field name="win.eventdata.commandLine" type="pcre2">\\\\cmd\\.exe</field>
    <field name="win.eventdata.parentImage" type="pcre2">(?i)\\\\powershell\\.exe</field></rule>
  <rule id="99999" level="10" frequency="5" timeframe="60"><if_sid>61603</if_sid></rule>
  <rule id="62152" level="10"><if_sid>60005</if_sid><field name="win.system.eventID">^5001$</field>
    <description>Defender real-time protection disabled</description></rule>
</group>"""


@pytest.fixture()
def wazuh_rules(tmp_path):
    p = tmp_path / "rules.xml"
    p.write_text(WAZUH_BASE, encoding="utf-8")
    ok, bad = wazuh.compile_files([p], "wazuh")
    return {r.rule_id: r for r in ok}, {r.rule_id: r for r in bad}


def test_wazuh_chain_child_override_and_unsupported(wazuh_rules):
    ok, bad = wazuh_rules
    svchost = ok["wazuh:61618"]
    assert svchost.event_types == ("process.start",) and svchost.severity == "high"
    assert matches(svchost, proc_event(r"C:\Windows\System32\svchost.exe", parent="evil.exe"))
    assert not matches(svchost, proc_event(r"C:\Windows\System32\svchost.exe", parent="services.exe"))
    assert not matches(svchost, proc_event(r"C:\Windows\System32\svchost.exe", parent=""))
    assert matches(ok["wazuh:92004"], proc_event(cmd=r"c:\windows\system32\cmd.exe /c x", parent="powershell.exe"))
    assert "wazuh:60000" not in ok and "wazuh:61603" not in ok        # level 0: never alerts
    assert bad["wazuh:99999"].kind == "unsupported"


def test_wazuh_defender_rule_matches_defender_event(wazuh_rules):
    ok, _ = wazuh_rules
    rule = ok["wazuh:62152"]
    assert rule.event_types == ("defender.event",)
    ev = {"event_type": "defender.event", "event_id": 5001, "raw": {}}
    assert matches(rule, ev)
    assert not matches(rule, {**ev, "event_id": 5000})


# â”€â”€ TITAN format + importer â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def test_titan_json_rule_and_aliases(tmp_path):
    p = tmp_path / "mine.json"
    p.write_text(json.dumps(titan_json.example()), encoding="utf-8")
    [rule], bad = titan_json.compile_file(p, "user")
    assert not bad and rule.rule_id == "titan:example-001"
    assert matches(rule, proc_event(r"C:\Windows\System32\certutil.exe", "certutil -urlcache -f http://x"))
    r = titan_json.compile_rule({"id": "x", "event_type": "process.start",
                                 "conditions": [{"field": "command_line", "op": "contains", "value": "abc"}],
                                 "exclude": [{"field": "user", "op": "contains", "value": "SYSTEM"}]}, "u", "f")
    assert matches(r, proc_event(cmd="run abc")) and not matches(r, proc_event(cmd="run abc", user="NT\\SYSTEM"))
    assert isinstance(titan_json.compile_rule({"id": "y", "event_type": "registry.set",
                                               "conditions": [{"field": "x", "value": 1}]}, "u", "f"), m.Rejected)


def test_import_reports_loaded_and_not_matching_and_installs(tmp_path):
    data = tmp_path / "data"
    src = tmp_path / "incoming"
    src.mkdir()
    (src / "good.yml").write_text(json.dumps(sigma_rule({"sel": {"Image|endswith": "\\x.exe"}, "condition": "sel"})))
    (src / "registry.yml").write_text(json.dumps(sigma_rule({"sel": {"TargetObject": "a"}, "condition": "sel"},
                                                            category="registry_set")))
    (src / "notes.txt").write_text("hello")
    with zipfile.ZipFile(tmp_path / "pack.zip", "w") as z:
        z.writestr("pack/mine.json", json.dumps(titan_json.example()))
    report = packs.import_sources(data, [src, tmp_path / "pack.zip", src / "notes.txt"])
    assert report["loaded"] == 2 and report["not_applicable"] == 1
    assert {s["file"] for s in report["skipped_files"]} == {"notes.txt"}
    assert any(e["event_type"] == "process.start" for e in report["watched"])
    installed = sorted(p.name for p in (data / "rule_packs" / "user").iterdir())
    assert installed == ["good.yml", "mine.json"]                    # the not-matching file is not installed
    assert json.loads((data / "rule_packs" / "import_report.json").read_text())["loaded"] == 2
    assert len(packs.compile_all(data).rules) == 2


def test_inbox_drop_in_is_imported_and_cleared(tmp_path):
    inbox = tmp_path / "rule_packs" / "inbox"
    inbox.mkdir(parents=True)
    f = inbox / "drop.json"
    f.write_text(json.dumps(titan_json.example()))
    assert packs.drain_inbox(tmp_path) is None                       # still "being written" (< 2 s old)
    old = time.time() - 10
    import os
    os.utime(f, (old, old))
    report = packs.drain_inbox(tmp_path)
    assert report["loaded"] == 1 and not any(inbox.iterdir())
    assert (tmp_path / "rule_packs" / "user" / "drop.json").exists()


# â”€â”€ engine â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def _engine_with(tmp_path, rules: dict) -> KnownRuleEngine:
    user = tmp_path / "rule_packs" / "user"
    user.mkdir(parents=True)
    (user / "r.json").write_text(json.dumps({"rules": rules["rules"]}), encoding="utf-8")
    eng = KnownRuleEngine(tmp_path, titan_root=tmp_path / "TITAN")
    eng.reload()
    return eng


def test_engine_quiet_alert_cooldown_self_exclusion_and_hits_file(tmp_path):
    eng = _engine_with(tmp_path, titan_json.example())
    ev = proc_event(r"C:\Windows\System32\certutil.exe", "certutil -urlcache -f http://x")
    [(record, annotated)] = eng.rules_for(ev)
    assert record["quiet"] is True and record["rule_text"].startswith("[Imported]")
    assert record["alert_extra"]["rule_source"] == "titan"
    assert annotated["known_rule"]["match_key"] == {"session_id": "process-1-2", "record_id": 7,
                                                    "content_hash": "abc", "t_unix_ms": 1234, "pid": 100,
                                                    "process": "certutil.exe"}
    assert eng.rules_for(ev) == [] and eng.status["suppressed_cooldown"] == 1
    own = proc_event(str(tmp_path / "TITAN" / "certutil.exe"), "certutil -urlcache http://x")
    assert eng.match(own) == []
    hit = json.loads((tmp_path / "known_rule_hits.jsonl").read_text().splitlines()[0])
    assert hit["rule_id"] == "titan:example-001" and hit["match_key"]["record_id"] == 7


def test_engine_rate_cap(tmp_path, monkeypatch):
    import knownrules.engine as engine_mod
    monkeypatch.setattr(engine_mod, "MAX_ALERTS_PER_MINUTE", 3)
    eng = _engine_with(tmp_path, titan_json.example())
    out = [eng.rules_for(proc_event(rf"C:\x\{i}\certutil.exe", "certutil -urlcache http://x")) for i in range(6)]
    assert sum(len(o) for o in out) == 3 and eng.status["suppressed_rate"] == 3


def test_engine_switches_off_slow_rules(tmp_path):
    eng = _engine_with(tmp_path, titan_json.example())
    [rule] = eng._rules_by_id.values()
    rule.runs, rule.cost_s = 60, 60 * 0.005                          # 5 ms/event average
    eng._account(rule, 0.005)
    assert rule.disabled and eng.status["disabled_slow"][0]["rule_id"] == rule.rule_id
    assert eng.match(proc_event(r"C:\Windows\System32\certutil.exe", "certutil -urlcache http://x")) == []


def test_watcher_path_writes_quiet_alert_without_toast(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from watcher import notifier
    from watcher.action_engine import ActionEngine
    from watcher.aggregation_store import AggregationStore
    from watcher.correlation import CorrelationStore
    from watcher.main import _process_event
    from watcher.state_manager import StateManager

    toasts = []
    monkeypatch.setattr(notifier, "_send_toast", lambda **kw: toasts.append(kw))
    eng = _engine_with(tmp_path, titan_json.example())
    [(rule, annotated)] = eng.rules_for(proc_event(r"C:\Windows\System32\certutil.exe",
                                                   "certutil -urlcache -f http://x"))
    alerts = tmp_path / "alerts.jsonl"
    _process_event(event=annotated, rules=[rule], agg_store=AggregationStore(), state_mgr=StateManager(),
                   correlation_store=CorrelationStore(), action_engine=ActionEngine(True, 5),
                   cfg=SimpleNamespace(watcher_dry_run=True), data_dir=tmp_path,
                   alerts_file=alerts, evidence_dir=tmp_path / "evidence")
    [alert] = [json.loads(line) for line in alerts.read_text(encoding="utf-8").splitlines()]
    assert alert["rule_source"] == "titan" and alert["severity"] == "high"
    assert alert["match_key"]["record_id"] == 7
    assert toasts == []
    raw = json.loads(Path(alert["evidence_path"]).read_text(encoding="utf-8"))["raw_event"]
    assert raw["known_rule"]["matched_fields"]["image"].endswith("certutil.exe")


def test_record_rescued_from_drop_is_marked(tmp_path):
    eng = _engine_with(tmp_path, titan_json.example())
    ev = proc_event(r"C:\Windows\System32\certutil.exe", "certutil -urlcache -f http://x", rescued_from_drop=True)
    [(record, _)] = eng.rules_for(ev)
    assert record["alert_extra"]["rescued_from_drop"] is True and eng.status["rescued_from_drops"] == 1

def test_script_block_cooldown_is_not_per_block_id(tmp_path):
    eng = _engine_with(tmp_path, {"rules": [{"id": "ps-disc", "title": "PS process discovery", "level": "low",
                                             "event_type": "powershell.script_block",
                                             "conditions": [{"field": "scriptblocktext", "op": "contains",
                                                             "value": "Get-Process"}]}]})
    def block(i):
        return {"event_type": "powershell.script_block", "script_text": "Get-Process | Select Id",
                "script_block_id": f"block-{i}", "path": "", "raw": {}}
    assert len(eng.rules_for(block(1))) == 1
    assert eng.rules_for(block(2)) == [] and eng.status["suppressed_cooldown"] == 1

def test_exclusion_on_name_only_image_never_fires(tmp_path):
    eng = _engine_with(tmp_path, {"rules": [{"id": "anomaly", "title": "System binary outside System32", "level": "high",
                                             "event_type": "process.start", "conditions": [
                                                 {"field": "image", "op": "endswith", "value": "\\conhost.exe"}],
                                             "exclude": [{"field": "image", "op": "startswith",
                                                          "value": "C:\\Windows\\System32\\"}]}]})
    def proc(image):
        return proc_event(image, "conhost.exe 0xffffffff", image_path_raw=image)
    assert eng.match(proc(r"C:\Windows\System32\conhost.exe")) == []
    assert eng.match(proc("conhost.exe")) == []            # folder unknown: cannot be decided, stays quiet
    assert len(eng.match(proc(r"C:\Users\Public\conhost.exe"))) == 1

def test_cooldown_held_match_still_recorded_for_incident_join(tmp_path):
    eng = _engine_with(tmp_path, titan_json.example())
    first = proc_event(r"C:\Windows\System32\certutil.exe", "certutil -urlcache -f http://x")
    second = proc_event(r"C:\Windows\System32\certutil.exe", "certutil -urlcache -f http://x", content_hash="def")
    assert len(eng.rules_for(first)) == 1 and eng.rules_for(second) == []
    lines = [json.loads(x) for x in (tmp_path / "known_rule_hits.jsonl").read_text().splitlines()]
    assert [x["alerted"] for x in lines] == [True, False] and lines[1]["match_key"]["content_hash"] == "def"

def test_powershell_policy_probe_file_is_not_a_finding(tmp_path):
    eng = _engine_with(tmp_path, {"rules": [{"id": "ps-writes-script", "title": "PowerShell wrote a script", "level": "low",
                                             "event_type": "file.create", "conditions": [
                                                 {"field": "image", "op": "endswith", "value": "\\powershell.exe"},
                                                 {"field": "targetfilename", "op": "endswith", "value": ".ps1"}]}]})
    def created(path):
        return {"event_type": "file.create", "path": path, "process": {"pid": 5, "name": "powershell.exe"}, "raw": {}}
    assert eng.match(created(r"C:\Users\u\AppData\Local\Temp\__PSScriptPolicyTest_ab12cd.x1y.ps1")) == []
    assert len(eng.match(created(r"C:\Users\u\AppData\Local\Temp\payload.ps1"))) == 1
def test_name_only_file_event_gets_full_path_from_process_record_by_pid(tmp_path):
    eng = _engine_with(tmp_path, {"rules": [{"id": "drop-from-public", "title": "Program outside Windows wrote a script",
                                             "level": "medium", "event_type": "file.create", "conditions": [
                                                 {"field": "image", "op": "endswith", "value": "\evil.exe"}],
                                             "exclude": [{"field": "image", "op": "startswith",
                                                          "value": "C:\Windows\\"}]}]})
    def created(pid):
        return {"event_type": "file.create", "path": r"C:\Users\u\a.ps1",
                "process": {"pid": pid, "name": "evil.exe"}, "raw": {}}
    assert eng.match(created(77)) == []                    # folder unknown: exclusion undecidable, stays quiet
    def started(image, pid):
        ev = proc_event(image, Path(image).name, pid=pid, canonical_path=image.lower())
        ev["raw"]["pid"] = pid                             # the Process endpoint record carries its PID
        return ev
    eng.match(started(r"C:\Users\Public\evil.exe", 77))
    hits = eng.match(created(77))
    assert len(hits) == 1 and hits[0][1]["image"] == r"C:\Users\Public\evil.exe"
    eng.match(started(r"C:\Tools\other.exe", 78))
    assert eng.match(created(78)) == []                    # PID reused by a different program: path not borrowed

def test_process_view_has_parent_path_original_name_and_hash():
    view, _ = build_view(proc_event(r"C:\Users\Public\svch0st.exe", "svch0st.exe",
                                    parent_canonical_path=r"c:\windows\explorer.exe",
                                    original_file_name="Cmd.Exe", image_sha256="ab12"))
    assert view["parentimage"] == r"c:\windows\explorer.exe"
    assert view["originalfilename"] == "Cmd.Exe" and view["hashes"] == "SHA256=AB12"

def test_repeated_event_is_remembered_and_pid_does_not_split_it(tmp_path):
    eng = _engine_with(tmp_path, {"rules": [{"id": "r", "title": "whoami run", "level": "low", "event_type": "process.start",
                                             "conditions": [{"field": "image", "op": "endswith", "value": "\\whoami.exe"}]}]})
    first = eng.match(proc_event(r"C:\Windows\System32\whoami.exe", "whoami", pid=10))
    again = eng.match(proc_event(r"C:\Windows\System32\whoami.exe", "whoami", pid=99))   # new PID, same program
    other = eng.match(proc_event(r"C:\Windows\System32\hostname.exe", "hostname", pid=11))
    assert len(first) == 1 and len(again) == 1 and other == []
    assert again[0][1]["processid"] == "99"                  # the alert still carries THIS event's own PID
    assert eng.status["memo_hits"] == 1 and eng.status["events_checked"] == 3

def test_rule_that_reads_pid_keeps_pid_in_the_memo_key(tmp_path):
    eng = _engine_with(tmp_path, {"rules": [{"id": "p", "title": "pid 10 only", "level": "low", "event_type": "process.start",
                                             "conditions": [{"field": "processid", "op": "equals", "value": "10"}]}]})
    assert len(eng.match(proc_event(pid=10))) == 1
    assert eng.match(proc_event(pid=11)) == []               # not served from pid 10's remembered answer

def test_disabled_rule_is_not_served_from_memory(tmp_path):
    eng = _engine_with(tmp_path, titan_json.example())
    ev = proc_event(r"C:\Windows\System32\certutil.exe", "certutil -urlcache -f http://x")
    hits = eng.match(ev)
    assert hits
    hits[0][0].disabled = True                               # the CPU guard switched it off after it was remembered
    assert eng.match(ev) == []
def test_fields_no_rule_reads_do_not_split_the_memo(tmp_path):
    eng = _engine_with(tmp_path, {"rules": [{"id": "n", "title": "to 10.9.9.9", "level": "low", "event_type": "network.connect",
                                             "conditions": [{"field": "destinationip", "op": "equals", "value": "10.9.9.9"}]}]})
    def conn(src_port, dest):
        return {"event_type": "network.connect", "process": {"pid": 5, "name": "x.exe"},
                "network": {"dest_ip": dest, "dest_port": 443, "src_port": src_port}, "raw": {"direction": "OUTBOUND"}}
    assert len(eng.match(conn(50001, "10.9.9.9"))) == 1
    assert len(eng.match(conn(50002, "10.9.9.9"))) == 1      # only the ephemeral port differs: same answer, from memory
    assert eng.match(conn(50003, "10.1.1.1")) == []          # a field a rule reads differs: evaluated afresh
    assert eng.status["memo_hits"] == 1

# ---- TITAN behaviour pack and burst detector (added after the 173-test simulation) ----
def _titan_pack_engine(tmp_path) -> KnownRuleEngine:
    packs_dir = tmp_path / "rule_packs" / "titan"
    packs_dir.mkdir(parents=True)
    for src in (Path(__file__).resolve().parents[1] / "data" / "rule_packs" / "titan").glob("*.json"):
        (packs_dir / src.name).write_bytes(src.read_bytes())
    eng = KnownRuleEngine(tmp_path, titan_root=tmp_path / "TITAN")
    eng.reload()
    return eng


def file_event(path, image="python.exe", action="create", pid=500, old_path=None):
    return {"event_type": {"create": "file.create", "delete": "file.delete"}.get(action, "titan.file.modify"),
            "process": {"pid": pid, "name": image}, "path": path, "old_path": old_path, "action": action,
            "raw": {"session_id": "file-1-2", "record_id": 9, "content_hash": "h" + path[-6:]}}


@pytest.mark.parametrize("path,image,expected_id", [
    (r"C:\Users\Public\svchost_x\svchost.exe", "python.exe", "titan-file-system-name-wrong-place"),
    (r"C:\ProgramData\Updater\updater.exe", "python.exe", "titan-file-exec-in-shared-folder"),
    (r"C:\Users\bob\Downloads\invoice.hta", "chrome.exe", "titan-file-script-in-downloads"),
    (r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\run.bat", "python.exe", "titan-file-startup-folder-drop"),
    (r"C:\Temp\lsass_20261212.dmp", "python.exe", "titan-file-credential-dump-name"),
    (r"C:\Users\bob\Documents\HOW_TO_RECOVER_FILES.html", "python.exe", "titan-file-ransom-note"),
    (r"C:\Users\bob\Documents\budget.xlsx.locked", "python.exe", "titan-file-ransomware-extension"),
    (r"C:\Users\bob\AppData\Local\.hidden_tool.exe", "python.exe", "titan-file-hidden-program"),
    (r"C:\Users\bob\AppData\Local\Temp\payload.exe", "winword.exe", "titan-file-office-or-script-host-drops-program"),
])
def test_titan_behaviour_pack_flags_attack_file_activity(tmp_path, path, image, expected_id):
    eng = _titan_pack_engine(tmp_path)
    ids = {r.rule_id for r, _ in eng.match(file_event(path, image))}
    assert f"titan:{expected_id}" in ids


@pytest.mark.parametrize("path,image", [
    (r"C:\Windows\System32\svchost.exe", "TrustedInstaller.exe"),
    (r"C:\Windows\WinSxS\amd64_x\svchost.exe", "TiWorker.exe"),
    (r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe", "MsMpEng.exe"),
    (r"C:\Users\bob\Documents\notes.txt", "notepad.exe"),
    (r"C:\Users\bob\Downloads\report.pdf", "chrome.exe"),
    (r"C:\Users\bob\Pictures\holiday.jpg", "explorer.exe"),
])
def test_titan_behaviour_pack_ignores_normal_file_activity(tmp_path, path, image):
    eng = _titan_pack_engine(tmp_path)
    assert [r.rule_id for r, _ in eng.match(file_event(path, image))] == []


def test_burst_same_unusual_extension_fires_once_and_only_for_that_process(tmp_path):
    eng = _titan_pack_engine(tmp_path)
    fired = []
    for i in range(40):
        fired += eng.match(file_event(rf"C:\Users\bob\Docs\f{i}.txt.zzz", action="rename", pid=700, old_path=rf"C:\Users\bob\Docs\f{i}.txt"))
    ids = [r.rule_id for r, _ in fired]
    assert ids.count("titan:burst-same-extension") == 1
    assert ids.count("titan:burst-extension-changed") == 1
    other = [eng.match(file_event(rf"C:\x\g{i}.zzz", action="rename", pid=701, old_path=rf"C:\x\g{i}.txt")) for i in range(5)]
    assert all(h == [] for h in other)


def test_burst_ignores_common_extensions_and_benign_programs(tmp_path):
    eng = _titan_pack_engine(tmp_path)
    for i in range(60):   # a normal bulk copy of photos
        assert eng.match(file_event(rf"C:\Users\bob\Pictures\p{i}.jpg", image="explorer.exe", pid=800)) == []
    for i in range(60):   # a sync client renaming in volume
        assert eng.match(file_event(rf"C:\Users\bob\OneDrive\q{i}.zzz", image="OneDrive.exe", pid=801, action="rename", old_path=rf"C:\a\q{i}.tmp")) == []


def test_burst_mass_delete(tmp_path):
    eng = _titan_pack_engine(tmp_path)
    ids = []
    for i in range(130):
        ids += [r.rule_id for r, _ in eng.match(file_event(rf"C:\Users\bob\Docs\d{i}.txt", action="delete", pid=900))]
    assert ids == ["titan:burst-mass-delete"]


def test_burst_alert_goes_through_the_normal_alert_path(tmp_path):
    eng = _titan_pack_engine(tmp_path)
    out = []
    for i in range(30):
        out += eng.rules_for(file_event(rf"C:\Users\bob\Docs\f{i}.doc.locky2", action="rename", pid=950, old_path=rf"C:\Users\bob\Docs\f{i}.doc"))
    titles = [rec["rule_text"] for rec, _ in out]
    assert any("same unusual extension" in t for t in titles)
    assert all(rec["quiet"] is True for rec, _ in out)

@pytest.mark.parametrize("image,cmd,expected_id", [
    (r"C:\Windows\System32\reg.exe", r'reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v x /d c:\a.exe /f', "titan-proc-run-key-persistence"),
    (r"C:\Windows\System32\schtasks.exe", r'schtasks /create /tn t /tr "cmd /c calc" /sc daily /st 03:00', "titan-proc-schtasks-create-script-payload"),
    (r"C:\Windows\System32\reg.exe", r"reg save HKLM\SAM C:\x\sam.save", "titan-proc-reg-save-credential-hive"),
    (r"C:\Windows\System32\reg.exe", r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" /v DisableAntiSpyware /d 1', "titan-proc-defender-tamper"),
    (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", 'powershell -c "Set-MpPreference -DisableRealtimeMonitoring $true"', "titan-proc-defender-tamper"),
    (r"C:\Windows\System32\icacls.exe", r"icacls C:\x /grant Everyone:F", "titan-proc-icacls-grant-everyone-full"),
    (r"C:\Tools\hydra.exe", "hydra -l admin -P p.txt ssh://10.0.0.1", "titan-proc-offensive-tool-name"),
    (r"C:\Windows\System32\winrs.exe", "winrs -r:10.0.0.5 cmd", "titan-proc-winrs-remote"),
    (r"C:\Windows\System32\vaultcmd.exe", "vaultcmd /list", "titan-proc-vaultcmd-list"),
    (r"C:\Windows\System32\findstr.exe", r"findstr /si password C:\x\*.config", "titan-proc-findstr-password-search"),
    (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell -c \"[System.Reflection.Assembly]::Load([byte[]]@(1,2))\"", "titan-proc-powershell-reflective-load"),
    (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell -c \"(Get-Item a.txt).LastWriteTime = '2001-01-01'\"", "titan-proc-timestomp"),
    (r"C:\Program Files\7-Zip\7z.exe", r"7z a -pSecret out.7z C:\data", "titan-proc-password-protected-archive"),
])
def test_titan_process_behaviour_rules_flag_techniques(tmp_path, image, cmd, expected_id):
    eng = _titan_pack_engine(tmp_path)
    ids = {r.rule_id for r, _ in eng.match(proc_event(image, cmd, parent="explorer.exe"))}
    assert f"titan:{expected_id}" in ids


@pytest.mark.parametrize("image,cmd", [
    (r"C:\Windows\System32\reg.exe", r"reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
    (r"C:\Windows\System32\schtasks.exe", r'schtasks /create /tn upd /tr "C:\Program Files\Vendor\update.exe" /sc daily'),
    (r"C:\Windows\System32\schtasks.exe", "schtasks /query /fo list"),
    (r"C:\Program Files\7-Zip\7z.exe", r"7z a backup.7z C:\data"),
    (r"C:\Windows\System32\findstr.exe", "findstr /i error app.log"),
    (r"C:\Windows\System32\icacls.exe", r"icacls C:\x /grant alice:(R)"),
    (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", 'powershell -c "Get-Process | Sort CPU"'),
    (r"C:\Windows\System32\reg.exe", r"reg export HKCU\Software\MyApp C:\x\myapp.reg"),
])
def test_titan_process_behaviour_rules_ignore_ordinary_commands(tmp_path, image, cmd):
    eng = _titan_pack_engine(tmp_path)
    assert [r.rule_id for r, _ in eng.match(proc_event(image, cmd, parent="explorer.exe")) if r.pack == "titan"] == []

def net_event(port, ip="203.0.113.9", image="x.exe"):
    return {"event_type": "network.connect", "process": {"pid": 5, "name": image},
            "network": {"dest_ip": ip, "dest_port": port, "src_port": 50000}, "raw": {"direction": "OUTBOUND"}}


def dns_event(name):
    return {"event_type": "dns.query", "process": {"pid": 5, "name": "x.exe"}, "query_name": name, "raw": {}}


@pytest.mark.parametrize("port", [4444, 31337, 6667, 9001, 12345])
def test_titan_backdoor_port_rule_flags_outbound_connections(tmp_path, port):
    eng = _titan_pack_engine(tmp_path)
    assert "titan:titan-net-backdoor-c2-port" in {r.rule_id for r, _ in eng.match(net_event(port))}


@pytest.mark.parametrize("port,ip", [(443, "203.0.113.9"), (80, "203.0.113.9"), (8080, "203.0.113.9"), (4444, "127.0.0.1")])
def test_titan_backdoor_port_rule_ignores_normal_ports_and_loopback(tmp_path, port, ip):
    eng = _titan_pack_engine(tmp_path)
    assert [r for r, _ in eng.match(net_event(port, ip)) if r.pack == "titan"] == []


@pytest.mark.parametrize("name,expected", [
    ("abc.ngrok.io", "titan-dns-dynamic-tunnel-paste-domain"), ("x.duckdns.org", "titan-dns-dynamic-tunnel-paste-domain"),
    ("pastebin.com", "titan-dns-dynamic-tunnel-paste-domain"), ("evil.trycloudflare.com", "titan-dns-dynamic-tunnel-paste-domain"),
    ("a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1.tunnel.example.com", "titan-dns-long-random-label"),
])
def test_titan_dns_rules_flag_tunnel_and_paste_domains(tmp_path, name, expected):
    eng = _titan_pack_engine(tmp_path)
    assert f"titan:{expected}" in {r.rule_id for r, _ in eng.match(dns_event(name))}


@pytest.mark.parametrize("name", ["www.example.com", "github.com", "cdn.discordapp.com", "mypastebin.community.org", "login.microsoftonline.com",
                                  "d111111abcdef8.cloudfront.net", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1.azureedge.net"])
def test_titan_dns_rules_ignore_ordinary_names(tmp_path, name):
    eng = _titan_pack_engine(tmp_path)
    assert [r for r, _ in eng.match(dns_event(name)) if r.pack == "titan"] == []


def test_titan_com_hijack_rule(tmp_path):
    eng = _titan_pack_engine(tmp_path)
    cmd = r'reg add "HKCU\Software\Classes\CLSID\{0000-1}\InprocServer32" /ve /d C:\x\a.dll /f'
    assert "titan:titan-proc-com-hijack-inprocserver" in {r.rule_id for r, _ in eng.match(proc_event(r"C:\Windows\System32\reg.exe", cmd))}
    assert [r for r, _ in eng.match(proc_event(r"C:\Windows\System32\reg.exe", r"reg add HKCU\Software\MyApp /v a /d 1")) if r.pack == "titan"] == []