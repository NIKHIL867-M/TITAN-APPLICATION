"""Download community rule packs, keeping only rules TITAN can actually run.

Sigma: the SigmaHQ "core+" release (stable+test rules, medium/high/critical),
filtered to Windows rules for the event types in views.py, and to files with
at least one rule that compiles against what TITAN watches.
Wazuh: the Windows event-channel, Sysmon, Defender, System and PowerShell
rule files of one pinned Wazuh release (base chain files included so parent
rules resolve).

Only rule text is downloaded; nothing about this machine is sent anywhere.
Licences: Sigma rules are under the Detection Rule License 1.1 (keep author
and reference fields); the Wazuh ruleset is GPLv2. Both notices are written
next to the downloaded files.
"""
from __future__ import annotations

import io
import shutil
import urllib.request
import zipfile
from pathlib import Path

from knownrules import packs, sigma, wazuh

SIGMA_RELEASE = "r2026-07-01"
SIGMA_URL = "https://github.com/SigmaHQ/sigma/releases/download/{tag}/sigma_core%2B.zip"
WAZUH_TAG = "v4.14.11"
WAZUH_URL = "https://raw.githubusercontent.com/wazuh/wazuh/{tag}/ruleset/rules/{name}"
WAZUH_FILES = ("0575-win-base_rules.xml", "0590-win-system_rules.xml", "0595-win-sysmon_rules.xml",
               "0600-win-wdefender_rules.xml", "0800-sysmon_id_1.xml", "0810-sysmon_id_3.xml",
               "0830-sysmon_id_11.xml", "0915-win-powershell_rules.xml")
_UA = {"User-Agent": "titan-endpoint-rule-fetch"}


def _get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=_UA), timeout=60) as r:
        return r.read()


def fetch_sigma(data_dir: Path, tag: str = SIGMA_RELEASE) -> dict:
    dest = packs.packs_dir(data_dir) / "sigma"
    staging = dest.with_name("sigma.new")
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    kept = rules = skipped = 0
    with zipfile.ZipFile(io.BytesIO(_get(SIGMA_URL.format(tag=tag)))) as z:
        for info in z.infolist():
            name = Path(info.filename)
            if info.is_dir() or name.suffix.lower() not in (".yml", ".yaml") or ".." in name.parts:
                continue
            text = z.read(info).decode("utf-8", errors="replace")
            if "product: windows" not in text:
                skipped += 1
                continue
            target = staging / name.name
            target.write_text(text, encoding="utf-8")
            ok, _ = sigma.compile_file(target, "sigma")
            if ok:
                kept += 1
                rules += len(ok)
            else:
                target.unlink()
                skipped += 1
    (staging / "LICENSE-NOTICE.txt").write_text(
        f"Sigma rules from https://github.com/SigmaHQ/sigma release {tag} (sigma_core+).\n"
        "Licensed under the Detection Rule License (DRL) 1.1: https://github.com/SigmaHQ/Detection-Rule-License\n"
        "Author and reference fields are kept in every rule file.\n"
        "Only Windows rules that TITAN can evaluate were kept.\n", encoding="utf-8")
    shutil.rmtree(dest, ignore_errors=True)
    staging.rename(dest)
    return {"pack": "sigma", "release": tag, "files_kept": kept, "rules": rules, "files_skipped": skipped}


def fetch_wazuh(data_dir: Path, tag: str = WAZUH_TAG) -> dict:
    dest = packs.packs_dir(data_dir) / "wazuh"
    staging = dest.with_name("wazuh.new")
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    for name in WAZUH_FILES:
        (staging / name).write_bytes(_get(WAZUH_URL.format(tag=tag, name=name)))
    ok, bad = wazuh.compile_files(sorted(staging.glob("*.xml")), "wazuh")
    (staging / "LICENSE-NOTICE.txt").write_text(
        f"Wazuh ruleset files from https://github.com/wazuh/wazuh {tag} (ruleset/rules).\n"
        "Copyright (C) 2015, Wazuh Inc. Licensed under GPLv2.\n"
        "Only Windows event-channel, Sysmon, Defender, System and PowerShell files are kept.\n",
        encoding="utf-8")
    shutil.rmtree(dest, ignore_errors=True)
    staging.rename(dest)
    return {"pack": "wazuh", "release": tag, "files": len(WAZUH_FILES), "rules": len(ok), "not_usable": len(bad)}
