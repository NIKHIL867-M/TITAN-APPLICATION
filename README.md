<div align="center">

<h1>TITAN Endpoint</h1>

<h3>Multi-Sensor Endpoint Detection and Response for Windows<br>
Five independent sensors, one correlator, rule-based and behaviour-based detection</h3>

<p>
  <img src="https://img.shields.io/badge/Platform-Windows_10%2F11-0078D6?style=for-the-badge&logo=windows&logoColor=white"/>
  <img src="https://img.shields.io/badge/Sensors-C%2B%2B20-00599C?style=for-the-badge&logo=cplusplus&logoColor=white"/>
  <img src="https://img.shields.io/badge/Dashboard-.NET_8_WPF-512BD4?style=for-the-badge&logo=dotnet&logoColor=white"/>
  <img src="https://img.shields.io/badge/Rules-Python_3.12-3572A5?style=for-the-badge&logo=python&logoColor=white"/>
  <img src="https://img.shields.io/badge/Known_Rules-1%2C644-2e7d32?style=for-the-badge"/>
</p>

<p>
  <b>Process</b> &nbsp;·&nbsp; <b>Network</b> &nbsp;·&nbsp; <b>Files</b> &nbsp;·&nbsp;
  <b>Applications</b> &nbsp;·&nbsp; <b>Port / USB</b> &nbsp;·&nbsp; <b>Correlator</b> &nbsp;·&nbsp;
  <b>Sigma</b> &nbsp;·&nbsp; <b>Wazuh</b> &nbsp;·&nbsp; <b>STIX 2.1</b> &nbsp;·&nbsp; <b>OpenCTI</b>
</p>

<img src="docs/screenshots/01_Overview.png" width="900">

</div>

---

## At a Glance

| | |
|---|---|
| **What it does** | Watches a Windows machine through five independent sensors, joins their records into one story per incident, and raises alerts from 1,644 known rules plus behaviour-based detectors |
| **Core idea** | One sensor can be evaded, but five watching the same machine, plus a correlator that connects their views, are much harder to fool |
| **How it is judged** | Two separate questions, always in this order: **is the behaviour monitored** (a sensor recorded it, in enough detail) and **is it detected** (a rule fired) |
| **Validation** | 173 harmless attack simulations in 10 categories, plus a fresh blind round, compared with Windows Defender |
| **Headline results** | 144 of 159 behaviours monitored · 110 of 139 should-detect behaviours detected · Defender alone flagged 13 of 173 |
| **Stack** | C++20 sensors (ETW, Npcap) · Python 3.12 / FastAPI rule engine · .NET 8 WPF dashboard |

**Typical workflow:** sensors record what the machine does → the correlator joins the records → rules and behaviour detectors judge them (OpenCTI indicators included) → the dashboard shows the alert with its evidence → alerts go out as STIX 2.1 or to OpenCTI.

---

## Table of Contents

- [The Problem](#the-problem-monitoring-that-sees-too-little-costs-too-much-and-explains-nothing)
- [How It Works](#how-it-works)
- [Architecture](#architecture)
- [The Five Sensors](#the-five-sensors)
- [Custom Rules](#custom-rules-write-your-own-detection-logic)
- [Detection: Rules Plus Behaviour](#detection-rules-plus-behaviour)
- [End-to-End Example](#end-to-end-example)
- [Proof: Simulation Results](#proof-simulation-results)
- [Dashboard Tour](#dashboard-tour)
- [Built to Stay Light](#built-to-stay-light)
- [Design Principles](#design-principles)
- [Methodology](#methodology)
- [Installation](#installation)
- [Quickstart](#quickstart)
- [Repository Structure](#repository-structure)
- [Contributors](#contributors)

---

## The Problem: Monitoring That Sees Too Little, Costs Too Much, And Explains Nothing

Endpoint monitoring usually fails in one of four ways. TITAN is built around fixing each of them.

| What goes wrong | Why it matters | What TITAN does |
|---|---|---|
| **One lens.** The tool watches only processes, or only files, or only the network | Malware only has to look harmless to that one lens, yet behaviour has to land somewhere: a hidden process still touches a file, opens a connection or plugs into a port | **Five independent sensors**, each with its own log, so one being evaded or failing does not blind the rest |
| **No arguments.** Windows' process-start trace carries no command line, and short-lived programs exit before it can be read | `reg save HKLM\SAM` and `reg query` look identical without arguments, so rules cannot tell attack from admin work | The Process sensor reads the **full command line from the Security 4688 journal**, recorded at creation time |
| **Heavy monitoring.** Kernel-level tracing produces tens of thousands of events a second | A monitor that slows the machine gets switched off | **Adaptive load control**: novelty filtering, bounded stores and a RAM/disk pressure governor in every sensor (see [Built to stay light](#built-to-stay-light)) |
| **Isolated alerts.** Each tool raises its own alert, and nothing links process, file and network | An analyst has to rebuild the story by hand, and threat intelligence sits in a separate system | A **correlator** builds one timeline per incident, and an **OpenCTI bridge** brings indicators in and sends alerts out as STIX 2.1 |

## How It Works

```
Single-lens monitoring:
  Watch processes only   → a file-only attack never appears
  Watch network only     → a local attack never appears
  Read the process name  → a renamed tool looks harmless
  Heatmap: green. Reality: compromised.

TITAN workflow:
  Five sensors record what the machine does, each into its own log
    ↓
  Process sensor reads the FULL command line from the Security 4688 journal
    ↓
  Correlator links process, network, file, application and port/USB records
  into one session timeline per incident
    ↓
  Rule engine judges every record: 1,367 Sigma rules · Wazuh rule sets ·
  26 TITAN behaviour rules · burst detector · your own plain-language rules
    ↓
  OpenCTI indicators are matched against live events; alerts go back out as STIX 2.1
    ↓
  Dashboard shows the alert with the raw evidence behind it
```

---

## Architecture

**[Open the interactive diagram](https://htmlpreview.github.io/?https://github.com/NIKHIL867-M/TITAN-APPLICATION/blob/main/docs/architecture.html)**: click any component to light up its data flow and see what it does, how, and where it lives in the repo (the file is `docs/architecture.html`; open it locally if the preview does not load).

![Interactive architecture diagram](docs/screenshots/architecture_interactive.png)

```mermaid
flowchart TB
    GUI["Dashboard · WPF .NET 8"]
    AUTH["Custom Rule Service<br/>write rules in English or YAML<br/>validate · simulate · approve"]
    WATCH["Watcher Agent · separate process<br/>Sigma · Wazuh · TITAN packs · bursts · your rules"]
    OCTI["OpenCTI<br/>indicators in · alerts out"]
    STIX["STIX 2.1 export"]
    COR["Correlator<br/>session timelines"]
    SENS["Five native sensors<br/>Process · Network · Files · Applications · Port/USB"]
    SENS --> COR --> WATCH
    AUTH -- approved rules --> WATCH
    OCTI <--> WATCH
    WATCH --> STIX
    WATCH --> GUI
    GUI -- author rules --> AUTH
```


Each sensor is a **separate native program with its own log**. One failing, or being evaded, does not blind the others.

---

## The Five Sensors

| Sensor | Watches | How | Folder |
|---|---|---|---|
| **Process** | Every process start and stop, with the full command line | Kernel ETW plus the Security 4688 journal | `PROCESS ENDPOINT/` |
| **Network** | Connections, ports, DNS, which process owns each | Npcap capture plus an OS socket map | `NETOWRK ENDPOINT/` |
| **Files** | Creates, writes, renames, deletes, with SHA-256 | Kernel file ETW | `FILEEE/` |
| **Applications** | Application and script activity, PowerShell, WMI, Defender events | Windows event logs plus ETW | `APP/` |
| **Port / USB** | Devices, storage, keyboard-injection timing | PnP and HID timing | `PORT ENDPOINT/` |

The **Correlator** (`CORRELATOR/`) consumes all five and builds the session timeline.

---

## Custom Rules: Write Your Own Detection Logic

The **Custom Rule Service** lets you add detections without writing code, in either of two ways:

| Way | How it works |
|---|---|
| **In plain English** | Describe the behaviour ("alert when `powershell.exe` makes a network connection to a public address within 30 seconds of Word opening"). An AI parser turns it into a structured rule and explains what it assumed |
| **In YAML** | Write the structured rule directly. The AI is skipped entirely, so it works offline and with no API key |

Both ways go through **exactly the same checks**: structure, whether this machine can really collect the fields used, a **simulation on synthetic events**, and your **explicit approval**. English text is also screened for prompt injection, and regular expressions are checked for catastrophic backtracking before they are accepted.

```yaml
trigger_event: process.start
conditions:
  - field: command_line
    operator: contains
    value: "reg save"
  - field: parent_name
    operator: "!="
    value: explorer.exe
response_actions:
  - type: alert
severity: high
priority: 8
tags: [credential-access]
```

### What a rule can express

| Logic | What it gives you |
|---|---|
| **41 event types** | Processes, logons, network and DNS, files, registry, services, scheduled tasks, WMI persistence, PowerShell script blocks, drivers, named pipes, USB, Defender events and TITAN's own sensor events |
| **Typed conditions** | Strings, numbers and booleans. String operators: `==`, `!=`, `contains`, `not_contains`, `starts_with`, `ends_with`, `regex`, `is_public_ip`. Number operators: `>`, `>=`, `<`, `<=` |
| **Counting over time** | Aggregate by one or more fields and fire when a threshold is reached inside a time window (seconds to days) |
| **Multi-stage sequences** | Two to five stages, joined on a shared field, optionally in order, within a time limit |
| **Sustained conditions** | Fire only if a condition stays true for a set time |
| **Responses** | `alert`, `kill_process`, or `isolate_host` (network blocked, lifted automatically after a set time) |
| **Review fields** | Severity, priority 1 to 10, tags, investigation steps and a suggested action, shown to you before you approve |

**Safe by default:** the global dry-run is **on**, so a new rule only reports what it would have done until you switch it off.

### A separate watcher

Rules do not run inside the dashboard or the authoring service. The **Watcher Agent** is its **own process** with its own start and stop, its own tray icon and its own health status. Its plug-in collectors read system, WMI, registry, PowerShell, scheduled-task, USB, firewall, Defender and TITAN sensor events, and it evaluates every approved rule and every known rule against them. The dashboard can be closed and detection continues.

![Custom rule packs in the dashboard](docs/screenshots/09_Custom_Rules.png)

---

## Detection: Rules Plus Behaviour

TITAN combines two ways of deciding something is suspicious.

**Rule-based.** 1,367 Sigma rules, Wazuh rule sets and 26 TITAN rule packs, all plain text and hot-reloaded. The full list is in [docs/RULES.md](docs/RULES.md).

**Behaviour-based.** Detectors that look at what a program *does*, so a renamed tool still gives itself away:

| Behaviour | Example it catches |
|---|---|
| **Full command line** | `reg save HKLM\SAM`, a scheduled task that runs `cmd`, a Run-key persistence entry, Defender tampering |
| **Where a file appears and what it is called** | A program in a shared folder, a script in Downloads, a credential-dump name, a ransom note |
| **How much happens, how fast** | Per-process burst detector: mass renames, repeated unusual extensions, mass deletion |
| **Where a connection goes** | Backdoor ports, dynamic-DNS, tunnelling and paste-site domains, long random-looking DNS names |
| **Cross-sensor context** | The correlator joins process, network and file records into one incident |

You can also write your own rule in plain language with the **Custom Rule** wizard, with a dry-run before it goes live.

---

## End-to-End Example

A harmless simulation of credential theft: a renamed copy of `whoami.exe` is run as a stand-in for `reg.exe`:

```
reg save HKLM\SAM C:\TitanSimLab\files\TSIM0096.sam
```

> No tool was told what to look for. Each step below happened on its own.

| Step | What TITAN did |
|---|---|
| 1. **Monitor** | The Process sensor recorded the start. The Security 4688 journal supplied the full command line, which the process trace alone does not carry |
| 2. **Record** | The record carries the program, its parent process and the full command line, ready for rules and the correlator |
| 3. **Detect** | The TITAN rule **"Registry hive SAM, SECURITY or SYSTEM saved to a file"** fired at **high** severity, tagged `attack.t1003.002` |
| 4. **Evidence** | The rule hit was stored with the raw sensor record and the matching rule, for the Alerts page and STIX export |
| 5. **Compare** | Windows Defender also recognised the pattern (`Trojan:Win32/RegistryExfil.A`) |

Screenshot evidence: [`docs/proof/windows_defender_flagged_simulated_attacks.png`](docs/proof/windows_defender_flagged_simulated_attacks.png).

---

## Proof: Simulation Results

Every attack is **harmless**: dangerous tools are renamed copies of `whoami.exe`, and persistence changes are removed straight after each test. Even so, Windows Defender reacted to them with real threat names, which shows how convincing they are.

![Windows Defender reacting to the simulated attacks](docs/proof/windows_defender_flagged_simulated_attacks.png)

### Monitoring, then detection

| Measure | Result |
|---|---|
| Simulations | 173 across 10 categories |
| Behaviour seen by a sensor | **144 of 159** |
| Full detail recorded (command line or file name) | **119 of 159** |
| Should-detect behaviours flagged by a rule | **110 of 139** |
| Detected, of those fully monitored | **93 of 102** |
| Windows Defender alone, same tests | 13 of 173 |

### By category

| Category | Detected |
|---|---|
| Credential access | 12 of 12 |
| Defence evasion | 21 of 23 |
| Execution (LOLBins) | 26 of 30 |
| Persistence | 9 of 10 |
| File drops | 15 of 18 |
| Collection and exfiltration | 5 of 8 |
| Lateral movement | 4 of 7 |
| Discovery | 12 of 30 |
| Network | 11 of 21 |

### A fresh blind round

A further 25 attack techniques, chosen after the rules were written and run once with no tuning, were **all seen by a sensor (25 of 25)** and **17 were detected**, most by the existing Sigma rules.

### Evidence in this repository

- [`docs/proof/defender_flagged_tests.txt`](docs/proof/defender_flagged_tests.txt): which tests Defender flagged and what it called them
- [`docs/proof/simulation_detections.txt`](docs/proof/simulation_detections.txt): the summary and every detected test
- [`docs/screenshots/`](docs/screenshots/): the dashboard

TITAN is a **complement to Windows Defender, not a replacement**: Defender recognises known threats, TITAN records and explains behaviour across five sensors.

---

## Dashboard Tour

| | |
|---|---|
| ![Process](docs/screenshots/02_Process.png) | ![Network](docs/screenshots/03_Network.png) |
| ![Files](docs/screenshots/05_Files.png) | ![Port and USB](docs/screenshots/06_PortUsb.png) |
| ![Correlation graph](docs/screenshots/07_CorrelationGraph.png) | ![Incident graph](docs/screenshots/08_IncidentGraph.png) |
| ![Alerts](docs/screenshots/10_Alerts.png) | ![Custom rules](docs/screenshots/09_Custom_Rules.png) |
| ![Flagged incidents](docs/screenshots/09_FlaggedIncidents.png) | ![System health](docs/screenshots/11_SystemHealth.png) |

The **Correlation Graph** is a live endpoint-flow graph with auto-fit, `Ctrl`+wheel zoom, hover preview and click-to-focus.

---

## Built to Stay Light

TITAN runs many event streams at once, so the design goal is to **watch everything without becoming the load**.

**Kernel-level monitoring.** Process and file activity comes straight from the Windows kernel's ETW providers (Kernel-Process, Kernel-File), network activity from wire-level Npcap capture, and process arguments from the Security audit journal. Nothing relies on a program reporting on itself.

**Adaptive load control.** Every sensor and the correlator watch system RAM and disk and adjust on their own:

| Tier | Trigger | Retention kept |
|---|---|---|
| **Normal** | Plenty of RAM and disk | Full |
| **Lightened** | RAM at 85% or more, or under 2 GB free disk | Half |
| **Severe** | RAM at 92% or more, or under 500 MB free disk | A quarter |

The governor **never reduces what is monitored**, only how much evidence is retained, so detection stays on when the machine is busy.

**Other ways it keeps usage low:**

- **Novelty filter:** first-time behaviour is forwarded in full, repeats are compressed.
- **Bounded everything:** fixed-size queues, caches and stores, size-limited logs and a disk budget (5 GB by default), so memory and disk use cannot grow without limit. The Process sensor runs in about 1.3 MB of fixed memory.
- **Busy-folder summarising** in the Files sensor, while high-signal names such as credential dumps and ransom notes are always kept.
- **Cheap rule evaluation:** a repeat memo keyed only on the fields rules read (about four times faster per event), automatic switch-off of any rule that costs too much CPU, alert cooldowns and a per-minute alert cap.
- **Independent programs:** the sensors never block each other, so a slow part cannot stall the rest.

---

## Design Principles

- **Separation of concerns.** Sensors only observe, the correlator only joins, the rule engine only judges, the dashboard only presents. Each part starts, stops and tests alone.
- **Full detail where it matters.** The Process sensor reads command lines from the Security 4688 journal; a **novelty filter** forwards first-time behaviour in full and compresses repeats, so logs stay small without hiding anything new.
- **Low overhead.** Bounded queues, bounded stores, size-limited logs. A rule **repeat memo** keyed only on the fields rules actually read makes evaluation about four times faster per event, with identical results on real recorded events.
- **Evidence first.** Every alert links back to the raw sensor records behind it, with a 30-minute cooldown per rule and actor so one noisy process cannot flood the dashboard.
- **Tamper-aware.** The dashboard checks sensor executables against a hash manifest before launching them, and secrets are stored with Windows DPAPI.
- **Open standards.** Sigma and Wazuh rules in, STIX 2.1 and OpenCTI out.

---

## Methodology

1. **Harmless simulations.** About 200 attack-style behaviours across ten categories: discovery, living-off-the-land execution, defence evasion, persistence, credential access, lateral movement, collection and exfiltration, file drops, network, and benign controls.
2. **Monitor, then detect.** For each test, first check whether a sensor recorded the behaviour and in how much detail, then whether a rule fired.
3. **Offline replay.** Recorded telemetry is replayed through a fresh rule engine with no cooldown, so results do not depend on timing.
4. **Fresh rounds.** Techniques not seen before are run once, with no tuning afterwards.
5. **Cross-check with Windows Defender.** The same tests are compared with what Defender flags on its own.

---

## Installation

**Requirements:** Windows 10/11 · Visual Studio 2022 Build Tools (C++20) · CMake and Ninja · .NET 8 SDK · Python 3.12 · [Npcap](https://npcap.com) · administrator rights for the sensors.

```bash
# 1. Build each native component
cmake -S "PROCESS ENDPOINT/titan_fixed" -B "PROCESS ENDPOINT/titan_fixed/out/build/release" -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build "PROCESS ENDPOINT/titan_fixed/out/build/release"
#    repeat for FILEEE, NETOWRK ENDPOINT, APP, PORT ENDPOINT and CORRELATOR

# 2. Build the dashboard
dotnet build GUI

# 3. Rule engine
cd "CUSTOM RULE"
pip install -r requirements.txt
copy .env.example .env      # optional: add your own key for the AI rule wizard
```

Prebuilt programs and their checksums are in `executables/` and `release/`.

---

## Quickstart

1. Generate the runtime manifest: `GUI/scripts/Generate-RuntimeManifest.ps1 -TitanRoot <repo folder>`
2. Launch the dashboard (`TitanEndpoint.App.exe`) as administrator.
3. Press **Start All**. Each sensor, the correlator and the rule engine start and report health.
4. Open **Unified Logs**, **Alerts & Evidence** and the **Correlation Graph** to watch the machine live.
5. Open **Custom Rules → Rule Packs** to see the 1,644 known rules running, or add your own.

Run the rule-engine tests:

```bash
cd "CUSTOM RULE" && python -m pytest tests
```

Each native sensor also ships its own logic tests (for example `fim_logic_test`, `process_logic_test`). A full operator guide is in [`APPLICATION_WALKTHROUGH.md`](APPLICATION_WALKTHROUGH.md).

> **Note:** on first start the Process sensor switches on Windows "Audit Process Creation" so it can read command lines. Set `TITAN_PROCESS_AUDIT=0` to opt out.

---

## Repository Structure

```
TITAN ENDPOINT/
├── PROCESS ENDPOINT/    process sensor (ETW + Security 4688 command-line journal)
├── NETOWRK ENDPOINT/    network sensor (Npcap)
├── FILEEE/              file sensor (ETW, SHA-256)
├── APP/                 application sensor
├── PORT ENDPOINT/       port and USB sensor
├── CORRELATOR/          cross-sensor session and timeline engine
├── CUSTOM RULE/         rule engine, FastAPI service, Sigma / Wazuh / TITAN rule packs
│   ├── knownrules/      rule engine, burst detector, importers
│   ├── watcher/         collectors and the live watcher
│   └── data/rule_packs/ sigma/ · wazuh/ · titan/
├── GUI/                 .NET 8 WPF dashboard
├── docs/                RULES.md, proof/, screenshots/, walkthrough
├── executables/         prebuilt programs
├── release/             checksums, dependencies, third-party licences
└── titan_stix_receiver.py   STIX 2.1 test receiver
```

---

## Contributors

- **MNH. Santosh**: design, development and testing

Third-party licences are listed in [`release/THIRD-PARTY-LICENSES.txt`](release/THIRD-PARTY-LICENSES.txt). Sigma rules are under the Detection Rule License; Wazuh rules keep their original notice.
