# TITAN Endpoint

**A multi-sensor endpoint detection and response (EDR) suite for Windows.** Five native sensors watch processes, network traffic, files, applications and ports/USB. A correlator joins what they see into one story per incident. A rule engine decides what is suspicious, and a desktop dashboard shows it all live.

**Built by MNH. Santosh** · PES University, B.Tech Computer Science

![Dashboard overview](docs/screenshots/01_Overview.png)

---

## Why TITAN exists

A piece of malware can slip past any single security tool. It may hide from a process monitor, yet it still has to touch a file, open a connection or start an application. **TITAN's idea is that one endpoint can be fooled, but five watching the same machine, plus a correlator that connects their views, are much harder to fool.**

TITAN answers two questions in order, and keeps them separate:

1. **Is it monitored?** Did a sensor record the behaviour, with enough detail (full command line, file name, remote port) to judge it?
2. **Is it detected?** Did a rule fire on what was recorded?

Both are tested against harmless simulated attacks, so each claim has evidence behind it (see [Proof](#proof)).

## What you use it for

- Watch a Windows machine live: every process start, connection, file change, application event and USB/port event, in one searchable place.
- Get alerts when behaviour matches known attack techniques (Sigma and Wazuh rules plus TITAN's own rules).
- Follow one incident across sensors: which process opened which connection and wrote which file.
- Write your own detection rules in plain language with the Custom Rule wizard.
- Export findings as STIX 2.1 and exchange them with OpenCTI.

## Architecture

```
                       TITAN Dashboard (WPF, .NET 8)
          Overview | Logs | Alerts | Correlation Graph | Incidents | Rules | Health
                                    │  named pipes
                          ┌─────────┴─────────┐
                          │     Correlator    │  cross-sensor sessions and timelines
                          └─────────┬─────────┘
   ┌───────────┬───────────┬────────┴──┬────────────┬───────────┐
   │  Process  │  Network  │   Files   │Applications│ Port / USB │   five native C++20 sensors
   │ ETW +     │ Npcap +   │ ETW file  │ Event logs │ PnP, HID   │
   │ 4688 audit│ socket map│ + SHA-256 │ + ETW      │ timing     │
   └───────────┴───────────┴───────────┴────────────┴───────────┘
                                    │  JSONL telemetry
                          ┌─────────┴─────────┐
                          │ Custom Rule Engine│  Python / FastAPI
                          │ Sigma · Wazuh ·   │  alerts, STIX export, OpenCTI bridge
                          │ TITAN rule packs  │
                          └───────────────────┘
```

### What is distinctive

- **Five independent sensors, one correlator.** Each sensor is a separate native program with its own log, so one failing or being evaded does not blind the rest.
- **Command lines from the Security 4688 journal.** ETW process-start events carry no command line, and short-lived programs exit before they can be read from memory. TITAN reads the full command line from Windows process-creation audit events, so rules can see the arguments that matter.
- **Novelty filter in the Process sensor.** First-time behaviour is forwarded in full detail; repeats are compressed. This keeps logs small without hiding anything new.
- **Behaviour bursts, not just single events.** A burst detector watches per-process windows for mass renames, repeated unusual extensions and mass deletion, the shape of ransomware activity.
- **Known rules plus TITAN's own.** Sigma and Wazuh rules are imported and hot-reloaded. TITAN rule packs (JSON) add generic rules for files, processes, network ports and DNS. Alerts carry a 30-minute cooldown per rule and actor so one noisy process cannot flood the dashboard.
- **Fast rule evaluation.** A repeat memo keyed only on the fields rules actually read skips re-evaluating identical events (about four times faster per event on mixed traffic, with identical results on real recorded events).
- **Tamper-aware runtime.** The dashboard verifies sensor executables against a hash manifest before launching them, and secrets are stored with Windows DPAPI.
- **Interactive Correlation Graph.** Live endpoint-flow graph with auto-fit, zoom, hover preview and click-to-focus.

## Detection: rules plus behaviour

TITAN combines two ways of deciding something is suspicious:

- **Rule-based:** 1,367 Sigma rules, Wazuh rule sets and 26 TITAN rule packs, all plain text and hot-reloaded. The full list is in [docs/RULES.md](docs/RULES.md).
- **Behaviour-based:** rules and detectors that look at what a program *does*: its full command line, where it writes files and what they are named, how fast it renames or deletes, and where it connects. A renamed tool still gives itself away by its behaviour.

Users can add their own rules in plain language through the Custom Rule wizard.

## Design

- **Separation of concerns.** Sensors only observe and write telemetry. The correlator only joins. The rule engine only judges. The dashboard only presents. Each part can be started, stopped and tested alone.
- **Low overhead.** Bounded queues, bounded stores and size-limited logs, so a busy machine does not turn the monitor into a burden.
- **Evidence first.** Every alert links back to the raw sensor records that caused it.
- **Operator-friendly.** Plain-language alert titles, severity colours, quiet alerts for low-priority matches, searchable logs and a health page for every component.

## Methodology

TITAN is validated by simulation rather than by claim:

1. **Harmless simulations.** About 200 attack-style behaviours across ten categories: discovery, living-off-the-land execution, defence evasion, persistence, credential access, lateral movement, collection and exfiltration, file drops, network, and benign controls. Dangerous tools are replaced by renamed copies of `whoami.exe`, and persistence changes are removed straight after each test.
2. **Monitor, then detect.** For each test the analysis first checks whether a sensor recorded the behaviour, and in how much detail, then whether a rule fired.
3. **Offline replay.** Recorded telemetry is replayed through a fresh rule engine with no cooldown, so results do not depend on timing.
4. **Fresh rounds.** New, previously unseen techniques are run once with no tuning afterwards.
5. **Cross-check with Windows Defender.** The same tests are compared with what Defender flags on its own.

Over the 173-test round TITAN detected 110 of the 139 behaviours that should be flagged, while Windows Defender alone flagged 13 of the 173 tests.

## Proof

- `docs/proof/windows_defender_flagged_simulated_attacks.png` — Windows Defender reacting to the simulated attacks.
- `docs/proof/defender_flagged_tests.txt` — which tests Defender flagged and what it called them.
- `docs/proof/simulation_detections.txt` — the monitoring and detection summary and the tests TITAN detected.
- `docs/screenshots/` — the dashboard pages.

### Dashboard

| | |
|---|---|
| ![Process](docs/screenshots/02_Process.png) | ![Network](docs/screenshots/03_Network.png) |
| ![Files](docs/screenshots/05_Files.png) | ![Port and USB](docs/screenshots/06_PortUsb.png) |
| ![Correlation graph](docs/screenshots/07_CorrelationGraph.png) | ![Incident graph](docs/screenshots/08_IncidentGraph.png) |
| ![Alerts](docs/screenshots/10_Alerts.png) | ![Custom rules](docs/screenshots/09_Custom_Rules.png) |
| ![Flagged incidents](docs/screenshots/09_FlaggedIncidents.png) | ![System health](docs/screenshots/11_SystemHealth.png) |

## Components

| Component | Folder | Tech |
|---|---|---|
| Process sensor | `PROCESS ENDPOINT/` | C++20, ETW, Security 4688 |
| Network sensor | `NETOWRK ENDPOINT/` | C++20, Npcap |
| File sensor | `FILEEE/` | C++20, ETW, SHA-256 |
| Application sensor | `APP/` | C++20, event logs |
| Port / USB sensor | `PORT ENDPOINT/` | C++20, PnP |
| Correlator | `CORRELATOR/` | C++20 |
| Rule engine and API | `CUSTOM RULE/` | Python 3.12, FastAPI |
| Dashboard | `GUI/` | .NET 8 WPF |

## Build and run

Requirements: Windows 10/11, Visual Studio 2022 Build Tools (C++20), CMake and Ninja, .NET 8 SDK, Python 3.12, Npcap, and administrator rights for the sensors.

1. Build each native component with CMake (`cmake -S <folder> -B <folder>/out/build/release -G Ninja -DCMAKE_BUILD_TYPE=Release`).
2. Build the dashboard with `dotnet build GUI`.
3. Install Python dependencies for `CUSTOM RULE/` from its `requirements.txt` and copy `.env.example` to `.env`. Add your own keys there if you want the optional AI rule wizard.
4. Generate the runtime manifest with `GUI/scripts/Generate-RuntimeManifest.ps1`, launch the dashboard, and press **Start All**.

Prebuilt binaries and their checksums are in `executables/` and `release/`. A full operator guide is in `APPLICATION_WALKTHROUGH.md`.

## Run the tests

```
cd "CUSTOM RULE" && python -m pytest tests
```

Native sensors ship their own logic tests (for example `fim_logic_test`, `process_logic_test`).

## Contributors

- **MNH. Santosh** — design, development and testing

See `release/THIRD-PARTY-LICENSES.txt` for third-party licences.
