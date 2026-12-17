# TITAN Test Proof

This folder holds the test code and the recorded results behind the numbers in the TITAN Endpoint project report.

All tests are harmless simulations. Attack tools are renamed copies of `whoami.exe` with realistic command lines, and persistence changes (run keys, scheduled tasks) are removed straight after each test.

## Contents

| Path | What it is |
|---|---|
| `scripts/run_sim.py` | Builds the test lab and runs the 173 tests (159 attack behaviours and 14 harmless controls), one command or one change each |
| `scripts/run_fresh.py` | Runs the fresh round of 25 new techniques plus 4 harmless controls, once, with no tuning |
| `scripts/analyze_sim.py` | For every test, checks whether a sensor recorded it and whether a rule flagged it, then writes the results file |
| `results/main_run_plan_173_tests.jsonl` | The exact list of the 173 tests |
| `results/main_run_results_173_tests.txt` | Result of every one of the 173 tests: sensor detail, rules that fired, Windows Defender result |
| `results/fresh_round_plan_25_techniques.jsonl` | The exact list of the fresh round |
| `results/fresh_round_results_25_techniques.txt` | Result of every test in the fresh round |
| `defender/` | The Windows Defender alerts that appeared during the tests, as text and as a screenshot |

## How a test is judged

1. **Monitored.** Did the right sensor record the behaviour, and with the full command line or file name.
2. **Flagged.** Did a rule or behaviour check raise an alert on that exact record.

## Reading the main-run numbers

- 173 tests: 159 attack behaviours and 14 harmless controls.
- A sensor recorded 144 of the 159 attack behaviours, 119 of them with full detail.
- TITAN flagged 121 of the 173 tests. This is 115 of the 159 attack behaviours plus 6 of the 14 harmless controls.
- Of the 115 attack behaviours flagged, 103 ran to completion and 12 are marked `NOT-RUN` in the results file: the program did not finish starting, but its start was recorded and its command line flagged.
- Windows Defender on its own flagged 13 of the 173.
- Fresh round: 25 of 25 recorded, 17 of 25 flagged, 0 of 4 harmless controls flagged, Windows Defender 0 of 29.

## Running it

The sensors, correlator and rule engine of TITAN must be running. Start the lab with `scripts/run_sim.py`, then run `scripts/analyze_sim.py` to produce the results file. The scripts use a `TitanSimLab` folder in the user's home directory; `analyze_sim.py` finds the project through the `TITAN_ROOT` environment variable, or the folder two levels above the script.
