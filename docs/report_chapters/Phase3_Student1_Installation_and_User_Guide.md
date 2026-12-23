# Chapter: Installation and User Guide

Author: Ziad Ahmed (Student 1) · CN5010 Phase 3, Step 2 · Files: `setup.sh`, `requirements.txt`, `.streamlit/config.toml`, `README.md`

## 1. What you need

- Python 3.11 or newer and Git. On Windows, run the commands from Git Bash.
- Internet access only for the first `pip install`. After that the app runs fully offline.
- No accounts, API keys or credentials. All data in the repository is synthetic.

## 2. Install with one command

```bash
git clone https://github.com/Mostafa-Habib365/soc-alert-triage-case-manager.git
cd soc-alert-triage-case-manager
./setup.sh            # add --run to start the dashboard afterwards
```

`setup.sh` runs six steps and stops with a clear message if one fails:

1. Finds Python 3.11+. Each candidate (`python3`, `python`, `py`) is actually run, because on Windows `python3` can be a Microsoft Store shortcut that only prints an install hint. `PYTHON=/path/to/python ./setup.sh` picks one by hand.
2. Creates the virtual environment `.venv`.
3. Installs the pinned packages from `requirements.txt` and the project itself (`pip install -e .`).
4. Creates the SQLite database `data/soc.db` (11 tables).
5. Loads the sample alerts `data/synthetic/synthetic_alerts.csv` once, as run `sample`.
6. Runs the test suite.

A first run took 1 min 17 s on a clean copy, mostly `pip install`. Running it again is safe: the venv, database and sample run are reused.

## 3. Install step by step

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
python -m soc_triage.db.init_db    # add --reset to start from an empty database
pytest
```

## 4. Using the system

All commands run from the repository root.

| Task | Command |
| --- | --- |
| Load alert files (CSV or JSON, one or more) | `python -m soc_triage.ingest.load data/synthetic/dev_alerts.json --run-id dev` |
| Score and rank alerts | `python -m soc_triage.triage data/synthetic/dev_alerts.json --top 20` |
| Compare all profiles and both baselines | `python -m soc_triage.triage data/synthetic/dev_alerts.json --profile all` |
| Held-out benchmark (final evaluation only) | `python -m soc_triage.evaluate benchmark data/synthetic/heldout_test_alerts.json --allow-heldout` |
| Export a case report | `python -m soc_triage.evaluate report --db data/soc.db --case 1 --format html` |
| Rebuild the evaluation datasets | `python -m soc_triage.ingest.datasets` |
| Start the dashboard | `./setup.sh --run`, or `streamlit run src/soc_triage/ui/app.py` |

Loading reports what happened to every row. Loading the dev file together with the fault file gives:

```
run guide: 2 file(s): 420 accepted, 6 quarantined (BAD_ENUM 1, BAD_IP 1, BAD_TIMESTAMP 1, BAD_TYPE 1, DUPLICATE_ID 1, MISSING_FIELD 1)
```

The triage command refuses the held-out file unless `--allow-heldout` is given, so nobody tunes on the test set by mistake.

## 5. The dashboard

`./setup.sh --run` opens the dashboard at <http://localhost:8501>. It has four tabs:

- **Alert Queue:** scored alerts with the sentence that explains each score; search and filter by host, user, IP, event type and time.
- **Incident Cases:** alerts grouped into cases, with a timeline.
- **Case Editor:** change a case's status, assign it and add notes. Every change is written to the audit log.
- **Quarantine & Benchmarks:** see why rows were rejected, and run the held-out benchmark live.

Upload files in the sidebar. Several CSV or JSON files can be uploaded at once. They share one run id. A bad file is reported and skipped; the rest still load.

## 6. Troubleshooting

| Problem | Fix |
| --- | --- |
| `bad interpreter` or `$'\r': command not found` | `setup.sh` has Windows line endings. Run `git checkout -- setup.sh`; `.gitattributes` keeps it LF. |
| `Python 3.11+ not found` | Install Python from python.org, or run `PYTHON=/c/path/to/python.exe ./setup.sh`. |
| `Port 8501 is already in use` | Close the other dashboard, or add `--server.port 8502`. |
| Start again from an empty database | `python -m soc_triage.db.init_db --reset`, then `./setup.sh`. |

## 7. Safety settings

The configuration loader refuses to start if `safety.network_access` is not `false`. `.streamlit/config.toml` keeps the dashboard on `localhost`, turns off Streamlit's usage statistics and skips its external-IP lookup, so the dashboard makes no outside calls either.
