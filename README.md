# SOC Alert Triage & Incident Case Manager

A defensive, offline Python app that ingests **synthetic** security alerts, validates them, scores them with transparent rules, groups them into incident cases, and lets an analyst search evidence and export case reports. It runs from a CLI and a Streamlit dashboard over SQLite.

Team project for our Database course: **Farah** (lead), **Adham**, **Zeyad**, **Mostafa**, **Ahmed**.

> Status: Phase 1 (Foundations, 22–28 Nov 2026). Schema, configuration and team workflow are in place; the other modules arrive through each owner's pull requests.

## Quick start (clean environment)

Requires Python 3.11 or newer. No internet access is needed after installing packages, and no credentials are needed at all.

### One command

```bash
git clone https://github.com/Mostafa-Habib365/soc-alert-triage-case-manager.git
cd soc-alert-triage-case-manager
./setup.sh          # Windows: run it from Git Bash
```

`setup.sh` creates `.venv`, installs the pinned packages, creates `data/soc.db`, loads the sample synthetic alerts (`data/synthetic/synthetic_alerts.csv`, run id `sample`) and runs the tests. `./setup.sh --run` does the same and then starts the Streamlit dashboard at <http://localhost:8501>. Re-running it is safe: the venv, database and sample run are reused. A first run takes about 2 minutes, mostly `pip install`.

### Dashboard

```bash
./setup.sh --run                                   # or, with the venv active:
streamlit run src/soc_triage/ui/app.py             # always from the repo root
```

Open <http://localhost:8501>. The tabs are Alert Queue (scored alerts and why each was scored), Incident Cases, Case Editor (status and notes), and Quarantine & Benchmarks. `.streamlit/config.toml` keeps the dashboard offline: it listens on `localhost` only, sends no usage statistics, and skips Streamlit's external-IP lookup. Run it from the repo root so that file is used.

### Troubleshooting

| Problem | Fix |
| --- | --- |
| `./setup.sh: bad interpreter` or `$'\r': command not found` | The file got Windows line endings. Run `git checkout -- setup.sh`; `.gitattributes` keeps it LF. |
| `Python 3.11+ not found` on Windows | `python3` can be a Microsoft Store shortcut. Install Python from python.org, or run `PYTHON=/c/path/to/python.exe ./setup.sh`. |
| `Port 8501 is already in use` | Stop the other Streamlit window, or run `streamlit run src/soc_triage/ui/app.py --server.port 8502`. |
| Start again from an empty database | `python -m soc_triage.db.init_db --reset`, then `./setup.sh` reloads the sample data. |

### Step by step

```bash
python -m venv .venv
# Windows:      .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate

pip install -r requirements.txt
pip install -e .

python -m soc_triage.db.init_db          # creates data/soc.db (add --reset to rebuild)
pytest                                    # run the tests
ruff check .                              # lint
```

Expected output of `init_db`:

```
Database ready: data/soc.db (11 tables: alerts, audit_log, case_alerts, cases, detections, evidence, notes, quarantine, rules, runs, schema_version)
```

### Loading alert files

```bash
python -m soc_triage.ingest.load data/synthetic/synthetic_alerts.csv data/synthetic/synthetic_mixed_faults.csv --run-id demo
# run demo: 2 file(s): ... accepted, ... quarantined (BAD_IP 1, DUPLICATE_ID 1, ...)
```

All files of one command (or one dashboard upload) share a run id. Bad rows go to the `quarantine` table with a reason code; a repeated `alert_id` is kept once and the repeats are quarantined as `DUPLICATE_ID`; a file that cannot be read is reported and skipped without stopping the rest. The dashboard uses the same code through `soc_triage.ingest`:

| Function | Use |
| --- | --- |
| `ingest_batch(conn, uploaded_files, cfg)` | load `st.file_uploader(..., accept_multiple_files=True)` results; returns counts per file and per reason |
| `search_alerts(conn, text, filters)` | alert queue search box and filters (`host`, `user`, `src_ip`, `event_type`, `label`, `since`, `until`, ...) |
| `filter_options(conn, column)` | values for a filter dropdown |
| `list_quarantine(conn, run_id, reason_code)` / `quarantine_counts(conn, run_id)` | quarantine tab table and counts |
| `run_summaries(conn)` | one row per run with accepted/quarantined totals |

## Project structure

```
config/config.yaml        all thresholds, paths, seed (validated on load)
src/soc_triage/
    config.py             config loader + validation              Farah
    db/schema.sql         SQLite schema (11 tables)                Farah
    db/init_db.py         create/reset the database                Farah
    ingest/               generator, parsing, validation           Adham
    detect/               rules, scoring, correlation              Zeyad
    triage/               composite score -> P1..P4 + 2 baselines  Mostafa
    cases/                lifecycle, audit, evidence, search       Mostafa
    cli/  app/            Typer CLI, Streamlit dashboard           Ahmed
    evaluate/             held-out benchmark + case reports         Farah
rules/                    YAML detection rules
tests/                    pytest suite
docs/architecture.md      design, data flow, module interfaces
docs/meetings/            sync notes
```

## Documentation

- [Architecture and module interfaces](docs/architecture.md)
- [Triage engine: scoring formula, baselines, profiles, tuning, FP/FN cases](docs/triage_engine.md)
- [Evaluation and case reports: metrics, commands, outputs](docs/evaluation.md)
- [Experiment log: datasets, decisions and every benchmark run](docs/experiment_log.md)
- [How we work: branches, commits, reviews, safety rules](CONTRIBUTING.md)

## Safety and ethics

The app uses synthetic data only, makes no network calls, never blocks anything, and holds no credentials. IPs come from documentation ranges (RFC 5737) and domains are `example.com`/`.test`. The config loader refuses to start if `safety.network_access` is not `false`.
