# SOC Alert Triage & Incident Case Manager

A defensive, offline Python app that ingests **synthetic** security alerts, validates them, scores them with transparent rules, lets an analyst classify each alert, groups alerts into incident cases with notes and a timeline, and exports case reports. Streamlit dashboard and command line over SQLite.

CN5010 CyberOps group project (Project 1). Team: **Farah** (lead), **Ziad**, **Mostafa**, **Adham**, **Ahmed**.

## What it does (brief section F)

| Requirement | Where |
| --- | --- |
| Import and validate alert files (bad rows quarantined with a reason) | `ingest/`, dashboard sidebar, `python -m soc_triage.ingest.load` |
| Searchable, filterable alert table (text, host, user, date, priority, classification) | Dashboard → Alert Queue |
| Classify alerts as True Positive / False Positive / Needs Review | Dashboard → Alert Queue → Analyst review (`alert_reviews` table) |
| Update alert severity and investigation status | Same form; case status and severity in Case Editor |
| Cases with multiple alerts, automatic correlation | Dashboard → Incident Cases, `cases/` |
| Analyst notes with timestamps | Dashboard → Case Editor |
| Chronological case timeline and MITRE kill chain | Dashboard → Incident Cases |
| Export case report (Markdown / HTML, hashed and audited) | Dashboard → Incident Cases → Export case report |
| Everything persists across restarts (SQLite, `data/soc.db`) | `db/schema.sql` |

## Quick start (clean environment)

Requires Python 3.11 or newer. No internet access is needed after installing packages, and no credentials are needed at all.

### One command

```bash
git clone https://github.com/Mostafa-Habib365/soc-alert-triage-case-manager.git
cd soc-alert-triage-case-manager
./setup.sh          # Windows: run it from Git Bash
```

`setup.sh` creates `.venv`, installs the pinned packages, creates `data/soc.db`, loads the sample synthetic alerts (`data/synthetic/synthetic_alerts.csv`, run id `sample`) and runs the tests. `./setup.sh --run` does the same and then starts the Streamlit dashboard at <http://localhost:8501>. Re-running it is safe: the venv, database and sample run are reused. A first run takes about 2 minutes, mostly `pip install`.

### Updating a copy you already have

Close the dashboard, then run this from the project folder (Git Bash on Windows). It keeps your old database under a new name and starts a clean one:

```bash
git switch main
git pull
[ ! -f data/soc.db ] || mv data/soc.db "data/soc_old_$(date +%Y%m%d_%H%M%S).db"
./setup.sh --run
```

If `git pull` reports local changes, stop and save them first. To see old notes and decisions, type the old file's path in **SQLite DB path** in the sidebar. [CLAUDE.md](CLAUDE.md) has the same steps for an AI assistant, plus a five-step check with the expected numbers.

### Dashboard

```bash
./setup.sh --run                                   # or, with the venv active:
streamlit run src/soc_triage/ui/app.py             # always from the repo root
```

Open <http://localhost:8501>. Click **Load sample data** in the sidebar, or upload your own CSV or JSON alert files there. The tabs are Alert Queue (scored alerts, why each was scored, search and filters, analyst review), Incident Cases (correlation, kill chain, timeline, report export), Case Editor (status and notes), and Quarantine & Benchmarks (rejected rows, the saved benchmark results, and a **Run benchmark now** button that repeats the benchmark live). `.streamlit/config.toml` keeps the dashboard offline: it listens on `localhost` only, sends no usage statistics, and skips Streamlit's external-IP lookup. Run it from the repo root so that file is used.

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
Database ready: data/soc.db (12 tables: alert_reviews, alerts, audit_log, case_alerts, cases, detections, evidence, notes, quarantine, rules, runs, schema_version)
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

## Project structure and owners

```
config/config.yaml            thresholds, paths, seed (validated on load)           Farah
data/synthetic/               synthetic alert files: dev (400), held-out (600),
                              sample and faulty CSVs for import tests              Ziad
src/soc_triage/
    config.py, db/            config loader, SQLite schema, init_db                Farah
    ingest/                   generator, parsing, validation, quarantine, search    Ziad
    triage/                   rule scoring -> P1..P4, two baselines, tuning         Mostafa
    cases/                    case lifecycle, correlation, timeline, audit, export  Adham
    cases/alert_review.py     True Positive / False Positive / Needs Review         Farah
    evaluate/                 held-out benchmark, sensitivity, forensic reports     Farah
    ui/app.py                 Streamlit dashboard                                    Ahmed (+ Farah: review, filters, export)
src/make_figures.py           report figures 1-3 -> figures/                         Ahmed
tests/                        pytest suite, one folder per module
docs/                         charter, literature, design docs, experiment log,
                              results, report chapters, paper/ (paper draft)
```

## Documentation

- [Project charter and safety scope](docs/project_charter.md) and [literature matrix](docs/literature_matrix.md)
- [Architecture and module interfaces](docs/architecture.md)
- [Triage engine: scoring formula, baselines, profiles, tuning, FP/FN cases](docs/triage_engine.md)
- [Evaluation and case reports: metrics, commands, outputs](docs/evaluation.md)
- [Experiment log: datasets, decisions and every benchmark run](docs/experiment_log.md)
- [Data dictionary](docs/data_dictionary.md) and [case management](docs/case_management.md)
- [Final results and which files to cite](docs/results/README.md)
- Report chapters: [installation and user guide](docs/report_chapters/Phase3_Student1_Installation_and_User_Guide.md), [dataset provenance](docs/report_chapters/Phase3_Student1_Dataset_Provenance.md), [case lifecycle and audit](docs/report_chapters/Phase3_Student3_Case_Lifecycle_and_Audit_Chapter.md), [discussion and threats to validity](docs/paper_sections/Phase3_Student3_Discussion_and_Threats_to_Validity.md)
- [How we work: branches, commits, reviews, safety rules](CONTRIBUTING.md) and the [commit log](docs/git_log/commit_log_summary.md)

## Results in one line

On the held-out set (600 alerts, 91 attacks) the proposed engine (balanced profile) reaches Macro-F1 0.812 against 0.695 for raw-severity ranking and 0.132 for first-in-first-out, and cuts 600 alerts to 35 cases (94.2% fewer items). Raw severity still puts more attacks in the top 20 (0.80 vs 0.55). Details: [experiment log](docs/experiment_log.md).

## Safety and ethics

The app uses synthetic data only, makes no network calls, never blocks anything, and holds no credentials. IPs come from documentation ranges (RFC 5737) and domains are `example.com`/`.test`. The config loader refuses to start if `safety.network_access` is not `false`.
