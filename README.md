# SOC Alert Triage & Incident Case Manager

A defensive, offline Python app that ingests **synthetic** security alerts, validates them, scores them with transparent rules, groups them into incident cases, and lets an analyst search evidence and export case reports. It runs from a CLI and a Streamlit dashboard over SQLite.

Team project for our Database course: **Farah** (lead), **Adham**, **Zeyad**, **Mostafa**, **Ahmed**.

> Status: Phase 1 (Foundations, 22–28 Nov 2026). Schema, configuration and team workflow are in place; the other modules arrive through each owner's pull requests.

## Quick start (clean environment)

Requires Python 3.11 or newer. No internet access is needed after installing packages, and no credentials are needed at all.

```bash
git clone https://github.com/Mostafa-Habib365/soc-alert-triage-case-manager.git
cd soc-alert-triage-case-manager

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
