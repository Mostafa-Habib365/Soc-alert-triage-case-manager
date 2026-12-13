# Architecture

Owner: Farah · Status: Phase 1 (v1) · Last updated: 2026-11-21

## 1. What the system does

The app takes a file of **synthetic** security alerts and turns it into prioritised incident cases an analyst can work on:

1. **Ingest:** read a CSV/JSON file, validate each row, store good rows in `alerts` and bad rows in `quarantine`.
2. **Detect:** run YAML rules over the alerts; each hit becomes a `detections` row with a score and a "why it fired" explanation.
3. **Correlate:** group detections on the same host/user inside a time window into one case.
4. **Manage:** analysts move cases through the lifecycle, add notes and evidence; every change goes to `audit_log`.
5. **Search & export:** full-text search over alerts, notes and evidence; export case reports.

The app is offline. It never contacts any external host, blocks traffic or runs samples (`safety.network_access: false` is enforced when the config loads).

## 2. Data flow

```mermaid
flowchart LR
    F[Synthetic alert file<br/>CSV / JSON] --> V{ingest:<br/>validate}
    V -- valid --> A[(alerts)]
    V -- invalid --> Q[(quarantine)]
    R[rules/*.yaml] --> D[detect:<br/>rule engine + scoring]
    A --> D
    D --> DT[(detections)]
    DT --> C[detect:<br/>correlation]
    C --> CS[(cases + case_alerts)]
    CS --> M[cases:<br/>lifecycle, notes, evidence]
    M --> AU[(audit_log)]
    M --> S[cases:<br/>search + export]
    CFG[config/config.yaml] -.-> V & D & C
    UI[cli / app<br/>Typer + Streamlit] --> V & D & M & S
```

## 3. Modules and owners

| Module | Folder | Owner | Reads | Writes |
| --- | --- | --- | --- | --- |
| Database + config + pipeline | `src/soc_triage/db/`, `config.py` | Farah | `config/config.yaml` | schema, `runs` |
| Ingestion | `src/soc_triage/ingest/` | Adham | input files | `alerts`, `quarantine` |
| Detection | `src/soc_triage/detect/` | Zeyad | `alerts`, `rules/` | `rules`, `detections`, `cases`, `case_alerts` |
| Triage | `src/soc_triage/triage/` | Mostafa | alerts (dicts or `alerts` table), `config.yaml -> triage` | nothing (returns scored queues) |
| Case management | `src/soc_triage/cases/` | Mostafa | all tables | `cases`, `notes`, `evidence`, `audit_log`, exports |
| Interface | `src/soc_triage/cli/`, `src/soc_triage/app/` | Ahmed | through the other modules only | nothing directly |

**Rule:** only the owning module writes to its tables. The CLI and dashboard call module functions and never run their own `INSERT`/`UPDATE`.

## 4. Interfaces between modules (contracts for Phase 1)

These function signatures are agreed now so everyone can build in parallel. Changing one needs a PR approved by the module owner **and** Farah.

```python
# config — Farah
load_config(path="config/config.yaml") -> dict          # raises ConfigError
config_sha256(path) -> str

# db — Farah
init_db(db_path, reset=False) -> Path
connect(db_path) -> sqlite3.Connection                  # always use this: it turns foreign keys on

# ingest — Adham
ingest_file(conn, path, cfg, run_id) -> IngestResult     # .accepted: int, .quarantined: int

# detect — Zeyad
load_rules(conn, rules_dir) -> list[Rule]
run_rules(conn, cfg, run_id) -> int                      # number of detections written
correlate(conn, cfg, run_id) -> list[int]                # ids of cases created or updated

# triage — Mostafa (docs/triage_engine.md)
score_alert(alert, profile="balanced", context=None, cfg=None) -> dict   # alert_id, score, priority, rationale, ...
score_alerts(alerts, profile="balanced", cfg=None) -> list[dict]          # ranked queue, bursts counted
baseline_fifo(alerts, cfg=None) -> list[dict]                             # Baseline A
baseline_raw_severity(alert, cfg=None) -> dict                            # Baseline B
run_method(method, alerts, cfg=None, profile=None) -> list[dict]          # "proposed" | "fifo" | "raw_severity"

# cases — Mostafa
create_case(conn, title, severity, actor) -> int
change_status(conn, case_id, new_status, actor) -> None  # raises InvalidTransition
add_note(conn, case_id, author, body) -> int
add_evidence(conn, case_id, kind, description, actor, **fields) -> int
search(conn, text, filters=None) -> list[dict]
export_case(conn, case_id, fmt) -> Path                  # fmt in {"csv", "json", "md", "html"}
```

## 5. Database

The schema lives in [`src/soc_triage/db/schema.sql`](../src/soc_triage/db/schema.sql). There are 11 tables:

| Table | Purpose | Key constraints |
| --- | --- | --- |
| `schema_version` | schema version stamp | one row per version |
| `runs` | one row per pipeline run (run manifest) | SHA-256 lengths checked |
| `alerts` | validated alerts | `alert_id` unique; port 0–65535; `bytes_out` ≥ 0 |
| `quarantine` | rejected rows + reason | `reason_code` from a fixed list |
| `rules` | rule catalogue | severity enum; weight > 0 |
| `detections` | rule hits + explanation | score 0–100; `matched_fields` must be valid JSON; unique per (alert, rule, run) |
| `cases` | incident cases | status enum; `closed_at` set **only** when Closed / False Positive |
| `case_alerts` | case ↔ alert links | composite primary key |
| `notes` | analyst notes | body not blank |
| `evidence` | linked evidence | a file needs a SHA-256; alert evidence needs `alert_id` |
| `audit_log` | change history | append-only (triggers block UPDATE and DELETE) |

Design decisions:

- **SQLite:** one file, no server, ships with Python, so the marker can run it with no setup. FTS5 gives full-text search.
- **Constraints in the database, not only in Python:** a bug in any module still cannot store an impossible state (for example a closed case with no close date).
- **Append-only audit log enforced by triggers**, so the history can be trusted as evidence.
- **Ground-truth `label` and `scenario` columns** on alerts exist only because the data is synthetic; they let us measure precision and recall.
- **Timestamps as ISO-8601 UTC text:** they sort correctly as strings and are readable in exports.

## 6. Configuration

All thresholds, paths and the random seed live in [`config/config.yaml`](../config/config.yaml) and are checked by `soc_triage.config.validate_config`. Each run stores the config file's SHA-256 in `runs.config_sha256`, so a results table can always be traced back to the exact settings that produced it.

## 7. Case lifecycle (implemented by Mostafa)

```mermaid
stateDiagram-v2
    state "False Positive" as FalsePositive
    [*] --> New
    New --> Triaged
    New --> FalsePositive
    Triaged --> Investigating
    Triaged --> FalsePositive
    Investigating --> Contained
    Investigating --> FalsePositive
    Contained --> Closed
    Closed --> [*]
    FalsePositive --> [*]
```

## 8. Known limits (to be expanded in the final report)

- The rules are threshold-based, so a slow attack that stays under every threshold is missed.
- Synthetic data is cleaner than real logs, so results will look better than they would in production.
- SQLite allows one writer at a time, which is fine for a single analyst but not a team.
