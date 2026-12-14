# Chapter: Data Dictionary

Author: Ziad Ahmed (Student 1) · CN5010 Phase 3, Step 2 · Full reference: `docs/data_dictionary.md` · Code: `src/soc_triage/ingest/`, `src/soc_triage/db/schema.sql`

## 1. Purpose

Every module reads the same alert format, so the data dictionary is the contract between them. An alert is accepted only if it matches this format. Otherwise it is kept in quarantine with a reason code, never dropped silently: every input row ends up in exactly one of the two tables.

## 2. Alert fields

Alerts arrive as CSV or JSON. The validator (`validate_record`) checks each field and normalises it before the row is stored in the `alerts` table.

| Field | Required | Rule |
| --- | --- | --- |
| `alert_id` | Yes | Non-empty and unique across the whole database. |
| `timestamp` | Yes | ISO-8601. Stored in UTC as `YYYY-MM-DDTHH:MM:SSZ`, so text order is time order. |
| `source` | Yes | One of `auth`, `edr`, `firewall`, `proxy`, `dns` (from `config.yaml`). |
| `event_type` | Yes | For example `login_failed`, `process_start`, `connection`, `http_request`. |
| `user`, `host`, `process` | No | Trimmed; blank becomes empty (NULL). |
| `src_ip`, `dst_ip` | No | Must parse as an IP address. |
| `dst_port` | No | Whole number 0–65535. |
| `bytes_out` | No | Whole number, 0 or more. |
| `file_hash` | No | 32–128 hex characters, stored in lower case. |
| `geo_country` | No | Two-letter country code, stored in upper case. |
| `label`, `scenario` | No | Ground truth (`benign`/`malicious` and the planted scenario name). |

Three columns are added on ingest: `raw` (the original line, kept as evidence), `run_id` (which load it came from) and `ingested_at`.

### Evaluation fields

The two evaluation datasets carry two more fields. They are kept in `raw` and read back with `json.loads(alerts.raw)`.

- `severity` (low to critical): the severity a sensor would report. It is deliberately noisy and is the only input of Baseline B.
- `expected_priority` (P1–P4): the correct priority, set from the scenario. Every benign alert is P4. The current evaluator scores benign against malicious only and does not use this field yet.

`label`, `scenario` and `expected_priority` are ground truth. The evaluator removes `label` and `scenario` before any method scores an alert, and no scoring code reads `expected_priority`, so no method sees the answer.

## 3. Quarantine reason codes

A rejected row is stored in the `quarantine` table with its file, row number, raw text, reason code and a short explanation.

| Code | Meaning |
| --- | --- |
| `MISSING_FIELD` | A required field is missing or blank. |
| `BAD_TIMESTAMP` | The timestamp is not ISO-8601. |
| `BAD_ENUM` | Unknown `source` or `label` value. |
| `BAD_IP` | `src_ip` or `dst_ip` is not an IP address. |
| `BAD_TYPE` | Port, byte count, hash or country has the wrong type or range. |
| `DUPLICATE_ID` | The `alert_id` was already loaded; the first copy is kept. |
| `OVERSIZE` | The raw row is longer than 8,192 bytes. |
| `PARSE_ERROR` | Broken JSON, undecodable bytes or extra CSV columns. |

The fault file `data/synthetic/synthetic_mixed_faults.csv` contains one example of each common fault. Loading it gives 20 accepted rows and 6 quarantined, one for each of six codes.

## 4. Runs: knowing where every alert came from

Each load creates one row in the `runs` table with the file names, the SHA-256 of the data and of `config.yaml`, and the accepted and quarantined counts. Every alert and quarantined row points to its run. A result can therefore always be traced back to the exact bytes and settings it came from.

## 5. Design decisions

- **Quarantine, not reject.** Bad rows stay visible, so an analyst can see what a sensor sent wrong. Our evaluation counts them, so rows the system could not read are reported, never silently left out.
- **First copy wins for duplicates.** Re-loading the same file is harmless, and any repeat is recorded.
- **Free-text search is safe.** The dashboard's search box passes text as a bound SQL parameter and checks column names against a fixed list, so input such as `' OR '1'='1` is searched for literally and never run as SQL.
