# Data Dictionary — Ingestion, Alerts & Quarantine

Owner: Adham · Status: Phase 1 (v1) · Schema version: 1 (`src/soc_triage/db/schema.sql`)

This document defines the external CSV/JSON input fields accepted by `soc_triage.ingest.ingest_file`, how each field is validated and normalised into `alerts`, and how malformed records are preserved in `quarantine`.

---

## 1. Safety & Synthetic Data Provenance Rules

In line with `CONTRIBUTING.md` §6 and `config/config.yaml` (`safety.synthetic_data_only: true`, `safety.network_access: false`):

- **100% synthetic telemetry:** Generated deterministically from `project.seed` (`python -m soc_triage.ingest.generator`) or loaded from approved offline course files.
- **RFC 5737 documentation IP blocks only:** `192.0.2.0/24` (`TEST-NET-1`), `198.51.100.0/24` (`TEST-NET-2`), and `203.0.113.0/24` (`TEST-NET-3`).
- **Safe domains & fake hashes only:** Domains restricted to `example.com`, `example.org`, or `*.test`; file hashes are random 64-character hex strings (`data/ioc/fake_iocs.txt`), never real malware hashes.
- **Zero silent drops:** Every row in an input file is accounted for—either accepted into `alerts` (`runs.rows_accepted`) or logged with its exact raw text and failure code in `quarantine` (`runs.rows_quarantined`).

---

## 2. Input & `alerts` Table Schema

| Column | SQLite Type | Required? | Validation & Normalisation Rules | Example (Synthetic) |
| --- | --- | --- | --- | --- |
| `id` | `INTEGER PRIMARY KEY` | Auto | Assigned automatically by SQLite on insert. | `1` |
| `alert_id` | `TEXT UNIQUE NOT NULL` | **Yes** | Non-empty string trimmed of whitespace; duplicates within the same file or already in `alerts` are routed to `quarantine` (`DUPLICATE_ID`). | `SYN-00042` |
| `timestamp` | `TEXT NOT NULL` | **Yes** | Valid ISO-8601 date-time string; converted to UTC and formatted as `YYYY-MM-DDTHH:MM:SSZ` so lexicographical sorting matches chronological order. | `2026-11-24T10:15:00Z` |
| `source` | `TEXT NOT NULL` | **Yes** | Lowercased and checked against `config.yaml -> ingest.allowed_sources` (`auth`, `edr`, `firewall`, `proxy`, `dns`). | `auth` |
| `event_type` | `TEXT NOT NULL` | **Yes** | Non-empty event verb used by detection rules (`login_failed`, `login_success`, `process_start`, `connection`, `http_request`, `dns_query`). | `login_failed` |
| `user` | `TEXT` | Optional | Account username; blank strings normalised to `NULL`. | `alice` |
| `host` | `TEXT` | Optional | Hostname of endpoint or server; blank normalised to `NULL`. | `ws-01` |
| `src_ip` | `TEXT` | Optional | Validated with `ipaddress.ip_address` (IPv4/IPv6); invalid strings rejected with `BAD_IP`. | `203.0.113.45` |
| `dst_ip` | `TEXT` | Optional | Validated with `ipaddress.ip_address` (IPv4/IPv6); invalid strings rejected with `BAD_IP`. | `198.51.100.50` |
| `dst_port` | `INTEGER` | Optional | Integer in `0..65535`; non-integers, booleans, or out-of-range ports rejected with `BAD_TYPE`. | `443` |
| `process` | `TEXT` | Optional | Executable/process name for `edr` / `dns` events. | `sshd` |
| `file_hash` | `TEXT` | Optional | 32–128 hex characters, lowercased on ingest (`SHA-256` = 64 hex chars). Non-hex values rejected with `BAD_TYPE`. | `8dcd00aa...39d1` |
| `bytes_out` | `INTEGER` | Optional | Integer `>= 0` representing outbound payload bytes; negative or non-integer values rejected with `BAD_TYPE`. | `5120` |
| `geo_country` | `TEXT` | Optional | Uppercased 2-letter ISO country code (`^[A-Z]{2}$`) resolved against `country_centroids.csv` by rule `R005`. | `EG` |
| `raw` | `TEXT` | Auto | Exact raw CSV line or JSON object string (`<= ingest.max_raw_bytes`, default `8192` bytes) preserved as forensic evidence. | `{"alert_id": ...}` |
| `label` | `TEXT` | Optional | Synthetic ground-truth class (`benign` or `malicious`) used **only** for offline precision/recall evaluation, never by detection rules. | `malicious` |
| `scenario` | `TEXT` | Optional | Planted synthetic scenario tag (e.g. `R001_brute_force`, `benign_baseline`) for per-scenario evaluation. | `R001_brute_force` |
| `run_id` | `TEXT` | Auto | Foreign key to `runs(run_id)` tying every alert to the exact dataset SHA-256 and `config.yaml` SHA-256. | `run-20261124-01` |
| `ingested_at` | `TEXT NOT NULL` | Auto | UTC ISO-8601 timestamp set when the row is inserted. | `2026-12-05T12:30:00Z` |

---

## 3. `quarantine` Table & Rejection Reason Codes

Every rejected input row is written to `quarantine` with `source_file`, 1-based `row_number`, `raw_row`, `reason_code`, `reason_detail`, and `run_id`:

| `reason_code` | Trigger Condition | Example Bad Input |
| --- | --- | --- |
| `OVERSIZE` | UTF-8 byte length of `raw_row` exceeds `ingest.max_raw_bytes` (`8192` bytes). | Log line with 12 KB payload |
| `PARSE_ERROR` | Corrupt JSON syntax, non-object JSON item, invalid UTF-8 bytes, or unmapped extra CSV columns. | `{"alert_id": "A1", broken` |
| `MISSING_FIELD` | Any required field (`alert_id`, `timestamp`, `source`, `event_type`) is missing, `null`, or blank. | `alert_id=""` |
| `BAD_TIMESTAMP` | `timestamp` is not a valid ISO-8601 date-time string. | `"24/11/2026 99:00"` |
| `BAD_ENUM` | `source` not in `ingest.allowed_sources`, or `label` not in `('benign', 'malicious')`. | `source="snmp_trap"` |
| `BAD_IP` | `src_ip` or `dst_ip` fails `ipaddress.ip_address()` validation. | `src_ip="999.999.1.1"` |
| `BAD_TYPE` | `dst_port` outside `0..65535`, negative/non-int `bytes_out`, invalid hex `file_hash`, invalid 2-letter `geo_country`, or nested list/dict in a scalar column. | `dst_port=70000` |
| `DUPLICATE_ID` | `alert_id` already exists in `alerts` or appeared earlier in the same ingested file. | Repeated `SYN-00001` |

---

## 4. Planted Synthetic Scenarios (`soc_triage.ingest.generator`)

Running `python -m soc_triage.ingest.generator` produces `data/synthetic/synthetic_alerts.csv`, `synthetic_alerts.json`, and `synthetic_mixed_faults.csv` covering the scenarios below. The table shows the default `project.seed` (42). Any other seed plants the same seven scenarios with different users, hosts, IPs, times and counts, each still above its rule threshold, so datasets built from different seeds do not share attacks.

| Scenario Tag | Target Rule | Planted Telemetry Pattern |
| --- | --- | --- |
| `benign_baseline` / `benign_*` | None (True Negatives) | Daytime logins (`08:00–18:00Z`), common processes across $\ge 4$ hosts, standard ports, and $\ge 16$ steady proxy transfers on `ws-03`. |
| `R001_brute_force` | `R001_BRUTE_FORCE` | 7 `login_failed` events for `alice` from `203.0.113.45` within 3 minutes. |
| `R002_off_hours_admin` | `R002_OFF_HOURS_ADMIN` | `login_success` by `admin` at `23:15:00Z` on `srv-db-01`. |
| `R003_R004_ioc_and_rare_proc` | `R003_KNOWN_BAD_HASH` & `R004_RARE_PROCESS` | Execution of unique binary `stage2_Dropper_sim.bin` on `ws-02` matching synthetic IOC hash `8dcd00aa...39d1`. |
| `R005_impossible_travel` | `R005_IMPOSSIBLE_TRAVEL` | `omar` `login_success` from `EG` followed 12 minutes later from `US`. |
| `R006_port_scan` | `R006_PORT_SCAN` | 24 `firewall` connections from `203.0.113.77` to distinct ports `1000..1023` within 2 minutes. |
| `R007_exfiltration` | `R007_EXFILTRATION` | 18.5 MB outbound `proxy` transfer on `ws-03` ($z \gg 3.0$ over `ws-03`'s 16 baseline events). |
