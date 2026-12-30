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
| `severity` | `TEXT` | Optional | What the sensor reported: `info`, `low`, `medium`, `high`, `critical`, lowercased. Any other word is stored as `NULL` (the alert is kept, `raw` has the original) and triage uses its event-type default. | `high` |
| `mitre_technique` | `TEXT` | Optional | ATT&CK id sent by the sensor. Anything that is not an id is stored as `NULL`, and triage then infers the technique itself. Added 30 Dec 2026. | `T1059` |
| `raw` | `TEXT` | Auto | Exact raw CSV line or JSON object string (`<= ingest.max_raw_bytes`, default `8192` bytes) preserved as forensic evidence. | `{"alert_id": ...}` |
| `label` | `TEXT` | Optional | Synthetic ground-truth class (`benign` or `malicious`) used **only** for offline precision/recall evaluation, never by detection rules. | `malicious` |
| `scenario` | `TEXT` | Optional | Planted synthetic scenario tag (e.g. `R001_brute_force`, `benign_baseline`) for per-scenario evaluation. | `R001_brute_force` |
| `run_id` | `TEXT` | Auto | Foreign key to `runs(run_id)` tying every alert to the exact dataset SHA-256 and `config.yaml` SHA-256. | `run-20261124-01` |
| `ingested_at` | `TEXT NOT NULL` | Auto | UTC ISO-8601 timestamp set when the row is inserted. | `2026-12-05T12:30:00Z` |

### 2.1 `alert_reviews` table (analyst classification, Phase 3)

The analyst's verdict on one alert (brief section F: True Positive / False Positive / Needs Review), set in the
dashboard's Alert Queue tab or with `soc_triage.cases.classify_alert`. It is a separate table so the analyst's
verdict never overwrites, or is confused with, the synthetic ground truth in `alerts.label`. An alert with no row
here is shown as `Needs Review` / `Open`. Every change is also written to `audit_log` (`entity_type = 'alert'`).

| Column | SQLite Type | Required? | Rules | Example |
| --- | --- | --- | --- | --- |
| `alert_id` | `INTEGER PRIMARY KEY` | **Yes** | Foreign key to `alerts(id)`; one review per alert, deleted with the alert. | `42` |
| `classification` | `TEXT NOT NULL` | **Yes** | `True Positive`, `False Positive` or `Needs Review` (CHECK constraint); `tp` / `fp` / `nr` accepted by the API. | `True Positive` |
| `severity` | `TEXT` | Optional | Analyst's alert severity: `low`, `medium`, `high`, `critical`; `NULL` = not overridden. | `high` |
| `status` | `TEXT NOT NULL` | **Yes** | Investigation status `Open`, `Investigating`, `Resolved` (default `Open`). | `Investigating` |
| `analyst` | `TEXT NOT NULL` | **Yes** | Who saved the review; blank rejected. | `farah` |
| `comment` | `TEXT` | Optional | Short reason for the verdict. | `Matches spray pattern` |
| `updated_at` | `TEXT NOT NULL` | Auto | UTC ISO-8601 time of the last save. | `2026-12-14T13:20:00Z` |

Brief section C also lists `description` and `severity_hint` as input fields. This schema does not use those
names: the rule explanation stored in `detections.explanation` plays the role of `description`, and
`severity` is the source-supplied `severity_hint`.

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

---

## 5. Evaluation Datasets: Dev and Held-Out (`soc_triage.ingest.datasets`)

Owner: Zeyad. Regenerate with `python -m soc_triage.ingest.datasets`; the same seed always gives the same files.

| File | Alerts | Malicious | Days (UTC, nights included) | Seed | Ids | Use |
| --- | --- | --- | --- | --- | --- | --- |
| `data/synthetic/dev_alerts.json` | 400 | 66 (16.5 %) | 9 – 12 Nov 2026 | `project.seed × 100 + 1` = 4201 | `DEV-00001…` | development checks (weights were tuned earlier on a generator set, see `docs/triage_engine.md`) |
| `data/synthetic/heldout_test_alerts.json` | 600 | 91 (15.2 %) | 16 – 20 Nov 2026 | `project.seed × 100 + 2` = 4202 | `HO-00001…` | final evaluation only, **never tune on it** |

Both files describe the same organisation (12 users, 12 workstations, 6 servers; two remote staff log in from GB and DE) in different weeks. The held-out file has the same scenario types as dev but new instances: other days, users, hosts, attacker IPs, timings and sizes. No attacker IP and no attack row appears in both files. Ids are assigned after sorting by time, so neighbouring ids do not reveal which alerts belong to one attack.

### 5.1 Extra fields

All section 2 fields are present, plus two evaluation fields. `severity` is stored in `alerts.severity` (since 23 Dec 2026). `expected_priority` has no column; it stays in the stored source row: `json.loads(alerts.raw)["expected_priority"]`.

| Field | Values | Meaning |
| --- | --- | --- |
| `severity` | `low`, `medium`, `high`, `critical` | Raw severity as a sensor would report it, the input for Baseline B (raw severity only). Deliberately noisy: the scenario's base severity is kept 60 % of the time, one level lower 25 %, one level higher 15 %. So some real attacks arrive as `low` and some benign alerts as `high`, as in a real SIEM. |
| `expected_priority` | `P1`–`P4` | Ground truth for Macro-F1, the per-priority confusion matrix and Top-20 Critical Recall. Set from the scenario table below, never from any scorer. Every benign alert is `P4`. |

### 5.2 Scenarios and ground truth

| Scenario (`label = malicious`) | ATT&CK | `expected_priority` | Pattern |
| --- | --- | --- | --- |
| `ioc_execution` | T1204.002 | P1 | process on a user's workstation whose `file_hash` is on `data/ioc/fake_iocs.txt` |
| `exfiltration` | T1048 | P1 | one 40–400 MB upload from a workstation to an external IP |
| `brute_force_success` | T1110.001 | P1 | the `login_success` that ends a brute force (about 60 % of brute forces) |
| `brute_force` | T1110.001 | P2 | 6–9 `login_failed` for one user from one external IP, 8–45 s apart |
| `password_spray` | T1110.003 | P2 | one external IP, one failed login each for 6–8 users |
| `off_hours_admin` | T1078 | P2 | `admin`/`root`/`administrator` logs into a server 21:00–05:00 from an external IP |
| `impossible_travel` | T1078 | P2 | office login from EG, then the same user from US/BR/JP/AU/CA/MX 5–50 min later (both rows) |
| `port_scan` | T1046 | P3 | 20–23 distinct ports on one server from one IP within about 2 minutes |
| `rare_tool` | TA0002 | P3 | a dual-use admin tool (`rclone.exe`, `psexesvc.exe`, …) run once on one workstation |
| `slow_port_probe` | T1046 | P3 | 8–10 ports, one every 3–6 minutes at night: **designed false negative** for any 5-minute scan window |

P1 means act now (code is running, data is leaving, or an account was taken). P2 means an account is probably under attack. P3 means reconnaissance or a weak signal.

| Benign trap (`label = benign`, P4) | Why it looks suspicious (false-positive example) |
| --- | --- |
| `benign_admin_patching` | `admin` logs into all 6 servers at about 22:00 and runs `unattended-upgrade` (the "sysadmin bulk SSH patching" FP) |
| `benign_vuln_scan` | the authorised scanner `192.0.2.250` touches 20–22 ports on a server in under 2 minutes |
| `benign_backup_transfer` | `srv-backup-01` sends 2–5 GB to `198.51.100.200` every night |
| `benign_business_travel` | EG login, then GB 7–10 hours later: far apart, but possible by plane |
| `benign_typo_logins` | 2–4 failed logins, then a success, from the user's own workstation |
| `benign_auth`, `benign_edr`, `benign_firewall`, `benign_proxy`, `benign_dns` | ordinary background, 90 % in working hours (07:00–19:00 UTC) |
