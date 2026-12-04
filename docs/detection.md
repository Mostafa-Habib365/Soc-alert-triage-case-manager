# Detection: rules, scoring, correlation

Owner: Zeyad. Code: `src/soc_triage/detect/`. Rules: `rules/*.yaml`. Numbers:
`config/config.yaml` → `detection`, `scoring`, `correlation`, `cases`.

```text
src/soc_triage/detect/
  schema.py        Pydantic model of a rule file
  engine.py        detect(): runs rules over alerts in memory, one detector per type
  geo.py           country centre table + great-circle distance (impossible travel)
  scoring.py       the agreed scoring formula
  correlation.py   groups detections into incidents, in memory
  store.py         load_rules / run_rules / correlate: the SQLite side
  data/country_centroids.csv
rules/R001..R007   one YAML file per rule
data/ioc/fake_iocs.txt   FAKE local IOC list (random hex strings)
tests/detect/      unit + database tests, case-log generator
```

## Pipeline

```python
from soc_triage.config import load_config
from soc_triage.db.init_db import connect
from soc_triage.detect import run_rules, correlate

cfg = load_config()
conn = connect(cfg["paths"]["database"])
written = run_rules(conn, cfg, run_id)     # alerts -> detections rows (with explanation)
case_ids = correlate(conn, cfg, run_id)    # detections -> cases + case_alerts
```

These are the signatures agreed in `docs/architecture.md` §4. Nothing here
makes a network call; the only files read are the rules, the config, the IOC
list and the country table.

1. `load_rules(conn, rules_dir)` validates every YAML file and upserts the
   `rules` table.
2. `run_rules(conn, cfg, run_id)` reads this run's `alerts`, runs every
   enabled rule, scores each detection and writes **one `detections` row per
   alert it marks** (so precision and recall can be measured per alert
   against `alerts.label`). Re-running adds nothing: `(alert, rule, run)` is
   unique.
3. `correlate(conn, cfg, run_id)` groups the run's detections into incidents
   and creates or updates `cases`. Re-running updates the same cases.

Malformed input never crashes a rule and never fires one: an alert with a
missing or unparsable timestamp is skipped, and a missing, null or empty
field fails every condition.

## Rule format

A rule file holds the **logic**; `config/config.yaml` holds the **numbers**
(team rule: "change thresholds here, never in code"). Each rule says which
config keys it reads.

```yaml
id: R001_BRUTE_FORCE
name: Brute-force login attempts
description: At least `failed_logins` failed logins for one user, or from one source IP, within `window_minutes`.
type: threshold
severity: high
weight: 1.0
mitre: {tactic: TA0006, technique: T1110.001}
conditions:
  - {field: event_type, op: eq, value: login_failed}
group_by: [[user], [src_ip]]          # counted per user, and separately per source IP
config_section: brute_force           # -> detection.brute_force in config.yaml
config_keys: {min_count: failed_logins, window_minutes: window_minutes}
```

| Key | Meaning |
|---|---|
| `id` | `R` + 3 digits + `_NAME`, unique; also the `rules.rule_id` |
| `type` | detector: `threshold`, `time_of_day`, `ioc_match`, `rarity`, `travel`, `zscore` |
| `severity`, `weight` | go to the `rules` table and into the score |
| `mitre` | `tactic: TAnnnn`, optional `technique: Tnnnn[.nnn]`; stored as `mitre_technique` |
| `conditions` | `{field, op, value}` filters, all must match; `op`: `eq`, `ne`, `in`, `exists` |
| `group_by` | threshold only: list of groupings, each counted separately |
| `distinct` | threshold only: count distinct values of this field instead of alerts |
| `field` | the alert field an `ioc_match`, `rarity`, `travel` or `zscore` rule examines |
| `config_section`, `config_keys` | where the rule's numbers live in `config.yaml` |
| `version`, `enabled` | optional; `detection.<section>.enabled: false` also turns a rule off |

Unknown keys are rejected, so a typo fails at load time instead of silently
using a default.

## Rules

| ID | Type | Logic | Config numbers | Severity | ATT&CK |
|---|---|---|---|---|---|
| R001 | threshold | ≥ N `login_failed` per user, or per src_ip, within M | N = 5, M = 10 min | high | T1110.001 |
| R002 | time_of_day | `login_success` by an `admin_users` account in the off-hours window | 20:00–07:00 UTC | medium | T1078 |
| R003 | ioc_match | `file_hash` on the local IOC list (case-insensitive) | `ioc_match.enabled` | critical | T1204.002 |
| R004 | rarity | `process` seen on ≤ K hosts in the run | K = 1 | low | TA0002 |
| R005 | travel | two consecutive logins by one user faster than V between country centres | V = 900 km/h | high | T1078 |
| R006 | threshold + distinct | ≥ P distinct `dst_port` from one src_ip within W | P = 20, W = 5 min | medium | T1046 |
| R007 | zscore | `bytes_out` z ≥ Z against the host's leave-one-out baseline (≥ B other alerts) | Z = 3.0, B = 10 | high | TA0010 |

Each rule file explains its severity and blind spots in comments. The
`event_type` values (`login_failed`, `login_success`, `process_start`) must
match ingest's data dictionary; change the `conditions` if they differ.

Semantics worth knowing for the viva:

- **Windows are inclusive.** Five failures whose first and last are exactly
  10:00 apart fire; 10:01 apart do not.
- **One burst, one detection.** Once the threshold is reached, alerts within
  the window of the burst's last alert join it, so 30 quick failures are one
  detection with `observed = 30`.
- **Deduplication.** A detection whose alerts are all inside a bigger
  detection of the same rule is dropped: 6 failures by alice from one IP are
  found by both the per-user and the per-IP count, but kept once. In the
  database, `UNIQUE (alert_id, rule_id, run_id)` dedupes again.
- **Off-hours window** wraps midnight: 20:00 is off-hours, 07:00 is not. All
  times are UTC.
- **Impossible travel** marks the later login. Logins from one country are
  0 km apart; countries not in `country_centroids.csv` are skipped. Two
  countries at the same second count as infinite speed.
- **Exfiltration baseline** is leave-one-out: the transfer being checked is
  not part of its own mean and standard deviation, so a single huge upload
  cannot hide by inflating them. A host with fewer than 10 other transfers
  has no baseline and never fires.

## Explainability ("why it fired")

Every `detections` row stores:

| Column | Example |
|---|---|
| `explanation` | `Brute-force login attempts: 6 matching alerts for user=alice between 10:00 and 10:05 UTC (threshold >= 5 within 10 min).` |
| `observed_value` | `6` |
| `threshold` | `>= 5 in 10 min` |
| `matched_fields` (JSON) | `{"user": "alice", "count": 6, "window_minutes": 10, "score_factors": {...}}` |

`score_factors` holds every term of the score, so the panel can show why a
score is what it is.

## Severity scoring

As agreed in `config/config.yaml` → `scoring`:

```
score = min(100, severity_base × rule_weight × asset_criticality × repeat_factor)
repeat_factor = 1 + 0.1 × (repeat_count − 1)
```

| Term | Value | Source |
|---|---|---|
| severity_base | low 10, medium 40, high 70, critical 90 | config, by rule severity |
| rule_weight | 1.0 for every rule now | rule file → `rules.weight` |
| asset_criticality | 1.0 (default) | config `default_asset_criticality`; no asset inventory exists yet |
| repeat_count | detections of the same rule on the same entity in the run | computed |

Worked example (tests DT-25 to DT-28):

| Case | Calculation | Score |
|---|---|---|
| R001 high, once | 70 × 1.0 × 1.0 × 1.0 | 70 |
| R001 high, 2 bursts on alice | 70 × 1.0 × 1.0 × (1 + 0.1 × 1) | 77 |
| critical, 4 repeats | 90 × 1.3 = 117, capped | 100 |
| R004 low, once | 10 × 1 × 1 × 1 | 10 |

## Correlation into cases

`correlation.window_minutes` = 30, `correlation.group_by` = `[host, user]`.

- Two detections join the same incident when they share a host **or** a user
  and the newer one is at most 30 minutes after the incident's latest
  detection. Links chain: brute force on alice@ws-07, then impossible travel
  for alice on vpn-01, become one case covering both hosts. A detection that
  links two open incidents merges them.
- A case is opened only when the incident's highest severity reaches
  `cases.auto_create_min_severity` (medium); a lone low-severity rarity hit
  opens none.
- The case gets the highest severity in the incident, a title such as
  `Brute-force login attempts + 1 more rule(s) - host ws-07, user alice`, and
  every alert linked through `case_alerts`.
- If any of the incident's alerts is already in a case, that case is updated
  (more alerts, severity raised if needed) instead of a new one being made.

Known limits: a busy shared host can chain unrelated activity into one case,
and an attacker who waits more than 30 minutes between steps splits into
several cases.

## Tests

```powershell
.venv\Scripts\python -m pytest tests/detect -v
```

Each test records ID, category, input, expected, actual, pass/fail and a
comment. To regenerate the case log:

```powershell
$env:DETECT_CASE_LOG = "tests/detect/CASE_LOG.md"; .venv\Scripts\python -m pytest tests/detect
```
