# `detect/`: rule engine, YAML rules and severity scoring

Owner: Zeyad (detection engineer). Phase 1 scope: rule format, engine, rules
DET-001 to DET-004, scoring model, unit tests.

```text
detect/
  schema.py     Pydantic models for the YAML rule format
  engine.py     load_rules(), run_rules(), one detector per rule type
  scoring.py    weight x criticality x repeat factor, priority bands
  rules/        one YAML file per rule
  iocs/         FAKE local IOC list (random hex strings)
  tests/        pytest unit tests + case-log generator
```

```python
from detect import load_rules, run_rules, score_detections

rules = load_rules("detect/rules")
detections = run_rules(events, rules)  # events: list of dicts
scored = score_detections(detections, {"dc-01": 5, "ws-07": 2})
```

The engine is pure Python: no network calls, no database access. It reads
only the YAML rules and the local IOC file.

## Event fields the rules read

Events are dicts (e.g. validated alert records from ingest). The names below
must match the ingest schema.

| Field          | Type                 | Used by          |
|----------------|----------------------|------------------|
| `event_id`     | str                  | all (traceability) |
| `timestamp`    | ISO 8601 str or datetime; naive = UTC | all |
| `host`         | str                  | all (criticality lookup), DET-004 |
| `event_type`   | `auth` / `process` / ... | DET-001, 002, 004 |
| `outcome`      | `success` / `failure`| DET-001, 002     |
| `user`         | str                  | DET-001, 002     |
| `src_ip`       | str                  | DET-001          |
| `is_admin`     | bool                 | DET-002          |
| `file_hash`    | hex str              | DET-003          |
| `process_name` | str                  | DET-004          |

Malformed input never crashes the engine and never fires a rule:
- an event that is not a mapping, or whose timestamp is missing or unparsable,
  is skipped (logged as a warning);
- a missing, null or empty field fails every condition, including `ne`;
- a threshold event with an empty `group_by` field is ignored.

## YAML rule format

| Key           | Required | Meaning |
|---------------|----------|---------|
| `id`          | yes      | `DET-NNN`, unique |
| `name`        | yes      | short title |
| `description` | yes      | one-sentence logic summary |
| `type`        | yes      | `threshold`, `time_of_day`, `ioc_match`, `rarity`: picks the detector |
| `severity`    | yes      | `low` / `medium` / `high` / `critical`: becomes the rule weight |
| `mitre`       | yes      | `tactic: TAnnnn`, optional `technique: Tnnnn[.nnn]` |
| `conditions`  | no       | list of `{field, op, value}` filters, all must match. `op`: `eq`, `ne`, `in` (list), `exists` |
| `group_by`    | threshold only | fields that define "the same actor" |
| `threshold`   | threshold only | N, events needed to fire (default 1) |
| `window`      | threshold only | M, e.g. `30s`, `10m`, `1h`, `1d` |
| `params`      | per type | type-specific settings (below) |
| `enabled`     | no       | default `true` |

Type-specific `params`:
- `time_of_day`: `business_start`, `business_end` (hours, UTC, start inclusive, end exclusive), `business_days`
- `ioc_match`: `field`, `ioc_file` (path relative to the rule file)
- `rarity`: `field`, `max_hosts`

Why hybrid: the `conditions` list keeps the filter part of every rule
readable in YAML, and thresholds and windows can be tuned without touching
code. The aggregation itself (counting in a window, prevalence, IOC lookup) is
a small, separately tested Python function per `type`. Unknown keys are
rejected (`extra="forbid"`), so a misspelled `treshold:` fails at load time.

Example (`rules/DET-001_brute_force.yaml`):

```yaml
id: DET-001
name: Brute-force login attempts
description: >
  Five or more failed logins for the same user from the same source IP
  within 10 minutes.
type: threshold
severity: high
mitre:
  tactic: TA0006        # Credential Access
  technique: T1110.001  # Brute Force: Password Guessing
conditions:
  - {field: event_type, op: eq, value: auth}
  - {field: outcome, op: eq, value: failure}
group_by: [user, src_ip]
threshold: 5
window: 10m
```

## Phase 1 rules

| ID | Logic | Threshold | Severity | ATT&CK |
|----|-------|-----------|----------|--------|
| DET-001 | ≥ N failed logins per (user, src_ip) within M | N = 5, M = 10m | high | T1110.001 |
| DET-002 | admin login success outside business hours | 07:00–19:00 UTC Mon–Fri | medium | T1078 |
| DET-003 | `file_hash` in local IOC list | exact match, case-insensitive | critical | T1204.002 |
| DET-004 | `process_name` on ≤ K hosts in the fleet | K = 1 | low | TA0002 |

The YAML comments next to each threshold give the rationale. The full
logic, rationale and blind-spot write-up is the Phase 3 rule documentation.

Threshold semantics to know for the viva:
- DET-001's window is inclusive: 5 failures whose first and last are exactly
  10:00 apart fire, 10:01 apart do not. One burst gives one detection: once N is reached, failures
  within M of the burst's last failure join it, so 30 rapid failures are one
  detection with `observed = 30`, not 26 overlapping ones.
- DET-002: 07:00:00 is in hours. 19:00:00 is off-hours. Weekends are
  off-hours all day.
- DET-004 counts distinct hosts per process name across the batch passed to
  `run_rules`.

## Severity scoring

```
score = weight × criticality × (1 + log2(repeat_count))
```

| Term | Scale | Source |
|------|-------|--------|
| weight | low 1, medium 2, high 3, critical 4 | the rule's `severity` |
| criticality | 1 (lab box) to 5 (domain controller / crown jewels) | asset inventory mapping `host -> 1..5`. If a detection touches several hosts, the most critical one counts. Unknown host = 3 |
| repeat_count | ≥ 1 | number of detections of the same rule against the same entity (same `entity` dict) in the batch being scored |

Bands (lower bound inclusive): **critical ≥ 16**, **high ≥ 8**,
**medium ≥ 4**, **low < 4**.

Why these choices:
- **Multiplicative.** A weak signal on a crown-jewel asset and a strong
  signal on a lab box both land mid-range, and only strong signal on an
  important asset reaches the top. Each factor is visible in
  `ScoredDetection`, so the analyst can see why a score is high.
- **Log repeat factor.** Repeats raise the score with diminishing returns:
  1→1, 2→2, 4→3, 8→4, 64→7. With a linear term, one noisy rule with 200
  hits on a low-value host would outrank a single IOC hit on a domain
  controller (200 vs 20). With the log term it scores 8.6 vs 20.
- **Unknown criticality = 3.** A missing inventory entry should not quietly
  lower priority. Average is the neutral assumption.
- **Band edges.** 8 is the lowest score of a known-bad hash on any normal
  asset (4 × 2), so every IOC hit outside the lab tier is at least *high*.
  16 is just above the best single high-severity hit (3 × 5 = 15), so a
  *critical* band needs either critical evidence on an important asset or a
  high-severity rule that repeats.

### Worked example

Asset criticality: `ws-07 = 2` (workstation), `fin-db-01 = 5` (finance
database). `lab-03` is not in the inventory.

| Case | Rule (weight) | Host (crit.) | Repeats | Calculation | Score | Band |
|------|---------------|--------------|---------|-------------|-------|------|
| A | DET-001 high (3) | ws-07 (2) | 1 | 3 × 2 × (1 + log2 1) = 3 × 2 × 1 | 6 | medium |
| B | DET-001 high (3) | fin-db-01 (5) | 2 bursts, same user + IP | 3 × 5 × (1 + log2 2) = 3 × 5 × 2 | 30 | critical |
| C | DET-003 critical (4) | lab-03 (unknown → 3) | 1 | 4 × 3 × 1 | 12 | high |
| D | DET-004 low (1) | ws-07 (2) | 1 | 1 × 2 × 1 | 2 | low |

Case B scores both bursts 30, because both detections share the same rule and
entity. Cases A to D are unit tests DT-14 to DT-17.

## Tests

```powershell
python -m pytest detect/tests -v
```

Each test records a case (ID, category, input, expected, actual,
pass/fail, comment). To write the case log as a Markdown table, set
`DETECT_CASE_LOG` before running:

```powershell
$env:DETECT_CASE_LOG = "detect/tests/CASE_LOG.md"; python -m pytest detect/tests
```
