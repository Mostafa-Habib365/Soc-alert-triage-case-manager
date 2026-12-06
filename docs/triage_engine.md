# Triage Engine (`soc_triage.triage`)

Owner: Mostafa (Student 2) · CN5010 Phase 1 · Code: `src/soc_triage/triage/triage_engine.py` · Tests: `tests/triage/`

The engine gives every alert an explainable score from 0 to 100, a priority from P1 to P4, and one readable sentence that shows every number behind the decision. Two baselines, FIFO and raw severity, return results in the same shape so Student 5's evaluator can compare all three methods with one call.

## 1. Contract

```python
from soc_triage.triage import score_alert, score_alerts, baseline_fifo, baseline_raw_severity, run_method

score_alert(alert, profile="balanced", context=None, cfg=None) -> dict   # one alert, as if it arrived alone
score_alerts(alerts, profile="balanced", cfg=None) -> list[dict]          # a batch: counts bursts, returns the ranked queue
baseline_fifo(alerts, cfg=None) -> list[dict]                             # Baseline A
baseline_raw_severity(alert, cfg=None) -> dict                            # Baseline B (one alert)
baseline_raw_severity_all(alerts, cfg=None) -> list[dict]                 # Baseline B (ranked queue)
run_method(method, alerts, cfg=None, profile=None) -> list[dict]          # method: "proposed" | "fifo" | "raw_severity"
```

Every result has the same keys:

| Key | Example | Used by |
| --- | --- | --- |
| `alert_id` | `SYN-00189` | everyone |
| `method` | `proposed:balanced`, `baseline_a_fifo`, `baseline_b_raw_severity` | evaluator (Student 5) |
| `timestamp` | `2026-11-24T11:30:00Z` | queue order |
| `score` | `71.5` (`None` for FIFO) | dashboard (Student 4), evaluator |
| `priority` | `P2` | everyone |
| `priority_label` | `P2-High` | same words as `cases.case_manager.SEVERITY_TO_PRIORITY` |
| `severity` | `high` | case correlation (Student 3): cases inherit the peak |
| `mitre_technique` | `T1204` | kill-chain timeline (Student 3) |
| `components` | points, level, budget and detail for each of the 5 parts | Explainable Score Inspector (Student 4) |
| `rationale` | see §4 | analysts, dashboard, case reports |
| `rank` | `1` (batch functions only) | Top-20 Critical Recall (Student 5) |

Alerts are plain dicts in the data-dictionary format (`docs/data_dictionary.md`). Three optional extra fields are used when present: `severity`, `asset_criticality` and `mitre_technique`.

## 2. Scoring formula

```latex
\text{score} = \min\Big(100,\; \sum_{c \in \{\text{sev},\, \text{asset},\, \text{ioc},\, \text{burst},\, \text{mitre}\}} \text{level}_c \times \text{budget}_c\Big)
```

Each part has a level from 0 to 1 and a point budget set by the profile in `config/config.yaml -> triage.profiles`. The budgets add up to 130, so a single strong signal cannot reach P1 on its own, but two or three together can. The score is capped at 100.

| Part | Balanced budget | Level comes from |
| --- | --- | --- |
| Raw severity | 30 | the alert's own `severity`, else the event-type table (`login_failed` medium, others low). low 0.25 · medium 0.5 · high 0.75 · critical 1.0 |
| Asset criticality | 20 | host table: `srv-db-01` critical, `srv-web-01` high, workstations and unknown hosts medium |
| IOC confidence | 30 | file hash on the fake IOC list = 1.0; source or destination IP on it = 0.8; else 0 |
| Burst | 20 | (n − 1) / (5 − 1), capped at 1, where n = alerts with the same event type from the same entity in the last 10 minutes, this one included |
| MITRE weight | 30 | weight of the technique the alert maps to (§3) |

Priority thresholds (same as the dashboard's): **P1 ≥ 80, P2 ≥ 60, P3 ≥ 40, otherwise P4**.

Two floors keep obvious threats out of the low queues, and the rationale says when one fires:

- an IOC match is never below **P2**;
- a technique weighted 0.9 or more (T1486 ransomware, T1041 exfiltration) is never below **P2**.

The burst count only looks back in time. A score never depends on alerts that have not arrived yet, so the 1st failed login of a burst scores lower than the 5th, as it would in a live queue.

## 3. MITRE ATT&CK mapping

The first rule that matches sets the technique. An explicit `mitre_technique` in the alert always wins.

| Technique | Name | Weight | Inferred when |
| --- | --- | --- | --- |
| T1486 | Data Encrypted for Impact | 1.0 | given in the alert only |
| T1041 | Exfiltration Over C2 Channel | 0.9 | `bytes_out` ≥ 5,000,000 |
| T1204 | User Execution | 0.8 | `process_start` whose file hash is on the IOC list |
| T1078 | Valid Accounts | 0.7 | same user logs in from a new country within 60 min, or an admin account logs in during off-hours (20:00–07:00 UTC) |
| T1110 | Brute Force | 0.6 | `login_failed` |
| T1071 | Application Layer Protocol | 0.6 | given in the alert only |
| T1059 | Command and Scripting Interpreter | 0.5 | given in the alert only |
| T1046 | Network Service Discovery | 0.4 | one source IP has hit 10 or more distinct ports within 10 min |

Why T1486 outweighs T1110: ransomware destroys availability straight away and is hard to undo, while a brute-force attempt has not yet given the attacker anything. The weights follow impact on the CIA triad, then how far along the kill chain the technique sits.

## 4. Worked examples (team dataset, `data/synthetic/synthetic_alerts.json`)

| Alert | Scenario | Result |
| --- | --- | --- |
| SYN-00189 | dropper with a known-bad hash on ws-02 | P2-High (score 71.5/100): severity low (process_start default) +7.5/30; asset ws-02 medium +10/20; file hash 8dcd00aa87cd... on IOC list +30/30; no burst +0/20; MITRE T1204 User Execution (known-bad file executed: stage2_Dropper_sim.bin) +24/30. |
| SYN-00185 | 5th failed login for alice | P2-High (score 63/100): severity medium (login_failed default) +15/30; asset ws-01 medium +10/20; no IOC match +0/30; burst 5x login_failed for user=alice in 10 min +20/20; MITRE T1110 Brute Force (failed login) +18/30. |
| SYN-00216 | 18.5 MB upload from ws-03 | P2-High (score 44.5/100): … MITRE T1041 Exfiltration Over C2 Channel (18.5 MB sent out) +27/30. raised to P2: high-impact technique T1041. |
| SYN-00001 | normal `sshd` start on ws-01 | P4-Low (score 17.5/100): severity low +7.5/30; asset ws-01 medium +10/20; nothing else. |

The same dropper on `srv-db-01` would score 81.5 and be P1, because the asset part rises from 10 to 20.

## 5. Baselines

| Baseline | What it does | Score | Priority |
| --- | --- | --- | --- |
| A: FIFO | works the queue in arrival order (timestamp, then alert_id) | `None` | every alert gets `triage.baselines.fifo_priority` (P3): FIFO has no triage signal |
| B: Raw severity | uses the raw severity and nothing else | level × 100 | critical P1, high P2, medium P3, low P4 |

## 6. Command line

```bash
python -m soc_triage.triage data/synthetic/synthetic_alerts.json            # all three methods
python -m soc_triage.triage --db data/soc.db --top 20 --out exports/triage_scores.csv
python -m soc_triage.triage dev_alerts.json --method proposed --profile balanced
```

File rows pass through the ingest validator first, so malformed rows are counted and skipped, never scored. A file whose name contains `heldout` is refused unless `--allow-heldout` is given, which is for the final evaluation run only. Tuning happens on the dev set.

## 7. Phase 1 results on dev data

Dev data only. These numbers are a sanity check, not the evaluation (Student 5 runs that on the held-out set).

| Dataset | Method | P1 | P2 | P3 | P4 | Malicious at P1–P2 | Malicious at P1–P3 | Benign at P1–P2 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 216 alerts (repo file) | Proposed | 0 | 5 | 27 | 184 | 5/36 | 31/36 | 0/180 |
| | Baseline A (FIFO) | 0 | 0 | 216 | 0 | 0/36 | 36/36 (all P3) | 0/180 |
| | Baseline B (raw severity) | 0 | 0 | 8 | 208 | 0/36 | 7/36 | 0/180 |
| 400 alerts (team generator, seed 42) | Proposed | 0 | 5 | 31 | 364 | 5/36 | 31/36 | 0/364 |
| | Baseline B (raw severity) | 0 | 0 | 12 | 388 | 0/36 | 7/36 | 0/364 |

Phase 1 gate (CLI, 400 alerts): `ingest_file` accepted 400 and quarantined 0 → triage scored all 400 with the three methods → `correlate_alerts_to_cases` grouped the flagged alerts into 6 cases.

First misses, to be worked on in Phase 2:

- **False negatives.** The first 4 port-scan connections stay P4 because the look-back window has not filled yet. The first login of the impossible-travel pair is P4 because it is normal on its own.
- **False positives.** A single benign failed login on `srv-web-01` reaches P3 (48/100) from severity, asset and T1110 alone.
- **No P1 on this data.** Every planted attack hits one or two strong signals, not three. Phase 2 tuning decides whether P1 stays at 80.

## 8. Phase 2 hand-offs

- Tune budgets and the burst window on `dev_alerts.json` only; add the High-Sensitivity and Low-Noise profiles under `triage.profiles`.
- Student 3: `correlate_alerts_to_cases` still infers its own severity. Feeding it `severity` and `mitre_technique` from `score_alerts` lets cases inherit these priorities.
- Student 4: `components` holds each part's points, budget and detail for the Score Inspector tab.
- Student 5: `run_method("proposed" | "fifo" | "raw_severity", alerts)` returns ranked results with `rank` for Top-20 Critical Recall.
