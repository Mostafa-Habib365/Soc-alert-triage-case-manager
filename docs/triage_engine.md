# Triage Engine (`soc_triage.triage`)

Owner: Mostafa (Student 2) · CN5010 Phases 1–2 · Code: `src/soc_triage/triage/` · Tests: `tests/triage/`

The engine gives every alert an explainable score from 0 to 100, a priority from P1 to P4, and one readable sentence that shows every number behind the decision. Two baselines, FIFO and raw severity, return results in the same shape so Student 5's evaluator can compare all methods with one call. Phase 2 added three tuned profiles (Balanced, High-Sensitivity, Low-Noise), a tuning harness that runs on the dev set only, and the documented false-positive and false-negative cases.

## 1. Contract

```python
from soc_triage.triage import score_alert, score_alerts, baseline_fifo, baseline_raw_severity, run_method

score_alert(alert, profile="balanced", context=None, cfg=None) -> dict   # one alert, as if it arrived alone
score_alerts(alerts, profile="balanced", cfg=None) -> list[dict]          # a batch: counts bursts, returns the ranked queue
baseline_fifo(alerts, cfg=None) -> list[dict]                             # Baseline A
baseline_raw_severity(alert, cfg=None) -> dict                            # Baseline B (one alert)
baseline_raw_severity_all(alerts, cfg=None) -> list[dict]                 # Baseline B (ranked queue)
run_method(method, alerts, cfg=None, profile=None) -> list[dict]          # "proposed" | "fifo" | "raw_severity"
```

`profile` is one of `balanced` (default), `high_sensitivity`, `low_noise`, or `phase1_default` (the Phase 1 weights, kept for comparison).

Every result has the same keys:

| Key | Example | Used by |
| --- | --- | --- |
| `alert_id` | `SYN-00189` | everyone |
| `method` | `proposed:balanced`, `baseline_a_fifo`, `baseline_b_raw_severity` | evaluator (Student 5) |
| `timestamp` | `2026-11-24T11:30:00Z` | queue order |
| `score` | `78.8` (`None` for FIFO) | dashboard (Student 4), evaluator |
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

Each part has a level from 0 to 1 and a point budget set by the profile (§8). The budgets add up to more than 100, so a single strong signal rarely reaches P1 on its own, but two or three together can. The score is capped at 100.

| Part | Level comes from |
| --- | --- |
| Raw severity | the alert's own `severity`, else the event-type table (`login_failed` medium, others low). low 0.25 · medium 0.5 · high 0.75 · critical 1.0 |
| Asset criticality | host table: `srv-db-01` critical, `srv-web-01` high, workstations and unknown hosts medium |
| IOC confidence | file hash on the fake IOC list = 1.0; source or destination IP on it = 0.8; else 0 |
| Burst | (n − 1) / (saturation − 1), capped at 1, where n = alerts with the same event type from the same entity inside the profile's burst window, this one included |
| MITRE weight | weight of the technique the alert maps to (§3) |

Priority thresholds (same as the dashboard's, shared by every profile): **P1 ≥ 80, P2 ≥ 60, P3 ≥ 40, otherwise P4**.

Floors keep obvious threats out of the low queues, and the rationale says when one fired:

- an IOC match is never below **P2**;
- exfiltration (T1041, weight 0.9) is never below **P2**;
- ransomware (T1486, weight 1.0) is always **P1** (added in Phase 2: under Balanced it would otherwise score 75 on the database server).

The burst count only looks back in time. A score never depends on alerts that have not arrived yet, so the 1st failed login of a burst scores lower than the 3rd, as it would in a live queue.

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
| T1046 | Network Service Discovery | 0.4 | one source IP has hit the profile's minimum number of distinct ports inside the burst window |

Why T1486 outweighs T1110: ransomware destroys availability straight away and is hard to undo, while a brute-force attempt has not yet given the attacker anything. The weights follow impact on the CIA triad, then how far along the kill chain the technique sits.

## 4. Worked examples (Balanced profile, 400-alert dev set)

| Alert | Scenario | Result |
| --- | --- | --- |
| SYN-00373 | dropper with a known-bad hash on ws-02 | P2-High (score 78.8/100): severity low +3.8/15; asset ws-02 medium +5/10; file hash 8dcd00aa87cd... on IOC list +30/30; no burst +0/30; MITRE T1204 User Execution +40/50. |
| SYN-00367 | 3rd failed login for alice | P2-High (score 72.5/100): severity medium +7.5/15; asset ws-01 medium +5/10; no IOC match +0/30; burst 3x login_failed for user=alice in 15 min +30/30; MITRE T1110 Brute Force +30/50. |

## 5. Baselines

| Baseline | What it does | Score | Priority |
| --- | --- | --- | --- |
| A: FIFO | works the queue in arrival order (timestamp, then alert_id) | `None` | every alert gets `triage.baselines.fifo_priority` (P3): FIFO has no triage signal |
| B: Raw severity | uses the raw severity and nothing else | level × 100 | critical P1, high P2, medium P3, low P4 |

## 6. Command line

```bash
python -m soc_triage.triage data/synthetic/synthetic_alerts.json             # Balanced + both baselines
python -m soc_triage.triage dev_alerts.json --profile all                     # every profile + both baselines
python -m soc_triage.triage --db data/soc.db --top 20 --out exports/triage_scores.csv
python -m soc_triage.ingest --benign-count 364 --out-dir exports/dev          # rebuild the 400-alert dev set
python -m soc_triage.triage.tuning exports/dev/synthetic_alerts.json          # re-run the tuning grid
```

File rows pass through the ingest validator first, so malformed rows are counted and skipped, never scored. A file whose name contains `heldout` is refused by both commands unless `--allow-heldout` is given to the triage CLI, which is for the final evaluation run only. Tuning never accepts it.

## 7. Phase 1 results (Phase 1 weights, dev data)

Phase 1 gate (CLI, 400 alerts): `ingest_file` accepted 400 and quarantined 0 → triage scored all 400 with the three methods → `correlate_alerts_to_cases` grouped the flagged alerts into 6 cases. With the Phase 1 weights, 5 of 36 attacks reached P1–P2 and 31 reached P1–P3, with no benign alert at P1–P2.

## 8. Phase 2: tuning and profiles

**Data.** `dev_alerts.json` is not on GitHub yet, so tuning used the team generator's 400-alert dev set (seed 42, 364 benign + 36 planted attacks; SHA-256 `ee4e40d3…9d77d15`). The held-out file was never opened. Settings were then checked on a second generator sample (seed 7) that played no part in choosing them.

**Grid.** `python -m soc_triage.triage.tuning` scored 972 settings: severity budget {15, 30}, asset {10, 20}, IOC {30}, burst {20, 30, 40}, MITRE {30, 40, 50}, burst window {5, 10, 15} min, saturation {3, 5, 8}, port-scan minimum {5, 10, 20}. Thresholds stayed at 80/60/40 so the dashboard colours keep their meaning. Full grid: `docs/tuning/tuning_grid_2026-12-07.csv`; run log with dataset and config hashes: `docs/tuning/tuning_run_2026-12-07.json`.

**Metrics.** Positives are alerts labelled malicious. *Urgent* means P1–P2, *flagged* means P1–P3, *top-20* is the share of the first 20 queue rows that are attacks.

**How each profile was picked.**

| Profile | Rule | Budgets (sev / asset / IOC / burst / MITRE) | Burst window, saturation | Port-scan min |
| --- | --- | --- | --- | --- |
| Balanced (default) | no benign alert at P1–P2; best average of urgent F1 and flagged F1 | 15 / 10 / 30 / 30 / 50 | 15 min, 3 | 5 |
| High-Sensitivity | at most 2% of benign alerts at P1–P2; highest urgent recall | 30 / 20 / 30 / 40 / 50 | 15 min, 3 | 10 |
| Low-Noise | no benign alert above P4; highest flagged recall | 15 / 10 / 30 / 30 / 30 | 15 min, 3 | 10 |

Balanced was first ranked on flagged F1 alone. On the dev set that rule chose a setting with the same urgent recall as Low-Noise (0.19), because flagged F1 hardly moved (0.927 vs 0.892) while urgent recall changed from 0.19 to 0.78. The rule was changed to weigh both tiers equally; this was a dev-set decision and is recorded in `tuning.py`.

**Results.**

| Data | Method | P1 | P2 | P3 | P4 | Urgent P / R | Flagged P / R / F1 | Top-20 | Benign at P1–P2 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Dev (seed 42) | Phase 1 weights | 0 | 5 | 31 | 364 | 1.00 / 0.14 | 0.86 / 0.86 / 0.86 | 1.00 | 0 |
| | Balanced | 0 | 28 | 10 | 362 | 1.00 / 0.78 | 0.87 / 0.92 / 0.89 | 1.00 | 0 |
| | High-Sensitivity | 21 | 13 | 49 | 317 | 0.94 / 0.89 | 0.41 / 0.94 / 0.57 | 1.00 | 2 |
| | Low-Noise | 0 | 7 | 24 | 369 | 1.00 / 0.19 | 1.00 / 0.86 / 0.93 | 1.00 | 0 |
| | Baseline A (FIFO) | 0 | 0 | 400 | 0 | – / 0.00 | 0.09 / 1.00 / 0.17 | 0.00 | 0 |
| | Baseline B (raw severity) | 0 | 0 | 12 | 388 | – / 0.00 | 0.58 / 0.19 / 0.29 | 0.35 | 0 |
| Check (seed 7) | Balanced | 1 | 28 | 14 | 357 | 0.97 / 0.78 | 0.77 / 0.92 / 0.84 | 0.95 | 1 |
| | High-Sensitivity | 22 | 16 | 44 | 318 | 0.84 / 0.89 | 0.41 / 0.94 / 0.58 | 0.95 | 6 |
| | Low-Noise | 0 | 7 | 27 | 366 | 1.00 / 0.19 | 0.91 / 0.86 / 0.89 | 0.95 | 0 |

The profiles hold on the second sample with small drops: Balanced lets one benign alert into P2 (the VPN case below) and Low-Noise lets three benign alerts into P3. These are dev-data numbers, not the evaluation; Student 5 reports held-out results.

## 9. False positives and false negatives

Each case below is reproduced by a test in `tests/triage/test_profiles_and_tuning.py` or seen in the dev runs.

| Type | Case | What happens | Why | Ways to reduce it |
| --- | --- | --- | --- | --- |
| FP | Sysadmin bulk SSH patching: `admin` logs in to 6 hosts from jump host 192.0.2.10 between 22:30 and 22:35 UTC | Balanced P2 (73.8 on the 6th host), High-Sensitivity P1 (92.5), Low-Noise P3 | off-hours admin login maps to T1078, and six logins by one user fill the burst | allowlist approved maintenance windows and the jump host for T1078; tie the burst to a change ticket |
| FP | Benign failed logins (5 on dev: srv-db-01, srv-web-01, ws-04) | Balanced P3 (42.5–47.5) | `login_failed` is medium severity and maps to T1110 even for one typo | Low-Noise keeps them at P4; count T1110 only from the 2nd failure |
| FP | Benign country switch (seed 7: omar, EG three minutes after US) | Balanced P2 (73.8) | looks like impossible travel; could be a VPN exit node | list known VPN egress countries per user |
| FN | Low-and-slow probe: one new port every 20 minutes for 8 hours from 203.0.113.99 | P4 under every profile (11.2–22.5), no technique | each probe is alone in the 15-minute window, so no burst and no T1046 | add a second, long window (e.g. distinct ports per source over 24 h) |
| FN | First probes of a port scan (SYN-00376, SYN-00377 on dev) | Balanced P4 for the first 2 probes, P3 for the 3rd–4th, P2 from the 5th | the look-back window has not filled yet | case correlation groups the probes, so the case still inherits the scan's peak priority |
| FN | First login of an impossible-travel pair (SYN-00374) | P4 | normal on its own; only the second login shows the jump | the case inherits the second login's priority |

## 10. Hand-offs

- **Student 3 (Azoz):** final priorities are ready. `score_alerts(alerts, "balanced")` gives `severity` and `mitre_technique` per alert for case peak priority and the kill chain.
- **Student 4 (Ahmed):** `components` holds each part's points, budget and detail for the Score Inspector; `--profile all` and the grid CSV give the profile comparison for Fig. 3.
- **Student 5 (Farah):** `run_method("proposed", alerts, profile=p)` for p in the three profiles, plus `run_method("fifo" | "raw_severity", alerts)`; every result carries `rank` for Top-20 Critical Recall. Run the held-out set with `--allow-heldout` only for the final evaluation.
- **Student 1 (Ziad):** please push `dev_alerts.json` and `heldout_test_alerts.json`; re-running the tuning command on the real dev file takes about 10 seconds.
