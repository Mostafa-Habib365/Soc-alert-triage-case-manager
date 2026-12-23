# Experiment Log

Owner: Farah (Student 5) · CN5010 P1 SOC Alert Triage & Incident Case Manager

This log is the record the plan requires (§10 of the assessment plan): data provenance, version, timestamps,
parameters, inclusion/exclusion decisions and software versions for every run whose numbers may appear in the
report or the paper. **A number that is not in this log does not go in the paper.**

## How to add a run

```bash
python -m soc_triage.evaluate benchmark <held-out file> --allow-heldout --log docs/experiment_log.md --note "why this run"
```

Each run also writes `exports/eval/<run_id>/` with `heldout_metrics.csv`, `heldout_per_scenario.csv`,
`heldout_predictions.csv` (one row per alert and method: rank, score, priority, label, scenario, rationale),
`run_manifest.json` (dataset and config SHA-256, git commit, Python and package versions) and the log entry.
`exports/` is not committed, so copy the CSVs of any run the paper cites into `docs/results/`.

Threshold and alert-to-case window sensitivity (writes `exports/eval/sensitivity-<time>/threshold_sensitivity.csv`
and its manifest):

```bash
python -m soc_triage.evaluate sensitivity <held-out file> --allow-heldout
```

## Datasets

| Name | File | Seed | Alerts (benign / malicious) | Used for | Who |
| --- | --- | --- | --- | --- | --- |
| Dev | generator, `--benign-count 364` | 42 (`project.seed`) | 400 (364 / 36) | Tuning the triage profiles (Mostafa, 7 Dec) | Mostafa |
| Tuning check | generator | 7 | 400 (364 / 36) | Mostafa's check of the chosen profiles | Mostafa |
| **Held-out stand-in** | `python -m soc_triage.evaluate standin` → `exports/heldout/heldout_test_alerts.json` | 2026 (`evaluation.heldout_standin_seed`) | 600 (564 / 36) | Phase 2 benchmark below | Farah |
| Held-out (planned) | `data/heldout_test_alerts.json` | Ziad's choice | 600 | Final paper numbers, once pushed | Ziad |

## Decisions (inclusion / exclusion)

| Date | Decision | Why |
| --- | --- | --- |
| 10 Dec | Use a generated stand-in held-out set (seed 2026, 600 alerts) | `dev_alerts.json` and `heldout_test_alerts.json` are not on any branch yet. Seed 2026 was never used for tuning (42 and 7 were). Re-run on Ziad's file when it lands. |
| 10 Dec | Positives are `label == malicious`; P1–P3 = "flagged", P1–P2 = "urgent" | The dataset has a binary label, not a `ground_truth_priority`, so per-priority accuracy cannot be measured. Same tiers as Mostafa's tuning. |
| 10 Dec | Macro-F1 = mean of the malicious-class and benign-class F1 at the same tier | Binary labels; macro-F1 stops the large benign class from hiding poor attack detection. |
| 10 Dec | "Critical" in Top-20 Critical Recall = malicious | No separate criticality label exists. |
| 10 Dec | Alert-to-Case Reduction = 1 − cases / alerts in the input; cases built by Azoz's `correlate_alerts_to_cases` (15-min window) on the alerts each method flags | Keeps one definition for every method. Reported with case sizes, because a few giant cases also "reduce" workload. |
| 10 Dec | Triage Consistency = share of alerts with the same priority and score over 5 shuffled re-runs | Checks that the queue does not depend on input order. |
| 10 Dec | Ground truth (`label`, `scenario`, `raw`) is removed before any method runs and before the case database is built | `correlation._infer_alert_signal` falls back to `label`/`scenario`; giving it blind alerts prevents leakage. |
| 16 Dec | `correlation._infer_alert_signal` now uses observable fields only (no `label`/`scenario`) | Removes the label leakage in the case engine itself. Re-run `eval-20261216T032849Z` on the real held-out file gave the identical table (balanced flagged F1 0.692, Macro-F1 0.812, Top-20 0.55, 94.2% reduction), because the evaluator always gives correlation a detection per alert. |
| 10 Dec | Profiles were frozen before this run (`triage` section unchanged since commit `7f68971` on Mostafa-Phase-2) | No tuning on the held-out set. |
| 11 Dec | Predictions CSV lists every alert for every method, with `label` and `scenario` joined back after triage | Lets the paper draw the priority-by-label confusion figure and check any single verdict. There is still no expected priority per alert, only benign / malicious. |
| 11 Dec | Sensitivity varies one setting at a time from the frozen config: all three thresholds together (−20 to +15), each threshold alone (±5, ±10), and the case window (5–60 min) | Shows how fragile the 80/60/40 choice is. The explainable floors (IOC → P2, T1486 → P1, T1041 → P2) stay on. **Analysis only: thresholds are not re-chosen from held-out rows.** |

## Runs

### eval-20261210T193449Z

- Started / finished (UTC): 2026-12-10T19:34:49Z / 2026-12-10T19:34:50Z
- Dataset: `exports/heldout/heldout_test_alerts.json`, SHA-256 `f4d9532db75c49f909a68a89808731e8793e40b0755638f9ea9a4b52bd766df4`
- Config: `config/config.yaml`, SHA-256 `f6b574a004668af9d3c30de6d9752487b4430821d78820a1e89e4d1fae2bcc8a`
- Code: git `6e4e1ce5ee9168ff5cc8561926e2e23cce6dc33e`; Python 3.13.18; Linux-6.18.44-fc-v1478-x86_64-with-glibc2.39
- Seed 42; alerts evaluated 600; rejected 0
- Parameters: {"top_k": 20, "flagged_priorities": ["P1", "P2", "P3"], "urgent_priorities": ["P1", "P2"], "profiles": ["balanced", "high_sensitivity", "low_noise"], "consistency_runs": 5, "case_window_minutes": 15, "heldout_standin_seed": 2026, "heldout_size": 600}
- Note: Phase 2 benchmark on the seed-2026 stand-in held-out set; profiles frozen from Mostafa-Phase-2

| Method | Profile | Flagged P / R / F1 | Macro-F1 | Urgent P / R | Top-20 | Reduction % | Coverage | Consistency |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Proposed | balanced | 0.767 / 0.917 / 0.835 | 0.912 | 0.966 / 0.778 | 0.950 | 97.7 | 0.917 | 1.000 |
| Proposed | high_sensitivity | 0.291 / 0.944 / 0.444 | 0.682 | 0.800 / 0.889 | 0.950 | 93.0 | 0.944 | 1.000 |
| Proposed | low_noise | 0.816 / 0.861 / 0.838 | 0.914 | 0.875 / 0.194 | 0.950 | 98.2 | 0.861 | 1.000 |
| Baseline A (FIFO) | - | 0.060 / 1.000 / 0.113 | 0.057 | 0.000 / 0.000 | 0.000 | 95.0 | 1.000 | 1.000 |
| Baseline B (raw severity) | - | 0.700 / 0.194 / 0.304 | 0.638 | 0.000 / 0.000 | 0.350 | 99.3 | 0.194 | 1.000 |

Copies of this run's outputs: [`docs/results/heldout_metrics_2026-12-10.csv`](results/heldout_metrics_2026-12-10.csv),
[`heldout_per_scenario_2026-12-10.csv`](results/heldout_per_scenario_2026-12-10.csv) and
[`run_manifest_2026-12-10.json`](results/run_manifest_2026-12-10.json).

Extra counts from the CSV (same run):

| Method | Profile | P1 / P2 / P3 / P4 | Flagged TP / FP / FN | Cases (benign-only) | Largest case | Mean rank of attacks | Scenarios detected |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Proposed | balanced | 0 / 29 / 14 / 557 | 33 / 10 / 3 | 14 (8) | 22 | 37.1 | 6 / 6 |
| Proposed | high_sensitivity | 23 / 17 / 77 / 483 | 34 / 83 / 2 | 42 (36) | 23 | 38.8 | 6 / 6 |
| Proposed | low_noise | 0 / 8 / 30 / 562 | 31 / 7 / 5 | 11 (6) | 22 | 39.8 | 5 / 6 (misses R002 off-hours admin) |
| Baseline A (FIFO) | - | 0 / 0 / 600 / 0 | 36 / 564 / 0 | 30 (25) | 212 | 303.8 | 6 / 6 (everything is P3) |
| Baseline B (raw severity) | - | 0 / 0 / 10 / 590 | 7 / 3 / 29 | 4 (3) | 7 | 273.8 | 1 / 6 (only R001) |

Observations (for the Results and Discussion sections; not yet agreed by the team):

1. Balanced gives the best trade-off: macro-F1 0.912 against 0.057 (FIFO) and 0.638 (raw severity), urgent precision 0.966 with urgent recall 0.778, and 19 of the first 20 queue rows are attacks.
2. Low-Noise's dev-set promise ("no benign alert above P4") does not hold on unseen data: 7 benign alerts reach P3. It also misses the off-hours admin login.
3. FIFO's 95.0% "reduction" is not a real saving: correlating every alert chains them into a 212-alert case. Reduction % must always be read with the case sizes and the coverage.
4. Balanced leaves 3 attack alerts outside every case (coverage 0.917): the first two probes of the port scan and the first login of the impossible-travel pair, the same misses Mostafa documented on the dev set.
5. Triage Consistency is 1.000 for every method: the queue does not depend on input order.

### Supplementary: five stand-in seeds (2026–2030), mean ± SD

Command: `python -m soc_triage.evaluate sweep --seeds 2026 2027 2028 2029 2030` (10 Dec 2026, same config as above).

| Method | Profile | Flagged F1 | Macro-F1 | Urgent recall | Top-20 | Reduction % | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Proposed | balanced | 0.775 ± 0.048 | 0.879 ± 0.026 | 0.778 ± 0.000 | 0.980 ± 0.027 | 96.9 ± 0.6 | 0.917 ± 0.000 |
| Proposed | high_sensitivity | 0.408 ± 0.028 | 0.656 ± 0.020 | 0.889 ± 0.000 | 0.980 ± 0.027 | 91.6 ± 1.3 | 0.950 ± 0.012 |
| Proposed | low_noise | 0.808 ± 0.028 | 0.897 ± 0.015 | 0.194 ± 0.000 | 0.980 ± 0.027 | 98.0 ± 0.2 | 0.861 ± 0.000 |
| Baseline A (FIFO) | - | 0.113 ± 0.000 | 0.057 ± 0.000 | 0.000 ± 0.000 | 0.000 ± 0.000 | 95.4 ± 1.3 | 1.000 ± 0.000 |
| Baseline B (raw severity) | - | 0.284 ± 0.014 | 0.627 ± 0.008 | 0.000 ± 0.000 | 0.350 ± 0.000 | 98.8 ± 0.4 | 0.194 ± 0.000 |

**Threat to validity found here.** Urgent recall has zero spread because the generator plants the *same* 36 attacks
(same users, hosts, IPs and minute offsets) for every seed; only the benign background changes. So a "held-out" set
from another seed tests false positives on new benign traffic, but not detection of new attacks. Before the final
run, the held-out set needs varied attacks (different hosts, users, timings, scan sizes, a low-and-slow probe).
To raise with Ziad (dataset) and Mostafa (tuning).

### eval-20261211T194657Z (predictions export)

Same dataset (SHA-256 `f4d9532d…`), same config (SHA-256 `f6b574a0…`), code git `474076a`. Re-run of the Phase 2
benchmark only to export the per-alert predictions; `heldout_metrics.csv` and `heldout_per_scenario.csv` are
identical to eval-20261210T193449Z (checked column by column, except `runtime_ms`), so the table above stands.

Outputs: [`docs/results/heldout_predictions_2026-12-11.csv`](results/heldout_predictions_2026-12-11.csv)
(3,000 rows = 600 alerts × 5 methods) and
[`run_manifest_predictions_2026-12-11.json`](results/run_manifest_predictions_2026-12-11.json).

### sensitivity-20261211T194658Z (thresholds and case window)

Same dataset, config and code as the run above. Command:
`python -m soc_triage.evaluate sensitivity exports/heldout/heldout_test_alerts.json --allow-heldout`
(defaults: shifts −20 −15 −10 −5 0 5 10 15; single steps −10 −5 5 10; windows 5 10 15 30 60 min). 85 rows.

Outputs: [`docs/results/threshold_sensitivity_2026-12-11.csv`](results/threshold_sensitivity_2026-12-11.csv) and
[`run_manifest_sensitivity_2026-12-11.json`](results/run_manifest_sensitivity_2026-12-11.json).
The zero-shift and 15-minute rows equal the benchmark rows above.

All three thresholds shifted together, Proposed balanced:

| P1 / P2 / P3 | P1 / P2 / P3 / P4 | Flagged alerts | Flagged F1 | Urgent recall | Urgent FP | Cases | Reduction % | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 60 / 40 / 20 | 29 / 14 / 165 / 392 | 208 | 0.279 | 0.917 | 10 | 62 | 89.7 | 0.944 |
| 65 / 45 / 25 | 8 / 24 / 85 / 483 | 117 | 0.444 | 0.833 | 2 | 42 | 93.0 | 0.944 |
| 70 / 50 / 30 | 7 / 23 / 49 / 521 | 79 | 0.574 | 0.806 | 1 | 26 | 95.7 | 0.917 |
| 75 / 55 / 35 | 1 / 29 / 49 / 521 | 79 | 0.574 | 0.806 | 1 | 26 | 95.7 | 0.917 |
| **80 / 60 / 40** | 0 / 29 / 14 / 557 | 43 | 0.835 | 0.778 | 1 | 14 | 97.7 | 0.917 |
| 85 / 65 / 45 | 0 / 8 / 24 / 568 | 32 | 0.882 | 0.194 | 1 | 8 | 98.7 | 0.833 |
| 90 / 70 / 50 | 0 / 8 / 22 / 570 | 30 | 0.879 | 0.194 | 1 | 6 | 99.0 | 0.806 |
| 95 / 75 / 55 | 0 / 2 / 28 / 570 | 30 | 0.879 | 0.056 | 0 | 6 | 99.0 | 0.806 |

Alert-to-case window, thresholds 80 / 60 / 40 (cases / reduction %):

| Method | Profile | 5 min | 10 min | 15 min | 30 min | 60 min |
| --- | --- | --- | --- | --- | --- | --- |
| Proposed | balanced | 16 / 97.3 | 14 / 97.7 | 14 / 97.7 | 14 / 97.7 | 11 / 98.2 |
| Proposed | high_sensitivity | 62 / 89.7 | 55 / 90.8 | 42 / 93.0 | 26 / 95.7 | 16 / 97.3 |
| Proposed | low_noise | 12 / 98.0 | 11 / 98.2 | 11 / 98.2 | 11 / 98.2 | 9 / 98.5 |
| Baseline A (FIFO) | - | 239 / 60.2 | 99 / 83.5 | 30 / 95.0 | 3 / 99.5 | 2 / 99.7 |
| Baseline B (raw severity) | - | 4 / 99.3 | 4 / 99.3 | 4 / 99.3 | 4 / 99.3 | 4 / 99.3 |

Observations (not yet agreed by the team):

1. The P2 threshold is the fragile one. Moving P2 alone from 60 to 65 drops balanced urgent recall from 0.778 to
   0.194: 20 of the 28 urgent attacks are port-scan probes (plus one impossible-travel login) scored between 60 and
   65. Moving P2 down to 50 or 55 lifts urgent recall only to 0.806.
2. The P3 threshold sets the workload. P3 at 35 instead of 40 nearly doubles the flagged alerts for balanced
   (43 → 79) and drops flagged F1 from 0.835 to 0.574; P3 at 45 cuts cases from 14 to 8 but coverage falls to 0.833.
3. P1 alone (70–90) changes only the P1/P2 split, not any tier metric, for balanced and low_noise: the floors and
   the P2 threshold decide which attacks are urgent. Top-20 critical recall stays 0.950 in every row.
4. Balanced's case count barely moves with the window (11–16), but FIFO's ranges from 239 to 2 cases, so FIFO's
   "reduction" is an artefact of the window chaining everything together, not a real saving.
5. Same caveat as the seed sweep: the generator plants the same 36 attacks, so these curves describe this attack
   set; re-run on Ziad's held-out file before the paper cites them.

### eval-20261214T131332Z

- Started / finished (UTC): 2026-12-14T13:13:32Z / 2026-12-14T13:13:33Z
- Dataset: `data/synthetic/heldout_test_alerts.json`, SHA-256 `862f6129758a84a86825abeb6e6033092a587b8f598b7a8fe4a6837e16bd2d86`
- Config: `config/config.yaml`, SHA-256 `f6b574a004668af9d3c30de6d9752487b4430821d78820a1e89e4d1fae2bcc8a`
- Code: git `d9c657ce3fc894401a3cf9e5404098ff9555309b`; Python 3.13.18; Linux-6.18.44-fc-v1607-x86_64-with-glibc2.39
- Seed 42; alerts evaluated 600; rejected 0
- Parameters: {"top_k": 20, "flagged_priorities": ["P1", "P2", "P3"], "urgent_priorities": ["P1", "P2"], "profiles": ["balanced", "high_sensitivity", "low_noise"], "consistency_runs": 5, "case_window_minutes": 15, "heldout_standin_seed": 2026, "heldout_size": 600}
- Note: Final held-out run on Ziad's real held-out file (PR #13/#14)

| Method | Profile | Flagged P / R / F1 | Macro-F1 | Urgent P / R | Top-20 | Reduction % | Coverage | Consistency |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Proposed | balanced | 0.602 / 0.813 / 0.692 | 0.812 | 0.716 / 0.582 | 0.550 | 94.2 | 0.813 | 1.000 |
| Proposed | high_sensitivity | 0.562 / 0.890 / 0.689 | 0.807 | 0.636 / 0.747 | 0.700 | 92.5 | 0.890 | 1.000 |
| Proposed | low_noise | 0.644 / 0.714 / 0.677 | 0.808 | 0.721 / 0.341 | 0.700 | 95.0 | 0.714 | 1.000 |
| Baseline A (FIFO) | - | 0.152 / 1.000 / 0.263 | 0.132 | 0.000 / 0.000 | 0.400 | 34.7 | 1.000 | 1.000 |
| Baseline B (raw severity) | - | 0.404 / 0.736 / 0.521 | 0.695 | 0.842 / 0.176 | 0.800 | 82.5 | 0.736 | 1.000 |

**This is the final held-out run and supersedes the stand-in numbers (eval-20261210T193449Z) for the report,
figures and paper.** The stand-in had 36 copies of the same six planted attacks (seed 2026); Ziad's held-out file
has 91 attacks across 10 scenarios, including three the dev set never showed the engine (brute_force_success,
rare_tool, slow_port_probe). Code is unchanged since the stand-in run, so the difference is the data.

Outputs: [`heldout_metrics_2026-12-14.csv`](results/heldout_metrics_2026-12-14.csv),
[`heldout_per_scenario_2026-12-14.csv`](results/heldout_per_scenario_2026-12-14.csv),
[`heldout_predictions_2026-12-14.csv`](results/heldout_predictions_2026-12-14.csv) (3,000 rows),
[`run_manifest_2026-12-14.json`](results/run_manifest_2026-12-14.json).

Headline change, Proposed balanced (stand-in → real held-out):

| Metric | Stand-in (36/600) | Real held-out (91/600) |
| --- | --- | --- |
| Flagged P / R / F1 | 0.767 / 0.917 / 0.835 | 0.602 / 0.813 / 0.692 |
| Flagged Macro-F1 | 0.912 | 0.812 |
| Urgent P / R | 0.966 / 0.778 | 0.716 / 0.582 |
| Top-20 critical recall | 0.950 | 0.550 |
| Alert-to-case reduction % | 97.7 | 94.2 |
| Malicious coverage | 0.917 | 0.813 |
| Scenarios detected | 6 / 6 | 7 / 10 |
| Cases (benign-only) | 14 (8) | 35 (15) |

Observations:

1. The proposed engine still beats both baselines on flagged F1 and Macro-F1 (0.812 vs 0.695 raw severity and
   0.132 FIFO), and cuts the queue to 123 flagged alerts vs 166 for raw severity.
2. It does **not** beat raw severity on Top-20 critical recall (0.550 vs 0.800) or urgent precision
   (0.716 vs 0.842). Raw severity puts exfiltration and IOC execution at the top; the proposed engine places many
   brute-force/spray alerts at P2 ahead of them. This must be reported honestly, not hidden.
3. Missed scenarios (balanced): slow_port_probe 0/8, rare_tool 0/2, brute_force_success 0/2, all scored P4.
   impossible_travel 3/6. These are the generalisation gap: none was in the dev set the rules were tuned on.
4. high_sensitivity is now the best profile overall (Macro-F1 0.807, Top-20 0.700, urgent recall 0.747,
   8/10 scenarios), at the cost of 144 flagged alerts and 24 benign-only cases.

### sensitivity-20261214T131333Z (thresholds and case window, real held-out)

Same dataset, config and code as above, default grid, 85 rows.
Outputs: [`threshold_sensitivity_2026-12-14.csv`](results/threshold_sensitivity_2026-12-14.csv),
[`run_manifest_sensitivity_2026-12-14.json`](results/run_manifest_sensitivity_2026-12-14.json).

All three thresholds shifted together, Proposed balanced:

| P1 / P2 / P3 | P1 / P2 / P3 / P4 | Flagged | Flagged F1 | Urgent recall | Urgent FP | Cases | Reduction % | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 60 / 40 / 20 | 70 / 53 / 30 / 447 | 153 | 0.672 | 0.813 | 49 | 52 | 91.3 | 0.901 |
| 65 / 45 / 25 | 49 / 63 / 32 / 456 | 144 | 0.689 | 0.747 | 44 | 45 | 92.5 | 0.890 |
| 70 / 50 / 30 | 39 / 68 / 27 / 466 | 134 | 0.711 | 0.714 | 42 | 37 | 93.8 | 0.879 |
| 75 / 55 / 35 | 9 / 93 / 32 / 466 | 134 | 0.711 | 0.703 | 38 | 37 | 93.8 | 0.879 |
| **80 / 60 / 40** | 4 / 70 / 49 / 477 | 123 | 0.692 | 0.582 | 21 | 35 | 94.2 | 0.813 |
| 85 / 65 / 45 | 4 / 51 / 57 / 488 | 112 | 0.670 | 0.418 | 17 | 35 | 94.2 | 0.747 |
| 90 / 70 / 50 | 3 / 43 / 61 / 493 | 107 | 0.657 | 0.341 | 15 | 32 | 94.7 | 0.714 |
| 95 / 75 / 55 | 0 / 17 / 85 / 498 | 102 | 0.663 | 0.121 | 6 | 30 | 95.0 | 0.703 |

Observations:

1. The curves are much flatter than on the stand-in: flagged F1 stays 0.66-0.71 across the whole grid, so the
   stand-in's sharp optimum at 80/60/40 was an artefact of 36 identical attacks.
2. P2 is still the lever for urgent recall (P2 50 → 0.714, 60 → 0.582, 70 → 0.341), trading against urgent FP
   (42 → 21 → 15). P3 30-35 gives the best flagged F1 (0.711) and coverage (0.879).
3. Top-20 critical recall is 0.550 in every row: no threshold moves the top of the ranking, which is set by the
   scoring weights, not the tier cut-offs.
4. The case window barely matters for balanced (32-36 cases from 5 to 60 min).
5. Thresholds were **not** retuned on these results: the held-out set is for reporting only.

## 23 Dec 2026: dashboard and benchmark now agree

No engine, weight or threshold changed, and the held-out numbers are the same as on 14 Dec.

- **Found:** ingestion did not store the sensor `severity`, so the dashboard scored alerts with a default severity.
  On the held-out file 28 of 600 priorities differed (flagged F1 0.670 instead of 0.692, no P1). The dashboard also
  built cases from fallback rules, not the triage score (23 cases instead of 35).
- **Fixed:** `alerts.severity` is stored, and the dashboard saves the triage verdicts before correlation. The same file
  now gives identical scores and priorities, and 35 cases, on both paths (`tests/test_dashboard_matches_benchmark.py`).
- **Correction, slow_port_probe:** 6 of its 8 alerts do get the full burst points and score 38.8, just under P3. They are
  missed because the source never reaches 5 distinct ports in 15 minutes, so no T1046 points are added.
