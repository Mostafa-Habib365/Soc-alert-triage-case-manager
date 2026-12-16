# Evaluation and Case Reports (`soc_triage.evaluate`)

Owner: Farah (Student 5) · CN5010 Phase 2 · Code: `src/soc_triage/evaluate/evaluator_exporter.py` (+ `cli.py`)
Tests: `tests/evaluate/test_evaluator.py` (26 tests)

The plan calls this module `evaluator_exporter.py`. It does two jobs:

1. **Case reports.** Export any incident case as a structured Markdown or HTML forensic report.
2. **Benchmark.** Run the Proposed engine (all three tuned profiles) against Baseline A (FIFO) and
   Baseline B (raw severity) on the held-out alerts and write the metrics CSV.

## 1. Commands

```bash
# Stand-in held-out set (600 alerts, seed 2026) until Ziad pushes data/heldout_test_alerts.json
python -m soc_triage.evaluate standin

# Benchmark: refuses a file named *heldout* unless --allow-heldout is given
python -m soc_triage.evaluate benchmark exports/heldout/heldout_test_alerts.json --allow-heldout \
    --log docs/experiment_log.md --note "why this run"

# Robustness: the benchmark on several generator seeds (mean ± SD table)
python -m soc_triage.evaluate sweep --seeds 2026 2027 2028 2029 2030

# Case reports from an ingested and correlated database
python -m soc_triage.evaluate report --db data/soc.db --case 5 --format html
python -m soc_triage.evaluate report --db data/soc.db --all --format md
```

Benchmark outputs go to `exports/eval/<run_id>/`: `heldout_metrics.csv`, `heldout_per_scenario.csv`,
`run_manifest.json` and `experiment_log_entry.md`. All settings are in `config/config.yaml → evaluation`.

## 2. Metrics

Positives are alerts with `label == malicious`. A method "flags" an alert when it gives it P1–P3 and marks it
"urgent" at P1–P2. Every classification metric is reported for both tiers.

| Metric | Definition |
| --- | --- |
| Precision / Recall / F1 | Malicious class, at the flagged or urgent tier. Precision is 0 when nothing is predicted (e.g. both baselines at the urgent tier). |
| Macro-F1 | Mean of the malicious-class F1 and the benign-class F1 at the same tier |
| Top-20 Critical Recall | Attacks among the first 20 queue rows ÷ min(20, attacks). "Critical" = malicious, because the data has no criticality label. |
| Mean rank of attacks | Average queue position of the malicious alerts (lower is better) |
| Alert-to-Case Reduction % | 1 − cases ÷ alerts in the input. Cases come from Azoz's `correlate_alerts_to_cases` (15-min window) run on the alerts the method flagged |
| Malicious coverage | Attacks that end up inside some case ÷ all attacks |
| Case sizes | Number of cases, benign-only cases, largest case and mean case size. Always read these with the reduction % |
| Triage Consistency | Share of alerts with the same priority and score over 5 re-runs on shuffled input |
| Scenarios detected | Attack scenarios with at least one flagged alert |

## 3. Keeping the ground truth away from the methods

- `split_ground_truth` removes `label`, `scenario` and `raw` before any method runs. `raw` goes too, because the
  original line still contains the label.
- The case database for the reduction metric is built from scratch for each method. It holds only the alerts that
  method flagged, without ground truth, plus one `detections` row per alert with the triage score, severity and
  rationale (rule id `TRIAGE_<technique>`), so correlation uses the method's own verdicts.
- Correlation itself no longer reads ground truth (fixed 16 Dec): when an alert has no detection,
  `correlation._infer_alert_signal` uses only observable fields (IOC hash match, bytes out, failed-login and
  port-scan bursts, admin logins). `tests/cases/test_correlation_and_timeline.py` checks that flipping or removing
  `label`/`scenario` gives identical cases. Before the fix it fell back to `label`/`scenario`; the held-out numbers
  were not affected because the evaluator always supplies detections, and a re-run on 16 Dec gave the same table.
- A test flips every label and checks that the triage output does not change.

## 4. Case report contents

Header table (status, severity and priority, analyst, times, alert count), then:
1. Summary · 2. MITRE ATT&CK kill chain · 3. Timeline (alerts, detections, lifecycle, notes, evidence) ·
4. Linked alerts with the triage score and "why it was raised" · 5. Analyst notes · 6. Evidence with SHA-256 ·
7. Append-only audit trail · 8. Handling notice (synthetic data, containment is recorded only).

`label` and `scenario` never appear. Each export writes an `export` row to `audit_log` holding the file name and
the SHA-256 of the report, so anyone can later check that a report was not changed after export. HTML output
escapes every value. Example: [`docs/results/example_case_report/`](results/example_case_report/).

## 5. Notes for the team

- **Ziad:** `dev_alerts.json` and `heldout_test_alerts.json` are not on any branch, so the Phase 2 numbers use the
  stand-in set. Also, the generator plants the same 36 attacks for every seed (only the benign noise changes), so
  a new seed does not test new attacks. The real held-out file needs varied attacks.
- **Azoz:** `_infer_alert_signal` reads `label` and `scenario`. In the app database those columns are filled, so
  case severity, the kill chain and the timeline stage can use the answer key. Taking severity and technique from
  `score_alerts` (or from `detections`) instead would remove this. In the example report, the dropper alert's
  timeline stage reads "Telemetry" because its ground truth was removed.
- **Ahmed:** Tab 4 can read `exports/eval/<run_id>/heldout_metrics.csv` (or `docs/results/`), and
  `build_case_report(conn, case_id)` returns the report as plain data if the dashboard wants to show it.
