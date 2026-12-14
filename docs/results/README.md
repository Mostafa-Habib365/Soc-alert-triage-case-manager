# Results

**Final results (cite these):** the held-out run of 14 Dec 2026 on `data/synthetic/heldout_test_alerts.json`
(600 alerts, 91 attacks, 10 scenarios). Write-up and tables: end of [`../experiment_log.md`](../experiment_log.md).

| File | What it is |
| --- | --- |
| `heldout_metrics_2026-12-14.csv` | One row per method/profile: precision, recall, F1, Macro-F1, Top-20, case reduction, coverage |
| `heldout_per_scenario_2026-12-14.csv` | Detection per planted attack scenario |
| `heldout_predictions_2026-12-14.csv` | Score and priority for every alert × method (input to Fig. 1) |
| `threshold_sensitivity_2026-12-14.csv` | P1–P3 threshold and case-window sweep (input to Fig. 3) |
| `run_manifest*_2026-12-14.json` | Dataset and config SHA-256, git commit, Python version, parameters |
| `test_results_table.csv` | Dashboard test cases with expected / actual / PASS (written by `pytest`) |
| `example_case_report/` | A sample exported case report (Markdown and HTML) |

**Superseded (kept for the record):** the `*_2026-12-10` and `*_2026-12-11` files were run on a seed-2026
stand-in set (36 copies of 6 attacks) before the real held-out file existed. Do not cite them; the experiment log
explains why the numbers differ.

Figures 1–3 in [`../../figures/`](../../figures/) are generated from the 2026-12-14 files by `python src/make_figures.py`.
