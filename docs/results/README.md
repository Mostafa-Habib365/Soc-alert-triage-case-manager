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

**Outside data (30 Dec 2026):** `cats_benchmark_2026-12-30.csv` compares our engine with severity sorting and with the
figures Fraunhofer published for the same seven alert sets (arXiv 2609.02465; data from github.com/962012d09b/cats, commit
628cf48). AUROC per set. `ours_v1` is the engine as shipped; `ours_v2` is an experiment, tuned on the two `development`
rows only and not in the app. Leave `apt29_userbehavior_suricata` out of averages: plain arrival order scores the same
there. On our own held-out set v2 is worse than v1 (AUROC 0.79 against 0.93). Rebuild with `python src/cats_benchmark.py`.
The engine was run directly: the app's database does not store a sensor's MITRE tag, so uploads can score lower.

Figures 1–3 in [`../../figures/`](../../figures/) are generated from the 2026-12-14 files by `python src/make_figures.py`.

## Dashboard on an outside data set (30 Dec 2026)

`python src/cats_benchmark.py --data-dir path/to/cats/datasets --export-alerts dedale_sigma dedale_alerts.json` writes the
DEDALE set (1,819 alerts, 51 attacks) as a file the dashboard can load. The file is not committed, because the source
repository has no licence file. Through the dashboard's import, unchanged weights, balanced profile:

| Method | Attacks at P1-P2 | Harmless at P1-P2 | Attacks at P1-P3 | Harmless at P1-P3 |
|---|---|---|---|---|
| Ours | 38 of 51 | 0 | 39 of 51 | 427 of 1,768 |
| Raw severity | 3 of 51 | 0 | 51 of 51 | 1,768 of 1,768 |

This is our best of the seven sets, and 40 of its 51 attacks are one repeated command. See `cats_benchmark_2026-12-30.csv`
for the others. Before 30 Dec the database dropped the sensor's `mitre_technique`, so the dashboard ranked outside alerts
worse than the engine did.
