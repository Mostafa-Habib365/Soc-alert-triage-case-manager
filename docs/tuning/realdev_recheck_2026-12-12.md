# Re-check of the frozen profiles on the real dev file (12 Dec 2026)

Owner: Mostafa (Student 2). **Dev set only. The held-out file was not opened.**

| Item | Value |
| --- | --- |
| Dataset | `data/synthetic/dev_alerts.json` from `main` (Student 1), 400 alerts: 66 malicious, 334 benign |
| Dataset SHA-256 | `eb37c900249801e578633555303ed1385f2f9f8de2ea2aebdf04e7c19e026117` |
| IOC list | `data/ioc/fake_iocs.txt` from `main` (16 lines); not yet on this branch, so it was copied in for the run |
| Engine | `Mostafa-Phase-2` (7f68971), profiles unchanged |
| Grid | same 972 settings as `tuning_grid_2026-12-07.csv`, saved here as `realdev_recheck_2026-12-12.csv` |

## Results with the frozen profiles

| Method | P1 | P2 | P3 | P4 | Urgent P / R | Flagged P / R / F1 | Top-20 | Benign at P1–P2 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Balanced | 3 | 59 | 36 | 302 | 0.55 / 0.52 | 0.55 / 0.82 / 0.66 | 0.60 | 28 |
| High-Sensitivity | 50 | 35 | 22 | 293 | 0.58 / 0.74 | 0.56 / 0.91 / 0.69 | 0.75 | 36 |
| Low-Noise | 0 | 25 | 55 | 320 | 0.68 / 0.26 | 0.57 / 0.70 / 0.63 | 0.75 | 8 |
| Baseline A (FIFO) | 0 | 0 | 400 | 0 | – / 0.00 | 0.17 / 1.00 / 0.28 | 0.35 | 0 |
| Baseline B (raw severity) | 3 | 10 | 101 | 286 | 0.85 / 0.17 | 0.39 / 0.68 / 0.50 | 0.75 | 2 |

The benign alerts at P2 under Balanced are:

| Benign scenario | Alerts at P2 | Main cause |
| --- | --- | --- |
| benign_vuln_scan | 16 | burst + T1046 |
| benign_admin_patching | 5 | burst + off-hours T1078 |
| benign_typo_logins | 4 | burst + T1110 |
| benign_backup_transfer | 3 | T1041 size rule |

## The grid

`python -m soc_triage.triage.tuning` stops with **"no grid point meets the balanced rule"**: no setting keeps every benign alert out of P1–P2.

- The fewest benign alerts at P1–P2 in the whole grid is 3, and that setting drops urgent recall to 0.39.
- The best flagged F1 in the grid is 0.70.

Weights alone cannot separate these benign look-alikes from attacks.

## Decision

The profiles were **not** re-tuned. Farah's held-out evaluation was run on them, and the code freeze is Mon 14 Dec. The recommended fix is context, not weights: an allowlist of approved scanners, jump hosts, maintenance windows and backup destinations. This is raised with the team as future work. If the team decides to add it, it must be tuned on this dev file and the held-out evaluation re-run.
