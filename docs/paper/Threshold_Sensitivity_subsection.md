# Paper subsection: Threshold Sensitivity

Author: Mostafa Habib (Student 2) · CN5010 Phase 3, Step 1 · For the IEEE paper, Experiments section (after Ahmed's main results)

**Source of every number.** All figures come from Student 5's sensitivity run, file `docs/results/threshold_sensitivity_2026-12-11.csv` on branch `feature/farah-phase2-evaluator`:

- run `sensitivity-20261211T194658Z`, code commit `474076a`;
- dataset SHA-256 `f4d9532d…bd766df4`, the 600-alert stand-in held-out set from generator seed 2026 (36 attacks);
- per-alert scores from `heldout_predictions_2026-12-11.csv` (same run setup).

No number here was produced or changed by me. If the team re-runs the evaluation on Student 1's real held-out file, every table must be regenerated from that run.

---

## C. Threshold Sensitivity

The proposed method maps a score from 0 to 100 to four priorities with fixed thresholds: P1 ≥ 80, P2 ≥ 60 and P3 ≥ 40. These thresholds were fixed before tuning so that the dashboard colours keep one meaning; only the weights were tuned, on the development set. To test whether the reported results depend on that choice, we re-scored the held-out set under three sweeps, all with the Balanced profile unless stated:

1. all three thresholds shifted together by −20 to +15 points;
2. one threshold moved at a time;
3. the case-correlation window varied from 5 to 60 minutes.

The weights were not changed.

**Shifting all thresholds (Table A).** The default 80/60/40 sits at a clear balance point:

- **Lowering the thresholds.** Lowering them by 10 points keeps recall almost the same (flagged recall 0.917, urgent recall 0.806) but nearly doubles the flagged queue, and flagged F1 falls from 0.835 to 0.574. At −20 points, 10 benign alerts reach P1–P2 and the analyst faces 62 cases instead of 14.
- **Raising the thresholds by 5 points.** Flagged precision rises to 0.938 and flagged F1 to 0.882. However, urgent recall collapses from 0.778 to 0.194.
- **Raising them further.** At +10, one of the six attack scenarios is no longer flagged at all.

So the default gives up some flagged precision to keep three in four attacks in the urgent tier.

**One threshold at a time (Table B).**

- **P2 drives urgent recall.** Lowering P2 to 50 or 55 raises urgent recall to 0.806 with the same single benign alert at P1–P2. Raising it to 65 drops urgent recall to 0.194. The per-alert scores explain this cliff: 21 of the 36 attacks score exactly 61.2 (20 port-scan alerts and one impossible-travel login), just above the P2 line.
- **P3 drives flagged precision.** Raising P3 to 45 removes 8 benign alerts that score between 41.2 and 43.8 and lifts flagged F1 to 0.882, at the cost of 3 attacks (scores 41.2 and 42.5).
- **The P1 threshold changes nothing in the reported metrics.** No Balanced alert scores 80 or more, and the metrics treat P1 and P2 together as urgent.

**Case window (Table C).** The proposed method's case count is stable:

- **Balanced:** 14 cases from 10 to 30 minutes, 16 at 5 minutes and 11 at 60 minutes, so its alert-to-case reduction stays between 97.3% and 98.2%.
- **FIFO:** FIFO's reduction moves from 60.2% to 99.7% across the same range, because every alert is flagged and a long window merges unrelated alerts. Its reduction figure is therefore an artefact of the window, not evidence of triage quality.

**Discussion.** Two conclusions follow.

- **The engine's scores are discrete.** They are sums of a few fixed budgets, so performance changes in steps rather than smoothly. One threshold placed just below a common score (61.2) decides urgent recall. Urgent recall stays between 0.778 and 0.806 for any P2 from 50 to 61.2 (only one brute-force alert, at 57.5, sits in that band), and the flagged results are unchanged for P3 from 40 to 41.2. Outside those ranges they change sharply.
- **The thresholds trade precision for recall in a predictable way.** A SOC that prefers a short urgent queue could raise P3 to 45. Raising P2 above 61.2 would hide most scans from the urgent tier.

A limitation is that this analysis uses the stand-in held-out set. Its attack scores cluster more tightly than real data would, so the steps may be less sharp on the team's real held-out file.

---

**Table A.** Shifting all three thresholds together (Balanced, stand-in held-out set, n = 600, 36 attacks).

| Shift | P1/P2/P3 | Flagged P | Flagged R | Flagged F1 | Urgent P | Urgent R | Benign at P1–P2 | Cases | Reduction % | Scenarios flagged |
|---|---|---|---|---|---|---|---|---|---|---|
| −20 | 60/40/20 | 0.164 | 0.944 | 0.279 | 0.767 | 0.917 | 10 | 62 | 89.7 | 6/6 |
| −15 | 65/45/25 | 0.291 | 0.944 | 0.444 | 0.938 | 0.833 | 2 | 42 | 93.0 | 6/6 |
| −10 | 70/50/30 | 0.418 | 0.917 | 0.574 | 0.967 | 0.806 | 1 | 26 | 95.7 | 6/6 |
| −5 | 75/55/35 | 0.418 | 0.917 | 0.574 | 0.967 | 0.806 | 1 | 26 | 95.7 | 6/6 |
| **0 (default)** | **80/60/40** | **0.767** | **0.917** | **0.835** | **0.966** | **0.778** | **1** | **14** | **97.7** | **6/6** |
| +5 | 85/65/45 | 0.938 | 0.833 | 0.882 | 0.875 | 0.194 | 1 | 8 | 98.7 | 6/6 |
| +10 | 90/70/50 | 0.967 | 0.806 | 0.879 | 0.875 | 0.194 | 1 | 6 | 99.0 | 5/6 |
| +15 | 95/75/55 | 0.967 | 0.806 | 0.879 | 1.000 | 0.056 | 0 | 6 | 99.0 | 5/6 |

**Table B.** Moving one threshold at a time (Balanced; the other two stay at the default).

| Threshold moved | P1/P2/P3 | Flagged F1 | Urgent P | Urgent R | Benign at P1–P2 | Scenarios flagged |
|---|---|---|---|---|---|---|
| P1 | 70 to 90 (4 values) | 0.835 | 0.966 | 0.778 | 1 | 6/6 |
| P2 | 80/50/40 | 0.835 | 0.967 | 0.806 | 1 | 6/6 |
| P2 | 80/55/40 | 0.835 | 0.967 | 0.806 | 1 | 6/6 |
| P2 | 80/65/40 | 0.835 | 0.875 | 0.194 | 1 | 6/6 |
| P2 | 80/70/40 | 0.835 | 0.875 | 0.194 | 1 | 6/6 |
| P3 | 80/60/30 | 0.574 | 0.966 | 0.778 | 1 | 6/6 |
| P3 | 80/60/35 | 0.574 | 0.966 | 0.778 | 1 | 6/6 |
| P3 | 80/60/45 | 0.882 | 0.966 | 0.778 | 1 | 6/6 |
| P3 | 80/60/50 | 0.879 | 0.966 | 0.778 | 1 | 5/6 |

**Table C.** Case-correlation window (thresholds 80/60/40).

| Window (min) | Balanced cases | Balanced reduction % | High-Sensitivity cases | Low-Noise cases | FIFO cases | FIFO reduction % | Raw-severity cases |
|---|---|---|---|---|---|---|---|
| 5 | 16 | 97.3 | 62 | 12 | 239 | 60.2 | 4 |
| 10 | 14 | 97.7 | 55 | 11 | 99 | 83.5 | 4 |
| 15 (default) | 14 | 97.7 | 42 | 11 | 30 | 95.0 | 4 |
| 30 | 14 | 97.7 | 26 | 11 | 3 | 99.5 | 4 |
| 60 | 11 | 98.2 | 16 | 9 | 2 | 99.7 | 4 |

**Suggested caption for Ahmed's Fig. 3 sensitivity curve:** "Flagged F1 and urgent recall of the Balanced profile as all thresholds shift together (Table A). The default (0) keeps urgent recall at 0.778; a +5 shift raises flagged F1 to 0.882 but drops urgent recall to 0.194."
