# Chapter: Detection and Triage Logic

Author: Mostafa Habib (Student 2) · CN5010 Phase 3, Step 1 · Code: `src/soc_triage/triage/` · Engine reference: `docs/triage_engine.md`

## 1. Purpose

The triage engine decides which alerts an analyst should look at first. It gives every alert three things:

- a score from 0 to 100;
- a priority from P1-Critical to P4-Low;
- one sentence that shows every number behind the decision.

The design goals came from the project charter:

- **Explainable.** An analyst, a marker or a viva examiner can recompute any score by hand from the sentence.
- **Deterministic and offline.** The same file and the same config always give the same queue. Nothing is looked up on the network.
- **No look-ahead.** An alert's score depends only on alerts that arrived before it or at the same time, as in a live queue.
- **Comparable.** The two baselines return results in the same shape, so Student 5's evaluator scores every method with one call.

## 2. Inputs

The engine reads alerts in the data-dictionary format (`docs/data_dictionary.md`):

- **Used fields:** `alert_id`, `timestamp`, `event_type`, `user`, `host`, `src_ip`, `dst_ip`, `dst_port`, `bytes_out` and `file_hash`.
- **Optional fields, used when present:** `severity`, `asset_criticality` and `mitre_technique`.
- **Never read:** `label`, `scenario` and `expected_priority`. Student 5's evaluator splits these ground-truth fields off before scoring (`split_ground_truth`).

Rows go through Student 1's validator first, so malformed rows are quarantined, never scored.

## 3. The scoring formula

$$\text{score} = \min\Big(100,\ \sum_{c\,\in\,\{\text{sev},\ \text{asset},\ \text{ioc},\ \text{burst},\ \text{mitre}\}} \text{level}_c \times \text{budget}_c\Big)$$

Each of the five parts has a **level** between 0 and 1, worked out from the alert. Each part also has a **budget**, the most points it can add, set by the profile (Section 5). The budgets add up to more than 100 (135 for Balanced). A single strong signal therefore rarely reaches P1 on its own, but two or three together can.

| Part | Level | Balanced budget |
| --- | --- | --- |
| Raw severity | the alert's `severity`, else an event-type default: low 0.25 · medium 0.5 · high 0.75 · critical 1.0 | 15 |
| Asset criticality | host table: `srv-db-01` critical (1.0), `srv-web-01` high (0.75), workstations and unknown hosts medium (0.5) | 10 |
| IOC confidence | file hash on the fake IOC list 1.0; source or destination IP on it 0.8; otherwise 0 | 30 |
| Burst | (n − 1) / (saturation − 1), capped at 1. n = alerts of the same event type from the same entity (user, source IP or host) inside the burst window, counting back from this alert | 30 |
| MITRE weight | the weight of the ATT&CK technique the alert maps to (Section 4) | 50 |

**Priority thresholds** are the same for every profile and match the dashboard colours: **P1 ≥ 80, P2 ≥ 60, P3 ≥ 40, otherwise P4**.

**Safety floors** stop an obvious threat from being buried by a low score. The rationale says when a floor fired.

- An IOC match is never below P2.
- Exfiltration (T1041) is never below P2.
- Ransomware (T1486) is always P1.

## 4. MITRE ATT&CK mapping

The first rule that matches sets the technique. A `mitre_technique` field in the alert always wins over inference.

| Technique | Name | ATT&CK tactic | Weight | Inferred when | MITRE points (Balanced) |
| --- | --- | --- | --- | --- | --- |
| T1486 | Data Encrypted for Impact | Impact | 1.0 | given in the alert only | 50 |
| T1041 | Exfiltration Over C2 Channel | Exfiltration | 0.9 | `bytes_out` ≥ 5,000,000 | 45 |
| T1204 | User Execution | Execution | 0.8 | `process_start` with a file hash on the IOC list | 40 |
| T1078 | Valid Accounts | Initial Access, Persistence | 0.7 | same user logs in from a new country within 60 min, or an admin logs in off-hours (20:00–07:00 UTC) | 35 |
| T1110 | Brute Force | Credential Access | 0.6 | `login_failed` | 30 |
| T1071 | Application Layer Protocol | Command and Control | 0.6 | given in the alert only | 30 |
| T1059 | Command and Scripting Interpreter | Execution | 0.5 | given in the alert only | 25 |
| T1046 | Network Service Discovery | Discovery | 0.4 | one source IP has hit the profile's minimum number of distinct ports inside the burst window | 20 |

**How the weights were set.** The weights follow the damage a technique does to confidentiality, integrity and availability, and then how far along the kill chain it sits:

- Ransomware (T1486) destroys availability at once and is hard to undo, so it gets the top weight.
- Exfiltration (T1041) means confidentiality is already lost.
- A known-bad file running (T1204) and a stolen account in use (T1078) are footholds.
- A failed login (T1110) and a port scan (T1046) have not yet given the attacker anything, so they score lowest.

Student 3's correlation builds each case's kill-chain stages from the per-alert ATT&CK technique, so the case timeline and the scores use the same vocabulary.

## 5. Profiles

The weights were tuned on the development set only (`python -m soc_triage.triage.tuning`, 972 settings). The held-out file is refused by name. Three profiles were kept so an analyst team can choose its trade-off:

| Profile | Selection rule (dev set) | Budgets: severity / asset / IOC / burst / MITRE | Burst window, saturation | Port-scan minimum |
| --- | --- | --- | --- | --- |
| Balanced (default) | no benign alert at P1–P2; best mean of urgent F1 and flagged F1 | 15 / 10 / 30 / 30 / 50 | 15 min, 3 | 5 ports |
| High-Sensitivity | at most 2% of benign alerts at P1–P2; highest urgent recall | 30 / 20 / 30 / 40 / 50 | 15 min, 3 | 10 ports |
| Low-Noise | no benign alert above P4; highest flagged recall | 15 / 10 / 30 / 30 / 30 | 15 min, 3 | 10 ports |

## 6. Explainability

Every result carries two forms of explanation:

1. **`rationale`**: one sentence for the analyst and the case report. It gives each part's points out of its budget and the evidence that set the level.
2. **`components`**: the same five parts as structured data (points, level, budget, detail). Student 4's Explainable Score Inspector draws them as a bar per part.

Because the parts simply add up, the sentence is a complete proof of the score. For example, 15 + 5 + 30 + 0 + 40 = 90 for the first row below. Nothing is hidden in a model.

### 6.1 Worked examples (Balanced profile)

All rows below are real engine output. The alerts come from Student 1's 400-alert development file (`data/synthetic/dev_alerts.json` on `main`, SHA-256 `eb37c900…6e026117`) with the IOC list from `main`. The held-out file was not opened.

| Alert | Ground truth | Engine output (rationale, shortened only where marked …) | Reading |
| --- | --- | --- | --- |
| DEV-00062 | ioc_execution (malicious) | **P1-Critical (90)**: severity critical +15/15; asset ws-08 medium +5/10; file hash 4c85dc676ff9… on IOC list +30/30; no burst +0/30; MITRE T1204 User Execution (known-bad file executed: doc_reader.exe) +40/50 | True positive. The IOC and the technique together push it to P1. |
| DEV-00379 | brute_force (malicious) | **P2-High (76.2)**: severity high +11.2/15; asset ws-11 medium +5/10; no IOC +0/30; burst 7x login_failed for user=charlie in 15 min +30/30; MITRE T1110 Brute Force +30/50 | True positive. The burst is what lifts one failed login into P2. |
| DEV-00097 | exfiltration (malicious) | **P2-High (76.2)**: severity high +11.2/15; asset ws-10 medium +5/10; no IOC +0/30; burst 2x http_request for host=ws-10 +15/30; MITRE T1041 Exfiltration (186.0 MB sent out) +45/50 | True positive. The T1041 weight does most of the work; the exfiltration floor would keep it at P2 even with a lower score. |
| DEV-00263 | port_scan (malicious) | **P2-High (66.2)**: severity high +11.2/15; asset srv-backup-01 medium +5/10; no IOC +0/30; burst 5x connection for src_ip=203.0.113.187 +30/30; MITRE T1046 (5 distinct ports) +20/50 | True positive, mainly from the burst. |
| DEV-00121 | benign_vuln_scan (benign) | **P2-High (63.8)**: severity low +3.8/15; asset srv-db-01 critical +10/10; no IOC +0/30; burst 5x connection for src_ip=192.0.2.250 +30/30; MITRE T1046 (5 distinct ports) +20/50 | **False positive.** An authorised scanner looks exactly like a port scan. The sentence shows why, so the analyst can close it in seconds. |
| DEV-00247 | benign_backup_transfer (benign) | **P2-High (72.5)**: severity medium +7.5/15; asset srv-backup-01 medium +5/10; no IOC +0/30; burst 2x http_request +15/30; MITRE T1041 (4903.0 MB sent out) +45/50 | **False positive.** A nightly backup crosses the exfiltration size rule. |
| DEV-00215 | rare_tool (malicious) | **P4-Low (12.5)**: severity medium +7.5/15; asset ws-10 medium +5/10; no IOC +0/30; no burst +0/30; no MITRE technique +0/50 | **False negative.** The hash is not on the IOC list and no rule covers a rare tool, so every part except severity is zero. |
| DEV-00239 | slow_port_probe (malicious) | **P4-Low (13.8)**: severity low +3.8/15; asset srv-db-01 critical +10/10; no IOC +0/30; no burst +0/30; no MITRE technique +0/50 | **False negative.** Each probe is alone in its 15-minute window. |

The examples show the main benefit of an additive, explainable score. A false positive or a false negative can be read straight off the sentence, together with the exact part that caused it. The fix is equally visible: an allowlist for the scanner and the backup destination, a longer window for slow probes, and a richer IOC feed.

## 7. Baselines

| Baseline | What it does | Score | Priority |
| --- | --- | --- | --- |
| A: FIFO | works the queue in arrival order | none | every alert P3: FIFO has no triage signal |
| B: Raw severity | uses the alert's own severity only | level × 100 | critical P1, high P2, medium P3, low P4 |

## 8. Results and a re-check on the real development file

**Held-out evaluation (Student 5).** Farah's evaluator ran the frozen profiles on a 600-alert held-out set. It was a stand-in generated from seed 2026, because the team's held-out file was not yet on GitHub at the time. Results:

| Method | Flagged F1 | Macro-F1 | Top-20 Critical Recall |
| --- | --- | --- | --- |
| Balanced | 0.835 (P 0.767, R 0.917) | 0.912 | 0.950 |
| FIFO | – | 0.057 | – |
| Raw severity | – | 0.638 | – |

Balanced also had urgent precision 0.966, urgent recall 0.778 and a 97.7% alert-to-case reduction. The threshold sensitivity on that run is analysed in the paper subsection (`docs/paper/Threshold_Sensitivity_subsection.md`).

**Re-check on Student 1's real development file (dev only, 12 Dec).** Ziad has since pushed the real 400-alert dev file (66 attacks, 334 benign). It includes benign look-alikes the generator sample did not have: authorised vulnerability scans, admin patching, backup transfers and typo logins. I re-ran the engine and the tuning grid on it. The held-out file was not touched.

| Method (real dev file) | P1 | P2 | P3 | P4 | Urgent P / R | Flagged P / R / F1 | Top-20 | Benign at P1–P2 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Balanced | 3 | 59 | 36 | 302 | 0.55 / 0.52 | 0.55 / 0.82 / 0.66 | 0.60 | 28 |
| High-Sensitivity | 50 | 35 | 22 | 293 | 0.58 / 0.74 | 0.56 / 0.91 / 0.69 | 0.75 | 36 |
| Low-Noise | 0 | 25 | 55 | 320 | 0.68 / 0.26 | 0.57 / 0.70 / 0.63 | 0.75 | 8 |
| Baseline A (FIFO) | 0 | 0 | 400 | 0 | – / 0.00 | 0.17 / 1.00 / 0.28 | 0.35 | 0 |
| Baseline B (raw severity) | 3 | 10 | 101 | 286 | 0.85 / 0.17 | 0.39 / 0.68 / 0.50 | 0.75 | 2 |

What this shows:

- **The proposed method still beats both baselines on flagged F1** (0.66 vs 0.50 and 0.28) and on urgent recall (0.52 vs 0.17 and 0.00).
- **Its precision is much lower than on the generator data.** 28 benign alerts reach P2: 16 vulnerability scans, 5 patching logins, 4 typo logins and 3 backup transfers.
- **Re-tuning cannot fix this.** No point in the 972-setting grid meets the Balanced rule (no benign at P1–P2). The best point still lets 3 benign alerts through and drops urgent recall to 0.39. The best flagged F1 anywhere in the grid is 0.70.

The limit is in the signals, not the weights. These benign alerts look exactly like attacks unless the engine knows the scanner, the jump host and the backup destination. The engine was not changed after the profiles were frozen, so the held-out results stay valid. The fix is recorded as future work (Section 9) and raised with the team. The full grid on the real dev file is in `docs/tuning/realdev_recheck_2026-12-12.csv`.

## 9. Limitations and future work

- **Context-free rules.** An allowlist of approved scanners, jump hosts, maintenance windows and backup destinations would remove most of the false positives above without lowering recall.
- **Short windows.** A second, long window (for example distinct ports per source over 24 hours) would catch low-and-slow probes.
- **First alert of a pattern.** It scores low because the look-back window is still filling. Student 3's correlation softens this, because a case inherits the highest priority of its alerts.
- **Static IOC list.** A rare tool with an unlisted hash gets no IOC or MITRE points.
- **Synthetic data.** Real logs are noisier. Section 8 already shows that results fall when the data adds realistic benign look-alikes.

## 10. Reproducing the numbers

```bash
python -m soc_triage.triage data/synthetic/dev_alerts.json --profile all          # Table in Section 8
python -m soc_triage.triage.tuning data/synthetic/dev_alerts.json                # grid; stops with "no grid point meets the balanced rule"
python -m soc_triage.evaluate benchmark --allow-heldout ...                      # Student 5's held-out run (final evaluation only)
```
