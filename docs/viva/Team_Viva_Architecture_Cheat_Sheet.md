# Team Viva Architecture Cheat-Sheet (1 page)

CN5010 SOC Alert Triage & Case Manager · prepared by Mostafa (Student 2) · offline, synthetic data only

```
 alert file (CSV/JSON)
        │
 [1] INGEST  Ziad ──► alerts table          bad rows ─► quarantine (reason code)
        │   ingest_file / ingest_batch, validator, dedupe on alert_id
        ▼
 [2] TRIAGE  Mostafa ─► score 0–100, P1–P4, rationale, components, rank
        │   score_alerts(alerts, profile)  ·  run_method("proposed"|"fifo"|"raw_severity")
        ▼
 [3] CORRELATE + CASES  Azoz ─► cases, case_alerts, notes, audit_log
        │   correlate_alerts_to_cases (same host or src_ip, 15 min) · change_status · override_severity
        ▼
 [4] DASHBOARD  Ahmed  (Streamlit, 4 tabs; calls the modules, never writes SQL itself)
        │   Alert Queue + Score Inspector · Incident Cases + Kill Chain · Case Editor · Quarantine & Benchmarks
        ▼
 [5] EVALUATE + REPORT  Farah ─► metrics CSV, run manifest, case reports (MD/HTML)
            evaluate_heldout · sensitivity_analysis · export_case_report
```

| # | Module (owner) | Takes in | Gives out | Key rule to remember |
| --- | --- | --- | --- | --- |
| 1 | Ingest (Ziad, Student 1) | CSV/JSON alert files | validated rows in `alerts`; rejects in `quarantine` with a reason code and counts | a bad row never crashes the run and is never scored |
| 2 | Triage (Mostafa, Student 2) | alert dicts | score = min(100, Σ level × budget) over severity, asset, IOC, burst and MITRE; priority P1 ≥ 80, P2 ≥ 60, P3 ≥ 40; one-sentence rationale | IOC and exfiltration are never below P2, ransomware is always P1; the burst only looks back in time; never reads `label` |
| 3 | Cases (Azoz, Student 3) | scored alerts | cases grouped by shared host or src_ip within 15 min; the case takes its alerts' peak priority; kill-chain stages; timeline | lifecycle New → Triaged → Investigating → Escalated → Closed; every change goes to the append-only audit trail |
| 4 | Dashboard (Ahmed, Student 4) | the module functions | queue, score bars, case timeline, editor, quarantine view | the UI holds no business logic: the same functions run from the CLI and the tests |
| 5 | Evaluator (Farah, Student 5) | ground truth split off from the alerts + every method's output | precision/recall/F1 per tier, macro-F1, Top-20 Critical Recall, alert-to-case reduction, consistency; manifest with SHA-256 of data and config | the held-out file is evaluated once with frozen settings; tuning refuses any file named `heldout` |

**The contracts that tie it together.**
- Every triage result has the same keys: `alert_id`, `method`, `score`, `priority`, `priority_label`, `severity`, `mitre_technique`, `components`, `rationale` and `rank`. Cases, the dashboard and the evaluator all read these keys, never the engine's internals.
- Only the owning module writes to its tables.
- `config/config.yaml` holds every threshold. Its hash goes into each run manifest, so any number traces back to the exact settings.

**Headline numbers** (Farah, stand-in held-out set, 600 alerts). Say "stand-in" if asked:

| Method | Flagged F1 | Macro-F1 | Urgent P / R | Top-20 | Reduction |
| --- | --- | --- | --- | --- | --- |
| Balanced | 0.835 | 0.912 | 0.966 / 0.778 | 0.950 | 97.7% |
| Raw severity | – | 0.638 | – | – | – |
| FIFO | – | 0.057 | – | – | – |

**Likely viva questions, one-line answers.**
- *Why not machine learning?* Every score must be explainable and recomputable by hand. With 36–66 attacks per set, a model would overfit.
- *Why do the budgets sum to more than 100?* So that one signal alone rarely reaches P1, while two or three agreeing signals do.
- *How do you avoid tuning on the test set?* The tuning tool refuses held-out files, and the profiles were frozen before Farah's run.
- *Biggest weakness?* Benign look-alikes (authorised scanners, patching, backups) score like attacks; on the real dev file 28 reach P2. The fix is an allowlist, not new weights.
- *What happens to a malformed alert?* It goes to quarantine with a reason, the run continues, and the count shows on Tab 4.
- *Why does FIFO show a high alert-to-case reduction at long windows?* It flags everything, so a long window merges unrelated alerts. The metric only means something next to precision.
