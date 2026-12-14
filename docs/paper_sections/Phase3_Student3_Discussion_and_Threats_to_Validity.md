# IEEE Research Paper Section — Discussion, Limitations & Threats to Validity

**Module:** CN5010 — Cyber Security (CyberOps) · Project P1: *SOC Alert Triage & Incident Case Manager*  
**Author:** Adham Mohamed Mostafa Azouz (`Azouz00` — Student 3)  
**Data Provenance:** All quantitative figures below are drawn directly from the frozen held-out benchmark (`docs/results/heldout_metrics_2026-12-10.csv` & `docs/results/heldout_per_scenario_2026-12-10.csv`, $N = 600$ synthetic alerts: $36$ malicious across $6$ attack scenarios, $564$ benign; deterministic seed `2026`).

---

## V. Discussion

### A. Interpretation of Held-Out Benchmark Findings
The held-out evaluation demonstrates that combining transparent, context-aware MITRE ATT&CK scoring with 15-minute sliding-window alert-to-case correlation delivers substantial gains over both naive triage baselines without sacrificing speed or determinism:

1. **Superior Prioritisation Over Baselines:** Under the default `balanced` profile, our proposed system achieves **0.8354 Flagged F1** (**0.9119 Macro-F1**, Precision `0.7674`, Recall `0.9167`) and **0.95 (95%) Top-20 Critical Recall**, pushing the mean rank of malicious alerts from **303.83** under Baseline A (FIFO) and **273.78** under Baseline B (raw sensor severity) down to **37.14**. Baseline A achieves 1.0 recall only by flagging all 600 alerts (`0.06` precision, `0.0` Top-20 recall), creating severe alert fatigue and an unworkable 212-alert mega-case. Conversely, Baseline B relies solely on raw sensor severity and detects only **1 of 6 attack scenarios** (`R001_brute_force`, Recall `0.1944`), completely missing stealthier contextual threats such as off-hours admin access (`R002`), rare/IOC execution (`R003`/`R004`), impossible travel (`R005`), port scans (`R006`), and z-score exfiltration (`R007`).
2. **Workload Reduction and Operational Explainability:** Across all 600 held-out alerts, the `balanced` profile compresses 43 flagged alerts into **14 correlated cases** (**97.67% alert-to-case workload reduction**, mean case size `3.07`, `6/6` attack scenarios covered) in **19.11 ms** with **1.00 triage consistency** (identical outputs across repeated runs). Every detection and case summary preserves human-readable scoring rationales and ordered MITRE kill-chain stages, directly supporting Tier-1 analyst triage and auditability.

### B. Precision–Recall Trade-Offs Across Tuned Profiles
Comparing our three pre-frozen configuration profiles highlights the classic SOC sensitivity trade-off:

| Profile | Flagged Precision | Flagged Recall | Urgent (`P1/P2`) F1 | Scenarios Detected | Total Cases (Benign-Only) | Operational Trade-Off |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`balanced`** *(recommended)* | `0.7674` | `0.9167` | **`0.8615`** | **`6 / 6`** | `14` (`8` benign) | Best equilibrium between high critical recall (`0.95` Top-20) and manageable analyst queue. |
| **`high_sensitivity`** | `0.2906` | **`0.9444`** | `0.8421` | **`6 / 6`** | `42` (`36` benign) | Captures 1 extra malicious alert (`34/36`) and boosts Urgent Recall (`0.8889`), but increases false positives 8.3$\times$ (`83 FP`) and triples case volume. |
| **`low_noise`** | **`0.8158`** | `0.8611` | `0.3182` | `5 / 6` | `11` (`6` benign) | Lowest false-positive count (`7 FP`, `98.17%` reduction), but **completely misses `R002_off_hours_admin`** and collapses Urgent Recall to `0.1944`. |

This empirical curve confirms that threshold selection is not purely technical—it reflects organizational risk appetite (e.g., high-security environments tolerating `high_sensitivity` triage cost vs. resource-constrained SOCs adopting `balanced`).

### C. Per-Scenario Failure & Miss Analysis
Inspecting `heldout_per_scenario_2026-12-10.csv` explains why even the `balanced` profile records 3 false negatives (`33/36` alert recall) while still detecting `6/6` scenarios at the incident level:
* **`R005_impossible_travel` (`0.50` alert hit rate; `1/2` alerts flagged):** Impossible travel is inherently a two-event relational anomaly—the initial home-country login (`EG`) is indistinguishable from benign traffic until the second login from a distant country (`US`) arrives 12 minutes later. Flagging only the second alert is therefore expected operational behaviour, not a missed intrusion.
* **`R006_port_scan` (`0.9167` alert hit rate; `22/24` alerts flagged):** Early connection probes before the sliding window crosses the `distinct_ports` threshold remain below trigger until the scan burst manifests.

---

## VI. Limitations & Threats to Validity

In accordance with rigorous scientific reporting, four principal limitations and threats to validity bound our conclusions:

1. **External Validity (Synthetic-to-Production Transferability):** All experiments used deterministically seeded synthetic datasets (`seed=2026`, RFC 5737 IPs) to satisfy ethical and offline-safety constraints. Synthetic telemetry exhibits cleaner schemas, tighter host baselines, and lower background entropy than live enterprise SOC streams (which contain noisy vulnerability scanners, VPN travel false positives, and dynamic NAT pools). Consequently, absolute precision and F1 scores on production networks would likely be lower than `0.8354` without site-specific allowlisting and baseline recalibration.
2. **Internal Validity (Threshold & Window Evasion):** Both our rule engine (`R001`, `R006`, `R007`) and 15-minute `correlate_alerts_to_cases()` window rely on explicit time and frequency bounds. A patient adversary conducting "low-and-slow" password spraying (e.g., 1 attempt per 20 minutes) or splitting exfiltration into small steady transfers can evade both threshold detection and 15-minute correlation windows.
3. **Construct Validity (Offline Workload Proxies):** Alert-to-case workload reduction (`97.67%`) and Top-20 Critical Recall (`0.95`) are objective computational proxies for analyst efficiency, but this study did not measure live human SOC analyst Mean Time to Triage (MTTT) in a controlled user trial.
4. **Architectural Scalability (Single-Writer SQLite):** SQLite provides zero-configuration reproducibility and engine-enforced append-only `audit_log` triggers ideal for single-analyst or small-team evaluation, but its single-writer locking model does not scale to high-throughput multi-analyst enterprise SOCs without migrating to a concurrent store such as PostgreSQL or OpenSearch.

### Future Work
Future iterations should evaluate this explainable rule-and-correlation core on sanitized public benchmark corpora (e.g., CIC-IDS / UNSW-NB15 adapted to unified alert schemas), introduce adaptive per-host rolling baselines to counter low-and-slow drift, and explore a **hybrid explainable architecture** combining deterministic MITRE rules with lightweight unsupervised anomaly scoring for novel techniques.
