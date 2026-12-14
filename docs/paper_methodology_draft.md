# Paper: Section 3, Methodology (draft v1)

Owner: Farah (Student 5) · CN5010 Phase 2 · 10 Dec 2026 · Status: draft for team review

This replaces the TODO placeholders under "Methodology" in `paper/paper_draft.docx`. It describes the system the
team actually built on `main` and `Mostafa-Phase-2` (composite triage engine, two baselines, 15-minute
correlation). Each owner should check their subsection. Citation numbers follow the paper's reference list.

> **Alignment note for Phase 3.** The Introduction and RQ in the current paper draft still describe "seven YAML
> detection rules (R001–R007)". The method evaluated here is Mostafa's composite triage score; the R001–R007 rule
> engine is on Zeyad's unmerged branch. The Introduction, RQ wording and contributions should be updated to match
> before submission.

---

## 3.1 System architecture

The system is an offline Python 3.11+ application over a local SQLite database (Fig. 1, from
`docs/architecture.md`). Alerts flow through five stages: (i) **ingestion**, which parses CSV or JSON, validates
every field against the data dictionary and moves malformed or duplicate rows to a quarantine table with a reason
code; (ii) **triage**, which gives each alert an explainable composite score and a priority from P1-Critical to
P4-Low; (iii) **correlation**, which groups related flagged alerts into incident cases; (iv) **case management**,
which enforces a controlled lifecycle with notes, evidence and an append-only audit log; and (v) **evaluation and
export**, which benchmarks the triage methods and exports forensic case reports. Analysts use a Streamlit dashboard.
Every threshold and weight is read from one validated configuration file, and no component makes network calls.

## 3.2 Synthetic dataset

All data are synthetic and generated offline by a seeded generator. Benign background events are drawn from five
sources (authentication, endpoint detection and response, firewall, web proxy and DNS) on six hosts and six users.
Six attack scenarios, 36 alerts in total, are planted on top: a brute-force burst of seven failed logins, an
off-hours administrator login, execution of a file whose hash is on a fake indicator list, an impossible-travel
login pair, a 24-port scan and a large outbound transfer. IP addresses come only from the RFC 5737 documentation
ranges and file hashes are random. Each alert carries a ground-truth `label` (benign or malicious) and a `scenario`
name, which are used only for evaluation.

The triage profiles were tuned on a 400-alert development set (seed 42). The evaluation uses a separate held-out set
of 600 alerts (564 benign, 36 malicious) generated with seed 2026, which was not used during tuning.
[TODO Ziad: replace with the final `heldout_test_alerts.json` description once it is pushed.]

## 3.3 Triage engine and baselines

**Proposed engine.** Each alert receives five component levels between 0 and 1: raw sensor severity, asset
criticality, indicator-of-compromise (IOC) confidence, burst frequency (same event type from the same entity in a
look-back window) and the weight of the MITRE ATT&CK technique [8] the alert maps to. Each level is multiplied by a
point budget, and the score is the sum, capped at 100. Scores of at least 80, 60 and 40 map to P1, P2 and P3, and
lower scores to P4. Floors keep IOC matches and exfiltration at P2 or above and ransomware at P1. Every component's
points are written into a one-sentence rationale, so an analyst can see why an alert received its priority. Three
profiles were selected from a 972-point grid on the development set with fixed written rules: *Balanced* (no benign
alert at P1–P2, best mean of urgent and flagged F1), *High-Sensitivity* (at most 2% of benign alerts at P1–P2,
highest urgent recall) and *Low-Noise* (no benign alert above P4, highest flagged recall). [TODO Mostafa: check.]

**Baseline A (FIFO).** Alerts are reviewed in arrival order and all receive the same priority (P3), which reflects a
queue with no triage signal.

**Baseline B (raw severity).** Each alert's priority is its sensor severity alone (critical P1, high P2, medium P3,
low P4), ignoring asset, IOC, burst and technique context. This reflects the severity-ordered queues criticised in
[2], [4].

## 3.4 Alert-to-case correlation

Flagged alerts that share a host or a source IP within a 15-minute sliding window are merged into one incident case
using a union-find structure. A case inherits the peak priority of its alerts and the ordered set of ATT&CK
kill-chain stages they map to, and its timeline lists alerts, detections, notes, evidence and status changes in
time order. Case statuses follow NIST SP 800-61r3 [10]. [TODO Azoz: check.]

## 3.5 Evaluation design

**Isolation of ground truth.** Before any method runs, `label`, `scenario` and the raw source line are removed from
every alert; labels are joined back only to compute metrics. For the case metrics, a fresh database is built for
each method containing only the alerts that method flagged, without ground truth, each with its triage verdict
stored as a detection.

**Tiers.** An alert is *flagged* when it is given P1–P3 (it needs an analyst) and *urgent* when it is given P1–P2.
Positives are alerts labelled malicious.

**Metrics.** For each method we report, at both tiers, precision, recall and F1 for the malicious class and
macro-F1 (the mean of the malicious-class and benign-class F1). Queue quality is measured by Top-20 Critical Recall
(the share of the first 20 queue positions held by attacks, divided by min(20, number of attacks)) and by the mean
queue rank of the malicious alerts. Workload is measured by the alert-to-case reduction, 1 − cases ÷ input alerts,
reported together with the number of benign-only cases, the largest case and *malicious coverage*, the share of
attacks that fall inside some case. Triage consistency is the share of alerts whose priority and score are identical
across five re-runs on randomly shuffled input. Per-scenario hit rates show which attack types each method detects.
Precision, recall and F1 are used because every alert has a meaningful binary label, as the assessment plan
requires.

**Procedure.** Profiles and thresholds were frozen before the held-out run. All five methods (three profiles and
two baselines) are evaluated on the same 600 alerts. A robustness check repeats the benchmark on four further
generator seeds (2027–2030) and reports mean ± standard deviation.

**Reproducibility.** Every run records the dataset and configuration SHA-256, the git commit, the Python and package
versions, the seed and all evaluation parameters in a run manifest and in the project experiment log, and writes the
metrics as CSV. One command regenerates the held-out set and one reruns the benchmark. The full pipeline runs in
under one second on a laptop.

**Ethics.** No real logs, personal data, malware or network activity were used. Containment is recorded as a case
status and never carried out.

## 3.6 Threats to validity identified while designing the evaluation

- **Repeated attack templates.** The generator plants the same 36 attacks for every seed; only benign traffic
  varies. The held-out set therefore tests false positives on unseen benign traffic but not detection of unseen
  attacks, and attack recall has no variance across seeds.
- **Circularity.** The scenarios and the scoring rules were designed by the same team, so high recall is partly
  expected by construction.
- **Small positive class.** 36 attacks, 24 of them from one port scan; each percentage is reported with its counts.
- **Correlation inflates reduction.** Merging many alerts into a few large cases lowers the case count without
  helping an analyst, so reduction is always reported with case sizes and coverage.
