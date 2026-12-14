# Project Charter & Safety Scope

Owner: Farah · Status: Phase 1 (v1, draft for team sign-off) · Last updated: 2026-12-05

Project: **SOC Alert Triage & Incident Case Manager** (CN5010 Cyber Security / CyberOps, project bank P1).
This charter states the problem, scope, safety boundaries, research question and success criteria. The technical design is in [`architecture.md`](architecture.md), the detection rules and scoring are in [`triage_engine.md`](triage_engine.md), and the input fields are in [`data_dictionary.md`](data_dictionary.md). The related work is in [`literature_matrix.md`](literature_matrix.md), and reference numbers [n] below follow it.

---

## 1. Problem context

Security Operations Centres (SOCs) receive far more alerts than analysts can investigate. Practitioner studies report that most alerts are judged to be false positives, many of them "benign triggers" caused by legitimate activity, and that validating them by hand leads to burnout and desensitisation [4]. Simple queues order alerts by arrival time or by the sensor's own severity. A recent survey argues that severity alone is not enough and that prioritisation should combine several criteria [8], and human-AI teaming work calls for automation that explains itself and leaves the decision with the analyst [7].

Our app is a small, transparent, offline SOC workbench:

1. **Ingest** (Adham): reads synthetic alerts, validates them, and quarantines bad rows with a reason code.
2. **Detect** (Zeyad): runs seven explainable YAML rules (R001–R007), scores each hit and records why it fired.
3. **Correlate** (Zeyad): groups detections on the same host or user within 30 minutes into incident cases.
4. **Manage** (Mostafa): moves cases through a controlled lifecycle with notes, evidence and an append-only audit log, and exports case reports.
5. **Interface** (Ahmed): gives analysts a CLI and a Streamlit dashboard.

All five steps run on a validated configuration and SQLite schema (Farah). We then measure how well the system works against simple baselines (section 6).

## 2. Objectives

| # | Objective | Owner | Evidence |
| --- | --- | --- | --- |
| O1 | Validate every input row, and account for each one as either accepted or quarantined | Adham | `ingest/`, data dictionary, `tests/ingest/` |
| O2 | Detect the planted scenarios with explainable rules whose numbers live only in `config.yaml` | Zeyad | `detect/`, `rules/`, `tests/detect/` |
| O3 | Group related detections into cases without losing any malicious alert | Zeyad | `correlate()` + tests |
| O4 | Enforce the case lifecycle and keep an append-only audit trail | Mostafa | `cases/`, schema triggers |
| O5 | Let an analyst triage, search and export from a CLI and a dashboard | Ahmed | `cli/`, `app/` |
| O6 | Make every run reproducible: one seed, with the config SHA-256 and dataset SHA-256 stored in `runs` | Farah | `config.py`, `db/`, run manifest |
| O7 | Evaluate against baselines, and write the engineering report and IEEE paper from measured results only | Farah (lead), all | evaluation script, experiment log, `docs/paper/` |

## 3. Scope

**In scope**

- Offline processing of synthetic alerts from the five allowed sources (`auth`, `edr`, `firewall`, `proxy`, `dns`).
- The seven rules in `rules/`:
  - brute force (R001)
  - off-hours admin login (R002)
  - known-bad hash (R003)
  - rare process (R004)
  - impossible travel (R005)
  - port scan (R006)
  - exfiltration by z-score (R007)
- Scoring, correlation into cases, the case lifecycle, notes, evidence, search and export.
- Quantitative evaluation against the ground-truth columns `label` (`benign` / `malicious`) and `scenario`.

**Out of scope**

- Live capture, live SIEM feeds or any connection to a production system.
- Blocking, containment actions or any other active response. "Contained" is only a recorded case status.
- Machine-learning models trained on real SOC data.
- Any claim about real-world SOC performance. Results describe our synthetic data only.

## 4. Safety scope and ethical boundaries

These rules restate [CONTRIBUTING.md §6](../CONTRIBUTING.md) and the `safety` block in `config/config.yaml`. They apply to every commit, demo and report.

1. **Synthetic data only.** Data comes from our seeded generator or from instructor-provided offline files.
   - IP addresses come only from the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
   - Domains are only `example.com`, `example.org` or `*.test`.
   - File hashes are random hex in `data/ioc/fake_iocs.txt`, never real malware hashes.
2. **No live malicious activity.** No malware samples, no exploits, and no port scans or traffic aimed at any system.
3. **No network calls.** The app never resolves DNS or sends HTTP requests. The config loader refuses to start unless `safety.network_access` is `false`.
4. **No secrets.** The project needs no credentials, and none are ever committed.
5. **Reproducibility.** One seed (`project.seed: 42`) and a pinned `requirements.txt`. Every run records the config and dataset SHA-256.
6. **Research integrity.** No invented citations, datasets or results. Every number in the report and paper comes from a logged run. The rules never read the ground-truth columns, which are used only for evaluation.
7. **AI-use disclosure.** Any generative-AI help with code or prose is declared in the report and the paper under UEL policy. Each person must be able to explain their own module in the viva.

## 5. Framework alignment

### 5.1 Cisco CyberOps domains

| Domain | Where the project covers it |
| --- | --- |
| Security concepts | The threats behind the rules (credential attacks, malware execution, reconnaissance, exfiltration). Each rule file maps its threat to MITRE ATT&CK. |
| Security monitoring | Multi-source ingestion, validation, quarantine and the alert queue |
| Host-based analysis | `edr` events: rare process (R004) and known-bad hash (R003). `auth` events: R001, R002 and R005. |
| Network intrusion analysis | `firewall` port scan (R006) and `proxy` exfiltration (R007) |
| Security policies and procedures | Case lifecycle, notes, evidence with SHA-256, append-only audit log and case export |

### 5.2 NIST Cybersecurity Framework 2.0 [9]

| CSF 2.0 Category | Feature |
| --- | --- |
| DETECT – Continuous Monitoring (DE.CM) | Ingestion and validation of sensor alerts |
| DETECT – Adverse Event Analysis (DE.AE) | Rules, scoring, explanations and correlation |
| RESPOND – Incident Management (RS.MA) | Case creation, severity and lifecycle |
| RESPOND – Incident Analysis (RS.AN) | Case timeline, notes and evidence |
| RESPOND – Incident Response Reporting and Communication (RS.CO) | Case report export |

### 5.3 NIST SP 800-61 Rev. 3 [10]

SP 800-61r3 organises incident-response guidance around the CSF 2.0 Functions. Our case statuses map onto it as follows:

| Case status | SP 800-61r3 activity |
| --- | --- |
| New, Triaged | Adverse event analysis and incident declaration |
| Investigating | Incident analysis |
| Contained | Incident mitigation (recorded only, never carried out) |
| Closed, False Positive | Documented outcome |

Recovery is out of scope.

### 5.4 MITRE ATT&CK

Each rule file carries an ATT&CK tactic and, where one fits, a technique. For example, R001 maps to T1110.001, R005 to T1078 and R006 to T1046. ATT&CK is used only as a defensive labelling vocabulary.

## 6. Research question and hypotheses

**Research question (RQ).** On seeded synthetic SOC telemetry:

- How accurately do transparent, configuration-driven detection rules with explainable scoring identify malicious activity?
- By how much does correlating detections into cases reduce analyst workload compared with simple baselines, without losing malicious alerts?

**Sub-questions**

- **RQ1 (detection quality):** What precision, recall and F1 do the rules achieve per alert against `alerts.label`, both overall and per planted scenario?
- **RQ2 (queue quality):** Does ranking by score put malicious alerts earlier in the analyst queue than arrival order (FIFO)?
- **RQ3 (workload):** How many items does an analyst have to open when work is grouped into cases? We compare this with one item per alert and with one item per detection. We also check whether any malicious alert ends up outside every case.
- **RQ4 (sensitivity):** How do precision and recall change as key thresholds in `config.yaml` change, for example `brute_force.failed_logins`, `exfiltration.zscore` and `correlation.window_minutes`?

**Baselines**

| ID | Baseline | Used for |
| --- | --- | --- |
| B0 | **FIFO, no detection.** The analyst reviews every alert in arrival order. | RQ2, RQ3 |
| B1 | **Severity-only ranking.** Detections are ordered by `severity_base` alone, without weight, asset criticality or repeat factor. | RQ2 |
| B2 | **No correlation.** Each detection becomes its own case. | RQ3 |

**Hypotheses.** These are tested on the evaluation dataset only. Before the first evaluation run, the team agrees the pass thresholds and records them in the experiment log.

| ID | Hypothesis | Null hypothesis | Metric |
| --- | --- | --- | --- |
| H1 | The rule set detects malicious alerts with high recall and precision, and detects every planted scenario | At least one scenario is missed, or precision or recall falls below the agreed threshold | Precision, recall, F1, per-scenario hit rate |
| H2 | Ranking by score places malicious alerts earlier in the queue than FIFO (B0) | Malicious alerts are not placed earlier | Precision@k, recall@k, mean rank of malicious alerts |
| H3 | Correlation reduces the number of items an analyst sees compared with B0 and B2, and leaves no malicious alert outside a case | There is no reduction, or a malicious alert is left outside every case | Reduction ratio, malicious-alert coverage |
| H4 | Results stay stable when thresholds change slightly around the configured values | Small threshold changes cause large swings | Precision and recall across a threshold sweep |

**Note on B1.** All rule weights are currently 1.0, and asset criticality defaults to 1.0 because there is no asset inventory yet. Until that changes, the score differs from severity-only ranking only by the repeat factor, so the comparison with B1 will show little difference. The team can either add an asset-criticality table or report B1 honestly as nearly equivalent.

## 7. Threats to validity (known up front)

- **Circularity.** The generator plants scenarios designed to match the rules, so high recall on the same data is expected by construction. Mitigations:
  - Freeze the rule thresholds before evaluating.
  - Generate a separate **evaluation dataset** with a different seed and more benign background (`--benign-count`).
  - Add benign "near-miss" cases that fall just under each threshold.
  - Tune only on the default seed-42 dataset.
- **Small sample.** The current seed-42 dataset has 216 alerts (36 malicious, 180 benign), and some scenarios have only one or two alerts. Report the counts next to every percentage.
- **External validity.** Synthetic data is cleaner than real logs, as `architecture.md` §8 already notes.
- **Baseline strength.** B0, B1 and B2 are deliberately simple. We do not claim to beat published systems that we did not run on the same data.

## 8. Milestones

| Phase | Dates (2026) | Gate |
| --- | --- | --- |
| Phase 1 – Foundations | 22 Nov – 4 Dec | Schema, config, workflow, ingestion, rule design, charter, literature matrix |
| Phase 2 – Implementation and testing | 5 – 11 Dec | Detection and correlation code, case management, CLI/dashboard, tests, evaluation script, experiment log |
| Phase 3 – Evaluation and writing | 12 – 18 Dec | Results, charts, FP/FN analysis, engineering report, IEEE paper, clean-environment check, viva rehearsal |
| Submission | Proposed 1 Jan 2027, 23:59 Cairo time | To be confirmed by the module team |

## 9. Team

| Person | Module | Report and paper sections (proposed) |
| --- | --- | --- |
| Farah (lead) | Database, config, pipeline, evaluation | Charter, literature review, methodology, results |
| Adham | Ingestion | Data and data dictionary |
| Zeyad | Detection and correlation | Detection logic and scoring |
| Mostafa | Case management | Case workflow, audit and evidence |
| Ahmed | CLI and dashboard | Interface and user guide |

The report and paper assignments are a proposal, to be confirmed at the next sync.

## 10. Success criteria

- The app installs and runs in a clean environment by following the README.
- Every number in the report and paper is backed by a logged run, and every citation has been checked.
- Each person can demo and explain their own module.
- Hypotheses are reported honestly, including any that are not supported.

## 11. Sign-off

| Name | Date | Agreed |
| --- | --- | --- |
| Farah | | ☐ |
| Adham | | ☐ |
| Zeyad | | ☐ |
| Mostafa | | ☐ |
| Ahmed | | ☐ |
| Supervisor | | ☐ |
