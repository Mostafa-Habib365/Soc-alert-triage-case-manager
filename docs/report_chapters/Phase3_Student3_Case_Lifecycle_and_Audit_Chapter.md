# CN5010 Engineering Report Chapter — Case Lifecycle, Forensic Audit Integrity & Escalation Workflow

**Module:** CN5010 — Cyber Security (CyberOps) · Project P1: *SOC Alert Triage & Incident Case Manager*  
**Author:** Adham Mohamed Mostafa Azouz (`Azouz00` — Student 3)  
**Code Modules Covered:** `src/soc_triage/cases/case_manager.py`, `src/soc_triage/cases/correlation.py`, `src/soc_triage/ingest/`  
**Standards & Curriculum Mapping:** NIST SP 800-61 Rev. 3 (2025), NIST CSF 2.0, Cisco CyberOps (200-201 CBROPS), and UEL Learning Outcomes LO1–LO8.

---

## 1. Incident Case Lifecycle Design (NIST SP 800-61 Rev. 3 Alignment)

Raw SIEM alerts are noisy, fragmented, and unsuitable for direct incident-response governance. Our SOC Case Manager (`src/soc_triage/cases/case_manager.py`) translates prioritized detections into structured **Incident Cases** enforced by a strict state-transition graph aligned with **NIST SP 800-61 Rev. 3** (*Incident Response Recommendations and Considerations for Cybersecurity Risk Management*):

| SOC Case State | NIST SP 800-61r3 Alignment | Allowed Next States | Enforced Invariants (`case_manager.py` & `schema.sql`) |
| :--- | :--- | :--- | :--- |
| **`New`** | *Detect & Analyze (Initial Queue)* | `Triaged`, `False Positive` | Created with immutable UTC `created_at`; `closed_at` MUST be `NULL`. Cannot jump directly to `Investigating` or `Closed` (prevents skipped triage). |
| **`Triaged`** | *Prioritize & Scope* | `Investigating`, `Contained` (`Escalated`), `False Positive` | Analyst confirms scope, verifies MITRE ATT&CK kill-chain stages, and assigns responder (`assign_case`). |
| **`Investigating`** | *Deep-Dive Analysis* | `Contained` (`Escalated`), `Closed`, `False Positive` | Investigator links additional alerts (`link_alerts`), appends timestamped notes (`add_note`), and attaches SHA-256 verified evidence (`add_evidence`). |
| **`Contained`** *(alias: `Escalated`)* | *Contain, Eradicate & Escalate* | `Investigating`, `Closed` | Records offline containment recommendations and Tier-2 IR handoff notes via `escalate_case()` (never performs live network blocking per safety scope). |
| **`Closed`** / **`False Positive`** | *Post-Incident Closure & Tuning* | *(Terminal)* | Automatically stamps UTC `closed_at` (enforced by SQLite `CHECK ((status IN ('Closed','False Positive')) = (closed_at IS NOT NULL))`). |

Any illegal transition raises `InvalidTransition`, guaranteeing that both CLI scripts and the Streamlit dashboard obey disciplined SOC operating procedures.

---

## 2. Automated 15-Minute Alert-to-Case Correlation & Incident Timelines

To combat analyst alert fatigue, `correlate_alerts_to_cases()` (`src/soc_triage/cases/correlation.py`) aggregates related alerts into unified cases using **Disjoint-Set (Union-Find) connected components** over a configurable **15-minute sliding window**:

1. **Dual-Entity Pivoting (`host` OR `src_ip`):** Two flagged alerts occurring within 15 minutes are clustered whenever they share either a target `host` or an attacker `src_ip`. This links multi-stage intrusions (e.g., *Port Scan `T1046` $\rightarrow$ SSH Brute Force `T1110.001` $\rightarrow$ Malicious Execution `T1204.002`*) into a single case while keeping temporally separate incidents distinct.
2. **Peak Priority Inheritance & Ordered MITRE Kill-Chain:** Every correlated case inherits `max(severity)` (`critical`/`P1-Critical` through `low`/`P4-Low`) across its member alerts/detections and orders all associated MITRE ATT&CK techniques along the canonical kill chain (*Discovery $\rightarrow$ Initial Access $\rightarrow$ Execution $\rightarrow$ Credential Access $\rightarrow$ C2 $\rightarrow$ Exfiltration $\rightarrow$ Impact*).
3. **Idempotency:** Re-running correlation checks `_find_open_case_for_alerts()` so existing open cases are updated and upgraded in place rather than duplicated.
4. **Chronological Incident Timeline (`get_case_timeline`):** Merges linked alerts, rule detections, lifecycle transitions, forensic evidence, and analyst notes into a single strictly ordered (`timestamp ASC`) narrative powering Tab 2 of the Streamlit SOC workbench.

---

## 3. Forensic Audit Integrity & Analyst Escalation Governance

In real SOC operations, incident records frequently serve as legal or regulatory evidence. Our design enforces **chain-of-custody integrity** at both the Python and SQLite engine layers:

* **Database-Level Append-Only `audit_log`:** Every `create_case`, `change_status`, `assign_case`, `override_severity`, `link_alerts`, `add_note`, `add_evidence`, and `export_case` action appends a UTC-timestamped record to `audit_log`. Two SQLite engine triggers (`audit_log_no_update` and `audit_log_no_delete`) execute `RAISE(ABORT, 'audit_log is append-only')` on any `UPDATE` or `DELETE` attempt—verified directly by `pytest` (`sqlite3.IntegrityError`).
* **Mandatory Justification for Sensitive Overrides & Escalations:** Calling `override_severity()` or `escalate_case()` with a blank reason raises `CaseError`. Valid calls record the exact `old_value -> new_value` delta in `audit_log` alongside a timestamped `[Severity Override]` or `[ESCALATION -> Tier-2 IR]` note in `notes`.
* **Cryptographic Evidence Validation:** `add_evidence(..., kind='file')` rejects any file artifact lacking a valid 64-character hex SHA-256 digest (backed by a SQLite `CHECK` constraint), and `export_case()` supports reproducible `json`, `csv`, `md`, and `html` case exports logged as `action='export'`.

---

## 4. Mapping to UEL Module Learning Outcomes (LO1–LO8)

| UEL Outcome | Evidence Provided by Case Lifecycle, Correlation & Audit Implementation |
| :--- | :--- |
| **LO1 – Threats & Risks** | Maps multi-stage threats (`R001`–`R007`) into ordered MITRE ATT&CK kill-chain stages and peak severity priorities. |
| **LO2 – Security Culture** | Enforces NIST SP 800-61r3 triage discipline, mandatory override justifications, and strictly offline/synthetic ethical handling (`network_access: false`). |
| **LO3 – Attack Methods** | Correlates reconnaissance (`T1046`), credential access (`T1110.001`), execution (`T1204.002`), and exfiltration (`T1041`) into unified timelines. |
| **LO4 – Evaluate Threats & Risk** | Peak priority inheritance (`P1`–`P4`) and workload reduction (`97.67%` alert-to-case reduction on the 600-alert held-out set) focus analyst effort on high-risk cases. |
| **LO5 – Vulnerability / Defensive Reasoning** | Offline fault-injection testing (`quarantine` 8 reason codes) and tamper-resistance verification on `audit_log` triggers. |
| **LO6 – Assurance & Limitations** | Automated 44-test `pytest` suite (`ruff` clean) with documented boundary limits (e.g., low-and-slow evasion across > 15-minute windows). |
| **LO7 – Teamwork & Traceability** | Clear Git feature-branch PR history (`PR #7`, `PR #9`, `PR #10` by `Azouz00`) integrating cleanly with Farah's `schema.sql` & evaluator, Ziad's ingestion, Mostafa's triage profiles, and Ahmed's Streamlit UI. |
| **LO8 – Technical Reporting** | Structured engineering chapter, module API docs (`docs/case_management.md`), and multi-format forensic case reports (`md`/`html`/`json`/`csv`). |
