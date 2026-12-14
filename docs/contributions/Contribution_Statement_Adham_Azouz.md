# Individual Contribution Statement — CN5010 Cyber Security (CyberOps)

* **Student Name:** Adham Mohamed Mostafa Azouz
* **GitHub Account:** `Azouz00` (`adhamazoz555@gmail.com`)
* **Assigned Track:** Student 3 — *Case Management, Alert Correlation, Audit Integrity & Ingestion Foundations*
* **Project:** P1 — SOC Alert Triage and Incident Case Manager (`Mostafa-Habib365/Soc-alert-triage-case-manager`)

---

## Verified Code & Documentation Contributions (Backed by Git Commit History)

1. **Ingestion, Validation & Seeded Synthetic Generator (`PR #7`, commit `6966c50` — merged to `main`):**
   * Authored `src/soc_triage/ingest/validator.py`, `loader.py`, `generator.py`, `__init__.py`, and `__main__.py`.
   * Implemented Farah's `ingest_file(conn, path, cfg, run_id) -> IngestResult` contract handling CSV, JSON, and JSONL with all 8 `quarantine` reason codes (`MISSING_FIELD`, `BAD_TYPE`, `BAD_IP`, `BAD_TIMESTAMP`, `BAD_ENUM`, `DUPLICATE_ID`, `OVERSIZE`, `PARSE_ERROR`) and zero silent drops.
   * Built the deterministic RFC-5737-compliant synthetic dataset generator (`data/synthetic/`) covering benign telemetry and attack scenarios `R001`–`R007`, authored `docs/data_dictionary.md`, and wrote `tests/ingest/test_ingest.py`.
2. **Incident Case Manager & State Machine (`PR #9`, commit `2316c9c` — merged to `main`):**
   * Authored `src/soc_triage/cases/case_manager.py`, `__init__.py`, `__main__.py`, `docs/case_management.md`, and `tests/cases/test_case_manager.py`.
   * Implemented the NIST SP 800-61r3 case lifecycle state machine (`New -> Triaged -> Investigating -> Contained/Escalated -> Closed` + `False Positive`), justified severity overrides, analyst assignment, SHA-256 evidence validation, search, multi-format case exports (`csv`/`json`/`md`/`html`), and verified SQLite `audit_log` immutability triggers.
3. **15-Minute Alert-to-Case Correlation, MITRE Kill-Chain & Timeline (`PR #10`, commit `f8b9f22` — merged to `main`):**
   * Authored `src/soc_triage/cases/correlation.py` and `tests/cases/test_correlation_and_timeline.py` (`44/44 pytest` passing, `ruff check .` clean).
   * Implemented Union-Find 15-minute `host`/`src_ip` correlation (`correlate_alerts_to_cases()`), peak priority inheritance, ordered MITRE ATT&CK kill-chain stage aggregation (`get_case_kill_chain`), chronological per-case timelines (`get_case_timeline`), and `escalate_case()`.
4. **Phase 3 Engineering Report & IEEE Research Paper Writing:**
   * Authored the Engineering Report chapter on *Case Lifecycle, Forensic Audit Integrity & Escalation Workflow (NIST SP 800-61r3, LO1–LO8)*.
   * Authored the IEEE Research Paper *Discussion, Limitations & Threats to Validity* section grounded directly in the team's held-out evaluation CSVs (`heldout_metrics_2026-12-10.csv` & `heldout_per_scenario_2026-12-10.csv`).

## Viva Code-Ownership & Integrity Declaration
I confirm that I understand, tested, and can explain line-by-line all code committed under my GitHub identity (`Azouz00`), that all datasets used are 100% synthetic and offline, and that AI assistance (Antigravity / Gemini) was used strictly for drafting, test structuring, and documentation formatting with full personal verification.
