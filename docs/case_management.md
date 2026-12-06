# Case Management & Correlation Module (`soc_triage.cases`)

Owner: Adham / Azoz (Student 3) · Status: Phase 1 & Phase 2 Complete · Schema version: 1

Implements incident case persistence, lifecycle state-machine enforcement, 15-minute sliding-window alert-to-case correlation, MITRE ATT&CK kill-chain stage aggregation, chronological per-case timelines, SOC escalation workflows, evidence management, search, and multi-format case export.

---

## 1. Phase 1: Lifecycle State Machine & Tamper-Evident Audit Trail

- **Canonical states (`cases.status`):** `New`, `Triaged`, `Investigating`, `Contained` *(accepts `"Escalated"` alias)*, `Closed`, and `False Positive`.
- **Allowed transitions:**
  - `New` $\rightarrow$ `Triaged` | `False Positive`
  - `Triaged` $\rightarrow$ `Investigating` | `Contained` (`Escalated`) | `False Positive`
  - `Investigating` $\rightarrow$ `Contained` (`Escalated`) | `Closed` | `False Positive`
  - `Contained` $\rightarrow$ `Investigating` | `Closed`
  - `Closed` and `False Positive` automatically stamp `closed_at` (UTC ISO-8601) while keeping `created_at` immutable.
- **Forensic Audit Integrity:** Every case creation, link, status transition, analyst assignment, justified severity override, note, evidence attachment, and export appends an immutable record to `audit_log` (protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers).

---

## 2. Phase 2: Sliding-Window Correlation, Kill-Chain & Incident Timeline

### 2.1 `correlate_alerts_to_cases(conn, *, window_minutes=15.0, min_severity="medium", ...)`
- Clusters suspicious/detected alerts sharing **`host` OR `src_ip`** within a **15-minute sliding window** using disjoint-set connected components.
- **Peak Priority Inheritance:** Each case automatically inherits the highest severity (`critical` / `P1-Critical` down to `low` / `P4-Low`) across its member alerts and rule detections.
- **MITRE Kill-Chain Stage Aggregation (`get_case_kill_chain`):** Maps member techniques (`T1046`, `T1078`, `T1204.002`, `T1110.001`, `T1071`, `T1041`, `T1486`) to ordered kill-chain stages (*Discovery & Reconnaissance $\rightarrow$ Initial Access $\rightarrow$ Execution $\rightarrow$ Credential Access $\rightarrow$ Command & Control $\rightarrow$ Exfiltration $\rightarrow$ Impact*).
- **Idempotent Re-runs:** If any alert in a group already belongs to an open case, new alerts merge into that existing case without creating duplicates.

### 2.2 `get_case_timeline(conn, case_id)` (For Streamlit Tab 2)
- Returns a strictly chronological (`timestamp ASC`) list of events merging linked `alerts`, `detections`, `audit_log` lifecycle/assignment changes, `evidence`, and analyst `notes`.

### 2.3 `escalate_case(conn, case_id, actor, escalation_note, *, target_tier="Tier-2 IR", ...)`
- Validates a mandatory escalation note, optionally elevates priority with logged audit justification, transitions the case to `Contained (Escalated)`, and assigns the escalation responder.
