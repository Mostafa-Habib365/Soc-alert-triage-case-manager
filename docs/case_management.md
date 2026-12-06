# Case Management Module (`soc_triage.cases`)

Owner: Adham / Azoz (Student 3) · Status: Phase 1 Complete · Schema version: 1

Implements incident case persistence, lifecycle state-machine enforcement, analyst notes, forensic evidence attachment, search, multi-format case export, and append-only audit logging over `src/soc_triage/db/schema.sql`.

---

## 1. Lifecycle State Machine

Aligned with `docs/architecture.md` §7, NIST SP 800-61 Rev. 3, and the team checklist:

- **Canonical states in `cases.status`:** `New`, `Triaged`, `Investigating`, `Contained` *(also accepts `"Escalated"` as a domain alias)*, `Closed`, and `False Positive`.
- **Allowed transitions:**
  - `New` $\rightarrow$ `Triaged` | `False Positive`
  - `Triaged` $\rightarrow$ `Investigating` | `Contained` (`Escalated`) | `False Positive`
  - `Investigating` $\rightarrow$ `Contained` (`Escalated`) | `Closed` | `False Positive`
  - `Contained` $\rightarrow$ `Investigating` | `Closed`
  - `Closed` and `False Positive` are terminal states (`closed_at` is automatically populated in UTC ISO-8601 format, satisfying `schema.sql`'s `CHECK` constraint).
- Any illegal jump (e.g. `New` $\rightarrow$ `Closed` skipping triage) raises `InvalidTransition`.

---

## 2. Public API Summary (`soc_triage.cases`)

```python
from soc_triage.cases import (
    InvalidTransition,
    add_evidence,
    add_note,
    assign_case,
    change_status,
    create_case,
    export_case,
    get_case,
    get_case_audit_log,
    link_alerts,
    list_cases,
    override_severity,
    search,
)
```

- **Forensic Audit Guarantee:** Every `create_case`, `change_status`, `assign_case`, `override_severity`, `link_alerts`, `add_note`, `add_evidence`, and `export_case` call writes an immutable record to `audit_log` (protected at the SQLite engine level by `audit_log_no_update` and `audit_log_no_delete` triggers).
- **Phase 2 Next Step:** Automated sliding-window `correlate_alerts_to_cases()` and per-case kill-chain timeline helpers.
