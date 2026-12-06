"""Case management: lifecycle, correlation, timeline, audit log, evidence, search, export.

Owner: Adham / Azoz (Student 3 — Phases 1 & 2)
"""

from soc_triage.cases.case_manager import (
    ALLOWED_TRANSITIONS,
    CANONICAL_STATUSES,
    CaseError,
    CaseManager,
    CaseNotFoundError,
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
    normalise_severity,
    normalise_status,
    override_severity,
    search,
)
from soc_triage.cases.correlation import (
    TECHNIQUE_TO_KILL_CHAIN,
    aggregate_kill_chain,
    correlate_alerts_to_cases,
    escalate_case,
    get_case_kill_chain,
    get_case_timeline,
)

__all__ = [
    "ALLOWED_TRANSITIONS",
    "CANONICAL_STATUSES",
    "CaseError",
    "CaseManager",
    "CaseNotFoundError",
    "InvalidTransition",
    "TECHNIQUE_TO_KILL_CHAIN",
    "add_evidence",
    "add_note",
    "aggregate_kill_chain",
    "assign_case",
    "change_status",
    "correlate_alerts_to_cases",
    "create_case",
    "escalate_case",
    "export_case",
    "get_case",
    "get_case_audit_log",
    "get_case_kill_chain",
    "get_case_timeline",
    "link_alerts",
    "list_cases",
    "normalise_severity",
    "normalise_status",
    "override_severity",
    "search",
]
