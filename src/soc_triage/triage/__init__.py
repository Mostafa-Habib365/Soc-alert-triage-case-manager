"""Triage: explainable composite score -> P1..P4, plus Baseline A (FIFO) and Baseline B (raw severity).

Owner: Mostafa (Student 2). See docs/triage_engine.md.
"""

from soc_triage.triage.store import save_verdicts
from soc_triage.triage.triage_engine import (
    PRIORITY_LABELS,
    TriageContext,
    TriageError,
    baseline_fifo,
    baseline_raw_severity,
    baseline_raw_severity_all,
    build_context,
    run_method,
    score_alert,
    score_alerts,
)

__all__ = [
    "PRIORITY_LABELS",
    "TriageContext",
    "TriageError",
    "baseline_fifo",
    "baseline_raw_severity",
    "baseline_raw_severity_all",
    "build_context",
    "run_method",
    "save_verdicts",
    "score_alert",
    "score_alerts",
]
