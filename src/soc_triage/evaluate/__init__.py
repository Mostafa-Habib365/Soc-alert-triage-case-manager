"""Evaluation and case-report export: held-out benchmark + forensic case reports.

Owner: Farah (Student 5). See docs/evaluation.md.
"""

from soc_triage.evaluate.evaluator_exporter import (
    METRIC_COLUMNS,
    PREDICTION_COLUMNS,
    SENSITIVITY_COLUMNS,
    EvaluationError,
    build_case_report,
    evaluate_heldout,
    export_all_case_reports,
    export_case_report,
    sensitivity_analysis,
    split_ground_truth,
    tier_metrics,
    top_k_critical_recall,
    triage_consistency,
)

__all__ = [
    "METRIC_COLUMNS",
    "PREDICTION_COLUMNS",
    "SENSITIVITY_COLUMNS",
    "EvaluationError",
    "build_case_report",
    "evaluate_heldout",
    "export_all_case_reports",
    "export_case_report",
    "sensitivity_analysis",
    "split_ground_truth",
    "tier_metrics",
    "top_k_critical_recall",
    "triage_consistency",
]
