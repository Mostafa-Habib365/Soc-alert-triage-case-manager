"""Analyst review of individual alerts: True Positive / False Positive / Needs Review.

Owner: Farah (Student 5, Phase 3). Covers brief section F "classify alerts as True Positive,
False Positive or Needs Review" and "update severity and investigation status" at alert level.

The review is stored in the `alert_reviews` table, one row per alert, so it survives a restart.
It is kept separate from `alerts.label` (the synthetic ground truth used only by the evaluator):
nothing here reads or writes `label`. Every change is written to the append-only audit_log.

    from soc_triage.cases.alert_review import classify_alert, get_review
    classify_alert(conn, "A-0001", "True Positive", analyst="farah", severity="high")
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from typing import Any

from soc_triage.cases.case_manager import CaseError, _audit, _resolve_alert_pk, _utc_now

CLASSIFICATIONS: tuple[str, ...] = ("True Positive", "False Positive", "Needs Review")
ALERT_STATUSES: tuple[str, ...] = ("Open", "Investigating", "Resolved")
SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")

_CLASS_ALIASES = {c.lower(): c for c in CLASSIFICATIONS} | {
    "tp": "True Positive", "fp": "False Positive", "nr": "Needs Review",
    "true_positive": "True Positive", "false_positive": "False Positive", "needs_review": "Needs Review",
}


def normalise_classification(value: str) -> str:
    key = str(value or "").strip().lower()
    if key not in _CLASS_ALIASES:
        raise CaseError(f"invalid classification {value!r}; expected one of {CLASSIFICATIONS}")
    return _CLASS_ALIASES[key]


def _check(value: str | None, allowed: tuple[str, ...], name: str, lower: bool = False) -> str | None:
    if value is None:
        return None
    v = str(value).strip()
    v = v.lower() if lower else v.capitalize()
    if v not in allowed:
        raise CaseError(f"invalid {name} {value!r}; expected one of {allowed}")
    return v


def get_review(conn: sqlite3.Connection, alert_ref: int | str) -> dict[str, Any] | None:
    """The saved review of one alert, or None if no analyst has reviewed it yet."""
    pk = _resolve_alert_pk(conn, alert_ref)
    row = conn.execute(
        "SELECT r.*, a.alert_id AS source_alert_id FROM alert_reviews r JOIN alerts a ON a.id = r.alert_id "
        "WHERE r.alert_id = ?", (pk,)).fetchone()
    return dict(row) if row else None


def classify_alert(
    conn: sqlite3.Connection,
    alert_ref: int | str,
    classification: str,
    *,
    analyst: str,
    severity: str | None = None,
    status: str | None = None,
    comment: str | None = None,
) -> dict[str, Any]:
    """Save (insert or update) the analyst's review of one alert and audit each changed field.

    alert_ref is the alerts.id primary key or the source alert_id text. severity and status are
    optional: None keeps the saved value (or the default for a new review).
    """
    if not isinstance(analyst, str) or not analyst.strip():
        raise CaseError("analyst must be a non-empty string")
    analyst = analyst.strip()
    cls = normalise_classification(classification)
    sev = _check(severity, SEVERITIES, "severity", lower=True)
    st = _check(status, ALERT_STATUSES, "status")
    pk = _resolve_alert_pk(conn, alert_ref)
    now = _utc_now()
    old = conn.execute("SELECT * FROM alert_reviews WHERE alert_id = ?", (pk,)).fetchone()
    new = {
        "classification": cls,
        "severity": sev if sev is not None else (old["severity"] if old else None),
        "status": st if st is not None else (old["status"] if old else "Open"),
        "comment": comment.strip() if isinstance(comment, str) and comment.strip() else (old["comment"] if old else None),
    }
    with conn:
        conn.execute(
            """INSERT INTO alert_reviews (alert_id, classification, severity, status, analyst, comment, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(alert_id) DO UPDATE SET classification = excluded.classification,
                   severity = excluded.severity, status = excluded.status, analyst = excluded.analyst,
                   comment = excluded.comment, updated_at = excluded.updated_at""",
            (pk, new["classification"], new["severity"], new["status"], analyst, new["comment"], now),
        )
        for field, value in new.items():
            before = old[field] if old else None
            if value != before:
                _audit(conn, entity_type="alert", entity_id=pk, action="create" if old is None else "update",
                       actor=analyst, field=field, old_value=before, new_value=value, at=now)
    review = get_review(conn, pk)
    assert review is not None
    return review


def list_reviews(conn: sqlite3.Connection, classification: str | None = None) -> list[dict[str, Any]]:
    sql = ("SELECT r.*, a.alert_id AS source_alert_id, a.timestamp, a.host, a.user, a.event_type "
           "FROM alert_reviews r JOIN alerts a ON a.id = r.alert_id")
    args: tuple[Any, ...] = ()
    if classification:
        sql += " WHERE r.classification = ?"
        args = (normalise_classification(classification),)
    return [dict(r) for r in conn.execute(sql + " ORDER BY a.timestamp, a.id", args)]


def reviews_by_alert_id(conn: sqlite3.Connection, alert_ids: Iterable[str] | None = None) -> dict[str, dict[str, Any]]:
    """Map source alert_id -> review, for joining onto a table of alerts in the dashboard."""
    wanted = None if alert_ids is None else set(alert_ids)
    return {r["source_alert_id"]: r for r in list_reviews(conn)
            if wanted is None or r["source_alert_id"] in wanted}


def classification_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Reviewed alerts per class; alerts with no review count as Needs Review."""
    counts = dict.fromkeys(CLASSIFICATIONS, 0)
    for row in conn.execute("SELECT classification, COUNT(*) FROM alert_reviews GROUP BY classification"):
        counts[row[0]] = int(row[1])
    total = int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
    counts["Needs Review"] += total - sum(counts.values())
    return counts


__all__ = [
    "ALERT_STATUSES",
    "CLASSIFICATIONS",
    "classification_counts",
    "classify_alert",
    "get_review",
    "list_reviews",
    "normalise_classification",
    "reviews_by_alert_id",
]
