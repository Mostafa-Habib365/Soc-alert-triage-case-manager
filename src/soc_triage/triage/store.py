"""Store triage verdicts as detections, so cases are built from the triage score.

`score_alerts` only returns results. The dashboard and the evaluator both call `save_verdicts`
before correlation, so a case on screen comes from the same verdicts as a case in the benchmark.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from typing import Any

from soc_triage.triage.triage_engine import PRIORITY_TO_SEVERITY

FLAGGED: tuple[str, ...] = ("P1", "P2", "P3")
RULE_PREFIX = "TRIAGE_"


def save_verdicts(
    conn: sqlite3.Connection, results: Iterable[Mapping[str, Any]], prios: Iterable[str] = FLAGGED
) -> int:
    """Replace the stored verdicts with one detection per flagged alert. Returns how many were stored."""
    prios = set(prios)
    alerts = {r[0]: (r[1], r[2]) for r in conn.execute("SELECT alert_id, id, run_id FROM alerts")}
    stored = 0
    with conn:
        conn.execute("DELETE FROM detections WHERE substr(rule_id, 1, ?) = ?", (len(RULE_PREFIX), RULE_PREFIX))
        for r in results:
            if r["priority"] not in prios:
                continue
            alert_pk, run_id = alerts[r["alert_id"]]
            tech = r.get("mitre_technique")
            rule_id = f"{RULE_PREFIX}{tech or 'NONE'}"
            conn.execute(
                "INSERT OR IGNORE INTO rules (rule_id, name, description, severity, mitre_technique) "
                "VALUES (?, ?, ?, 'medium', ?)",
                (rule_id, f"Triage verdict ({tech or 'no technique'})",
                 "Composite triage score from soc_triage.triage, stored so cases can inherit it", tech),
            )
            conn.execute(
                "INSERT INTO detections (alert_id, rule_id, score, severity, explanation, run_id) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (alert_pk, rule_id, float(r["score"] or 0.0), PRIORITY_TO_SEVERITY[r["priority"]],
                 r["rationale"], run_id),
            )
            stored += 1
    return stored
