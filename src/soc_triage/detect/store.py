"""Database side of detect/: the three functions agreed in
docs/architecture.md section 4.

    load_rules(conn, rules_dir) -> list[Rule]     writes `rules`
    run_rules(conn, cfg, run_id) -> int           writes `detections`
    correlate(conn, cfg, run_id) -> list[int]     writes `cases`, `case_alerts`

Open `conn` with soc_triage.db.init_db.connect() so foreign keys are on.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any

from soc_triage.detect.correlation import group_detections
from soc_triage.detect.engine import detect, load_rule_files, parse_timestamp
from soc_triage.detect.schema import SEVERITY_RANK, Rule
from soc_triage.detect.scoring import score_detections


def _rows(cursor: sqlite3.Cursor) -> list[dict[str, Any]]:
    columns = [c[0] for c in cursor.description]
    return [dict(zip(columns, row, strict=True)) for row in cursor.fetchall()]


def load_rules(conn: sqlite3.Connection, rules_dir: str | Path) -> list[Rule]:
    """Validate the YAML rules and upsert them into the `rules` table."""
    rules = load_rule_files(rules_dir)
    with conn:
        conn.executemany(
            """
            INSERT INTO rules (rule_id, name, description, severity, weight, mitre_technique, version, enabled)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(rule_id) DO UPDATE SET
                name = excluded.name, description = excluded.description,
                severity = excluded.severity, weight = excluded.weight,
                mitre_technique = excluded.mitre_technique, version = excluded.version,
                enabled = excluded.enabled
            """,
            [
                (r.id, r.name, r.description.strip(), r.severity, r.weight, r.mitre.tag, r.version, int(r.enabled))
                for r in rules
            ],
        )
    return rules


def run_rules(conn: sqlite3.Connection, cfg: Mapping[str, Any], run_id: str) -> int:
    """Run every rule over this run's alerts. Each alert a detection marks gets
    one `detections` row with its score and explanation. Re-running is safe:
    (alert, rule, run) is unique, so existing rows are kept, not duplicated.
    Returns the number of new rows."""
    rules = load_rules(conn, cfg["paths"]["rules_dir"])
    alerts = _rows(conn.execute("SELECT * FROM alerts WHERE run_id = ? ORDER BY timestamp, id", (run_id,)))
    scored = score_detections(detect(alerts, rules, cfg), cfg)
    written = 0
    with conn:
        for s in scored:
            d = s.detection
            fields = json.dumps({**d.matched_fields, "score_factors": _factors(s)}, default=str)
            for alert in d.events:
                cursor = conn.execute(
                    """
                    INSERT INTO detections (alert_id, rule_id, score, severity, explanation,
                                            matched_fields, observed_value, threshold, run_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(alert_id, rule_id, run_id) DO NOTHING
                    """,
                    (
                        alert["id"],
                        d.rule_id,
                        s.score,
                        d.severity,
                        d.explanation,
                        fields,
                        d.observed,
                        d.threshold,
                        run_id,
                    ),
                )
                written += cursor.rowcount
    return written


def _factors(s: Any) -> dict[str, float]:
    return {
        "severity_base": s.severity_base,
        "weight": s.weight,
        "asset_criticality": s.criticality,
        "repeat_count": s.repeat_count,
        "repeat_factor": s.repeat_factor,
    }


def correlate(conn: sqlite3.Connection, cfg: Mapping[str, Any], run_id: str) -> list[int]:
    """Group this run's detections into incident cases. A group creates a
    case only if its highest severity reaches cases.auto_create_min_severity.
    If some of the group's alerts already belong to a case, that case is
    updated instead, so re-running never creates duplicates.
    Returns the ids of cases created or updated."""
    items = _rows(
        conn.execute(
            """
            SELECT d.alert_id, d.rule_id, d.severity, d.score, r.name AS rule_name,
                   a.timestamp, a.host, a.user
            FROM detections d
            JOIN alerts a ON a.id = d.alert_id
            JOIN rules r ON r.rule_id = d.rule_id
            WHERE d.run_id = ?
            """,
            (run_id,),
        )
    )
    for item in items:
        item["timestamp"] = parse_timestamp(item["timestamp"])
    items = [i for i in items if i["timestamp"] is not None]

    window = timedelta(minutes=cfg["correlation"]["window_minutes"])
    min_rank = SEVERITY_RANK[cfg["cases"]["auto_create_min_severity"]]
    case_ids: list[int] = []
    with conn:
        for group in group_detections(items, window, cfg["correlation"]["group_by"]):
            severity = max((i["severity"] for i in group), key=SEVERITY_RANK.__getitem__)
            if SEVERITY_RANK[severity] < min_rank:
                continue
            alert_ids = sorted({i["alert_id"] for i in group})
            case_id = _existing_case(conn, alert_ids)
            if case_id is None:
                title, summary = _describe(group)
                case_id = conn.execute(
                    "INSERT INTO cases (title, severity, summary) VALUES (?, ?, ?)", (title, severity, summary)
                ).lastrowid
            else:
                (old,) = conn.execute("SELECT severity FROM cases WHERE id = ?", (case_id,)).fetchone()
                new = max(old, severity, key=SEVERITY_RANK.__getitem__)
                conn.execute(
                    "UPDATE cases SET severity = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?",
                    (new, case_id),
                )
            conn.executemany(
                "INSERT OR IGNORE INTO case_alerts (case_id, alert_id) VALUES (?, ?)",
                [(case_id, a) for a in alert_ids],
            )
            case_ids.append(case_id)
    return sorted(set(case_ids))


def _existing_case(conn: sqlite3.Connection, alert_ids: list[int]) -> int | None:
    marks = ",".join("?" * len(alert_ids))
    row = conn.execute(f"SELECT MIN(case_id) FROM case_alerts WHERE alert_id IN ({marks})", alert_ids).fetchone()
    return row[0] if row else None


def _describe(group: list[Mapping[str, Any]]) -> tuple[str, str]:
    rule_names = list(dict.fromkeys(i["rule_name"] for i in group))  # unique, first-seen order
    hosts = sorted({i["host"] for i in group if i.get("host")})
    users = sorted({i["user"] for i in group if i.get("user")})
    where = ", ".join([f"host {h}" for h in hosts] + [f"user {u}" for u in users]) or "unknown entity"
    more = f" + {len(rule_names) - 1} more rule(s)" if len(rule_names) > 1 else ""
    title = f"{rule_names[0]}{more} - {where}"
    first, last = group[0]["timestamp"], group[-1]["timestamp"]
    summary = (
        f"{len({i['alert_id'] for i in group})} alert(s) from {first:%Y-%m-%d %H:%M} to {last:%H:%M} UTC. "
        f"Rules: {', '.join(sorted({i['rule_id'] for i in group}))}."
    )
    return title, summary
