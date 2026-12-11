"""Read-only search and filter helpers over `alerts` and `quarantine`, for the dashboard.

Owner: Zeyad (Phase 2)

    search_alerts(conn, text="", filters=None, limit=500) -> list[dict]
    filter_options(conn, column) -> list[str]
    list_quarantine(conn, run_id=None, reason_code=None, limit=500) -> list[dict]
    quarantine_counts(conn, run_id=None) -> dict[str, int]
    run_summaries(conn) -> list[dict]

Every value from the user is passed as a bound SQL parameter; column names
come only from the fixed lists below, never from user input. (Case search
lives in `soc_triage.cases.search`.)
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from typing import Any

ALERT_COLUMNS = (
    "id, alert_id, timestamp, source, event_type, user, host, src_ip, dst_ip, dst_port, "
    "process, file_hash, bytes_out, geo_country, label, scenario, run_id"
)
# Fields the free-text box looks in.
TEXT_FIELDS = ("alert_id", "event_type", "user", "host", "src_ip", "dst_ip", "process", "file_hash", "geo_country")
# Exact-match filters the dashboard can offer as dropdowns.
EXACT_FILTERS = (
    "run_id",
    "source",
    "event_type",
    "user",
    "host",
    "src_ip",
    "dst_ip",
    "geo_country",
    "label",
    "scenario",
)
MAX_LIMIT = 5000


def _rows(cur: sqlite3.Cursor) -> list[dict[str, Any]]:
    names = [d[0] for d in cur.description]
    return [dict(zip(names, row, strict=True)) for row in cur.fetchall()]


def _limit(limit: int) -> int:
    return max(1, min(int(limit), MAX_LIMIT))


def _like(text: str) -> str:
    """LIKE pattern that matches `text` literally (%, _ and \\ are escaped)."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def search_alerts(
    conn: sqlite3.Connection,
    text: str = "",
    filters: Mapping[str, Any] | None = None,
    limit: int = 500,
) -> list[dict[str, Any]]:
    """Alerts matching all given conditions, newest first.

    text     case-insensitive substring of any field in TEXT_FIELDS
    filters  exact matches on EXACT_FILTERS keys, plus `since` / `until`
             (inclusive ISO-8601 UTC bounds on `timestamp`) and
             `dst_port` (int). Empty values are ignored; unknown keys raise
             ValueError so a typo is not silently ignored.
    """
    clauses: list[str] = []
    params: list[Any] = []

    query = (text or "").strip()
    if query:
        pattern = _like(query)
        clauses.append("(" + " OR ".join(f"COALESCE({f}, '') LIKE ? ESCAPE '\\'" for f in TEXT_FIELDS) + ")")
        params.extend([pattern] * len(TEXT_FIELDS))

    for key, value in (filters or {}).items():
        if value is None or (isinstance(value, str) and not value.strip()):
            continue
        if key in EXACT_FILTERS:
            clauses.append(f"{key} = ?")
            params.append(str(value).strip())
        elif key == "dst_port":
            clauses.append("dst_port = ?")
            params.append(int(value))
        elif key == "since":
            clauses.append("timestamp >= ?")
            params.append(str(value).strip())
        elif key == "until":
            clauses.append("timestamp <= ?")
            params.append(str(value).strip())
        else:
            raise ValueError(
                f"unknown alert filter {key!r}; allowed: {sorted((*EXACT_FILTERS, 'dst_port', 'since', 'until'))}"
            )

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT {ALERT_COLUMNS} FROM alerts {where} ORDER BY timestamp DESC, id DESC LIMIT ?"
    return _rows(conn.execute(sql, [*params, _limit(limit)]))


def filter_options(conn: sqlite3.Connection, column: str) -> list[str]:
    """Distinct non-empty values of one EXACT_FILTERS column, for a dropdown."""
    if column not in EXACT_FILTERS:
        raise ValueError(f"no options for column {column!r}; allowed: {list(EXACT_FILTERS)}")
    cur = conn.execute(f"SELECT DISTINCT {column} FROM alerts WHERE {column} IS NOT NULL AND {column} != '' ORDER BY 1")
    return [str(r[0]) for r in cur.fetchall()]


def list_quarantine(
    conn: sqlite3.Connection,
    run_id: str | None = None,
    reason_code: str | None = None,
    limit: int = 500,
) -> list[dict[str, Any]]:
    """Quarantined rows, newest first, optionally for one run and/or reason."""
    clauses: list[str] = []
    params: list[Any] = []
    if run_id:
        clauses.append("run_id = ?")
        params.append(run_id)
    if reason_code:
        clauses.append("reason_code = ?")
        params.append(reason_code)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = (
        "SELECT id, source_file, row_number, reason_code, reason_detail, raw_row, run_id, quarantined_at "
        f"FROM quarantine {where} ORDER BY id DESC LIMIT ?"
    )
    return _rows(conn.execute(sql, [*params, _limit(limit)]))


def quarantine_counts(conn: sqlite3.Connection, run_id: str | None = None) -> dict[str, int]:
    """Number of quarantined rows per reason code, e.g. {"BAD_IP": 2, "DUPLICATE_ID": 1}."""
    sql = "SELECT reason_code, COUNT(*) FROM quarantine"
    params: list[Any] = []
    if run_id:
        sql += " WHERE run_id = ?"
        params.append(run_id)
    sql += " GROUP BY reason_code ORDER BY reason_code"
    return {code: count for code, count in conn.execute(sql, params).fetchall()}


def run_summaries(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """One row per ingestion run, newest first, with accepted/quarantined counts."""
    sql = (
        "SELECT run_id, started_at, finished_at, dataset_file, rows_accepted, rows_quarantined "
        "FROM runs ORDER BY started_at DESC, run_id DESC"
    )
    return _rows(conn.execute(sql))
