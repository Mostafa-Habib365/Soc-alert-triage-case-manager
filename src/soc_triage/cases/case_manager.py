"""Incident case lifecycle, notes, evidence, search, export, and audit logging.

Owner: Adham / Azoz (Student 3 — Phase 1)

Implements the `cases` module contracts in `docs/architecture.md` §4 & §7 over
the shared SQLite schema in `src/soc_triage/db/schema.sql`:
    create_case(conn, title, severity, actor, ...) -> int
    change_status(conn, case_id, new_status, actor, ...) -> None
    add_note(conn, case_id, author, body) -> int
    add_evidence(conn, case_id, kind, description, actor, **fields) -> int
    search(conn, text, filters=None) -> list[dict]
    export_case(conn, case_id, fmt, ...) -> Path

Also provides helper operations (`assign_case`, `override_severity`,
`link_alerts`, `get_case`, `list_cases`, `get_case_audit_log`) and a
convenience `CaseManager` class wrapper.
"""

from __future__ import annotations

import csv
import html
import json
import sqlite3
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soc_triage.db.init_db import connect, init_db


class CaseError(ValueError):
    """Base error for invalid case operations or missing case records."""


class CaseNotFoundError(CaseError):
    """Raised when a requested case id does not exist."""


class InvalidTransition(CaseError):
    """Raised when a case status transition violates the SOC lifecycle graph."""


SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")

PRIORITY_TO_SEVERITY: dict[str, str] = {
    "p1": "critical",
    "p1-critical": "critical",
    "critical": "critical",
    "p2": "high",
    "p2-high": "high",
    "high": "high",
    "p3": "medium",
    "p3-medium": "medium",
    "medium": "medium",
    "p4": "low",
    "p4-low": "low",
    "low": "low",
}

SEVERITY_TO_PRIORITY: dict[str, str] = {
    "critical": "P1-Critical",
    "high": "P2-High",
    "medium": "P3-Medium",
    "low": "P4-Low",
}

CANONICAL_STATUSES: tuple[str, ...] = (
    "New",
    "Triaged",
    "Investigating",
    "Contained",
    "Closed",
    "False Positive",
)

TERMINAL_STATUSES: frozenset[str] = frozenset({"Closed", "False Positive"})

# Supports "Escalated" (team checklist alias) seamlessly alongside schema's "Contained"
STATUS_ALIASES: dict[str, str] = {
    "new": "New",
    "triaged": "Triaged",
    "investigating": "Investigating",
    "contained": "Contained",
    "escalated": "Contained",
    "closed": "Closed",
    "false positive": "False Positive",
    "closed as false positive": "False Positive",
}

# Lifecycle transition graph (architecture.md §7 + direct closure after investigation)
ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "New": frozenset({"Triaged", "False Positive"}),
    "Triaged": frozenset({"Investigating", "Contained", "False Positive"}),
    "Investigating": frozenset({"Contained", "Closed", "False Positive"}),
    "Contained": frozenset({"Investigating", "Closed"}),
    "Closed": frozenset(),
    "False Positive": frozenset(),
}

EVIDENCE_KINDS: frozenset[str] = frozenset({"alert", "note", "file", "log_excerpt"})
EXPORT_FORMATS: frozenset[str] = frozenset({"csv", "json", "md", "html"})


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _require_non_blank(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CaseError(f"{field_name} must be a non-empty string")
    return value.strip()


def normalise_severity(value: str) -> str:
    """Map severity ('low'..'critical') or priority ('P1'..'P4') to schema severity."""
    if not isinstance(value, str):
        raise CaseError(f"severity must be a string, got {value!r}")
    mapped = PRIORITY_TO_SEVERITY.get(value.strip().lower())
    if mapped is None:
        raise CaseError(f"invalid severity {value!r}; expected one of {SEVERITIES} or P1..P4")
    return mapped


def normalise_status(value: str) -> str:
    """Normalise status text (including 'Escalated' alias) to a valid schema status."""
    if not isinstance(value, str):
        raise InvalidTransition(f"status must be a string, got {value!r}")
    mapped = STATUS_ALIASES.get(value.strip().lower())
    if mapped is None:
        raise InvalidTransition(f"unknown case status {value!r}; valid statuses: {CANONICAL_STATUSES}")
    return mapped


def _audit(
    conn: sqlite3.Connection,
    *,
    entity_type: str,
    entity_id: int | str,
    action: str,
    actor: str,
    field: str | None = None,
    old_value: Any = None,
    new_value: Any = None,
    at: str | None = None,
) -> None:
    ts = at or _utc_now()
    old_txt = None if old_value is None else str(old_value)
    new_txt = None if new_value is None else str(new_value)
    conn.execute(
        """
        INSERT INTO audit_log (entity_type, entity_id, action, field, old_value, new_value, actor, at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (entity_type, str(entity_id), action, field, old_txt, new_txt, actor, ts),
    )


def _fetch_case_row(conn: sqlite3.Connection, case_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        raise CaseNotFoundError(f"Case id {case_id} not found")
    return row


def _resolve_alert_pk(conn: sqlite3.Connection, ref: int | str) -> int:
    if isinstance(ref, int) and not isinstance(ref, bool):
        row = conn.execute("SELECT id FROM alerts WHERE id = ?", (ref,)).fetchone()
    else:
        text = str(ref).strip()
        if text.isdigit():
            row = conn.execute("SELECT id FROM alerts WHERE id = ? OR alert_id = ?", (int(text), text)).fetchone()
        else:
            row = conn.execute("SELECT id FROM alerts WHERE alert_id = ?", (text,)).fetchone()
    if row is None:
        raise CaseError(f"Alert {ref!r} not found in alerts table")
    return int(row[0])


# ---------------------------------------------------------------------------
# Core Module Contract Functions (docs/architecture.md §4)
# ---------------------------------------------------------------------------


def create_case(
    conn: sqlite3.Connection,
    title: str,
    severity: str,
    actor: str,
    *,
    summary: str | None = None,
    assigned_to: str | None = None,
    alert_ids: Iterable[int | str] | None = None,
) -> int:
    """Create a new incident case in `New` status and record an immutable audit entry."""
    clean_title = _require_non_blank(title, "title")
    clean_actor = _require_non_blank(actor, "actor")
    norm_sev = normalise_severity(severity)
    clean_assignee = assigned_to.strip() if isinstance(assigned_to, str) and assigned_to.strip() else None
    clean_summary = summary.strip() if isinstance(summary, str) else None
    now = _utc_now()

    with conn:
        cur = conn.execute(
            """
            INSERT INTO cases (title, status, severity, assigned_to, summary, created_at, updated_at)
            VALUES (?, 'New', ?, ?, ?, ?, ?)
            """,
            (clean_title, norm_sev, clean_assignee, clean_summary, now, now),
        )
        case_id = int(cur.lastrowid)
        _audit(
            conn,
            entity_type="case",
            entity_id=case_id,
            action="create",
            actor=clean_actor,
            field="status",
            new_value="New",
            at=now,
        )
        if clean_assignee is not None:
            _audit(
                conn,
                entity_type="case",
                entity_id=case_id,
                action="assign",
                actor=clean_actor,
                field="assigned_to",
                new_value=clean_assignee,
                at=now,
            )

        if alert_ids is not None:
            _link_alerts_in_tx(conn, case_id, alert_ids, clean_actor, now)

    return case_id


def _link_alerts_in_tx(
    conn: sqlite3.Connection,
    case_id: int,
    alert_ids: Iterable[int | str],
    actor: str,
    now: str,
) -> int:
    added = 0
    for ref in alert_ids:
        pk = _resolve_alert_pk(conn, ref)
        cur = conn.execute(
            "INSERT OR IGNORE INTO case_alerts (case_id, alert_id, added_at) VALUES (?, ?, ?)",
            (case_id, pk, now),
        )
        if cur.rowcount > 0:
            added += 1
            _audit(
                conn,
                entity_type="case",
                entity_id=case_id,
                action="link",
                actor=actor,
                field="alert_id",
                new_value=pk,
                at=now,
            )
    if added > 0:
        conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
    return added


def link_alerts(
    conn: sqlite3.Connection,
    case_id: int,
    alert_ids: Iterable[int | str],
    actor: str,
) -> int:
    """Link one or more alerts (by `alerts.id` or `alerts.alert_id`) to `case_id`."""
    clean_actor = _require_non_blank(actor, "actor")
    now = _utc_now()
    with conn:
        _fetch_case_row(conn, case_id)
        return _link_alerts_in_tx(conn, case_id, alert_ids, clean_actor, now)


def change_status(
    conn: sqlite3.Connection,
    case_id: int,
    new_status: str,
    actor: str,
    *,
    justification: str | None = None,
) -> None:
    """Advance `case_id` to `new_status` if allowed by the lifecycle graph."""
    clean_actor = _require_non_blank(actor, "actor")
    raw_requested = new_status.strip() if isinstance(new_status, str) else ""
    target = normalise_status(new_status)
    now = _utc_now()

    with conn:
        row = _fetch_case_row(conn, case_id)
        current = row["status"]
        if current == target:
            return

        allowed = ALLOWED_TRANSITIONS.get(current, frozenset())
        if target not in allowed:
            raise InvalidTransition(
                f"Cannot transition case {case_id} from {current!r} to {target!r}; "
                f"allowed: {sorted(allowed)}"
            )

        closed_at = now if target in TERMINAL_STATUSES else None
        conn.execute(
            "UPDATE cases SET status = ?, updated_at = ?, closed_at = ? WHERE id = ?",
            (target, now, closed_at, case_id),
        )
        audit_new = f"{target} (Escalated)" if raw_requested.lower() == "escalated" else target
        _audit(
            conn,
            entity_type="case",
            entity_id=case_id,
            action="status_change",
            actor=clean_actor,
            field="status",
            old_value=current,
            new_value=audit_new,
            at=now,
        )
        if justification and justification.strip():
            conn.execute(
                "INSERT INTO notes (case_id, author, body, created_at) VALUES (?, ?, ?, ?)",
                (case_id, clean_actor, f"[Status {current} -> {audit_new}] {justification.strip()}", now),
            )


def assign_case(
    conn: sqlite3.Connection,
    case_id: int,
    assigned_to: str,
    actor: str,
) -> None:
    """Assign or reassign an incident case to a SOC analyst with audit logging."""
    clean_assignee = _require_non_blank(assigned_to, "assigned_to")
    clean_actor = _require_non_blank(actor, "actor")
    now = _utc_now()

    with conn:
        row = _fetch_case_row(conn, case_id)
        old_assignee = row["assigned_to"]
        conn.execute(
            "UPDATE cases SET assigned_to = ?, updated_at = ? WHERE id = ?",
            (clean_assignee, now, case_id),
        )
        _audit(
            conn,
            entity_type="case",
            entity_id=case_id,
            action="assign",
            actor=clean_actor,
            field="assigned_to",
            old_value=old_assignee,
            new_value=clean_assignee,
            at=now,
        )


def override_severity(
    conn: sqlite3.Connection,
    case_id: int,
    new_severity: str,
    actor: str,
    justification: str,
) -> None:
    """Override case severity/priority; requires a non-blank justification note."""
    clean_actor = _require_non_blank(actor, "actor")
    clean_reason = _require_non_blank(justification, "justification")
    target_sev = normalise_severity(new_severity)
    now = _utc_now()

    with conn:
        row = _fetch_case_row(conn, case_id)
        old_sev = row["severity"]
        conn.execute(
            "UPDATE cases SET severity = ?, updated_at = ? WHERE id = ?",
            (target_sev, now, case_id),
        )
        _audit(
            conn,
            entity_type="case",
            entity_id=case_id,
            action="update",
            actor=clean_actor,
            field="severity",
            old_value=old_sev,
            new_value=target_sev,
            at=now,
        )
        note_cur = conn.execute(
            "INSERT INTO notes (case_id, author, body, created_at) VALUES (?, ?, ?, ?)",
            (case_id, clean_actor, f"[Severity Override {old_sev} -> {target_sev}] {clean_reason}", now),
        )
        _audit(
            conn,
            entity_type="note",
            entity_id=int(note_cur.lastrowid),
            action="create",
            actor=clean_actor,
            field="body",
            new_value=clean_reason,
            at=now,
        )


def add_note(conn: sqlite3.Connection, case_id: int, author: str, body: str) -> int:
    """Append an analyst note to `case_id` and record it in `audit_log`."""
    clean_author = _require_non_blank(author, "author")
    clean_body = _require_non_blank(body, "body")
    now = _utc_now()

    with conn:
        _fetch_case_row(conn, case_id)
        cur = conn.execute(
            "INSERT INTO notes (case_id, author, body, created_at) VALUES (?, ?, ?, ?)",
            (case_id, clean_author, clean_body, now),
        )
        note_id = int(cur.lastrowid)
        conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
        _audit(
            conn,
            entity_type="note",
            entity_id=note_id,
            action="create",
            actor=clean_author,
            field="case_id",
            new_value=case_id,
            at=now,
        )
        return note_id


def add_evidence(
    conn: sqlite3.Connection,
    case_id: int,
    kind: str,
    description: str,
    actor: str,
    **fields: Any,
) -> int:
    """Attach structured forensic evidence (`alert`, `note`, `file`, `log_excerpt`) to a case."""
    clean_actor = _require_non_blank(actor, "actor")
    clean_desc = _require_non_blank(description, "description")
    if kind not in EVIDENCE_KINDS:
        raise CaseError(f"kind must be one of {sorted(EVIDENCE_KINDS)}, got {kind!r}")

    alert_pk: int | None = None
    if fields.get("alert_id") is not None:
        alert_pk = _resolve_alert_pk(conn, fields["alert_id"])
    if kind == "alert" and alert_pk is None:
        raise CaseError("kind='alert' requires alert_id")

    sha256_val = fields.get("sha256")
    if sha256_val is not None:
        sha256_val = str(sha256_val).strip().lower()
        if len(sha256_val) != 64 or any(c not in "0123456789abcdef" for c in sha256_val):
            raise CaseError("sha256 must be a 64-character hex string")
    if kind == "file" and sha256_val is None:
        raise CaseError("kind='file' requires a 64-character sha256 digest")

    file_name = str(fields["file_name"]).strip() if fields.get("file_name") else None
    content = str(fields["content"]) if fields.get("content") is not None else None
    now = _utc_now()

    with conn:
        _fetch_case_row(conn, case_id)
        cur = conn.execute(
            """
            INSERT INTO evidence (
                case_id, kind, description, alert_id, file_name, sha256, content, added_by, added_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (case_id, kind, clean_desc, alert_pk, file_name, sha256_val, content, clean_actor, now),
        )
        ev_id = int(cur.lastrowid)
        conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
        _audit(
            conn,
            entity_type="evidence",
            entity_id=ev_id,
            action="create",
            actor=clean_actor,
            field="kind",
            new_value=kind,
            at=now,
        )
        return ev_id


# ---------------------------------------------------------------------------
# Query, Search & Export Helpers
# ---------------------------------------------------------------------------


def _row_to_dict(cursor: sqlite3.Cursor, row: sqlite3.Row | tuple[Any, ...]) -> dict[str, Any]:
    if isinstance(row, sqlite3.Row):
        return dict(row)
    cols = [c[0] for c in cursor.description]
    return dict(zip(cols, row, strict=True))


def _hydrate_case(conn: sqlite3.Connection, row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    cid = int(data["id"])
    data["priority"] = SEVERITY_TO_PRIORITY.get(data["severity"], "P3-Medium")

    alert_cur = conn.execute(
        """
        SELECT a.*
        FROM alerts a
        JOIN case_alerts ca ON ca.alert_id = a.id
        WHERE ca.case_id = ?
        ORDER BY a.timestamp ASC, a.id ASC
        """,
        (cid,),
    )
    alerts = [_row_to_dict(alert_cur, r) for r in alert_cur.fetchall()]

    note_cur = conn.execute(
        "SELECT * FROM notes WHERE case_id = ? ORDER BY created_at ASC, id ASC",
        (cid,),
    )
    notes = [_row_to_dict(note_cur, r) for r in note_cur.fetchall()]

    ev_cur = conn.execute(
        "SELECT * FROM evidence WHERE case_id = ? ORDER BY added_at ASC, id ASC",
        (cid,),
    )
    evidence = [_row_to_dict(ev_cur, r) for r in ev_cur.fetchall()]

    data["alerts"] = alerts
    data["alert_count"] = len(alerts)
    data["notes"] = notes
    data["evidence"] = evidence
    return data


def get_case(conn: sqlite3.Connection, case_id: int) -> dict[str, Any]:
    """Return a hydrated case dictionary with linked alerts, notes, and evidence."""
    conn.row_factory = sqlite3.Row
    row = _fetch_case_row(conn, case_id)
    return _hydrate_case(conn, row)


def list_cases(
    conn: sqlite3.Connection,
    *,
    status: str | None = None,
    severity: str | None = None,
    assigned_to: str | None = None,
) -> list[dict[str, Any]]:
    """List cases ordered by severity rank (`critical` -> `low`) then `updated_at DESC`."""
    conn.row_factory = sqlite3.Row
    clauses: list[str] = []
    params: list[Any] = []
    if status is not None:
        clauses.append("status = ?")
        params.append(normalise_status(status))
    if severity is not None:
        clauses.append("severity = ?")
        params.append(normalise_severity(severity))
    if assigned_to is not None:
        clauses.append("assigned_to = ?")
        params.append(assigned_to)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = conn.execute(
        f"""
        SELECT * FROM cases
        {where_sql}
        ORDER BY
            CASE severity
                WHEN 'critical' THEN 1
                WHEN 'high'     THEN 2
                WHEN 'medium'   THEN 3
                WHEN 'low'      THEN 4
                ELSE 5
            END ASC,
            updated_at DESC,
            id DESC
        """,
        params,
    ).fetchall()
    return [_hydrate_case(conn, r) for r in rows]


def get_case_audit_log(conn: sqlite3.Connection, case_id: int) -> list[dict[str, Any]]:
    """Return immutable `audit_log` rows associated with `case_id` in chronological order."""
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        """
        SELECT * FROM audit_log
        WHERE (entity_type = 'case' AND entity_id = ?)
           OR (entity_type = 'note' AND entity_id IN (SELECT CAST(id AS TEXT) FROM notes WHERE case_id = ?))
           OR (entity_type = 'evidence' AND entity_id IN (SELECT CAST(id AS TEXT) FROM evidence WHERE case_id = ?))
        ORDER BY id ASC
        """,
        (str(case_id), case_id, case_id),
    ).fetchall()
    return [dict(r) for r in rows]


def search(
    conn: sqlite3.Connection,
    text: str,
    filters: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Search cases across title, summary, linked alerts, notes, and evidence."""
    conn.row_factory = sqlite3.Row
    query = (text or "").strip()
    like = f"%{query}%"
    clauses: list[str] = []
    params: list[Any] = []

    if query:
        clauses.append(
            """(
                c.title LIKE ?
                OR COALESCE(c.summary, '') LIKE ?
                OR EXISTS (
                    SELECT 1 FROM notes n
                    WHERE n.case_id = c.id AND n.body LIKE ?
                )
                OR EXISTS (
                    SELECT 1 FROM evidence ev
                    WHERE ev.case_id = c.id
                      AND (ev.description LIKE ? OR COALESCE(ev.content, '') LIKE ?)
                )
                OR EXISTS (
                    SELECT 1 FROM case_alerts ca
                    JOIN alerts a ON a.id = ca.alert_id
                    WHERE ca.case_id = c.id
                      AND (
                          a.alert_id LIKE ?
                          OR COALESCE(a.host, '') LIKE ?
                          OR COALESCE(a.user, '') LIKE ?
                          OR COALESCE(a.src_ip, '') LIKE ?
                          OR a.event_type LIKE ?
                      )
                )
            )"""
        )
        params.extend([like] * 10)

    if filters:
        if filters.get("status"):
            clauses.append("c.status = ?")
            params.append(normalise_status(str(filters["status"])))
        if filters.get("severity"):
            clauses.append("c.severity = ?")
            params.append(normalise_severity(str(filters["severity"])))
        if filters.get("assigned_to"):
            clauses.append("c.assigned_to = ?")
            params.append(str(filters["assigned_to"]))

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = conn.execute(f"SELECT c.* FROM cases c {where_sql} ORDER BY c.id DESC", params).fetchall()
    return [_hydrate_case(conn, r) for r in rows]


def export_case(
    conn: sqlite3.Connection,
    case_id: int,
    fmt: str,
    *,
    out_dir: str | Path = "exports",
    actor: str = "system",
) -> Path:
    """Export an incident case report in `csv`, `json`, `md`, or `html` format."""
    norm_fmt = fmt.strip().lower()
    if norm_fmt not in EXPORT_FORMATS:
        raise CaseError(f"Unsupported export format {fmt!r}; expected {sorted(EXPORT_FORMATS)}")

    case = get_case(conn, case_id)
    audit = get_case_audit_log(conn, case_id)
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    out_path = target_dir / f"case_{case_id}.{norm_fmt}"

    if norm_fmt == "json":
        payload = {**case, "audit_log": audit}
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    elif norm_fmt == "csv":
        with out_path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["case_id", "title", "status", "severity", "alert_id", "timestamp", "host", "event_type"])
            if case["alerts"]:
                for a in case["alerts"]:
                    writer.writerow(
                        [
                            case["id"],
                            case["title"],
                            case["status"],
                            case["severity"],
                            a["alert_id"],
                            a["timestamp"],
                            a.get("host") or "",
                            a["event_type"],
                        ]
                    )
            else:
                writer.writerow([case["id"], case["title"], case["status"], case["severity"], "", "", "", ""])
    elif norm_fmt == "md":
        lines = [
            f"# Incident Case #{case['id']}: {case['title']}",
            "",
            f"- **Status:** {case['status']}",
            f"- **Severity / Priority:** {case['severity']} ({case['priority']})",
            f"- **Assigned Analyst:** {case.get('assigned_to') or 'Unassigned'}",
            f"- **Created / Updated:** {case['created_at']} / {case['updated_at']}",
            f"- **Closed At:** {case.get('closed_at') or 'Open'}",
            "",
            "## Summary",
            case.get("summary") or "_No summary recorded._",
            "",
            f"## Linked Alerts ({len(case['alerts'])})",
        ]
        for a in case["alerts"]:
            lines.append(
                f"- `{a['alert_id']}` [{a['timestamp']}] `{a['source']}:{a['event_type']}` "
                f"host=`{a.get('host') or '-'}` src_ip=`{a.get('src_ip') or '-'}`"
            )
        lines.extend(["", f"## Analyst Notes ({len(case['notes'])})"])
        for n in case["notes"]:
            lines.append(f"- [{n['created_at']}] **{n['author']}**: {n['body']}")
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    else:
        esc = html.escape
        alert_items = "".join(
            f"<li><code>{esc(str(a['alert_id']))}</code> [{esc(str(a['timestamp']))}] "
            f"{esc(str(a['source']))}:{esc(str(a['event_type']))}</li>"
            for a in case["alerts"]
        )
        note_items = "".join(
            f"<li>[{esc(str(n['created_at']))}] <b>{esc(str(n['author']))}</b>: {esc(str(n['body']))}</li>"
            for n in case["notes"]
        )
        doc = (
            "<!DOCTYPE html><html><head><meta charset='utf-8'>"
            f"<title>Case #{case['id']}</title></head><body>"
            f"<h1>Incident Case #{case['id']}: {esc(str(case['title']))}</h1>"
            f"<p><b>Status:</b> {esc(str(case['status']))} | "
            f"<b>Severity:</b> {esc(str(case['severity']))} ({esc(str(case['priority']))})</p>"
            f"<h2>Alerts ({len(case['alerts'])})</h2><ul>{alert_items}</ul>"
            f"<h2>Notes ({len(case['notes'])})</h2><ul>{note_items}</ul>"
            "</body></html>\n"
        )
        out_path.write_text(doc, encoding="utf-8")

    with conn:
        _audit(
            conn,
            entity_type="case",
            entity_id=case_id,
            action="export",
            actor=_require_non_blank(actor, "actor"),
            field="format",
            new_value=norm_fmt,
        )
    return out_path


# ---------------------------------------------------------------------------
# Convenience Stateful Wrapper Class
# ---------------------------------------------------------------------------


class CaseManager:
    """Thin convenience wrapper around `soc_triage.db` and `cases` functions."""

    def __init__(self, db_path: str | Path = "data/soc.db") -> None:
        self.db_path = Path(db_path)
        init_db(self.db_path)

    def _conn(self) -> sqlite3.Connection:
        return connect(self.db_path)

    def create_case(self, title: str, severity: str, actor: str, **kwargs: Any) -> int:
        conn = self._conn()
        try:
            return create_case(conn, title, severity, actor, **kwargs)
        finally:
            conn.close()

    def change_status(self, case_id: int, new_status: str, actor: str, **kwargs: Any) -> None:
        conn = self._conn()
        try:
            change_status(conn, case_id, new_status, actor, **kwargs)
        finally:
            conn.close()

    def add_note(self, case_id: int, author: str, body: str) -> int:
        conn = self._conn()
        try:
            return add_note(conn, case_id, author, body)
        finally:
            conn.close()

    def get_case(self, case_id: int) -> dict[str, Any]:
        conn = self._conn()
        try:
            return get_case(conn, case_id)
        finally:
            conn.close()

    def list_cases(self, **filters: Any) -> list[dict[str, Any]]:
        conn = self._conn()
        try:
            return list_cases(conn, **filters)
        finally:
            conn.close()
