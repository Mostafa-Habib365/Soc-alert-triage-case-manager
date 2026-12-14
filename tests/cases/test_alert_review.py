"""Analyst classification of alerts (True Positive / False Positive / Needs Review).

Owner: Farah (Student 5, Phase 3). Brief section F (classify alerts, update severity and
status, persist across restart) and section H ("saved classification remains after restart").
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc_triage.cases import (
    CLASSIFICATIONS,
    CaseError,
    classification_counts,
    classify_alert,
    create_case,
    get_review,
    link_alerts,
    list_reviews,
)
from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.evaluate import build_case_report, export_case_report
from soc_triage.ingest import ingest_file

REPO_ROOT = Path(__file__).resolve().parents[2]

ALERTS = [
    {"alert_id": "R-01", "timestamp": "2026-11-24T10:00:00Z", "source": "auth", "event_type": "login_failed",
     "user": "alice", "host": "ws-01", "src_ip": "192.0.2.10", "label": "malicious", "scenario": "brute_force"},
    {"alert_id": "R-02", "timestamp": "2026-11-24T10:05:00Z", "source": "auth", "event_type": "login_success",
     "user": "alice", "host": "ws-01", "src_ip": "192.0.2.10", "label": "benign", "scenario": ""},
    {"alert_id": "R-03", "timestamp": "2026-11-24T11:00:00Z", "source": "edr", "event_type": "process_start",
     "user": "bob", "host": "ws-02", "src_ip": "192.0.2.20", "label": "benign", "scenario": ""},
]


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    path = init_db(tmp_path / "soc.db")
    src = tmp_path / "alerts.json"
    src.write_text(json.dumps(ALERTS), encoding="utf-8")
    conn = connect(path)
    try:
        result = ingest_file(conn, src, load_config(REPO_ROOT / "config" / "config.yaml"), run_id="review-test")
        assert result.accepted == 3
    finally:
        conn.close()
    return path


@pytest.fixture
def conn(db_path: Path):
    c = connect(db_path)
    yield c
    c.close()


def test_saved_classification_remains_after_restart(db_path: Path) -> None:
    """Brief section H: classify, close the app's connection, re-open the database, read it back."""
    conn = connect(db_path)
    classify_alert(conn, "R-01", "True Positive", analyst="farah", severity="high", status="Investigating",
                   comment="Matches brute-force pattern")
    classify_alert(conn, "R-03", "False Positive", analyst="farah")
    conn.close()

    init_db(db_path)  # the app runs init_db on every start; it must not wipe reviews
    conn = connect(db_path)
    try:
        r1, r3 = get_review(conn, "R-01"), get_review(conn, "R-03")
        assert r1["classification"] == "True Positive"
        assert (r1["severity"], r1["status"], r1["analyst"]) == ("high", "Investigating", "farah")
        assert r1["comment"] == "Matches brute-force pattern"
        assert r3["classification"] == "False Positive"
        assert get_review(conn, "R-02") is None
    finally:
        conn.close()


def test_classification_is_separate_from_ground_truth_label(conn) -> None:
    classify_alert(conn, "R-02", "True Positive", analyst="farah")
    label = conn.execute("SELECT label FROM alerts WHERE alert_id = 'R-02'").fetchone()[0]
    assert label == "benign"  # the analyst's verdict never overwrites the synthetic ground truth
    cols = {r[1] for r in conn.execute("PRAGMA table_info(alert_reviews)")}
    assert "label" not in cols and "scenario" not in cols


def test_reclassify_updates_and_keeps_unchanged_fields(conn) -> None:
    classify_alert(conn, "R-01", "Needs Review", analyst="ahmed", severity="medium", comment="check VPN logs")
    r = classify_alert(conn, "R-01", "tp", analyst="farah", status="resolved")
    assert r["classification"] == "True Positive"
    assert r["severity"] == "medium"  # not given, so kept
    assert r["status"] == "Resolved"
    assert r["comment"] == "check VPN logs"
    assert r["analyst"] == "farah"
    assert len(list_reviews(conn)) == 1


def test_every_change_is_audited(conn) -> None:
    pk = conn.execute("SELECT id FROM alerts WHERE alert_id = 'R-01'").fetchone()[0]
    classify_alert(conn, "R-01", "Needs Review", analyst="ahmed")
    classify_alert(conn, "R-01", "False Positive", analyst="farah")
    rows = conn.execute("SELECT action, field, old_value, new_value, actor FROM audit_log "
                        "WHERE entity_type = 'alert' AND entity_id = ? ORDER BY id", (str(pk),)).fetchall()
    changes = [(r["action"], r["field"], r["old_value"], r["new_value"], r["actor"]) for r in rows]
    assert ("create", "classification", None, "Needs Review", "ahmed") in changes
    assert ("update", "classification", "Needs Review", "False Positive", "farah") in changes
    # Re-saving the same value writes no new audit row
    before = len(changes)
    classify_alert(conn, "R-01", "False Positive", analyst="farah")
    after = conn.execute("SELECT COUNT(*) FROM audit_log WHERE entity_type = 'alert'").fetchone()[0]
    assert after == before


@pytest.mark.parametrize("kwargs, msg", [
    ({"classification": "Maybe"}, "invalid classification"),
    ({"classification": "True Positive", "analyst": "  "}, "analyst"),
    ({"classification": "True Positive", "severity": "urgent"}, "invalid severity"),
    ({"classification": "True Positive", "status": "Closed"}, "invalid status"),
])
def test_bad_input_rejected(conn, kwargs: dict, msg: str) -> None:
    args = {"analyst": "farah", **kwargs}
    cls = args.pop("classification")
    with pytest.raises(CaseError, match=msg):
        classify_alert(conn, "R-01", cls, **args)
    assert list_reviews(conn) == []


def test_unknown_alert_rejected(conn) -> None:
    with pytest.raises(CaseError, match="not found"):
        classify_alert(conn, "NOPE", "True Positive", analyst="farah")


def test_database_enforces_allowed_values(conn) -> None:
    import sqlite3
    pk = conn.execute("SELECT id FROM alerts WHERE alert_id = 'R-01'").fetchone()[0]
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO alert_reviews (alert_id, classification, analyst) VALUES (?, 'Benign', 'x')", (pk,))


def test_counts_treat_unreviewed_as_needs_review(conn) -> None:
    classify_alert(conn, "R-01", "True Positive", analyst="farah")
    classify_alert(conn, "R-02", "False Positive", analyst="farah")
    assert classification_counts(conn) == {"True Positive": 1, "False Positive": 1, "Needs Review": 1}
    assert [r["source_alert_id"] for r in list_reviews(conn, "fp")] == ["R-02"]
    assert set(CLASSIFICATIONS) == {"True Positive", "False Positive", "Needs Review"}


def test_case_report_shows_analyst_classification(conn, tmp_path: Path) -> None:
    cid = create_case(conn, "Brute force on ws-01", "high", "farah")
    link_alerts(conn, cid, ["R-01", "R-02"], actor="farah")
    classify_alert(conn, "R-01", "True Positive", analyst="farah")
    report = build_case_report(conn, cid)
    got = {a["alert_id"]: a["classification"] for a in report["alerts"]}
    assert got == {"R-01": "True Positive", "R-02": "Needs Review"}
    path, _ = export_case_report(conn, cid, "md", out_dir=tmp_path)
    text = path.read_text(encoding="utf-8")
    assert "Analyst classification" in text and "True Positive" in text
    assert "malicious" not in text and "benign" not in text  # ground truth stays out of the report
