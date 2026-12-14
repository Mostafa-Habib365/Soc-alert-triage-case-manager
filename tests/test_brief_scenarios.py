"""Brief section H minimum test scenarios, the two not covered elsewhere.

Owner: Farah (Student 5, Phase 3). Map of all six scenarios to tests:

1. Valid import, correct record count       tests/ingest/test_ingest.py
2. Missing required field, clear message     tests/ingest/test_ingest.py (MISSING_FIELD)
3. Filter by host returns only matching rows tests/ingest/test_ingest_phase2.py, tests/ui/test_app_review.py
4. Saved classification remains after restart tests/cases/test_alert_review.py, tests/ui/test_app_review.py
5. Case with three alerts, chronological timeline   this file
6. Exported case details match the application      this file
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc_triage.cases import add_note, classify_alert, create_case, get_case, get_case_timeline, link_alerts
from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.evaluate import export_case_report
from soc_triage.ingest import ingest_file

REPO_ROOT = Path(__file__).resolve().parents[1]
# Deliberately out of time order in the file and when linked.
ALERTS = [
    {"alert_id": "H-03", "timestamp": "2026-11-24T10:20:00Z", "source": "edr", "event_type": "process_start",
     "user": "alice", "host": "ws-07", "src_ip": "192.0.2.77"},
    {"alert_id": "H-01", "timestamp": "2026-11-24T10:00:00Z", "source": "firewall", "event_type": "connection",
     "user": "alice", "host": "ws-07", "src_ip": "192.0.2.77", "dst_port": 445},
    {"alert_id": "H-02", "timestamp": "2026-11-24T10:10:00Z", "source": "auth", "event_type": "login_failed",
     "user": "alice", "host": "ws-07", "src_ip": "192.0.2.77"},
]


@pytest.fixture
def case(tmp_path: Path):
    src = tmp_path / "three.json"
    src.write_text(json.dumps(ALERTS), encoding="utf-8")
    conn = connect(init_db(tmp_path / "soc.db"))
    assert ingest_file(conn, src, load_config(REPO_ROOT / "config" / "config.yaml"), run_id="h").accepted == 3
    cid = create_case(conn, "Three-stage activity on ws-07", "high", "farah")
    link_alerts(conn, cid, ["H-03", "H-01", "H-02"], actor="farah")
    add_note(conn, cid, "farah", "Scan, then failed logins, then a new process.")
    classify_alert(conn, "H-01", "True Positive", analyst="farah")
    classify_alert(conn, "H-02", "Needs Review", analyst="farah")
    yield conn, cid
    conn.close()


def test_case_with_three_alerts_shows_chronological_timeline(case) -> None:
    conn, cid = case
    timeline = get_case_timeline(conn, cid)
    alert_items = [t for t in timeline if t["kind"] == "alert"]
    assert len(alert_items) == 3
    assert [t["timestamp"] for t in alert_items] == [
        "2026-11-24T10:00:00Z", "2026-11-24T10:10:00Z", "2026-11-24T10:20:00Z"]
    stamps = [t["timestamp"] for t in timeline]
    assert stamps == sorted(stamps)


@pytest.mark.parametrize("fmt", ["md", "html"])
def test_exported_case_details_match_the_application(case, tmp_path: Path, fmt: str) -> None:
    conn, cid = case
    shown = get_case(conn, cid)  # what the dashboard's case tabs read
    path, digest = export_case_report(conn, cid, fmt, out_dir=tmp_path / "out")
    text = path.read_text(encoding="utf-8")
    for value in (shown["title"], shown["status"], shown["severity"], shown["priority"]):
        assert str(value) in text
    for a in shown["alerts"]:
        assert a["alert_id"] in text and a["timestamp"] in text
    for n in shown["notes"]:
        assert n["body"].split(",")[0] in text
    assert "True Positive" in text and "Needs Review" in text
    # The export itself is recorded with the file's hash.
    audit = conn.execute("SELECT new_value FROM audit_log WHERE action = 'export' AND entity_id = ?",
                         (str(cid),)).fetchall()
    assert any(digest in r[0] for r in audit)
