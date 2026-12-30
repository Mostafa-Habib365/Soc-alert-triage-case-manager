"""The sensor's ATT&CK id must survive the database, so the dashboard ranks as the engine does."""

import json

from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.ingest import ingest_file
from soc_triage.triage.triage_engine import run_method

ALERT = {"timestamp": "2026-12-30T08:00:00Z", "source": "edr", "event_type": "Suspicious PowerShell",
         "host": "ws-01", "severity": "medium"}


def load(tmp_path, *techniques):
    path = tmp_path / "a.json"
    path.write_text(json.dumps([{**ALERT, "alert_id": f"A{i}", "mitre_technique": t} for i, t in enumerate(techniques)]))
    conn = connect(init_db(tmp_path / "t.db"))
    assert ingest_file(conn, path, load_config(), "r1").accepted == len(techniques)
    return [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY id")]


def test_technique_is_stored_and_scored(tmp_path):
    rows = load(tmp_path, "t1059", "T1059.001", "not-an-id", None)
    assert [r["mitre_technique"] for r in rows] == ["T1059", "T1059.001", None, None]
    scores = {r["alert_id"]: r["components"]["mitre"]["points"] for r in run_method("proposed", rows, load_config(), "balanced")}
    assert scores["A0"] > 0 and scores["A1"] > 0 and scores["A2"] == scores["A3"] == 0


def test_older_database_gets_the_column(tmp_path):
    conn = connect(init_db(tmp_path / "old.db"))
    conn.execute("ALTER TABLE alerts DROP COLUMN mitre_technique")
    conn.commit()
    conn.close()
    conn = connect(init_db(tmp_path / "old.db"))
    assert "mitre_technique" in {r["name"] for r in conn.execute("PRAGMA table_info(alerts)")}
