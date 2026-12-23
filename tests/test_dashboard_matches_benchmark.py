"""The dashboard path (file -> SQLite -> triage -> cases) must give the benchmark's numbers.

Until 23 Dec 2026 ingestion dropped the sensor severity and the dashboard built cases from
fallback rules, so the same file gave different priorities and cases on screen.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from soc_triage.cases import correlate_alerts_to_cases
from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.evaluate.evaluator_exporter import case_metrics, split_ground_truth
from soc_triage.ingest import ingest_batch, ingest_file
from soc_triage.triage import run_method, save_verdicts

HELDOUT = Path(__file__).resolve().parents[1] / "data" / "synthetic" / "heldout_test_alerts.json"


@pytest.fixture
def cfg():
    return load_config()


@pytest.fixture
def conn(tmp_path):
    c = connect(init_db(tmp_path / "soc.db"))
    yield c
    c.close()


def _alerts(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM alerts")]


def test_heldout_file_gives_same_priorities_and_cases_as_benchmark(conn, cfg) -> None:
    blind, labels, _ = split_ground_truth(json.loads(HELDOUT.read_text(encoding="utf-8")))
    expected = run_method("proposed", blind, cfg, "balanced")
    ingest_file(conn, HELDOUT, cfg, "heldout")
    got = run_method("proposed", _alerts(conn), cfg, "balanced")
    assert [(r["alert_id"], r["score"], r["priority"]) for r in got] == \
           [(r["alert_id"], r["score"], r["priority"]) for r in expected]

    save_verdicts(conn, got)
    cases = correlate_alerts_to_cases(conn, triaged_only=True)
    bench = case_metrics(blind, expected, labels, ("P1", "P2", "P3"), 15)
    linked = conn.execute("SELECT COUNT(*) FROM case_alerts").fetchone()[0]
    assert (len(cases), linked) == (bench["cases"], bench["alerts_in_cases"]) == (35, 123)


def test_saving_verdicts_twice_does_not_duplicate_them_or_the_cases(conn, cfg) -> None:
    ingest_file(conn, HELDOUT, cfg, "heldout")
    results = run_method("proposed", _alerts(conn), cfg, "balanced")
    first = save_verdicts(conn, results)
    cases = correlate_alerts_to_cases(conn, triaged_only=True)
    assert save_verdicts(conn, results) == first
    assert conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0] == first
    assert correlate_alerts_to_cases(conn, triaged_only=True) == cases


@pytest.mark.parametrize(("value", "stored"), [("HIGH", "high"), ("", None), ("urgent!!", None)])
def test_severity_is_stored_and_unknown_words_do_not_reject_the_alert(conn, cfg, value, stored) -> None:
    csv = f"alert_id,timestamp,source,event_type,severity\nA-1,2026-11-16T10:00:00Z,auth,login_failed,{value}\n"
    result = ingest_batch(conn, [("a.csv", csv.encode())], cfg)
    assert (result.accepted, result.quarantined) == (1, 0)
    assert _alerts(conn)[0]["severity"] == stored


def test_old_database_gets_the_severity_column_and_json_values_back(tmp_path) -> None:
    path = init_db(tmp_path / "old.db")
    c = sqlite3.connect(path)
    c.execute("ALTER TABLE alerts DROP COLUMN severity")
    rows = [("J", '{"severity": "High"}'), ("C", "C,2026-11-16T10:00:00Z,auth"), ("N", None), ("L", "[1]")]
    c.executemany("INSERT INTO alerts (alert_id, timestamp, source, event_type, raw) "
                  "VALUES (?, '2026-11-16T10:00:00Z', 'auth', 'login_failed', ?)", rows)
    c.commit()
    c.close()
    init_db(path)
    init_db(path)  # safe to repeat
    c = connect(path)
    assert {r["alert_id"]: r["severity"] for r in c.execute("SELECT * FROM alerts")} == \
           {"J": "high", "C": None, "N": None, "L": None}
    c.close()
