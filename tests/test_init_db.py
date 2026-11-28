"""Tests for the database schema (Farah, Phase 1)."""

import sqlite3

import pytest

from soc_triage.db.init_db import EXPECTED_TABLES, connect, init_db, list_tables


@pytest.fixture
def db(tmp_path):
    path = init_db(tmp_path / "test.db")
    conn = connect(path)
    yield conn
    conn.close()


def add_alert(conn, alert_id="A-1"):
    cur = conn.execute(
        "INSERT INTO alerts (alert_id, timestamp, source, event_type, user, host) "
        "VALUES (?, '2026-11-22T09:00:00Z', 'auth', 'login_failed', 'alice', 'ws-01')",
        (alert_id,),
    )
    return cur.lastrowid


def add_case(conn, status="New", closed_at=None):
    cur = conn.execute(
        "INSERT INTO cases (title, status, severity, closed_at) VALUES ('Brute force on ws-01', ?, 'high', ?)",
        (status, closed_at),
    )
    return cur.lastrowid


# --- normal ---------------------------------------------------------------

def test_all_tables_created(tmp_path):
    path = init_db(tmp_path / "t.db")
    assert set(EXPECTED_TABLES) <= set(list_tables(path))


def test_init_is_idempotent(tmp_path):
    path = tmp_path / "t.db"
    init_db(path)
    init_db(path)  # second run must not fail or duplicate the version row
    conn = connect(path)
    assert conn.execute("SELECT COUNT(*) FROM schema_version").fetchone()[0] == 1
    conn.close()


def test_reset_removes_data(tmp_path):
    path = init_db(tmp_path / "t.db")
    conn = connect(path)
    with conn:
        add_alert(conn)
    conn.close()
    init_db(path, reset=True)
    conn = connect(path)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0
    conn.close()


def test_case_links_alert(db):
    alert = add_alert(db)
    case = add_case(db)
    db.execute("INSERT INTO case_alerts (case_id, alert_id) VALUES (?, ?)", (case, alert))
    row = db.execute(
        "SELECT a.alert_id FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id WHERE ca.case_id = ?", (case,)
    ).fetchone()
    assert row["alert_id"] == "A-1"


# --- malformed / rejected -------------------------------------------------

def test_duplicate_alert_id_rejected(db):
    add_alert(db, "A-1")
    with pytest.raises(sqlite3.IntegrityError):
        add_alert(db, "A-1")


def test_invalid_case_status_rejected(db):
    with pytest.raises(sqlite3.IntegrityError):
        add_case(db, status="Done")


def test_foreign_keys_enforced(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO case_alerts (case_id, alert_id) VALUES (999, 999)")


def test_bad_quarantine_reason_rejected(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "INSERT INTO quarantine (source_file, row_number, raw_row, reason_code) VALUES ('f.csv', 3, 'x', 'OOPS')"
        )


def test_invalid_json_in_detection_rejected(db):
    alert = add_alert(db)
    db.execute(
        "INSERT INTO rules (rule_id, name, description, severity) VALUES ('R001', 'Brute force', 'd', 'high')"
    )
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "INSERT INTO detections (alert_id, rule_id, score, severity, explanation, matched_fields) "
            "VALUES (?, 'R001', 70, 'high', 'why', '{not json')",
            (alert,),
        )


# --- edge cases -----------------------------------------------------------

def test_closed_case_requires_closed_at(db):
    with pytest.raises(sqlite3.IntegrityError):
        add_case(db, status="Closed", closed_at=None)
    assert add_case(db, status="Closed", closed_at="2026-11-23T10:00:00Z")


def test_open_case_must_not_have_closed_at(db):
    with pytest.raises(sqlite3.IntegrityError):
        add_case(db, status="Investigating", closed_at="2026-11-23T10:00:00Z")


def test_file_evidence_requires_hash(db):
    case = add_case(db)
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "INSERT INTO evidence (case_id, kind, description, added_by) VALUES (?, 'file', 'pcap', 'farah')", (case,)
        )


def test_score_out_of_range_rejected(db):
    alert = add_alert(db)
    db.execute("INSERT INTO rules (rule_id, name, description, severity) VALUES ('R001', 'n', 'd', 'high')")
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "INSERT INTO detections (alert_id, rule_id, score, severity, explanation) VALUES (?, 'R001', 101, 'high', 'x')",
            (alert,),
        )


def test_audit_log_is_append_only(db):
    db.execute(
        "INSERT INTO audit_log (entity_type, entity_id, action, actor) VALUES ('case', '1', 'create', 'farah')"
    )
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("UPDATE audit_log SET actor = 'someone_else'")
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("DELETE FROM audit_log")


def test_deleting_case_cascades_to_notes(db):
    case = add_case(db)
    db.execute("INSERT INTO notes (case_id, author, body) VALUES (?, 'farah', 'checked logs')", (case,))
    db.execute("DELETE FROM cases WHERE id = ?", (case,))
    assert db.execute("SELECT COUNT(*) FROM notes").fetchone()[0] == 0
