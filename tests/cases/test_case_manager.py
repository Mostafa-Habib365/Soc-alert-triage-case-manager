"""Tests for `soc_triage.cases` (case lifecycle, notes, evidence, search, export, audit).

Owner: Adham / Azoz (Student 3 — Phase 1)
Covers normal workflows, suspicious/priority mappings, malformed inputs, and edge cases.
"""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

import pytest

from soc_triage.cases import (
    CaseError,
    CaseManager,
    CaseNotFoundError,
    InvalidTransition,
    add_evidence,
    add_note,
    assign_case,
    change_status,
    create_case,
    export_case,
    get_case,
    get_case_audit_log,
    link_alerts,
    list_cases,
    override_severity,
    search,
)
from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.ingest import generate_synthetic_alerts, ingest_file, write_synthetic_dataset

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def seeded_conn(tmp_path: Path):
    cfg = load_config(REPO_ROOT / "config" / "config.yaml")
    conn = connect(init_db(tmp_path / "cases_test.db"))
    rows = generate_synthetic_alerts(seed=42, benign_count=30, include_attacks=True)
    csv_file = write_synthetic_dataset(rows, tmp_path / "seed.csv")
    ingest_file(conn, csv_file, cfg, run_id="run-seed")
    try:
        yield conn
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 1. Lifecycle State Machine & Audit Immutability
# ---------------------------------------------------------------------------


def test_full_case_lifecycle_escalated_alias_and_closed_timestamp(seeded_conn) -> None:
    alert_ids = [
        r[0]
        for r in seeded_conn.execute(
            "SELECT alert_id FROM alerts WHERE scenario = 'R001_brute_force' LIMIT 3"
        ).fetchall()
    ]
    cid = create_case(
        seeded_conn,
        "Brute Force Against alice on ws-01",
        "P1-Critical",
        "analyst_azoz",
        summary="Repeated SSH failures from 203.0.113.45",
        alert_ids=alert_ids,
    )
    initial = get_case(seeded_conn, cid)
    assert initial["status"] == "New"
    assert initial["severity"] == "critical"
    assert initial["priority"] == "P1-Critical"
    assert initial["alert_count"] == 3
    assert initial["closed_at"] is None
    created_ts = initial["created_at"]

    assign_case(seeded_conn, cid, "tier2_responder", "soc_lead")
    change_status(seeded_conn, cid, "Triaged", "tier2_responder")
    change_status(seeded_conn, cid, "Investigating", "tier2_responder")
    add_note(seeded_conn, cid, "tier2_responder", "Verified 7 failed logins within 3 minutes.")
    # 'Escalated' maps cleanly to 'Contained' while recording escalation in audit_log
    change_status(seeded_conn, cid, "Escalated", "tier2_responder", justification="Session isolated")
    assert get_case(seeded_conn, cid)["status"] == "Contained"

    change_status(seeded_conn, cid, "Closed", "ir_lead", justification="Password rotated")
    closed = get_case(seeded_conn, cid)
    assert closed["status"] == "Closed"
    assert closed["closed_at"] is not None
    assert closed["created_at"] == created_ts  # created_at remains immutable
    assert [c["id"] for c in list_cases(seeded_conn, status="Closed")] == [cid]

    audit = get_case_audit_log(seeded_conn, cid)
    actions = [a["action"] for a in audit]
    assert "create" in actions
    assert "link" in actions
    assert "assign" in actions
    assert actions.count("status_change") == 4

    # Verify DB trigger blocks tampering with audit_log
    with pytest.raises(sqlite3.IntegrityError):
        seeded_conn.execute("UPDATE audit_log SET actor = 'tamper' WHERE entity_id = ?", (str(cid),))
    with pytest.raises(sqlite3.IntegrityError):
        seeded_conn.execute("DELETE FROM audit_log WHERE entity_id = ?", (str(cid),))


def test_illegal_transitions_rejected(seeded_conn) -> None:
    cid = create_case(seeded_conn, "Port Scan Alert", "medium", "analyst_1")

    # Cannot jump directly from New -> Investigating or New -> Closed
    with pytest.raises(InvalidTransition):
        change_status(seeded_conn, cid, "Investigating", "analyst_1")
    with pytest.raises(InvalidTransition):
        change_status(seeded_conn, cid, "Closed", "analyst_1")

    # Dismissing as False Positive is valid from New, and is terminal
    change_status(seeded_conn, cid, "False Positive", "analyst_1")
    dismissed = get_case(seeded_conn, cid)
    assert dismissed["status"] == "False Positive"
    assert dismissed["closed_at"] is not None

    with pytest.raises(InvalidTransition):
        change_status(seeded_conn, cid, "Investigating", "analyst_1")


# ---------------------------------------------------------------------------
# 2. Overrides, Evidence, Search, Export & Malformed Inputs
# ---------------------------------------------------------------------------


def test_severity_override_requires_justification_and_logs_note(seeded_conn) -> None:
    cid = create_case(seeded_conn, "Off-hours Admin Login", "medium", "analyst_1")
    with pytest.raises(CaseError, match="justification"):
        override_severity(seeded_conn, cid, "critical", "analyst_1", "   ")

    override_severity(
        seeded_conn,
        cid,
        "P1",
        "analyst_1",
        "Target host srv-db-01 holds production financial records.",
    )
    updated = get_case(seeded_conn, cid)
    assert updated["severity"] == "critical"
    assert any("Severity Override" in n["body"] for n in updated["notes"])


def test_evidence_validation_search_and_exports(tmp_path: Path, seeded_conn) -> None:
    first_alert_pk = seeded_conn.execute("SELECT id FROM alerts LIMIT 1").fetchone()[0]
    cid = create_case(seeded_conn, "IOC Hash Match on ws-02", "critical", "analyst_azoz")
    link_alerts(seeded_conn, cid, [first_alert_pk], "analyst_azoz")

    # File evidence without SHA-256 must fail
    with pytest.raises(CaseError, match="sha256"):
        add_evidence(seeded_conn, cid, "file", "Memory dump metadata", "analyst_azoz", file_name="dump.bin")

    fake_sha = hashlib.sha256(b"synthetic-artifact").hexdigest()
    ev_id = add_evidence(
        seeded_conn,
        cid,
        "file",
        "Captured process manifest",
        "analyst_azoz",
        file_name="manifest.json",
        sha256=fake_sha,
    )
    assert ev_id > 0

    hits = search(seeded_conn, "manifest", filters={"severity": "P1-Critical"})
    assert len(hits) == 1
    assert hits[0]["id"] == cid

    for fmt in ("json", "csv", "md", "html"):
        out = export_case(seeded_conn, cid, fmt, out_dir=tmp_path / "exports", actor="analyst_azoz")
        assert out.exists()
        assert out.stat().st_size > 0


def test_malformed_inputs_and_wrapper_class(tmp_path: Path) -> None:
    cm = CaseManager(tmp_path / "wrapper.db")
    cid = cm.create_case("Wrapper Smoke Case", "high", "azoz")
    cm.change_status(cid, "Triaged", "azoz")
    cm.add_note(cid, "azoz", "Initial triage complete.")
    listed = cm.list_cases(status="Triaged")
    assert len(listed) == 1
    assert listed[0]["id"] == cid

    conn = connect(tmp_path / "wrapper.db")
    try:
        with pytest.raises(CaseNotFoundError):
            get_case(conn, 99999)
        with pytest.raises(CaseError):
            create_case(conn, "   ", "low", "azoz")
        with pytest.raises(CaseError):
            add_note(conn, cid, "azoz", "   ")
    finally:
        conn.close()
