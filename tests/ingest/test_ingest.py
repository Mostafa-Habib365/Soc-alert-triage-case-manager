"""Tests for `soc_triage.ingest` (CSV/JSON ingestion, validation, quarantine, generator).

Owner: Adham (Phase 1)
Covers normal, suspicious/malicious, malformed, and boundary edge cases.
"""

from __future__ import annotations

import copy
import ipaddress
import json
from pathlib import Path

import pytest

from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.ingest import (
    IngestResult,
    build_fault_samples,
    generate_synthetic_alerts,
    ingest_file,
    write_synthetic_dataset,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


@pytest.fixture
def cfg() -> dict:
    return copy.deepcopy(load_config(REPO_ROOT / "config" / "config.yaml"))


@pytest.fixture
def db_conn(tmp_path: Path):
    conn = connect(init_db(tmp_path / "test_soc.db"))
    try:
        yield conn
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 1. Normal & Suspicious Ingestion (CSV + JSON + JSONL)
# ---------------------------------------------------------------------------


def test_ingest_generated_csv_and_run_manifest(tmp_path: Path, cfg: dict, db_conn) -> None:
    alerts = generate_synthetic_alerts(seed=42, benign_count=60, include_attacks=True)
    csv_file = write_synthetic_dataset(alerts, tmp_path / "clean.csv")

    res = ingest_file(db_conn, csv_file, cfg, run_id="run-csv-01")
    assert isinstance(res, IngestResult)
    assert res.accepted == len(alerts)
    assert res.quarantined == 0
    assert len(res.dataset_sha256) == 64

    stored_count = db_conn.execute("SELECT COUNT(*) FROM alerts WHERE run_id = 'run-csv-01'").fetchone()[0]
    assert stored_count == len(alerts)

    run_row = db_conn.execute("SELECT * FROM runs WHERE run_id = 'run-csv-01'").fetchone()
    assert run_row["rows_accepted"] == len(alerts)
    assert run_row["rows_quarantined"] == 0
    assert run_row["finished_at"] is not None


def test_ingest_generated_json_and_timezone_normalisation(tmp_path: Path, cfg: dict, db_conn) -> None:
    payload = [
        {
            "alert_id": "J-001",
            "timestamp": "2026-11-24T14:30:00+02:00",
            "source": "AUTH",
            "event_type": "login_success",
            "user": "alice",
            "host": "ws-01",
            "src_ip": "192.0.2.10",
            "geo_country": "eg",
            "label": "BENIGN",
        },
        {
            "alert_id": "J-002",
            "timestamp": "2026-11-24T12:35:00Z",
            "source": "firewall",
            "event_type": "connection",
            "src_ip": "203.0.113.9",
            "dst_ip": "198.51.100.20",
            "dst_port": 0,
            "bytes_out": 0,
            "label": "malicious",
        },
    ]
    json_path = tmp_path / "events.json"
    json_path.write_text(json.dumps(payload), encoding="utf-8")

    res = ingest_file(db_conn, json_path, cfg, run_id="run-json-01")
    assert res.accepted == 2
    assert res.quarantined == 0

    r1 = db_conn.execute("SELECT * FROM alerts WHERE alert_id = 'J-001'").fetchone()
    assert r1["timestamp"] == "2026-11-24T12:30:00Z"  # +02:00 converted cleanly to UTC Z
    assert r1["source"] == "auth"
    assert r1["geo_country"] == "EG"
    assert r1["label"] == "benign"

    # Boundary check: port 0 and bytes_out 0 are valid lower bounds
    r2 = db_conn.execute("SELECT * FROM alerts WHERE alert_id = 'J-002'").fetchone()
    assert r2["dst_port"] == 0
    assert r2["bytes_out"] == 0


# ---------------------------------------------------------------------------
# 2. Malformed & Edge Cases — All 8 Quarantine Reason Codes
# ---------------------------------------------------------------------------


def test_all_quarantine_reason_codes_captured_without_crashing(tmp_path: Path, cfg: dict, db_conn) -> None:
    cfg["ingest"]["max_raw_bytes"] = 400
    jsonl_lines = [
        # 1. Valid baseline row
        json.dumps(
            {
                "alert_id": "OK-1",
                "timestamp": "2026-11-24T10:00:00Z",
                "source": "auth",
                "event_type": "login_failed",
                "src_ip": "192.0.2.1",
            }
        ),
        # 2. DUPLICATE_ID (same alert_id in batch)
        json.dumps(
            {
                "alert_id": "OK-1",
                "timestamp": "2026-11-24T10:01:00Z",
                "source": "auth",
                "event_type": "login_failed",
            }
        ),
        # 3. MISSING_FIELD
        json.dumps({"alert_id": "", "timestamp": "2026-11-24T10:02:00Z", "source": "auth", "event_type": "login"}),
        # 4. BAD_TIMESTAMP
        json.dumps({"alert_id": "E-TS", "timestamp": "not-a-timestamp", "source": "auth", "event_type": "login"}),
        # 5. BAD_ENUM (disallowed source)
        json.dumps({"alert_id": "E-ENUM", "timestamp": "2026-11-24T10:03:00Z", "source": "bluetooth", "event_type": "x"}),
        # 6. BAD_IP
        json.dumps(
            {
                "alert_id": "E-IP",
                "timestamp": "2026-11-24T10:04:00Z",
                "source": "firewall",
                "event_type": "connection",
                "src_ip": "999.1.2.3",
            }
        ),
        # 7. BAD_TYPE (dst_port > 65535)
        json.dumps(
            {
                "alert_id": "E-PORT",
                "timestamp": "2026-11-24T10:05:00Z",
                "source": "firewall",
                "event_type": "connection",
                "dst_port": 70000,
            }
        ),
        # 8. PARSE_ERROR (corrupt JSON syntax)
        '{"alert_id": "E-JSON", broken_json',
        # 9. OVERSIZE (> 400 bytes)
        json.dumps(
            {
                "alert_id": "E-BIG",
                "timestamp": "2026-11-24T10:06:00Z",
                "source": "edr",
                "event_type": "process_start",
                "process": "A" * 500,
            }
        ),
    ]
    jsonl_file = tmp_path / "mixed.jsonl"
    jsonl_file.write_text("\n".join(jsonl_lines) + "\n", encoding="utf-8")

    res = ingest_file(db_conn, jsonl_file, cfg, run_id="run-faults")
    assert res.accepted == 1
    assert res.quarantined == 8

    expected_codes = {
        "DUPLICATE_ID",
        "MISSING_FIELD",
        "BAD_TIMESTAMP",
        "BAD_ENUM",
        "BAD_IP",
        "BAD_TYPE",
        "PARSE_ERROR",
        "OVERSIZE",
    }
    assert set(res.quarantine_reasons) == expected_codes

    q_rows = db_conn.execute("SELECT reason_code FROM quarantine WHERE run_id = 'run-faults'").fetchall()
    assert {r["reason_code"] for r in q_rows} == expected_codes


def test_reingesting_same_file_quarantines_existing_duplicates(tmp_path: Path, cfg: dict, db_conn) -> None:
    rows = generate_synthetic_alerts(seed=7, benign_count=10, include_attacks=False)
    csv_path = write_synthetic_dataset(rows, tmp_path / "batch.csv")

    first = ingest_file(db_conn, csv_path, cfg, run_id="run-1")
    second = ingest_file(db_conn, csv_path, cfg, run_id="run-2")

    assert first.accepted == len(rows)
    assert first.quarantined == 0
    assert second.accepted == 0
    assert second.quarantined == len(rows)
    assert second.quarantine_reasons == {"DUPLICATE_ID": len(rows)}


def test_unsupported_extension_and_safety_guard(tmp_path: Path, cfg: dict, db_conn) -> None:
    bad_ext = tmp_path / "alerts.xml"
    bad_ext.write_text("<alerts/>", encoding="utf-8")
    with pytest.raises(ValueError, match="Unsupported file format"):
        ingest_file(db_conn, bad_ext, cfg, run_id="run-xml")

    unsafe_cfg = copy.deepcopy(cfg)
    unsafe_cfg["safety"]["network_access"] = True
    with pytest.raises(ValueError, match="network_access"):
        ingest_file(db_conn, bad_ext, unsafe_cfg, run_id="run-unsafe")


# ---------------------------------------------------------------------------
# 3. Synthetic Generator Determinism & RFC 5737 Safety Compliance
# ---------------------------------------------------------------------------


def test_generator_is_deterministic_and_rfc5737_compliant(tmp_path: Path) -> None:
    run_a = generate_synthetic_alerts(seed=42, benign_count=80, include_attacks=True)
    run_b = generate_synthetic_alerts(seed=42, benign_count=80, include_attacks=True)
    assert run_a == run_b

    scenarios = {r["scenario"] for r in run_a}
    for expected in (
        "R001_brute_force",
        "R002_off_hours_admin",
        "R003_R004_ioc_and_rare_proc",
        "R005_impossible_travel",
        "R006_port_scan",
        "R007_exfiltration",
    ):
        assert expected in scenarios

    # Verify every generated IP belongs strictly to RFC 5737 documentation blocks
    for row in run_a:
        for ip_col in ("src_ip", "dst_ip"):
            if row[ip_col] is not None:
                addr = ipaddress.ip_address(row[ip_col])
                assert any(addr in net for net in RFC5737_NETS), f"Non-RFC5737 IP generated: {addr}"

    faults = build_fault_samples()
    assert len(faults) == 5
