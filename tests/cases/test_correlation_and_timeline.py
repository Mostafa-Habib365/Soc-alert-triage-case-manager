"""Tests for Phase 2 `soc_triage.cases.correlation` (15-min clustering, peak priority,
MITRE kill-chain aggregation, chronological timeline, and escalation workflow).

Owner: Adham / Azoz (Student 3 — Phase 2)
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc_triage.cases import (
    CaseError,
    correlate_alerts_to_cases,
    escalate_case,
    get_case,
    get_case_audit_log,
    get_case_kill_chain,
    get_case_timeline,
)
from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.ingest import generate_synthetic_alerts, ingest_file, write_synthetic_dataset

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def cfg() -> dict:
    return load_config(REPO_ROOT / "config" / "config.yaml")


@pytest.fixture
def conn(tmp_path: Path):
    c = connect(init_db(tmp_path / "phase2_cases.db"))
    try:
        yield c
    finally:
        c.close()


def _multi_stage_events() -> list[dict]:
    scan = [
        {
            "alert_id": f"M-01-{port}",
            "timestamp": f"2026-11-24T10:00:{port - 20:02d}Z",
            "source": "firewall",
            "event_type": "connection",
            "host": "ws-09",
            "src_ip": "203.0.113.55",
            "dst_port": port,
            "label": "malicious",
            "scenario": "R006_port_scan",
        }
        for port in range(20, 40)
    ]
    brute = [
        {
            "alert_id": f"M-02-{i}",
            "timestamp": f"2026-11-24T10:04:{i * 10:02d}Z",
            "source": "auth",
            "event_type": "login_failed",
            "user": "alice",
            "host": "ws-09",
            "src_ip": "203.0.113.55",
            "label": "malicious",
            "scenario": "R001_brute_force",
        }
        for i in range(5)
    ]
    return [
        *scan,
        *brute,
        {
            "alert_id": "M-03",
            "timestamp": "2026-11-24T10:11:00Z",
            "source": "edr",
            "event_type": "process_start",
            "user": "alice",
            "host": "ws-09",
            "process": "dropper_sim.elf",
            "file_hash": "8dcd00aa87cd2f77c60d854cca986e848f0172b1157b9de40db0ca90785039d1",
            "label": "malicious",
            "scenario": "R003_known_bad_hash",
        },
        {
            "alert_id": "M-LATER",
            "timestamp": "2026-11-24T11:00:00Z",
            "source": "proxy",
            "event_type": "http_request",
            "host": "ws-09",
            "src_ip": "192.0.2.99",
            "bytes_out": 9_000_000,
            "label": "malicious",
            "scenario": "R007_exfiltration",
        },
    ]


def test_correlation_ignores_ground_truth_label_and_scenario(tmp_path: Path, cfg: dict) -> None:
    """Cases must be identical whether the synthetic answer columns are present, wrong, or missing."""

    def cases_for(events: list[dict], name: str) -> list[tuple[str, int, str]]:
        c = connect(init_db(tmp_path / f"{name}.db"))
        try:
            path = tmp_path / f"{name}.json"
            path.write_text(json.dumps(events), encoding="utf-8")
            ingest_file(c, path, cfg, run_id=name)
            out = []
            for cid in correlate_alerts_to_cases(c, window_minutes=15, min_severity="medium"):
                case = get_case(c, cid)
                out.append((case["severity"], case["alert_count"], case["summary"].split("|", 1)[1]))
            return out
        finally:
            c.close()

    events = _multi_stage_events()
    # A lone failed login and a lone connection are benign noise, even when labelled malicious.
    events.append(
        {
            "alert_id": "N-1",
            "timestamp": "2026-11-24T13:00:00Z",
            "source": "auth",
            "event_type": "login_failed",
            "user": "bob",
            "host": "ws-02",
            "src_ip": "192.0.2.10",
            "label": "malicious",
            "scenario": "R001_brute_force",
        }
    )
    flipped = [
        {**e, "label": "benign" if e.get("label") == "malicious" else "malicious", "scenario": "benign_baseline"}
        for e in events
    ]
    stripped = [{k: v for k, v in e.items() if k not in ("label", "scenario")} for e in events]

    original = cases_for(events, "original")
    assert len(original) == 2
    assert cases_for(flipped, "flipped") == original
    assert cases_for(stripped, "stripped") == original


def test_correlate_15min_window_peak_priority_and_kill_chain(tmp_path: Path, cfg: dict, conn) -> None:
    # Multi-stage attack within 15 minutes sharing src_ip and then host ws-09. Every signal is
    # observable (no ground-truth label/scenario is needed for correlation):
    # 10:00 port scan: 20 distinct ports from 203.0.113.55 -> ws-09 (medium, T1046 Discovery)
    # 10:04 brute force: 5 failed logins for alice from 203.0.113.55 (high, T1110.001 Credential Access)
    # 10:11 IOC dropper execution on ws-09, hash on the fake IOC list (critical, T1204.002 Execution)
    # Plus an unrelated 9 MB upload 49 minutes later (> 15m window -> separate case)
    events = _multi_stage_events()
    json_path = tmp_path / "multi_stage.json"
    json_path.write_text(json.dumps(events), encoding="utf-8")
    ingest_file(conn, json_path, cfg, run_id="run-corr")

    case_ids = correlate_alerts_to_cases(conn, window_minutes=15, min_severity="medium")
    assert len(case_ids) == 2

    first_case = get_case(conn, case_ids[0])
    assert first_case["alert_count"] == 26  # 20 scan + 5 failed logins + 1 dropper
    assert first_case["severity"] == "critical"
    assert first_case["priority"] == "P1-Critical"
    assert "Kill-Chain:" in first_case["summary"]

    stages = get_case_kill_chain(conn, case_ids[0])
    stage_names = [s["stage"] for s in stages]
    # Ordered by kill-chain phase: Discovery (1) -> Execution (3) -> Credential Access (4)
    assert stage_names == ["Discovery & Reconnaissance", "Execution", "Credential Access"]

    # Re-running correlation is idempotent (no duplicate cases created)
    rerun_ids = correlate_alerts_to_cases(conn, window_minutes=15, min_severity="medium")
    assert rerun_ids == case_ids


def test_escalation_workflow_and_chronological_timeline(tmp_path: Path, cfg: dict, conn) -> None:
    rows = generate_synthetic_alerts(seed=42, benign_count=40, include_attacks=True)
    csv_path = write_synthetic_dataset(rows, tmp_path / "full_dev.csv")
    ingest_file(conn, csv_path, cfg, run_id="run-dev")

    cids = correlate_alerts_to_cases(conn, window_minutes=15, min_severity="medium")
    assert len(cids) >= 4

    target_cid = cids[0]
    # Blank escalation note must fail
    with pytest.raises(CaseError, match="escalation_note"):
        escalate_case(conn, target_cid, "azoz", "   ")

    escalated = escalate_case(
        conn,
        target_cid,
        actor="azoz_tier1",
        escalation_note="Confirmed multi-alert compromise indicator; handing off to IR.",
        target_tier="Tier-2 Incident Response",
        assigned_to="sara_ir_lead",
        new_severity="P1-Critical",
    )
    assert escalated["status"] == "Contained"
    assert escalated["assigned_to"] == "sara_ir_lead"
    assert escalated["severity"] == "critical"
    assert any("ESCALATION -> Tier-2 Incident Response" in n["body"] for n in escalated["notes"])

    timeline = get_case_timeline(conn, target_cid)
    assert len(timeline) >= escalated["alert_count"] + 3
    # Verify chronological ordering of timestamps across timeline items
    timestamps = [item["timestamp"] for item in timeline]
    assert timestamps == sorted(timestamps)

    kinds = {item["kind"] for item in timeline}
    assert {"alert", "lifecycle", "note"}.issubset(kinds)

    audit = get_case_audit_log(conn, target_cid)
    assert any("Escalated" in (a["new_value"] or "") for a in audit)
