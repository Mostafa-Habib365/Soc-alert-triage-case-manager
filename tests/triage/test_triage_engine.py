"""Tests for `soc_triage.triage` (composite score, P1-P4 rationale, Baseline A and B, CLI).

Owner: Mostafa (Student 2), CN5010 Phase 1.
Groups: normal (benign stays low), suspicious (attacks rise), malformed (rejected with a
clear error), edge (exact thresholds, floors, look-back window, profiles).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from soc_triage.config import load_config
from soc_triage.ingest.generator import FAKE_IOC_SHA256
from soc_triage.triage import (
    TriageError,
    baseline_fifo,
    baseline_raw_severity,
    baseline_raw_severity_all,
    build_context,
    run_method,
    score_alert,
    score_alerts,
)
from soc_triage.triage.cli import main as cli_main
from soc_triage.triage.triage_engine import priority_from_score

P1D = "phase1_default"  # Phase 1 weights; these unit tests check exact Phase 1 numbers

RESULT_KEYS = {"alert_id", "method", "timestamp", "score", "priority", "priority_label", "severity",
               "mitre_technique", "components", "rationale"}


@pytest.fixture(scope="module")
def cfg():
    return load_config("config/config.yaml")


def alert(alert_id="A-1", ts="2026-11-24T10:00:00Z", source="edr", event_type="process_start", **extra):
    base = {"alert_id": alert_id, "timestamp": ts, "source": source, "event_type": event_type, "host": "ws-01"}
    base.update(extra)
    return base


def failed_logins(n, start_minute=0, step_seconds=20, user="alice", host="ws-01"):
    return [
        alert(f"BF-{i}", f"2026-11-24T10:{start_minute + (i * step_seconds) // 60:02d}:{(i * step_seconds) % 60:02d}Z",
              "auth", "login_failed", user=user, host=host, src_ip="203.0.113.45")
        for i in range(n)
    ]


# ---------------------------------------------------------------- normal -----
def test_normal_benign_process_is_p4_with_full_rationale(cfg):
    r = score_alert(alert(process="sshd"), P1D, cfg=cfg)
    assert set(r) == RESULT_KEYS
    assert r["priority"] == "P4" and r["severity"] == "low"
    assert r["score"] == 17.5  # severity low 7.5 + asset medium 10
    for part in ("severity low", "asset ws-01 medium", "no IOC match", "no burst", "no MITRE technique"):
        assert part in r["rationale"]


def test_normal_points_add_up_to_score(cfg):
    r = score_alert(alert(host="srv-db-01"), P1D, cfg=cfg)
    assert r["score"] == pytest.approx(sum(c["points"] for c in r["components"].values()))
    assert r["components"]["asset_criticality"]["points"] == 20


def test_normal_single_failed_login_is_not_urgent(cfg):
    r = score_alert(failed_logins(1)[0], P1D, cfg=cfg)
    assert r["mitre_technique"] == "T1110"
    assert r["priority"] in ("P3", "P4")


def test_normal_steady_benign_traffic_has_no_burst(cfg):
    spaced = [alert(f"N-{i}", f"2026-11-24T{8 + i:02d}:00:00Z", "proxy", "http_request", host="ws-03")
              for i in range(6)]
    results = score_alerts(spaced, cfg=cfg)
    assert all(r["components"]["burst"]["points"] == 0 for r in results)
    assert all(r["priority"] == "P4" for r in results)


def test_normal_output_feeds_case_manager_vocabulary(cfg):
    from soc_triage.cases.case_manager import SEVERITY_TO_PRIORITY

    r = score_alert(alert(), cfg=cfg)
    assert SEVERITY_TO_PRIORITY[r["severity"]] == r["priority_label"]


# ------------------------------------------------------------ suspicious -----
def test_suspicious_brute_force_rises_with_the_burst(cfg):
    results = {r["alert_id"]: r for r in score_alerts(failed_logins(7), P1D, cfg=cfg)}
    assert results["BF-0"]["priority"] == "P3"
    assert results["BF-4"]["priority"] == "P2"  # 5th failure = burst saturated
    assert results["BF-6"]["score"] > results["BF-0"]["score"]
    assert "burst 7x login_failed for user=alice" in results["BF-6"]["rationale"]


def test_suspicious_ioc_hash_execution(cfg):
    r = score_alert(alert(file_hash=FAKE_IOC_SHA256, process="dropper.bin"), P1D, cfg=cfg)
    assert r["mitre_technique"] == "T1204"
    assert r["components"]["ioc"]["points"] == 30
    assert r["priority"] in ("P1", "P2")


def test_suspicious_ioc_on_critical_server_is_p1(cfg):
    r = score_alert(alert(file_hash=FAKE_IOC_SHA256, host="srv-db-01"), P1D, cfg=cfg)
    assert r["priority"] == "P1" and r["score"] >= 80


def test_suspicious_exfiltration_floor(cfg):
    r = score_alert(alert(source="proxy", event_type="http_request", bytes_out=18_500_000), P1D, cfg=cfg)
    assert r["mitre_technique"] == "T1041"
    assert r["score"] < 60 and r["priority"] == "P2"
    assert "raised to P2: high-impact technique T1041" in r["rationale"]


def test_suspicious_port_scan_detected_after_min_ports(cfg):
    scan = [alert(f"PS-{i}", f"2026-11-24T13:00:{i * 2:02d}Z", "firewall", "connection",
                  src_ip="203.0.113.77", dst_port=1000 + i) for i in range(12)]
    results = {r["alert_id"]: r for r in score_alerts(scan, P1D, cfg=cfg)}
    assert results["PS-8"]["mitre_technique"] is None  # 9 ports so far
    assert results["PS-9"]["mitre_technique"] == "T1046"  # 10th distinct port


def test_suspicious_impossible_travel_and_off_hours_admin(cfg):
    travel = [alert("T-1", "2026-11-24T12:00:00Z", "auth", "login_success", user="omar", geo_country="EG"),
              alert("T-2", "2026-11-24T12:12:00Z", "auth", "login_success", user="omar", geo_country="US")]
    r = {x["alert_id"]: x for x in score_alerts(travel, cfg=cfg)}
    assert r["T-1"]["mitre_technique"] is None
    assert r["T-2"]["mitre_technique"] == "T1078" and "12 min after EG" in r["T-2"]["rationale"]
    admin = score_alert(alert(ts="2026-11-24T23:15:00Z", source="auth", event_type="login_success",
                              user="admin", host="srv-db-01"), cfg=cfg)
    assert admin["mitre_technique"] == "T1078" and "off-hours" in admin["rationale"]


@pytest.mark.parametrize("profile", ["phase1_default", "balanced", "high_sensitivity", "low_noise"])
def test_suspicious_ransomware_is_always_p1(cfg, profile):
    r = score_alert(alert(mitre_technique="T1486", host="ws-01"), profile, cfg=cfg)
    assert r["priority"] == "P1"  # floor: impact techniques (weight 1.0) are never below P1


# ------------------------------------------------------------- malformed -----
@pytest.mark.parametrize(
    "bad, message",
    [
        ({"timestamp": "2026-11-24T10:00:00Z", "event_type": "x"}, "alert_id"),
        ({"alert_id": "A", "event_type": "x"}, "timestamp"),
        ({"alert_id": "A", "timestamp": "24/11/2026 99:00", "event_type": "x"}, "ISO-8601"),
        ({"alert_id": "A", "timestamp": "2026-11-24T10:00:00Z", "event_type": "  "}, "event_type"),
    ],
)
def test_malformed_alerts_are_rejected(cfg, bad, message):
    with pytest.raises(TriageError, match=message):
        score_alert(bad, cfg=cfg)


def test_malformed_not_a_dict(cfg):
    with pytest.raises(TriageError, match="must be a dict"):
        score_alert(["A-1"], cfg=cfg)


def test_malformed_unknown_profile_and_method(cfg):
    with pytest.raises(TriageError, match="unknown profile"):
        score_alert(alert(), profile="paranoid", cfg=cfg)
    with pytest.raises(TriageError, match="unknown method"):
        run_method("magic", [alert()], cfg)


def test_malformed_bad_config_is_caught(cfg):
    broken = copy.deepcopy(cfg)
    broken["triage"]["priority_thresholds"] = {"P1": 40, "P2": 60, "P3": 80}
    with pytest.raises(TriageError, match="priority_thresholds"):
        score_alert(alert(), cfg=broken)


def test_malformed_odd_field_types_do_not_crash(cfg):
    r = score_alert(alert(bytes_out="not-a-number", dst_port="x", severity="banana", host=None), cfg=cfg)
    assert r["priority"] == "P4" and "unknown host" in r["rationale"]


# ------------------------------------------------------------------ edge -----
@pytest.mark.parametrize("score, expected", [(100, "P1"), (80, "P1"), (79.9, "P2"), (60, "P2"),
                                             (59.9, "P3"), (40, "P3"), (39.9, "P4"), (0, "P4")])
def test_edge_exact_thresholds(cfg, score, expected):
    assert priority_from_score(score, cfg) == expected


def test_edge_score_is_capped_at_max(cfg):
    r = score_alert(alert(severity="critical", host="srv-db-01", file_hash=FAKE_IOC_SHA256,
                          mitre_technique="T1486"), cfg=cfg)
    assert r["score"] == 100


def test_edge_burst_window_looks_back_only(cfg):
    two = failed_logins(1) + [alert("BF-late", "2026-11-24T10:10:01Z", "auth", "login_failed",
                                    user="alice", src_ip="203.0.113.45")]
    ctx = build_context(two, cfg, P1D)
    assert ctx.get("BF-0").burst_count == 1
    assert ctx.get("BF-late").burst_count == 1  # 10 min 1 s later: outside the window


def test_edge_order_of_input_does_not_change_scores(cfg):
    forwards = score_alerts(failed_logins(6), cfg=cfg)
    backwards = score_alerts(list(reversed(failed_logins(6))), cfg=cfg)
    assert [(r["alert_id"], r["score"]) for r in forwards] == [(r["alert_id"], r["score"]) for r in backwards]


def test_edge_custom_profile_changes_weights(cfg):
    custom = copy.deepcopy(cfg)
    custom["triage"]["profiles"]["asset_only"] = {"budgets": {"severity": 0, "asset_criticality": 100, "ioc": 0,
                                                             "burst": 0, "mitre": 0}}
    r = score_alert(alert(host="srv-db-01"), profile="asset_only", cfg=custom)
    assert r["score"] == 100 and r["method"] == "proposed:asset_only"


# -------------------------------------------------------------- baselines ----
def test_baseline_a_fifo_is_arrival_order(cfg):
    alerts = [alert("B", "2026-11-24T10:05:00Z"), alert("A", "2026-11-24T10:00:00Z"),
              alert("C", "2026-11-24T10:05:00Z")]
    results = baseline_fifo(alerts, cfg)
    assert [r["alert_id"] for r in results] == ["A", "B", "C"]
    assert [r["rank"] for r in results] == [1, 2, 3]
    assert {r["priority"] for r in results} == {"P3"} and results[0]["score"] is None
    assert set(results[0]) == RESULT_KEYS | {"rank"}


def test_baseline_b_uses_raw_severity_only(cfg):
    plain = baseline_raw_severity(alert(file_hash=FAKE_IOC_SHA256, host="srv-db-01"), cfg)
    assert plain["priority"] == "P4" and plain["score"] == 25  # IOC and asset ignored on purpose
    assert baseline_raw_severity(alert(severity="critical"), cfg)["priority"] == "P1"
    assert baseline_raw_severity(alert(event_type="login_failed"), cfg)["priority"] == "P3"
    ranked = baseline_raw_severity_all([alert("x"), alert("y", severity="high")], cfg)
    assert ranked[0]["alert_id"] == "y" and ranked[0]["rank"] == 1


def test_all_three_methods_share_one_shape(cfg):
    alerts = failed_logins(3)
    for method in ("proposed", "fifo", "raw_severity"):
        results = run_method(method, alerts, cfg)
        assert len(results) == 3
        assert all(set(r) == RESULT_KEYS | {"rank"} for r in results)


# -------------------------------------------------------------------- CLI ----
def test_cli_runs_on_team_dataset(capsys, tmp_path):
    out = tmp_path / "scores.csv"
    assert cli_main(["data/synthetic/synthetic_alerts.json", "--top", "3", "--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert "Read 216 valid alerts" in text and "Baseline A (FIFO)" in text and "Baseline B" in text
    assert len(out.read_text(encoding="utf-8").splitlines()) == 1 + 3 * 216


def test_cli_skips_malformed_rows(capsys, tmp_path):
    rows = [alert("OK-1"), {"alert_id": "", "timestamp": "x"}, alert("OK-1")]
    path = tmp_path / "dev_alerts.json"
    path.write_text(json.dumps(rows), encoding="utf-8")
    assert cli_main([str(path), "--method", "proposed", "--top", "0"]) == 0
    assert "Read 1 valid alerts" in capsys.readouterr().out


def test_cli_refuses_heldout_file(tmp_path, capsys):
    path = tmp_path / "heldout_test_alerts.json"
    path.write_text(json.dumps([alert()]), encoding="utf-8")
    assert cli_main([str(path)]) == 2
    assert "held-out" in capsys.readouterr().err
    assert cli_main([str(path), "--allow-heldout", "--top", "0"]) == 0


def test_cli_reads_ingested_database(tmp_path, capsys):
    from soc_triage.db.init_db import connect, init_db
    from soc_triage.ingest import ingest_file

    cfg = load_config("config/config.yaml")
    db = tmp_path / "soc.db"
    conn = connect(init_db(db))
    try:
        res = ingest_file(conn, Path("data/synthetic/synthetic_alerts.csv"), cfg, run_id="triage-test")
    finally:
        conn.close()
    assert cli_main(["--db", str(db), "--method", "proposed", "--top", "1"]) == 0
    assert f"Read {res.accepted} valid alerts" in capsys.readouterr().out
