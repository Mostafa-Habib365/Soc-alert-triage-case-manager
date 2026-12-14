"""Phase 2 tests: the three tuned profiles, the tuning harness, and the documented FP/FN cases.

Owner: Mostafa (Student 2), CN5010 Phase 2.
The dev set here is rebuilt with the team generator (seed 42, 364 benign + 36 attacks),
the same 400 alerts the profiles were tuned on. No held-out data is used anywhere.
"""

from __future__ import annotations

import copy
import json

import pytest

from soc_triage.config import load_config
from soc_triage.ingest import generate_synthetic_alerts
from soc_triage.triage import TriageError, build_context, run_method, score_alerts
from soc_triage.triage.triage_engine import resolve_profile
from soc_triage.triage.tuning import evaluate, main as tuning_main, pick_profiles, run_grid

PROFILES = ("balanced", "high_sensitivity", "low_noise")


@pytest.fixture(scope="module")
def cfg():
    return load_config("config/config.yaml")


@pytest.fixture(scope="module")
def dev():
    alerts = generate_synthetic_alerts(seed=42, benign_count=364)
    return alerts, {a["alert_id"]: a["label"] for a in alerts}


def patching_burst():
    """Sysadmin patches six hosts over SSH from the jump host during the 22:30 UTC window."""
    hosts = ["srv-db-01", "srv-web-01", "ws-01", "ws-02", "ws-03", "ws-04"]
    return [{"alert_id": f"PATCH-{i + 1}", "timestamp": f"2026-11-24T22:{30 + i:02d}:00Z", "source": "auth",
             "event_type": "login_success", "user": "admin", "host": h, "src_ip": "192.0.2.10",
             "geo_country": "EG"} for i, h in enumerate(hosts)]


def low_and_slow_probe():
    """One new port every 20 minutes for 8 hours from one source IP."""
    return [{"alert_id": f"SLOW-{i + 1:02d}", "timestamp": f"2026-11-24T{8 + i // 3:02d}:{(i % 3) * 20:02d}:00Z",
             "source": "firewall", "event_type": "connection", "host": "srv-web-01", "src_ip": "203.0.113.99",
             "dst_ip": "198.51.100.10", "dst_port": 20 + i} for i in range(24)]


# ------------------------------------------------------------- profiles -----
def test_three_profiles_are_configured(cfg):
    for name in PROFILES:
        _, budgets, eff = resolve_profile(cfg, name)
        assert set(budgets) == {"severity", "asset_criticality", "ioc", "burst", "mitre"}
        assert eff["triage"]["priority_thresholds"] == cfg["triage"]["priority_thresholds"]  # shared
    assert cfg["triage"]["default_profile"] == "balanced"


def test_profile_overrides_reach_burst_window(cfg):
    # balanced uses a 15-minute window, the Phase 1 default 10 minutes
    pair = [{"alert_id": "A", "timestamp": "2026-11-24T10:00:00Z", "source": "auth", "event_type": "login_failed",
             "user": "alice"},
            {"alert_id": "B", "timestamp": "2026-11-24T10:12:00Z", "source": "auth", "event_type": "login_failed",
             "user": "alice"}]
    assert build_context(pair, cfg, "balanced").get("B").burst_count == 2
    assert build_context(pair, cfg, "phase1_default").get("B").burst_count == 1


@pytest.mark.parametrize("bad", [{"budgets": {"severity": 1}},
                                 {"weights": {}},
                                 {"budgets": {"severity": 1, "asset_criticality": 1, "ioc": 1, "burst": 1, "mitre": 1},
                                  "burst": {"keys": []}},
                                 {"budgets": {"severity": 1, "asset_criticality": 1, "ioc": 1, "burst": 1, "mitre": 1},
                                  "burst": {"saturation_count": 1}}])
def test_bad_profiles_are_rejected(cfg, bad):
    broken = copy.deepcopy(cfg)
    broken["triage"]["profiles"]["broken"] = bad
    with pytest.raises(TriageError):
        score_alerts([{"alert_id": "A", "timestamp": "2026-11-24T10:00:00Z", "event_type": "x"}], "broken", broken)


# ------------------------------------------------- tuned results on dev -----
def test_balanced_on_dev(cfg, dev):
    alerts, labels = dev
    m = evaluate(run_method("proposed", alerts, cfg, "balanced"), labels)
    assert m["benign_urgent"] == 0
    assert m["urgent_recall"] >= 0.75 and m["flagged_recall"] >= 0.9
    assert m["top_k_recall"] == 1.0


def test_high_sensitivity_on_dev(cfg, dev):
    alerts, labels = dev
    m = evaluate(run_method("proposed", alerts, cfg, "high_sensitivity"), labels)
    assert m["urgent_recall"] >= 0.85 and m["benign_urgent_rate"] <= 0.02


def test_low_noise_on_dev(cfg, dev):
    alerts, labels = dev
    m = evaluate(run_method("proposed", alerts, cfg, "low_noise"), labels)
    assert m["benign_flagged"] == 0 and m["flagged_recall"] >= 0.85


def test_every_profile_beats_both_baselines_on_dev(cfg, dev):
    alerts, labels = dev
    fifo = evaluate(run_method("fifo", alerts, cfg), labels)
    raw = evaluate(run_method("raw_severity", alerts, cfg), labels)
    for name in PROFILES:
        m = evaluate(run_method("proposed", alerts, cfg, name), labels)
        assert m["top_k_recall"] > max(fifo["top_k_recall"], raw["top_k_recall"])
        assert m["flagged_f1"] > max(fifo["flagged_f1"], raw["flagged_f1"])


# ---------------------------------------------- documented FP / FN cases -----
def test_known_fp_bulk_ssh_patching(cfg):
    """Documented false positive: a legitimate patch window looks like off-hours admin abuse."""
    worst = {p: min(r["priority"] for r in score_alerts(patching_burst(), p, cfg)) for p in PROFILES}
    assert worst == {"balanced": "P2", "high_sensitivity": "P1", "low_noise": "P3"}
    r = score_alerts(patching_burst(), "balanced", cfg)[0]
    assert "admin login at 22:3" in r["rationale"] and "burst" in r["rationale"]


def test_known_fn_low_and_slow_probe(cfg):
    """Documented false negative: probes spaced wider than the burst window never add up."""
    for p in PROFILES:
        results = score_alerts(low_and_slow_probe(), p, cfg)
        assert {r["priority"] for r in results} == {"P4"}
        assert all(r["mitre_technique"] is None for r in results)


def test_known_fn_first_probe_of_a_scan(cfg, dev):
    """Documented false negative: the first probes of a scan score low until the window fills."""
    alerts, _ = dev
    scan = sorted((a for a in alerts if a["scenario"] == "R006_port_scan"), key=lambda a: a["timestamp"])
    res = {r["alert_id"]: r for r in score_alerts(alerts, "balanced", cfg)}
    assert res[scan[0]["alert_id"]]["priority"] == "P4"
    assert res[scan[-1]["alert_id"]]["priority"] in ("P1", "P2")


# -------------------------------------------------------- tuning harness -----
def test_evaluate_counts_by_hand():
    results = [{"alert_id": "m1", "priority": "P1", "rank": 1}, {"alert_id": "b1", "priority": "P3", "rank": 2},
               {"alert_id": "m2", "priority": "P4", "rank": 3}, {"alert_id": "b2", "priority": "P4", "rank": 4}]
    labels = {"m1": "malicious", "m2": "malicious", "b1": "benign", "b2": "benign"}
    m = evaluate(results, labels, top_k=1)
    assert m["urgent_precision"] == 1.0 and m["urgent_recall"] == 0.5
    assert m["flagged_precision"] == 0.5 and m["benign_flagged"] == 1
    assert m["top_k_recall"] == 1.0


def test_small_grid_picks_one_setting_per_profile(cfg, dev):
    alerts, _ = dev
    grid = {"severity": [15, 30], "asset_criticality": [10], "ioc": [30], "burst": [30], "mitre": [30, 50],
            "window_minutes": [15], "saturation_count": [3], "port_scan_min_ports": [5, 10]}
    rows = run_grid(alerts, cfg, grid)
    assert len(rows) == 8
    chosen = pick_profiles(rows)
    assert set(chosen) == set(PROFILES)
    assert chosen["balanced"]["benign_urgent"] == 0 and chosen["low_noise"]["benign_flagged"] == 0


def test_tuning_refuses_heldout(tmp_path, capsys):
    path = tmp_path / "heldout_test_alerts.json"
    path.write_text(json.dumps([]), encoding="utf-8")
    assert tuning_main([str(path)]) == 2
    assert "held-out" in capsys.readouterr().err
