"""Tests for soc_triage.evaluate (held-out benchmark + forensic case reports).

Owner: Farah (Student 5), CN5010 Phase 2.

Groups: metric maths checked by hand (normal), ground-truth isolation, malformed input,
edge cases, case reports, the full benchmark on generator data, and the CLI.
"""

from __future__ import annotations

import copy
import csv
import hashlib
import json
from pathlib import Path

import pytest

from soc_triage.cases import add_evidence, add_note, create_case
from soc_triage.config import ConfigError, load_config, validate_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.evaluate import (
    METRIC_COLUMNS,
    EvaluationError,
    evaluate_heldout,
    export_all_case_reports,
    export_case_report,
    split_ground_truth,
    tier_metrics,
    top_k_critical_recall,
    triage_consistency,
)
from soc_triage.evaluate.cli import main as cli_main
from soc_triage.evaluate.evaluator_exporter import case_metrics, per_scenario
from soc_triage.ingest import generate_synthetic_alerts, write_synthetic_dataset
from soc_triage.triage import run_method

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG = REPO_ROOT / "config" / "config.yaml"


@pytest.fixture(scope="module")
def cfg() -> dict:
    return load_config(CONFIG)


@pytest.fixture(scope="module")
def gen_alerts() -> list[dict]:
    # Seed 99: not the tuning seeds (42, 7) and not the stand-in held-out seed (2026).
    return generate_synthetic_alerts(seed=99, benign_count=150)


def _r(aid: str, prio: str, rank: int) -> dict:
    return {"alert_id": aid, "priority": prio, "rank": rank, "score": 50.0}


@pytest.fixture
def conn(tmp_path: Path):
    c = connect(init_db(tmp_path / "eval_cases.db"))
    try:
        yield c
    finally:
        c.close()


def _seed_case(conn) -> int:
    with conn:
        conn.execute(
            "INSERT INTO alerts (alert_id, timestamp, source, event_type, host, src_ip, label, scenario, raw) "
            "VALUES ('A-1', '2026-11-24T10:00:00Z', 'auth', 'login_failed', 'ws-01', '203.0.113.45', "
            "'malicious', 'R001_brute_force', '{\"label\": \"malicious\"}')"
        )
        conn.execute(
            "INSERT INTO alerts (alert_id, timestamp, source, event_type, host, src_ip) "
            "VALUES ('A-2', '2026-11-24T10:01:00Z', 'auth', 'login_failed', 'ws-01', '203.0.113.45')"
        )
    cid = create_case(conn, title="Brute force on <ws-01>", severity="high", actor="tester",
                      summary="Two failed logins", alert_ids=["A-1", "A-2"])
    add_note(conn, cid, "farah", "Checked source IP: documentation range.")
    add_evidence(conn, cid, kind="log_excerpt", description="auth excerpt", actor="farah",
                 content="Failed password for alice")
    return cid


# --- Normal: metric maths checked by hand ----------------------------------------------------
def test_tier_metrics_by_hand() -> None:
    labels = {"a": "malicious", "b": "malicious", "c": "benign", "d": "benign", "e": "benign"}
    res = [_r("a", "P1", 1), _r("b", "P4", 4), _r("c", "P2", 2), _r("d", "P4", 3), _r("e", "P4", 5)]
    m = tier_metrics(res, labels, ["P1", "P2", "P3"])
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (1, 1, 1, 2)
    assert m["precision"] == pytest.approx(0.5) and m["recall"] == pytest.approx(0.5)
    assert m["f1"] == pytest.approx(0.5)
    # benign class: precision 2/3, recall 2/3 -> F1 2/3; macro = (0.5 + 2/3) / 2
    assert m["macro_f1"] == pytest.approx((0.5 + 2 / 3) / 2)


def test_top_k_critical_recall_by_hand() -> None:
    labels = {"a": "malicious", "b": "benign", "c": "malicious", "d": "benign"}
    res = [_r("a", "P1", 1), _r("b", "P2", 2), _r("c", "P3", 3), _r("d", "P4", 4)]
    assert top_k_critical_recall(res, labels, 2) == pytest.approx(0.5)
    assert top_k_critical_recall(res, labels, 3) == pytest.approx(1.0)


def test_per_scenario_counts_detection() -> None:
    labels = {"a": "malicious", "b": "malicious", "c": "benign"}
    scen = {"a": "R006", "b": "R006", "c": "benign_dns"}
    out = per_scenario([_r("a", "P2", 1), _r("b", "P4", 2), _r("c", "P1", 3)], scen, labels, ["P1", "P2", "P3"])
    assert set(out) == {"R006"}
    assert out["R006"] == {"alerts": 2, "flagged": 1, "best_priority": "P2", "detected": True, "hit_rate": 0.5}


# --- Ground truth never reaches a method --------------------------------------------------------
def test_split_ground_truth_removes_label_scenario_and_raw(gen_alerts: list[dict]) -> None:
    rows = [dict(a, raw=json.dumps(a)) for a in gen_alerts]
    blind, labels, scen = split_ground_truth(rows)
    assert len(blind) == len(labels) == len(scen) == len(rows)
    for a in blind:
        assert not {"label", "scenario", "raw"} & set(a)


def test_triage_scores_do_not_depend_on_labels(gen_alerts: list[dict], cfg: dict) -> None:
    blind, _, _ = split_ground_truth(gen_alerts)
    flipped = [dict(a, label="benign" if a["label"] == "malicious" else "malicious") for a in gen_alerts]
    a = {r["alert_id"]: (r["priority"], r["score"]) for r in run_method("proposed", blind, cfg, "balanced")}
    b = {r["alert_id"]: (r["priority"], r["score"]) for r in run_method("proposed", flipped, cfg, "balanced")}
    assert a == b


def test_case_metrics_database_holds_no_ground_truth(gen_alerts: list[dict], cfg: dict, tmp_path: Path) -> None:
    from soc_triage.evaluate.evaluator_exporter import load_triage_into_db

    blind, _labels, _ = split_ground_truth(gen_alerts)
    res = run_method("proposed", blind, cfg, "balanced")
    c = connect(init_db(tmp_path / "gt.db"))
    try:
        n = load_triage_into_db(c, blind, res, ["P1", "P2", "P3"], "t")
        assert n == sum(r["priority"] != "P4" for r in res)
        row = c.execute("SELECT COUNT(*) FROM alerts WHERE label IS NOT NULL OR scenario IS NOT NULL "
                        "OR raw IS NOT NULL").fetchone()
        assert row[0] == 0
        assert c.execute("SELECT COUNT(*) FROM detections").fetchone()[0] == n
    finally:
        c.close()


# --- Malformed input ----------------------------------------------------------------------------
@pytest.mark.parametrize(
    "rows, msg",
    [
        ([], "empty"),
        ([{"alert_id": "x", "timestamp": "2026-11-24T10:00:00Z"}], "no usable label"),
        ([{"alert_id": "x", "label": "suspicious"}], "no usable label"),
        ([{"alert_id": "x", "label": "benign"}, {"alert_id": "x", "label": "benign"}], "duplicate"),
    ],
)
def test_split_ground_truth_rejects_bad_input(rows: list[dict], msg: str) -> None:
    with pytest.raises(EvaluationError, match=msg):
        split_ground_truth(rows)


def test_evaluate_needs_malicious_alerts(cfg: dict) -> None:
    benign_only = generate_synthetic_alerts(seed=99, benign_count=60, include_attacks=False)
    with pytest.raises(EvaluationError, match="no malicious"):
        evaluate_heldout(benign_only, cfg)


def test_bad_report_format_and_blank_actor(conn) -> None:
    cid = _seed_case(conn)
    with pytest.raises(EvaluationError, match="format"):
        export_case_report(conn, cid, "pdf")
    with pytest.raises(EvaluationError, match="actor"):
        export_case_report(conn, cid, "md", actor="  ")


def test_config_rejects_bad_evaluation_section(cfg: dict) -> None:
    bad = copy.deepcopy(cfg)
    bad["evaluation"]["urgent_priorities"] = ["P1", "P4"]
    with pytest.raises(ConfigError, match="subset"):
        validate_config(bad)
    bad = copy.deepcopy(cfg)
    bad["evaluation"]["top_k"] = 0
    with pytest.raises(ConfigError, match="top_k"):
        validate_config(bad)


# --- Edge cases ----------------------------------------------------------------------------------
def test_top_k_larger_than_attack_count() -> None:
    labels = {"a": "malicious", "b": "benign"}
    assert top_k_critical_recall([_r("a", "P1", 1), _r("b", "P4", 2)], labels, 20) == pytest.approx(1.0)


def test_nothing_flagged_gives_zero_not_crash() -> None:
    labels = {"a": "malicious", "b": "benign"}
    m = tier_metrics([_r("a", "P4", 1), _r("b", "P4", 2)], labels, ["P1", "P2"])
    assert m["precision"] == 0.0 and m["recall"] == 0.0 and m["f1"] == 0.0


def test_consistency_is_one_for_deterministic_methods(gen_alerts: list[dict], cfg: dict) -> None:
    blind, _, _ = split_ground_truth(gen_alerts)
    for method, profile in (("proposed", "balanced"), ("fifo", None), ("raw_severity", None)):
        assert triage_consistency(method, blind, cfg, profile, runs=3, seed=1) == pytest.approx(1.0)


def test_fifo_flags_everything_so_coverage_is_full(gen_alerts: list[dict], cfg: dict) -> None:
    blind, labels, _ = split_ground_truth(gen_alerts)
    m = case_metrics(blind, run_method("fifo", blind, cfg), labels, ["P1", "P2", "P3"], 15)
    assert m["alerts_in_cases"] == len(blind)
    assert m["malicious_coverage"] == pytest.approx(1.0)
    assert 0 < m["cases"] < len(blind)


# --- Case reports ---------------------------------------------------------------------------------
def test_markdown_report_sections_and_no_ground_truth(conn, tmp_path: Path) -> None:
    cid = _seed_case(conn)
    path, digest = export_case_report(conn, cid, "md", out_dir=tmp_path)
    text = path.read_text(encoding="utf-8")
    for heading in ("Summary", "kill chain", "Timeline", "Linked alerts", "Analyst notes", "Evidence", "Audit trail"):
        assert heading in text
    assert "A-1" in text and "A-2" in text and "Checked source IP" in text
    assert "malicious" not in text and "R001_brute_force" not in text
    assert digest == hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_html_report_escapes_and_is_audited(conn, tmp_path: Path) -> None:
    cid = _seed_case(conn)
    path, digest = export_case_report(conn, cid, "html", out_dir=tmp_path, actor="farah")
    text = path.read_text(encoding="utf-8")
    assert text.startswith("<!DOCTYPE html>")
    assert "&lt;ws-01&gt;" in text and "<ws-01>" not in text
    audit = conn.execute("SELECT actor, action, field, new_value FROM audit_log WHERE action = 'export'").fetchall()
    assert [(a["actor"], a["field"]) for a in audit] == [("farah", "report_html")]
    assert digest in audit[0]["new_value"]


def test_export_all_reports(conn, tmp_path: Path) -> None:
    _seed_case(conn)
    create_case(conn, title="Second", severity="low", actor="tester")
    done = export_all_case_reports(conn, "md", out_dir=tmp_path)
    assert [p.name for p, _ in done] == ["case_1_report.md", "case_2_report.md"]


# --- Full benchmark on generator data (not the held-out set) --------------------------------------
def test_benchmark_rows_cover_all_methods(gen_alerts: list[dict], cfg: dict) -> None:
    rows, scen = evaluate_heldout(gen_alerts, cfg)
    assert [(r["method"], r["profile"]) for r in rows] == [
        ("Proposed", "balanced"), ("Proposed", "high_sensitivity"), ("Proposed", "low_noise"),
        ("Baseline A (FIFO)", "-"), ("Baseline B (raw severity)", "-")]
    for r in rows:
        assert set(METRIC_COLUMNS) <= set(r)
        assert r["alerts"] == len(gen_alerts)
    by = {r["profile"] if r["method"] == "Proposed" else r["method"]: r for r in rows}
    assert by["Baseline A (FIFO)"]["flagged_recall"] == pytest.approx(1.0)
    assert by["balanced"]["flagged_macro_f1"] > by["Baseline A (FIFO)"]["flagged_macro_f1"]
    assert by["balanced"]["flagged_macro_f1"] > by["Baseline B (raw severity)"]["flagged_macro_f1"]
    assert by["balanced"]["top_k_critical_recall"] > by["Baseline B (raw severity)"]["top_k_critical_recall"]
    assert {s["scenario"] for s in scen} == {a["scenario"] for a in gen_alerts if a["label"] == "malicious"}


# --- CLI -------------------------------------------------------------------------------------------
def test_cli_refuses_heldout_without_flag(tmp_path: Path, gen_alerts: list[dict]) -> None:
    f = write_synthetic_dataset(gen_alerts, tmp_path / "heldout_test_alerts.json")
    assert cli_main(["--config", str(CONFIG), "benchmark", str(f), "--out", str(tmp_path / "o")]) == 2


def test_cli_standin_and_benchmark_write_outputs(tmp_path: Path) -> None:
    held = tmp_path / "heldout_test_alerts.json"
    assert cli_main(["--config", str(CONFIG), "standin", "--out", str(held)]) == 0
    rows = json.loads(held.read_text())
    assert len(rows) == 600 and sum(r["label"] == "malicious" for r in rows) == 36
    log = tmp_path / "log.md"
    log.write_text("# Log\n")
    assert cli_main(["--config", str(CONFIG), "benchmark", str(held), "--allow-heldout",
                     "--out", str(tmp_path / "o"), "--log", str(log)]) == 0
    run_dir = next((tmp_path / "o").iterdir())
    with (run_dir / "heldout_metrics.csv").open() as fh:
        assert len(list(csv.DictReader(fh))) == 5
    manifest = json.loads((run_dir / "run_manifest.json").read_text())
    assert manifest["dataset_sha256"] == hashlib.sha256(held.read_bytes()).hexdigest()
    assert "| Proposed | balanced |" in log.read_text()


def test_cli_standin_refuses_dev_seed(tmp_path: Path, cfg: dict) -> None:
    assert cli_main(["--config", str(CONFIG), "standin", "--seed", str(cfg["project"]["seed"]),
                     "--out", str(tmp_path / "x.json")]) == 2


def test_cli_report_needs_db(tmp_path: Path) -> None:
    assert cli_main(["--config", str(CONFIG), "report", "--db", str(tmp_path / "none.db"), "--all"]) == 2


def test_cli_sweep_refuses_dev_seed_and_prints_table(capsys, cfg: dict) -> None:
    assert cli_main(["--config", str(CONFIG), "sweep", "--seeds", str(cfg["project"]["seed"])]) == 2
    assert cli_main(["--config", str(CONFIG), "sweep", "--seeds", "2026"]) == 0
    out = capsys.readouterr().out
    assert "| Proposed | balanced |" in out and "| Baseline A (FIFO) | - |" in out
