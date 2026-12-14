"""Held-out benchmark evaluator and forensic case-report exporter.

Owner: Farah (Student 5), CN5010 Phase 2.

Two jobs, one module (the plan's ``evaluator_exporter.py``):

(a) Case reports. ``export_case_report(conn, case_id, "md" | "html")`` writes one incident
    case as a structured forensic report: header, summary, MITRE kill chain, chronological
    timeline, linked alerts with the triage score and rationale, notes, evidence with SHA-256,
    the append-only audit trail, and a SHA-256 of the report body for chain of custody.
    Ground-truth columns (``label``, ``scenario``) never appear in a report.

(b) Benchmark. ``evaluate_heldout(alerts, cfg)`` runs the Proposed engine (each tuned profile)
    against Baseline A (FIFO) and Baseline B (raw severity) on the held-out alerts and measures:

    precision / recall / F1   positives are ``label == malicious``. Computed for two tiers:
                              flagged (P1-P3, "needs an analyst") and urgent (P1-P2).
    macro-F1                  mean of the malicious-class F1 and the benign-class F1 (same tier).
    Top-20 Critical Recall    attacks among the first 20 queue rows / min(20, number of attacks).
    Alert-to-Case Reduction   1 - (cases an analyst opens / alerts in the input). The flagged
                              alerts are correlated with Azoz's ``correlate_alerts_to_cases``.
                              Malicious coverage = attacks that end up inside some case.
    Triage Consistency        share of alerts whose priority and score are identical across
                              ``consistency_runs`` shuffled re-runs of the same method.

    No method ever sees the ground truth: labels are split off before triage and the case
    database gets the alerts with ``label``, ``scenario`` and ``raw`` removed. Labels are joined
    back only when the metrics are computed.

Command line (run from the repo root):

    python -m soc_triage.evaluate standin --out exports/heldout/heldout_test_alerts.json
    python -m soc_triage.evaluate benchmark exports/heldout/heldout_test_alerts.json --allow-heldout
    python -m soc_triage.evaluate report --db data/soc.db --case 1 --format html
    python -m soc_triage.evaluate report --db data/soc.db --all --format md
"""

from __future__ import annotations

import copy
import hashlib
import html
import json
import platform
import random
import sqlite3
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soc_triage.cases.case_manager import _audit, get_case, get_case_audit_log
from soc_triage.cases.correlation import correlate_alerts_to_cases, get_case_kill_chain, get_case_timeline
from soc_triage.db.init_db import connect, init_db
from soc_triage.triage.triage_engine import PRIORITY_TO_SEVERITY, run_method

GROUND_TRUTH_FIELDS: tuple[str, ...] = ("label", "scenario")
REPORT_FORMATS: frozenset[str] = frozenset({"md", "html"})
METHOD_LABELS: dict[str, str] = {
    "proposed": "Proposed",
    "fifo": "Baseline A (FIFO)",
    "raw_severity": "Baseline B (raw severity)",
}
# Columns of the held-out metrics CSV, in order.
METRIC_COLUMNS: tuple[str, ...] = (
    "method", "profile", "alerts", "malicious", "benign",
    "p1", "p2", "p3", "p4",
    "flagged_tp", "flagged_fp", "flagged_fn", "flagged_tn",
    "flagged_precision", "flagged_recall", "flagged_f1", "flagged_macro_f1",
    "urgent_tp", "urgent_fp", "urgent_fn", "urgent_tn",
    "urgent_precision", "urgent_recall", "urgent_f1", "urgent_macro_f1",
    "top_k", "top_k_critical_recall", "mean_rank_malicious",
    "cases", "alerts_in_cases", "alert_to_case_reduction_pct", "malicious_coverage",
    "cases_with_malicious", "benign_only_cases", "largest_case", "mean_case_size",
    "flagged_alerts", "triage_consistency", "scenarios_detected", "scenarios_total", "runtime_ms",
)
# Columns of the per-alert predictions CSV, in order. ``label`` and ``scenario`` are the ground
# truth, joined back after triage; the data has no expected priority, only benign / malicious.
PREDICTION_COLUMNS: tuple[str, ...] = (
    "method", "profile", "alert_id", "timestamp", "rank", "score", "priority", "flagged", "urgent",
    "mitre_technique", "label", "scenario", "flagged_correct", "rationale",
)
# Columns of the threshold / correlation-window sensitivity CSV, in order.
SENSITIVITY_COLUMNS: tuple[str, ...] = (
    "sweep", "method", "profile", "p1_threshold", "p2_threshold", "p3_threshold", "case_window_minutes",
    "p1", "p2", "p3", "p4", "flagged_alerts",
    "flagged_precision", "flagged_recall", "flagged_f1", "flagged_macro_f1",
    "urgent_precision", "urgent_recall", "urgent_f1", "urgent_fp",
    "top_k_critical_recall", "cases", "alert_to_case_reduction_pct", "malicious_coverage",
    "benign_only_cases", "scenarios_detected", "scenarios_total",
)
DEFAULT_THRESHOLD_SHIFTS: tuple[int, ...] = (-20, -15, -10, -5, 0, 5, 10, 15)
DEFAULT_SINGLE_STEPS: tuple[int, ...] = (-10, -5, 5, 10)
DEFAULT_CASE_WINDOWS: tuple[float, ...] = (5, 10, 15, 30, 60)


class EvaluationError(ValueError):
    """Raised for unusable evaluation input (no labels, empty set, bad method)."""


# ---------------------------------------------------------------------------
# Ground truth handling
# ---------------------------------------------------------------------------
def split_ground_truth(
    alerts: Iterable[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, str], dict[str, str]]:
    """Return (alerts without ground truth, labels by alert_id, scenarios by alert_id).

    ``raw`` is dropped as well, because the original line still carries the label.
    """
    blind: list[dict[str, Any]] = []
    labels: dict[str, str] = {}
    scenarios: dict[str, str] = {}
    for a in alerts:
        aid = str(a["alert_id"]).strip()
        if aid in labels:
            raise EvaluationError(f"duplicate alert_id {aid!r} in the evaluation set")
        label = a.get("label")
        if label not in ("benign", "malicious"):
            raise EvaluationError(f"alert {aid} has no usable label (got {label!r}); evaluation needs ground truth")
        labels[aid] = label
        scenarios[aid] = str(a.get("scenario") or "unknown")
        blind.append({k: v for k, v in a.items() if k not in GROUND_TRUTH_FIELDS and k != "raw"})
    if not blind:
        raise EvaluationError("the evaluation set is empty")
    return blind, labels, scenarios


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------
def _ratio(num: float, den: float) -> float:
    return num / den if den else 0.0


def _f1(p: float, r: float) -> float:
    return 0.0 if p + r == 0 else 2 * p * r / (p + r)


def tier_metrics(results: list[Mapping[str, Any]], labels: Mapping[str, str], prios: Iterable[str]) -> dict[str, float]:
    """Confusion counts, precision/recall/F1 for the malicious class, and macro-F1 over both classes."""
    prios = set(prios)
    tp = fp = fn = tn = 0
    for r in results:
        predicted = r["priority"] in prios
        actual = labels[r["alert_id"]] == "malicious"
        if predicted and actual:
            tp += 1
        elif predicted:
            fp += 1
        elif actual:
            fn += 1
        else:
            tn += 1
    precision, recall = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
    f1_mal = _f1(precision, recall)
    f1_ben = _f1(_ratio(tn, tn + fn), _ratio(tn, tn + fp))
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall,
            "f1": f1_mal, "macro_f1": (f1_mal + f1_ben) / 2}


def top_k_critical_recall(results: list[Mapping[str, Any]], labels: Mapping[str, str], k: int) -> float:
    """Attacks among the first k queue rows, divided by min(k, number of attacks)."""
    malicious = sum(1 for v in labels.values() if v == "malicious")
    if malicious == 0:
        return 0.0
    head = sorted(results, key=lambda r: r["rank"])[:k]
    return sum(labels[r["alert_id"]] == "malicious" for r in head) / min(k, malicious)


def mean_rank_malicious(results: list[Mapping[str, Any]], labels: Mapping[str, str]) -> float:
    ranks = [r["rank"] for r in results if labels[r["alert_id"]] == "malicious"]
    return sum(ranks) / len(ranks) if ranks else 0.0


def per_scenario(
    results: list[Mapping[str, Any]], scenarios: Mapping[str, str], labels: Mapping[str, str], prios: Iterable[str]
) -> dict[str, dict[str, Any]]:
    """For each attack scenario: alerts, alerts flagged, and whether at least one was flagged."""
    prios = set(prios)
    out: dict[str, dict[str, Any]] = {}
    for r in results:
        aid = r["alert_id"]
        if labels[aid] != "malicious":
            continue
        row = out.setdefault(scenarios[aid], {"alerts": 0, "flagged": 0, "best_priority": "P4"})
        row["alerts"] += 1
        if r["priority"] in prios:
            row["flagged"] += 1
        row["best_priority"] = min(row["best_priority"], r["priority"])
    for row in out.values():
        row["detected"] = row["flagged"] > 0
        row["hit_rate"] = _ratio(row["flagged"], row["alerts"])
    return out


def triage_consistency(
    method: str,
    alerts: list[Mapping[str, Any]],
    cfg: Mapping[str, Any] | None,
    profile: str | None,
    runs: int,
    seed: int,
) -> float:
    """Share of alerts with identical (priority, score) over `runs` re-runs on shuffled input."""
    rng = random.Random(seed)
    seen: dict[str, set[tuple[str, float | None]]] = defaultdict(set)
    for _ in range(runs):
        order = list(alerts)
        rng.shuffle(order)
        for r in run_method(method, order, cfg, profile):
            seen[r["alert_id"]].add((r["priority"], r["score"]))
    return _ratio(sum(1 for v in seen.values() if len(v) == 1), len(seen))


# ---------------------------------------------------------------------------
# Alert-to-case correlation on the method's own output
# ---------------------------------------------------------------------------
_ALERT_COLUMNS = ("alert_id", "timestamp", "source", "event_type", "user", "host", "src_ip", "dst_ip",
                  "dst_port", "process", "file_hash", "bytes_out", "geo_country")


def load_triage_into_db(
    conn: sqlite3.Connection, blind_alerts: list[Mapping[str, Any]], results: list[Mapping[str, Any]],
    prios: Iterable[str], run_label: str,
) -> int:
    """Insert the alerts a method flagged, each with one detection row carrying its triage verdict.

    Only flagged alerts go in, with no ground truth, so correlation sees exactly what the method
    put in front of an analyst. Returns the number of alerts inserted.
    """
    prios = set(prios)
    by_id = {str(a["alert_id"]): a for a in blind_alerts}
    flagged = [r for r in results if r["priority"] in prios]
    with conn:
        conn.execute("INSERT OR IGNORE INTO runs (run_id) VALUES (?)", (run_label,))
        for r in flagged:
            a = by_id[r["alert_id"]]
            cur = conn.execute(
                f"INSERT INTO alerts ({', '.join(_ALERT_COLUMNS)}, run_id) VALUES "
                f"({', '.join('?' for _ in _ALERT_COLUMNS)}, ?)",
                (*(a.get(c) for c in _ALERT_COLUMNS), run_label),
            )
            tech = r.get("mitre_technique")
            rule_id = f"TRIAGE_{tech or 'NONE'}"
            conn.execute(
                "INSERT OR IGNORE INTO rules (rule_id, name, description, severity, mitre_technique) "
                "VALUES (?, ?, ?, 'medium', ?)",
                (rule_id, f"Triage verdict ({tech or 'no technique'})",
                 "Composite triage score from soc_triage.triage, stored so cases can inherit it", tech),
            )
            conn.execute(
                "INSERT INTO detections (alert_id, rule_id, score, severity, explanation, run_id) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (cur.lastrowid, rule_id, float(r["score"] or 0.0), PRIORITY_TO_SEVERITY[r["priority"]],
                 r["rationale"], run_label),
            )
    return len(flagged)


def case_metrics(
    blind_alerts: list[Mapping[str, Any]], results: list[Mapping[str, Any]], labels: Mapping[str, str],
    prios: Iterable[str], window_minutes: float, db_dir: Path | None = None,
) -> dict[str, Any]:
    """Correlate the flagged alerts into cases (fresh database) and measure the analyst workload."""
    with tempfile.TemporaryDirectory(dir=db_dir) as tmp:
        db_path = init_db(Path(tmp) / "eval.db")
        conn = connect(db_path)
        try:
            load_triage_into_db(conn, blind_alerts, results, prios, "eval")
            case_ids = correlate_alerts_to_cases(conn, window_minutes=window_minutes, min_severity="low",
                                                 actor="evaluator")
            members: dict[int, list[str]] = defaultdict(list)
            for row in conn.execute(
                "SELECT ca.case_id, a.alert_id FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id"
            ):
                members[int(row["case_id"])].append(row["alert_id"])
        finally:
            conn.close()
    in_cases = {aid for ids in members.values() for aid in ids}
    malicious = [aid for aid, v in labels.items() if v == "malicious"]
    with_mal = sum(1 for ids in members.values() if any(labels[a] == "malicious" for a in ids))
    total = len(labels)
    return {
        "cases": len(case_ids),
        "alerts_in_cases": len(in_cases),
        "alert_to_case_reduction_pct": 100.0 * (1 - _ratio(len(case_ids), total)) if total else 0.0,
        "malicious_coverage": _ratio(sum(1 for a in malicious if a in in_cases), len(malicious)),
        "cases_with_malicious": with_mal,
        "benign_only_cases": len(case_ids) - with_mal,
        "largest_case": max((len(v) for v in members.values()), default=0),
        "mean_case_size": _ratio(sum(len(v) for v in members.values()), len(members)),
    }


# ---------------------------------------------------------------------------
# Benchmark
# ---------------------------------------------------------------------------
def evaluate_method(
    method: str, profile: str | None, blind: list[dict[str, Any]], labels: Mapping[str, str],
    scenarios: Mapping[str, str], cfg: Mapping[str, Any], db_dir: Path | None = None,
    predictions: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """All metrics for one method (and profile). Returns (metrics row, per-scenario table).

    If ``predictions`` is a list, one row per alert (see ``PREDICTION_COLUMNS``) is appended to it.
    """
    ev = cfg["evaluation"]
    started = time.perf_counter()
    results = run_method(method, blind, cfg, profile)
    runtime_ms = (time.perf_counter() - started) * 1000
    counts = Counter(r["priority"] for r in results)
    flagged = tier_metrics(results, labels, ev["flagged_priorities"])
    urgent = tier_metrics(results, labels, ev["urgent_priorities"])
    scen = per_scenario(results, scenarios, labels, ev["flagged_priorities"])
    row: dict[str, Any] = {
        "method": METHOD_LABELS[method],
        "profile": profile or "-",
        "alerts": len(results),
        "malicious": sum(1 for v in labels.values() if v == "malicious"),
        "benign": sum(1 for v in labels.values() if v == "benign"),
        **{p.lower(): counts.get(p, 0) for p in ("P1", "P2", "P3", "P4")},
        **{f"flagged_{k}": v for k, v in flagged.items()},
        **{f"urgent_{k}": v for k, v in urgent.items()},
        "flagged_alerts": flagged["tp"] + flagged["fp"],
        "top_k": ev["top_k"],
        "top_k_critical_recall": top_k_critical_recall(results, labels, ev["top_k"]),
        "mean_rank_malicious": mean_rank_malicious(results, labels),
        **case_metrics(blind, results, labels, ev["flagged_priorities"], ev["case_window_minutes"], db_dir),
        "triage_consistency": triage_consistency(method, blind, cfg, profile, ev["consistency_runs"],
                                                 cfg["project"]["seed"]),
        "scenarios_detected": sum(1 for s in scen.values() if s["detected"]),
        "scenarios_total": len(scen),
        "runtime_ms": runtime_ms,
    }
    if predictions is not None:
        predictions.extend(prediction_rows(results, labels, scenarios, cfg, row["method"], row["profile"]))
    return row, scen


def prediction_rows(
    results: list[Mapping[str, Any]], labels: Mapping[str, str], scenarios: Mapping[str, str],
    cfg: Mapping[str, Any], method_label: str, profile: str,
) -> list[dict[str, Any]]:
    """One row per alert, in queue order: the method's verdict next to the ground truth."""
    ev = cfg["evaluation"]
    flagged_set, urgent_set = set(ev["flagged_priorities"]), set(ev["urgent_priorities"])
    out = []
    for r in sorted(results, key=lambda x: x["rank"]):
        aid = r["alert_id"]
        flagged = r["priority"] in flagged_set
        out.append({
            "method": method_label,
            "profile": profile,
            "alert_id": aid,
            "timestamp": r.get("timestamp"),
            "rank": r["rank"],
            "score": "" if r["score"] is None else r["score"],
            "priority": r["priority"],
            "flagged": int(flagged),
            "urgent": int(r["priority"] in urgent_set),
            "mitre_technique": r.get("mitre_technique") or "",
            "label": labels[aid],
            "scenario": scenarios[aid] if labels[aid] == "malicious" else "",
            "flagged_correct": int(flagged == (labels[aid] == "malicious")),
            "rationale": r.get("rationale", ""),
        })
    return out


def evaluate_heldout(
    alerts: list[Mapping[str, Any]], cfg: Mapping[str, Any], db_dir: Path | None = None,
    predictions: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Run every proposed profile plus both baselines. Returns (metric rows, per-scenario rows).

    Pass a list as ``predictions`` to also collect the per-alert verdicts of every method.
    """
    blind, labels, scenarios = split_ground_truth(alerts)
    if not any(v == "malicious" for v in labels.values()):
        raise EvaluationError("the evaluation set has no malicious alerts, so recall is undefined")
    plan = [("proposed", p) for p in cfg["evaluation"]["profiles"]] + [("fifo", None), ("raw_severity", None)]
    rows, scen_rows = [], []
    for method, profile in plan:
        row, scen = evaluate_method(method, profile, blind, labels, scenarios, cfg, db_dir, predictions)
        rows.append(row)
        for name, s in sorted(scen.items()):
            scen_rows.append({"method": row["method"], "profile": row["profile"], "scenario": name, **s})
    return rows, scen_rows


# ---------------------------------------------------------------------------
# Sensitivity: priority thresholds and the alert-to-case window
# ---------------------------------------------------------------------------
def _valid_thresholds(th: Mapping[str, float], max_score: float) -> bool:
    return max_score >= th["P1"] > th["P2"] > th["P3"] >= 0


def _with(cfg: Mapping[str, Any], thresholds: Mapping[str, float] | None = None,
          window: float | None = None) -> dict[str, Any]:
    new = copy.deepcopy(dict(cfg))
    if thresholds is not None:
        new["triage"]["priority_thresholds"] = dict(thresholds)
    if window is not None:
        new["evaluation"]["case_window_minutes"] = window
    new["evaluation"]["consistency_runs"] = 1   # consistency is reported by the benchmark, not here
    return new


def sensitivity_analysis(
    alerts: list[Mapping[str, Any]], cfg: Mapping[str, Any], *,
    shifts: Iterable[int] = DEFAULT_THRESHOLD_SHIFTS,
    single_steps: Iterable[int] = DEFAULT_SINGLE_STEPS,
    windows: Iterable[float] = DEFAULT_CASE_WINDOWS,
    db_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Re-run the benchmark while varying one setting at a time. Returns rows of ``SENSITIVITY_COLUMNS``.

    sweep = ``threshold_shift``   P1/P2/P3 all moved by the same amount (proposed profiles only;
                                  the baselines do not use the thresholds).
    sweep = ``threshold_single``  one of P1, P2, P3 moved, the other two kept (proposed only).
    sweep = ``case_window``       the alert-to-case window, thresholds as configured (every method).

    Combinations that break max_score >= P1 > P2 > P3 >= 0 are skipped. The explainable floors
    (IOC -> P2, T1486 -> P1, T1041 -> P2) still apply, so some alerts do not move with the thresholds.
    This is an analysis of the frozen engine, not a tuning step: never pick thresholds from held-out rows.
    """
    blind, labels, scenarios = split_ground_truth(alerts)
    if not any(v == "malicious" for v in labels.values()):
        raise EvaluationError("the evaluation set has no malicious alerts, so recall is undefined")
    base = dict(cfg["triage"]["priority_thresholds"])
    max_score = cfg["triage"]["max_score"]
    base_window = cfg["evaluation"]["case_window_minutes"]
    profiles = list(cfg["evaluation"]["profiles"])

    settings: list[tuple[str, dict[str, float], float]] = []
    for d in shifts:
        settings.append(("threshold_shift", {k: v + d for k, v in base.items()}, base_window))
    for key in ("P1", "P2", "P3"):
        for d in single_steps:
            if d:
                settings.append(("threshold_single", {**base, key: base[key] + d}, base_window))
    rows: list[dict[str, Any]] = []

    def _add(sweep: str, method: str, profile: str | None, th: dict[str, float], window: float) -> None:
        row, _ = evaluate_method(method, profile, blind, labels, scenarios, _with(cfg, th, window), db_dir)
        rows.append({
            "sweep": sweep, "method": row["method"], "profile": row["profile"],
            "p1_threshold": th["P1"], "p2_threshold": th["P2"], "p3_threshold": th["P3"],
            "case_window_minutes": window,
            **{c: row[c] for c in SENSITIVITY_COLUMNS[7:]},
        })

    for sweep, th, window in settings:
        if not _valid_thresholds(th, max_score):
            continue
        for p in profiles:
            _add(sweep, "proposed", p, th, window)
    for window in windows:
        if window <= 0:
            raise EvaluationError(f"case window must be positive (got {window})")
        for method, profile in [("proposed", p) for p in profiles] + [("fifo", None), ("raw_severity", None)]:
            _add("case_window", method, profile, base, window)
    return rows


# ---------------------------------------------------------------------------
# Reproducibility manifest and experiment log
# ---------------------------------------------------------------------------
def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def git_commit(repo_dir: str | Path = ".") -> str:
    try:
        out = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], capture_output=True, text=True,
                             timeout=10, check=False)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def build_manifest(dataset: Path, config_path: Path, cfg: Mapping[str, Any], alerts: int, rejected: Mapping[str, int],
                   started: str) -> dict[str, Any]:
    from importlib.metadata import PackageNotFoundError, version

    def _v(pkg: str) -> str:
        try:
            return version(pkg)
        except PackageNotFoundError:
            return "not installed"

    return {
        "run_id": f"eval-{started.replace(':', '').replace('-', '')}",
        "started_utc": started,
        "finished_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dataset_file": str(dataset),
        "dataset_sha256": sha256_file(dataset),
        "config_file": str(config_path),
        "config_sha256": sha256_file(config_path),
        "git_commit": git_commit(config_path.parent.parent if config_path.parent.name == "config" else "."),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "packages": {p: _v(p) for p in ("PyYAML", "pytest", "soc-triage")},
        "seed": cfg["project"]["seed"],
        "alerts_evaluated": alerts,
        "rows_rejected": dict(rejected),
        "parameters": dict(cfg["evaluation"]),
        "profiles": {p: cfg["triage"]["profiles"][p] for p in cfg["evaluation"]["profiles"]},
    }


def _fmt(v: Any) -> Any:
    return round(v, 4) if isinstance(v, float) else v


def experiment_log_entry(manifest: Mapping[str, Any], rows: list[Mapping[str, Any]], note: str = "") -> str:
    """One Markdown section for docs/experiment_log.md."""
    lines = [
        f"### {manifest['run_id']}",
        "",
        f"- Started / finished (UTC): {manifest['started_utc']} / {manifest['finished_utc']}",
        f"- Dataset: `{manifest['dataset_file']}`, SHA-256 `{manifest['dataset_sha256']}`",
        f"- Config: `{manifest['config_file']}`, SHA-256 `{manifest['config_sha256']}`",
        f"- Code: git `{manifest['git_commit']}`; Python {manifest['python']}; {manifest['platform']}",
        f"- Seed {manifest['seed']}; alerts evaluated {manifest['alerts_evaluated']}; "
        f"rejected {manifest['rows_rejected'] or 0}",
        f"- Parameters: {json.dumps(manifest['parameters'])}",
    ]
    if note:
        lines.append(f"- Note: {note}")
    lines += ["", "| Method | Profile | Flagged P / R / F1 | Macro-F1 | Urgent P / R | Top-20 | Reduction % "
              "| Coverage | Consistency |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in rows:
        lines.append(
            f"| {r['method']} | {r['profile']} | {r['flagged_precision']:.3f} / {r['flagged_recall']:.3f} / "
            f"{r['flagged_f1']:.3f} | {r['flagged_macro_f1']:.3f} | {r['urgent_precision']:.3f} / "
            f"{r['urgent_recall']:.3f} | {r['top_k_critical_recall']:.3f} | {r['alert_to_case_reduction_pct']:.1f} "
            f"| {r['malicious_coverage']:.3f} | {r['triage_consistency']:.3f} |"
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Forensic case report
# ---------------------------------------------------------------------------
def _case_detections(conn: sqlite3.Connection, case_id: int) -> dict[str, list[dict[str, Any]]]:
    rows = conn.execute(
        """
        SELECT a.alert_id AS ref, d.rule_id, d.score, d.severity, d.explanation, r.mitre_technique
        FROM detections d
        JOIN case_alerts ca ON ca.alert_id = d.alert_id
        JOIN alerts a ON a.id = d.alert_id
        LEFT JOIN rules r ON r.rule_id = d.rule_id
        WHERE ca.case_id = ?
        ORDER BY d.id
        """,
        (case_id,),
    ).fetchall()
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        out[r["ref"]].append(dict(r))
    return out


def build_case_report(conn: sqlite3.Connection, case_id: int) -> dict[str, Any]:
    """Everything a case report shows, as plain data (used by both formats and by the dashboard)."""
    conn.row_factory = sqlite3.Row
    case = get_case(conn, case_id)
    dets = _case_detections(conn, case_id)
    reviews = {r["alert_id"]: r for r in conn.execute(
        "SELECT r.* FROM alert_reviews r JOIN case_alerts ca ON ca.alert_id = r.alert_id WHERE ca.case_id = ?",
        (case_id,))}
    alerts = []
    for a in case["alerts"]:
        alert = {k: v for k, v in a.items() if k not in GROUND_TRUTH_FIELDS and k != "raw"}
        alert["detections"] = dets.get(a["alert_id"], [])
        rev = reviews.get(a["id"])
        alert["classification"] = rev["classification"] if rev else "Needs Review"
        alert["review_status"] = rev["status"] if rev else "Open"
        alerts.append(alert)
    timeline = [
        {k: v for k, v in t.items()} for t in get_case_timeline(conn, case_id)
    ]
    return {
        "case": {k: case[k] for k in ("id", "title", "status", "severity", "priority", "assigned_to", "summary",
                                      "created_at", "updated_at", "closed_at")},
        "kill_chain": get_case_kill_chain(conn, case_id),
        "timeline": timeline,
        "alerts": alerts,
        "notes": case["notes"],
        "evidence": case["evidence"],
        "audit": get_case_audit_log(conn, case_id),
    }


def _md_cell(v: Any) -> str:
    return str("" if v is None else v).replace("|", "\\|").replace("\n", " ")


def render_markdown(report: Mapping[str, Any], generated_at: str) -> str:
    c = report["case"]
    out = [
        f"# Incident Case Report: Case #{c['id']}",
        "",
        f"**{_md_cell(c['title'])}**",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Status | {c['status']} |",
        f"| Severity / priority | {c['severity']} ({c['priority']}) |",
        f"| Assigned analyst | {_md_cell(c['assigned_to'] or 'Unassigned')} |",
        f"| Created / updated (UTC) | {c['created_at']} / {c['updated_at']} |",
        f"| Closed (UTC) | {c['closed_at'] or 'Open'} |",
        f"| Linked alerts | {len(report['alerts'])} |",
        f"| Report generated (UTC) | {generated_at} |",
        "",
        "## 1. Summary",
        "",
        _md_cell(c["summary"]) or "_No summary recorded._",
        "",
        "## 2. MITRE ATT&CK kill chain",
        "",
    ]
    if report["kill_chain"]:
        out += ["| # | Stage | Tactic | Techniques |", "| --- | --- | --- | --- |"]
        out += [f"| {s['order']} | {s['stage']} | {s['tactic']} | {', '.join(s['techniques'])} |"
                for s in report["kill_chain"]]
    else:
        out.append("_No technique mapped._")
    out += ["", "## 3. Timeline (UTC)", "", "| Time | Kind | Stage | Source / actor | Summary |",
            "| --- | --- | --- | --- | --- |"]
    out += [f"| {t['timestamp']} | {t['kind']} | {_md_cell(t.get('stage'))} | {_md_cell(t.get('actor_or_source'))} "
            f"| {_md_cell(t.get('summary'))} |" for t in report["timeline"]]
    out += ["", "## 4. Linked alerts and triage rationale", "",
            "| Alert | Time | Source:event | Host | User | Src IP | Score | Analyst classification | Why it was raised |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for a in report["alerts"]:
        d = a["detections"][0] if a["detections"] else {}
        score = f"{d['score']:.1f}" if d else "-"
        out.append(
            f"| `{a['alert_id']}` | {a['timestamp']} | {a['source']}:{a['event_type']} | {_md_cell(a.get('host'))} "
            f"| {_md_cell(a.get('user'))} | {_md_cell(a.get('src_ip'))} | {score} | {a['classification']} "
            f"| {_md_cell(d.get('explanation', 'No detection stored'))} |"
        )
    out += ["", f"## 5. Analyst notes ({len(report['notes'])})", ""]
    out += [f"- {n['created_at']} **{_md_cell(n['author'])}**: {_md_cell(n['body'])}" for n in report["notes"]] or [
        "_None._"]
    out += ["", f"## 6. Evidence ({len(report['evidence'])})", ""]
    if report["evidence"]:
        out += ["| Added (UTC) | Kind | Description | SHA-256 | Added by |", "| --- | --- | --- | --- | --- |"]
        out += [f"| {e['added_at']} | {e['kind']} | {_md_cell(e['description'])} | `{e.get('sha256') or '-'}` "
                f"| {_md_cell(e['added_by'])} |" for e in report["evidence"]]
    else:
        out.append("_None._")
    out += ["", "## 7. Audit trail (append-only)", "", "| # | Time (UTC) | Actor | Action | Field | Old -> new |",
            "| --- | --- | --- | --- | --- | --- |"]
    out += [f"| {r['id']} | {r['at']} | {_md_cell(r['actor'])} | {r['action']} | {_md_cell(r.get('field'))} "
            f"| {_md_cell(r.get('old_value'))} -> {_md_cell(r.get('new_value'))} |" for r in report["audit"]]
    out += ["", "## 8. Handling notice", "",
            "Synthetic data only (RFC 5737 addresses, fake indicators). Containment is a recorded status, "
            "never an action taken by this tool."]
    return "\n".join(out) + "\n"


def render_html(report: Mapping[str, Any], generated_at: str) -> str:
    e = lambda v: html.escape("" if v is None else str(v))  # noqa: E731
    c = report["case"]

    def table(headers: list[str], rows: list[list[Any]]) -> str:
        if not rows:
            return "<p><em>None.</em></p>"
        head = "".join(f"<th>{e(h)}</th>" for h in headers)
        body = "".join("<tr>" + "".join(f"<td>{e(v)}</td>" for v in r) + "</tr>" for r in rows)
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"

    alerts = []
    for a in report["alerts"]:
        d = a["detections"][0] if a["detections"] else {}
        alerts.append([a["alert_id"], a["timestamp"], f"{a['source']}:{a['event_type']}", a.get("host"), a.get("user"),
                       a.get("src_ip"), f"{d['score']:.1f}" if d else "-", a["classification"],
                       d.get("explanation", "No detection stored")])
    sections = [
        ("1. Summary", f"<p>{e(c['summary']) or '<em>No summary recorded.</em>'}</p>"),
        ("2. MITRE ATT&CK kill chain", table(["#", "Stage", "Tactic", "Techniques"],
                                             [[s["order"], s["stage"], s["tactic"], ", ".join(s["techniques"])]
                                              for s in report["kill_chain"]])),
        ("3. Timeline (UTC)", table(["Time", "Kind", "Stage", "Source / actor", "Summary"],
                                    [[t["timestamp"], t["kind"], t.get("stage"), t.get("actor_or_source"),
                                      t.get("summary")] for t in report["timeline"]])),
        ("4. Linked alerts and triage rationale", table(
            ["Alert", "Time", "Source:event", "Host", "User", "Src IP", "Score", "Analyst classification",
             "Why it was raised"], alerts)),
        (f"5. Analyst notes ({len(report['notes'])})",
         table(["Time", "Author", "Note"], [[n["created_at"], n["author"], n["body"]] for n in report["notes"]])),
        (f"6. Evidence ({len(report['evidence'])})",
         table(["Added", "Kind", "Description", "SHA-256", "Added by"],
               [[x["added_at"], x["kind"], x["description"], x.get("sha256") or "-", x["added_by"]]
                for x in report["evidence"]])),
        ("7. Audit trail (append-only)",
         table(["#", "Time", "Actor", "Action", "Field", "Old", "New"],
               [[r["id"], r["at"], r["actor"], r["action"], r.get("field"), r.get("old_value"), r.get("new_value")]
                for r in report["audit"]])),
    ]
    meta = table(["Field", "Value"], [
        ["Status", c["status"]], ["Severity / priority", f"{c['severity']} ({c['priority']})"],
        ["Assigned analyst", c["assigned_to"] or "Unassigned"],
        ["Created / updated (UTC)", f"{c['created_at']} / {c['updated_at']}"], ["Closed (UTC)", c["closed_at"] or "Open"],
        ["Linked alerts", len(report["alerts"])], ["Report generated (UTC)", generated_at]])
    style = ("body{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}"
             "table{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem;font-size:.9rem}"
             "th,td{border:1px solid #ccc;padding:.35rem .5rem;text-align:left;vertical-align:top}"
             "th{background:#f2f2f2}code{font-size:.85rem}.notice{color:#555;font-size:.85rem}")
    body = "".join(f"<h2>{e(t)}</h2>{s}" for t, s in sections)
    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>Case #{e(c['id'])} report</title><style>{style}</style></head><body>"
        f"<h1>Incident Case Report: Case #{e(c['id'])}</h1><p><strong>{e(c['title'])}</strong></p>{meta}{body}"
        "<p class='notice'>Synthetic data only (RFC 5737 addresses, fake indicators). Containment is a recorded "
        "status, never an action taken by this tool.</p></body></html>\n"
    )


def export_case_report(
    conn: sqlite3.Connection, case_id: int, fmt: str = "md", *, out_dir: str | Path = "exports/reports",
    actor: str = "evaluator_exporter",
) -> tuple[Path, str]:
    """Write a forensic Markdown or HTML report for one case. Returns (path, SHA-256 of the file).

    The export is recorded in the append-only audit log with the file's hash, so a reviewer
    can later check that a report was not edited after it was produced.
    """
    norm = (fmt or "").strip().lower()
    if norm not in REPORT_FORMATS:
        raise EvaluationError(f"unsupported report format {fmt!r}; use one of {sorted(REPORT_FORMATS)}")
    if not str(actor or "").strip():
        raise EvaluationError("actor must not be blank")
    report = build_case_report(conn, case_id)
    generated_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    text = render_markdown(report, generated_at) if norm == "md" else render_html(report, generated_at)
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    path = target / f"case_{case_id}_report.{norm}"
    path.write_text(text, encoding="utf-8")
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    with conn:
        _audit(conn, entity_type="case", entity_id=case_id, action="export", actor=actor.strip(),
               field=f"report_{norm}", new_value=f"{path.name} sha256={digest}")
    return path, digest


def export_all_case_reports(
    conn: sqlite3.Connection, fmt: str = "md", *, out_dir: str | Path = "exports/reports",
    actor: str = "evaluator_exporter",
) -> list[tuple[Path, str]]:
    ids = [int(r[0]) for r in conn.execute("SELECT id FROM cases ORDER BY id")]
    return [export_case_report(conn, cid, fmt, out_dir=out_dir, actor=actor) for cid in ids]


__all__ = [
    "METRIC_COLUMNS",
    "EvaluationError",
    "build_case_report",
    "build_manifest",
    "case_metrics",
    "evaluate_heldout",
    "evaluate_method",
    "experiment_log_entry",
    "export_all_case_reports",
    "export_case_report",
    "mean_rank_malicious",
    "per_scenario",
    "render_html",
    "render_markdown",
    "split_ground_truth",
    "tier_metrics",
    "top_k_critical_recall",
    "triage_consistency",
]
