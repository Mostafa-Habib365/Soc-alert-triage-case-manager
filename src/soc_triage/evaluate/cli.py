"""Command line for the evaluator: `python -m soc_triage.evaluate {standin,benchmark,sweep,sensitivity,report}`.

Owner: Farah (Student 5), CN5010 Phase 2.

    # 1. Stand-in held-out set (only until Ziad pushes data/heldout_test_alerts.json)
    python -m soc_triage.evaluate standin --out exports/heldout/heldout_test_alerts.json
    # 2. Held-out benchmark: metrics, per-scenario and per-alert predictions CSVs, run manifest, log entry
    python -m soc_triage.evaluate benchmark exports/heldout/heldout_test_alerts.json --allow-heldout \
        --log docs/experiment_log.md
    # 3. Threshold and alert-to-case window sensitivity (CSV; analysis only, never for tuning)
    python -m soc_triage.evaluate sensitivity exports/heldout/heldout_test_alerts.json --allow-heldout
    # 4. Forensic case reports from an ingested + correlated database
    python -m soc_triage.evaluate report --db data/soc.db --case 1 --format html
    python -m soc_triage.evaluate report --db data/soc.db --all --format md
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from soc_triage.config import load_config
from soc_triage.db.init_db import connect
from soc_triage.evaluate.evaluator_exporter import (
    DEFAULT_CASE_WINDOWS,
    DEFAULT_SINGLE_STEPS,
    DEFAULT_THRESHOLD_SHIFTS,
    METRIC_COLUMNS,
    PREDICTION_COLUMNS,
    SENSITIVITY_COLUMNS,
    EvaluationError,
    _fmt,
    build_manifest,
    evaluate_heldout,
    experiment_log_entry,
    export_all_case_reports,
    export_case_report,
    sensitivity_analysis,
)
from soc_triage.ingest.generator import generate_synthetic_alerts, write_synthetic_dataset
from soc_triage.triage.cli import read_alert_file
from soc_triage.triage.triage_engine import check_triage_config


def _write_csv(path: Path, rows: list[dict], columns: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        w.writerows({k: _fmt(v) for k, v in r.items()} for r in rows)


def cmd_standin(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ev = cfg["evaluation"]
    seed = args.seed if args.seed is not None else ev["heldout_standin_seed"]
    if seed == cfg["project"]["seed"]:
        print("The stand-in seed must differ from project.seed (the dev/tuning seed).", file=sys.stderr)
        return 2
    # benign_count covers every benign row (fixed baselines + random background); attacks are added on top.
    attacks = sum(r["label"] == "malicious" for r in generate_synthetic_alerts(seed=seed, benign_count=0))
    benign = ev["heldout_size"] - attacks
    rows = generate_synthetic_alerts(seed=seed, benign_count=benign)
    out = write_synthetic_dataset(rows, args.out)
    mal = sum(r["label"] == "malicious" for r in rows)
    print(f"Wrote {len(rows)} alerts ({len(rows) - mal} benign, {mal} malicious), seed {seed} -> {out}")
    return 0


def _heldout_guard(dataset: Path, allow: bool) -> bool:
    if "heldout" in dataset.name.lower() and not allow:
        print("This looks like the held-out set. Re-run with --allow-heldout for the final evaluation only.",
              file=sys.stderr)
        return False
    return True


def cmd_benchmark(args: argparse.Namespace) -> int:
    dataset = Path(args.heldout_file)
    if not _heldout_guard(dataset, args.allow_heldout):
        return 2
    cfg = load_config(args.config)
    check_triage_config(cfg)
    started = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    alerts, rejected = read_alert_file(dataset, cfg)
    predictions: list[dict] = []
    try:
        rows, scen_rows = evaluate_heldout(alerts, cfg, predictions=predictions)
    except EvaluationError as exc:
        print(f"Evaluation failed: {exc}", file=sys.stderr)
        return 1
    manifest = build_manifest(dataset, Path(args.config), cfg, len(alerts), rejected, started)
    out = Path(args.out) / manifest["run_id"]
    out.mkdir(parents=True, exist_ok=True)
    _write_csv(out / "heldout_metrics.csv", rows, list(METRIC_COLUMNS))
    _write_csv(out / "heldout_per_scenario.csv", scen_rows,
               ["method", "profile", "scenario", "alerts", "flagged", "hit_rate", "detected", "best_priority"])
    _write_csv(out / "heldout_predictions.csv", predictions, list(PREDICTION_COLUMNS))
    (out / "run_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    entry = experiment_log_entry(manifest, rows, args.note or "")
    (out / "experiment_log_entry.md").write_text(entry, encoding="utf-8")
    if args.log:
        with Path(args.log).open("a", encoding="utf-8") as f:
            f.write("\n" + entry)
    print(f"Evaluated {len(alerts)} alerts ({sum(rejected.values())} rejected). Results in {out}/")
    print(entry)
    return 0


SWEEP_METRICS = ("flagged_f1", "flagged_macro_f1", "urgent_recall", "top_k_critical_recall",
                 "alert_to_case_reduction_pct", "malicious_coverage")


def cmd_sweep(args: argparse.Namespace) -> int:
    """Robustness check: the benchmark on several generator seeds, as mean +- SD (Markdown table)."""
    import statistics

    cfg = load_config(args.config)
    if cfg["project"]["seed"] in args.seeds:
        print("Leave out project.seed: it is the dev/tuning seed.", file=sys.stderr)
        return 2
    size = cfg["evaluation"]["heldout_size"]
    agg: dict[tuple[str, str], dict[str, list[float]]] = {}
    for seed in args.seeds:
        attacks = sum(r["label"] == "malicious" for r in generate_synthetic_alerts(seed=seed, benign_count=0))
        rows, _ = evaluate_heldout(generate_synthetic_alerts(seed=seed, benign_count=size - attacks), cfg)
        for r in rows:
            for m in SWEEP_METRICS:
                agg.setdefault((r["method"], r["profile"]), {}).setdefault(m, []).append(r[m])
    print("| Method | Profile | Flagged F1 | Macro-F1 | Urgent recall | Top-20 | Reduction % | Coverage |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for (method, profile), ms in agg.items():
        cells = []
        for m, v in ms.items():
            sd = statistics.stdev(v) if len(v) > 1 else 0.0
            cells.append(f"{statistics.mean(v):.1f} ± {sd:.1f}" if m.endswith("pct")
                         else f"{statistics.mean(v):.3f} ± {sd:.3f}")
        print(f"| {method} | {profile} | " + " | ".join(cells) + " |")
    return 0


def cmd_sensitivity(args: argparse.Namespace) -> int:
    """Threshold and alert-to-case window sensitivity on one alert file, written as one CSV."""
    dataset = Path(args.heldout_file)
    if not _heldout_guard(dataset, args.allow_heldout):
        return 2
    cfg = load_config(args.config)
    check_triage_config(cfg)
    started = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    alerts, rejected = read_alert_file(dataset, cfg)
    try:
        rows = sensitivity_analysis(alerts, cfg, shifts=args.shifts, single_steps=args.steps, windows=args.windows)
    except EvaluationError as exc:
        print(f"Sensitivity analysis failed: {exc}", file=sys.stderr)
        return 1
    manifest = build_manifest(dataset, Path(args.config), cfg, len(alerts), rejected, started)
    manifest["run_id"] = manifest["run_id"].replace("eval-", "sensitivity-", 1)
    manifest["sensitivity"] = {"threshold_shifts": args.shifts, "single_threshold_steps": args.steps,
                               "case_windows_minutes": args.windows}
    out = Path(args.out) / manifest["run_id"]
    out.mkdir(parents=True, exist_ok=True)
    _write_csv(out / "threshold_sensitivity.csv", rows, list(SENSITIVITY_COLUMNS))
    (out / "run_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"{len(rows)} settings evaluated on {len(alerts)} alerts. Results in {out}/")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    db = Path(args.db)
    if not db.exists():
        print(f"No database at {db}. Ingest and correlate first.", file=sys.stderr)
        return 2
    conn = connect(db)
    try:
        if args.all:
            done = export_all_case_reports(conn, args.format, out_dir=args.out, actor=args.actor)
        elif args.case is not None:
            done = [export_case_report(conn, args.case, args.format, out_dir=args.out, actor=args.actor)]
        else:
            print("Give --case N or --all.", file=sys.stderr)
            return 2
    except (EvaluationError, ValueError) as exc:
        print(f"Export failed: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    for path, digest in done:
        print(f"{path}  sha256={digest}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m soc_triage.evaluate", description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", default="config/config.yaml")
    sub = parser.add_subparsers(dest="command", required=True)

    s = sub.add_parser("standin", help="generate the stand-in held-out set")
    s.add_argument("--out", default="exports/heldout/heldout_test_alerts.json")
    s.add_argument("--seed", type=int, default=None)
    s.set_defaults(func=cmd_standin)

    b = sub.add_parser("benchmark", help="run the held-out benchmark")
    b.add_argument("heldout_file")
    b.add_argument("--allow-heldout", action="store_true", help="required for the held-out file")
    b.add_argument("--out", default="exports/eval")
    b.add_argument("--log", help="append the run to this experiment log (e.g. docs/experiment_log.md)")
    b.add_argument("--note", help="free-text note recorded with the run")
    b.set_defaults(func=cmd_benchmark)

    w = sub.add_parser("sweep", help="benchmark several generator seeds (robustness check)")
    w.add_argument("--seeds", type=int, nargs="+", default=[2026, 2027, 2028, 2029, 2030])
    w.set_defaults(func=cmd_sweep)

    e = sub.add_parser("sensitivity", help="vary the P1-P3 thresholds and the alert-to-case window (CSV)")
    e.add_argument("heldout_file")
    e.add_argument("--allow-heldout", action="store_true", help="required for the held-out file")
    e.add_argument("--shifts", type=int, nargs="+", default=list(DEFAULT_THRESHOLD_SHIFTS),
                   help="points added to all three thresholds together")
    e.add_argument("--steps", type=int, nargs="+", default=list(DEFAULT_SINGLE_STEPS),
                   help="points added to one threshold at a time")
    e.add_argument("--windows", type=float, nargs="+", default=list(DEFAULT_CASE_WINDOWS),
                   help="alert-to-case windows in minutes")
    e.add_argument("--out", default="exports/eval")
    e.set_defaults(func=cmd_sensitivity)

    r = sub.add_parser("report", help="export forensic case reports")
    r.add_argument("--db", default="data/soc.db")
    r.add_argument("--case", type=int)
    r.add_argument("--all", action="store_true")
    r.add_argument("--format", choices=["md", "html"], default="md")
    r.add_argument("--out", default="exports/reports")
    r.add_argument("--actor", default="evaluator_exporter")
    r.set_defaults(func=cmd_report)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
