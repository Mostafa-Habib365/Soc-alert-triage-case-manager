"""Command line for the triage engine: `python -m soc_triage.triage`.

Owner: Mostafa (Student 2), CN5010 Phase 1.

Examples (run from the repo root):

    python -m soc_triage.triage data/synthetic/synthetic_alerts.json
    python -m soc_triage.triage --db data/soc.db --top 20 --out exports/triage_scores.csv
    python -m soc_triage.triage dev_alerts.json --method proposed --profile balanced
    python -m soc_triage.triage dev_alerts.json --profile all      # every profile + both baselines

Input is a JSON array, JSON Lines or CSV file in the data-dictionary format, or the
`alerts` table of an ingested database (--db). File rows go through the ingest
validator (Student 1's validate_record), so malformed rows are counted and skipped,
never scored. The held-out test file is refused unless --allow-heldout is given:
weights are tuned on the dev set only.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from soc_triage.config import load_config
from soc_triage.ingest.validator import validate_record
from soc_triage.triage.triage_engine import EXTRA_FIELDS, PRIORITIES, TriageError, check_triage_config, run_method

METHOD_NAMES = {"proposed": "Proposed", "fifo": "Baseline A (FIFO)", "raw_severity": "Baseline B (raw severity)"}


def read_alert_file(path: Path, cfg: dict[str, Any]) -> tuple[list[dict[str, Any]], Counter]:
    """Parse and validate a file. Returns (valid alerts, Counter of rejection reason codes)."""
    text = path.read_text(encoding="utf-8")
    rows: list[tuple[Any, str]] = []
    if path.suffix.lower() == ".csv":
        lines = text.splitlines()
        for i, row in enumerate(csv.DictReader(io.StringIO(text)), start=1):
            rows.append((row, lines[i] if i < len(lines) else ""))
    elif text.lstrip().startswith("["):
        rows = [(item, json.dumps(item)) for item in json.loads(text)]
    else:  # JSON Lines
        for line in text.splitlines():
            if line.strip():
                try:
                    rows.append((json.loads(line), line))
                except json.JSONDecodeError:
                    rows.append((None, line))

    alerts, rejected, seen = [], Counter(), set()
    for record, raw in rows:
        clean, notice = validate_record(record, raw, cfg)
        if notice is not None:
            rejected[notice.reason_code] += 1
            continue
        if clean["alert_id"] in seen:
            rejected["DUPLICATE_ID"] += 1
            continue
        seen.add(clean["alert_id"])
        for key in EXTRA_FIELDS:  # the validator drops fields it does not know; keep these
            if isinstance(record, dict) and record.get(key) not in (None, ""):
                clean[key] = record[key]
        alerts.append(clean)
    return alerts, rejected


def read_alert_db(db_path: Path) -> list[dict[str, Any]]:
    """Read the `alerts` table filled by `soc_triage.ingest` (read-only)."""
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY timestamp, id")]
    finally:
        conn.close()


def _priority_counts(results: list[dict[str, Any]]) -> str:
    counts = Counter(r["priority"] for r in results)
    return "  ".join(f"{p}={counts.get(p, 0)}" for p in PRIORITIES)


def _dev_sanity(results: list[dict[str, Any]], labels: dict[str, str], top: int) -> str:
    """Quick check on the dev set only: where do the planted malicious alerts land?"""
    mal = [r for r in results if labels.get(r["alert_id"]) == "malicious"]
    ben = [r for r in results if labels.get(r["alert_id"]) == "benign"]
    urgent_mal = sum(r["priority"] in ("P1", "P2") for r in mal)
    urgent_ben = sum(r["priority"] in ("P1", "P2") for r in ben)
    in_top = sum(labels.get(r["alert_id"]) == "malicious" for r in results[:top])
    p3_plus_mal = sum(r["priority"] in ("P1", "P2", "P3") for r in mal)
    text = (
        f"malicious at P1/P2 {urgent_mal}/{len(mal)}, at P1-P3 {p3_plus_mal}/{len(mal)}; "
        f"benign at P1/P2 {urgent_ben}/{len(ben)}"
    )
    return text + (f"; malicious in top {top}: {in_top}" if top > 0 else "")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m soc_triage.triage", description=__doc__.split("\n\n")[0])
    parser.add_argument("input", nargs="?", help="alert file (.json, .jsonl or .csv)")
    parser.add_argument("--db", help="read the alerts table of this SQLite database instead of a file")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--method", choices=["all", "proposed", "fifo", "raw_severity"], default="all")
    parser.add_argument("--profile", default=None,
                        help="weight profile, or 'all' for every profile (default: triage.default_profile)")
    parser.add_argument("--top", type=int, default=10, help="how many queue rows to print")
    parser.add_argument("--out", help="write every result to this CSV file")
    parser.add_argument("--allow-heldout", action="store_true", help="final evaluation run only")
    args = parser.parse_args(argv)

    if bool(args.input) == bool(args.db):
        parser.error("give exactly one of: an input file, or --db")
    source = Path(args.input or args.db)
    if "heldout" in source.name.lower() and not args.allow_heldout:
        print(f"Refusing {source.name}: the held-out set is for the final evaluation only. "
              "Tune on dev_alerts.json; pass --allow-heldout for the evaluation run.", file=sys.stderr)
        return 2
    if not source.exists():
        print(f"Not found: {source}", file=sys.stderr)
        return 1

    cfg = load_config(args.config)
    try:
        check_triage_config(cfg)
        if args.db:
            alerts, rejected = read_alert_db(source), Counter()
        else:
            alerts, rejected = read_alert_file(source, cfg)
        if not alerts:
            print("No valid alerts to triage.", file=sys.stderr)
            return 1
        base = ["proposed", "fifo", "raw_severity"] if args.method == "all" else [args.method]
        profiles = [p for p in cfg["triage"]["profiles"] if p != "phase1_default"] if args.profile == "all" else [args.profile]
        results, names = {}, {}
        for m in base:
            for prof in (profiles if m == "proposed" else [None]):
                key = f"proposed:{prof}" if m == "proposed" and args.profile == "all" else m
                results[key] = run_method(m, alerts, cfg, prof)
                names[key] = f"Proposed ({prof})" if key.startswith("proposed:") else METHOD_NAMES[m]
        methods = list(results)
    except TriageError as exc:
        print(f"Triage error: {exc}", file=sys.stderr)
        return 1

    print(f"Read {len(alerts)} valid alerts from {source}"
          + (f" (skipped {sum(rejected.values())}: {dict(rejected)})" if rejected else ""))
    labels = {str(a["alert_id"]): a.get("label") for a in alerts if a.get("label")}
    for m in methods:
        line = f"{names[m]:<27} {_priority_counts(results[m])}"
        if labels:
            line += f"\n{'':<27} dev check: {_dev_sanity(results[m], labels, args.top)}"
        print(line)

    first = next((m for m in methods if m.startswith("proposed")), None)
    if first and args.top > 0:
        print(f"\nTop {args.top} of the proposed queue:")
        for r in results[first][: args.top]:
            print(f"{r['rank']:>4}. {r['alert_id']:<12} {r['priority']} {r['score']:>5}  {r['rationale']}")

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["method", "rank", "alert_id", "timestamp", "score", "priority", "mitre_technique", "rationale"])
            for m in methods:
                for r in results[m]:
                    w.writerow([r["method"], r["rank"], r["alert_id"], r["timestamp"], r["score"], r["priority"],
                                r["mitre_technique"] or "", r["rationale"]])
        print(f"\nWrote {sum(len(v) for v in results.values())} rows to {out}")
    return 0
