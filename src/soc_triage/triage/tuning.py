"""Weight and burst-window tuning on the DEV set only: `python -m soc_triage.triage.tuning`.

Owner: Mostafa (Student 2), CN5010 Phase 2.

Grid-searches the point budgets, the burst window and saturation, and the port-scan
limit; scores every candidate on the labelled dev alerts; and picks one setting per
profile with a fixed, written-down rule (PROFILE_RULES). The held-out file is refused,
so the held-out evaluation stays a fair test of settings chosen without it.

    python -m soc_triage.ingest --benign-count 364 --out-dir exports/dev   # 400-alert dev set
    python -m soc_triage.triage.tuning exports/dev/synthetic_alerts.json --out exports/tuning
"""

from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import itertools
import json
import sys
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soc_triage.config import config_sha256, load_config
from soc_triage.triage.cli import read_alert_file
from soc_triage.triage.triage_engine import TriageError, check_triage_config, score_alerts

GRID: dict[str, list] = {
    "severity": [15, 30],
    "asset_criticality": [10, 20],
    "ioc": [30],
    "burst": [20, 30, 40],
    "mitre": [30, 40, 50],
    "window_minutes": [5, 10, 15],
    "saturation_count": [3, 5, 8],
    "port_scan_min_ports": [5, 10, 20],
}

# How each profile is chosen from the grid. Balanced first ranked on flagged F1 only; on the
# dev set that picked a setting with the same urgent recall as Low-Noise (0.19), so it now
# weighs the urgent (P1-P2) and flagged (P1-P3) tiers equally. Recorded in docs/triage_engine.md.
PROFILE_RULES: dict[str, dict[str, Any]] = {
    "balanced": {
        "description": "default: no benign alert at P1-P2, best mix of urgent and flagged F1",
        "allow": lambda m: m["benign_urgent"] == 0,
        "rank": lambda m: ((m["urgent_f1"] + m["flagged_f1"]) / 2, m["top_k_recall"]),
    },
    "high_sensitivity": {
        "description": "catch the most attacks early; accepts a few benign alerts at P1-P2",
        "allow": lambda m: m["benign_urgent_rate"] <= 0.02,
        "rank": lambda m: (m["urgent_recall"], m["flagged_recall"], m["flagged_f1"]),
    },
    "low_noise": {
        "description": "no benign alert above P4; flags what it can without noise",
        "allow": lambda m: m["benign_flagged"] == 0,
        "rank": lambda m: (m["flagged_recall"], m["urgent_recall"], m["top_k_recall"]),
    },
}


def _f1(p: float, r: float) -> float:
    return 0.0 if p + r == 0 else 2 * p * r / (p + r)


def evaluate(results: list[dict[str, Any]], labels: Mapping[str, str], top_k: int = 20) -> dict[str, float]:
    """Dev metrics. 'Urgent' = P1-P2, 'flagged' = P1-P3; positives are label == malicious."""
    mal = sum(1 for r in results if labels.get(r["alert_id"]) == "malicious")
    ben = sum(1 for r in results if labels.get(r["alert_id"]) == "benign")
    out: dict[str, float] = {}
    for name, prios in (("urgent", {"P1", "P2"}), ("flagged", {"P1", "P2", "P3"})):
        tp = sum(1 for r in results if r["priority"] in prios and labels.get(r["alert_id"]) == "malicious")
        fp = sum(1 for r in results if r["priority"] in prios and labels.get(r["alert_id"]) == "benign")
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / mal if mal else 0.0
        out.update({f"{name}_precision": precision, f"{name}_recall": recall, f"{name}_f1": _f1(precision, recall),
                    f"benign_{name}": fp, f"benign_{name}_rate": fp / ben if ben else 0.0})
    ranked = sorted(results, key=lambda r: r["rank"])
    out["top_k_recall"] = sum(labels.get(r["alert_id"]) == "malicious" for r in ranked[:top_k]) / min(top_k, mal or 1)
    return out


def candidate_profile(params: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "budgets": {k: params[k] for k in ("severity", "asset_criticality", "ioc", "burst", "mitre")},
        "burst": {"window_minutes": params["window_minutes"], "saturation_count": params["saturation_count"]},
        "mitre": {"port_scan_min_ports": params["port_scan_min_ports"]},
    }


def run_grid(
    alerts: list[dict[str, Any]], cfg: Mapping[str, Any], grid: Mapping[str, Iterable] = GRID
) -> list[dict[str, Any]]:
    labels = {str(a["alert_id"]): a.get("label") for a in alerts}
    if not any(v == "malicious" for v in labels.values()):
        raise TriageError("tuning needs labelled dev alerts (label = benign / malicious)")
    keys = list(grid)
    work = copy.deepcopy(dict(cfg))
    rows = []
    for values in itertools.product(*(grid[k] for k in keys)):
        params = dict(zip(keys, values, strict=True))
        work["triage"]["profiles"]["_candidate"] = candidate_profile(params)
        metrics = evaluate(score_alerts(alerts, "_candidate", work), labels)
        rows.append({**params, **metrics})
    return rows


def pick_profiles(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    chosen = {}
    for name, rule in PROFILE_RULES.items():
        allowed = [r for r in rows if rule["allow"](r)]
        if not allowed:
            raise TriageError(f"no grid point meets the {name} rule")
        # ties: prefer the setting closest to the Phase 1 defaults (fewest changes)
        base = {"severity": 30, "asset_criticality": 20, "burst": 20, "mitre": 30, "window_minutes": 10,
                "saturation_count": 5, "port_scan_min_ports": 10}
        changes = lambda r: sum(r[k] != v for k, v in base.items())  # noqa: E731
        best = max(allowed, key=lambda r: (*rule["rank"](r), -changes(r)))
        chosen[name] = best
    return chosen


def profile_yaml(chosen: Mapping[str, Mapping[str, Any]]) -> str:
    lines = ["  profiles:"]
    for name, r in chosen.items():
        p = candidate_profile(r)
        b = ", ".join(f"{k}: {v}" for k, v in p["budgets"].items())
        lines += [f"    {name}:",
                  f"      description: \"{PROFILE_RULES[name]['description']}\"",
                  f"      budgets: {{{b}}}",
                  f"      burst: {{window_minutes: {r['window_minutes']}, saturation_count: {r['saturation_count']}}}",
                  f"      mitre: {{port_scan_min_ports: {r['port_scan_min_ports']}}}"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m soc_triage.triage.tuning", description=__doc__.split("\n\n")[0])
    parser.add_argument("dev_file", help="labelled DEV alerts (.json/.jsonl/.csv); never the held-out set")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--out", default="exports/tuning", help="folder for tuning_grid.csv and tuning_run.json")
    args = parser.parse_args(argv)

    dev = Path(args.dev_file)
    if "heldout" in dev.name.lower():
        print("Refusing to tune on the held-out set. Use the dev set.", file=sys.stderr)
        return 2
    cfg = load_config(args.config)
    check_triage_config(cfg)
    alerts, rejected = read_alert_file(dev, cfg)
    started = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = run_grid(alerts, cfg)
    chosen = pick_profiles(rows)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with (out / "tuning_grid.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows({k: round(v, 4) if isinstance(v, float) else v for k, v in r.items()} for r in rows)
    run = {
        "started_utc": started,
        "dev_file": str(dev),
        "dev_sha256": hashlib.sha256(dev.read_bytes()).hexdigest(),
        "config_sha256": config_sha256(args.config),
        "alerts": len(alerts), "rejected": dict(rejected),
        "grid": GRID, "grid_points": len(rows),
        "chosen": {k: {kk: (round(vv, 4) if isinstance(vv, float) else vv) for kk, vv in v.items()}
                   for k, v in chosen.items()},
    }
    (out / "tuning_run.json").write_text(json.dumps(run, indent=2), encoding="utf-8")

    print(f"Tuned on {len(alerts)} dev alerts, {len(rows)} grid points. Wrote {out}/tuning_grid.csv")
    for name, r in chosen.items():
        print(f"{name:<17} urgent P/R {r['urgent_precision']:.2f}/{r['urgent_recall']:.2f}  "
              f"flagged P/R/F1 {r['flagged_precision']:.2f}/{r['flagged_recall']:.2f}/{r['flagged_f1']:.2f}  "
              f"top-20 {r['top_k_recall']:.2f}  benign urgent {r['benign_urgent']} flagged {r['benign_flagged']}")
    print("\nPaste into config/config.yaml -> triage:\n" + profile_yaml(chosen))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
