"""Compare our triage engine with Fraunhofer's published risk-based alerting results, on their data sets.

Owner: Farah (Student 5). Builds on Zeyad's ait_benchmark.py.

    git clone https://github.com/962012d09b/cats
    python src/cats_benchmark.py --data-dir path/to/cats/datasets [--dev-only]

Only our own engine runs here. Fraunhofer's figures are copied from their paper (arXiv 2609.02465, Table 4).
No network calls. The app, its database and config.yaml are not changed: "v2" is an experiment that
re-weights the parts our engine already returns.

PLAN, fixed before v2 was run on any test set:
  * Development sets: ait_wazuh, ait_suricata (already analysed in ait_benchmark.py).
  * Test sets, scored once: the five others below. (The paper's table of results was read before this plan
    was written, so the test sets are unseen by our tool, but not by us.)
  * v2 changes three things, all taken from the AIT failure analysis:
      1. the sensor's own numeric level replaces the low/medium/high/critical word
      2. a rarity part: event types seldom seen in the previous 24 hours score higher (looks back only)
      3. a T1078 (Valid Accounts) result gives no MITRE points
  * v2 point budgets are picked on the development sets only, by the mean AUROC of the two.
  * Alerts labelled "unknown" are scored but left out of the metric.

ADDED AFTER THE FINAL RUN: the arrival_order column. In apt29_userbehavior_suricata the attacks and the harmless
alerts come from the same two rules and the attacks came first, so rarity (which starts high and falls) wins there
by timing alone. Read that row as luck, and quote the test mean without it.
"""

from __future__ import annotations

import argparse
import csv
import itertools
import json
from collections import defaultdict, deque
from collections.abc import Mapping, Sequence
from datetime import timedelta
from math import log
from pathlib import Path
from typing import Any

from ait_benchmark import MAIN, auroc, convert, read_records

from soc_triage.config import load_config
from soc_triage.triage.triage_engine import parse_timestamp, run_method

DEV = ("ait_wazuh", "ait_suricata")
TEST = ("dedale_sigma", "socbed_sigma", "socbed_suricata", "apt29_userbehavior_sigma", "apt29_userbehavior_suricata")
SIGMA_LEVEL = {"informational": 0.0, "low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}
SURICATA_LEVEL = {1: 0.75, 2: 0.5, 3: 0.25}
GRID = {"severity": (20, 30, 40, 50), "burst": (0, 10, 20, 30), "mitre": (0, 10, 20, 30), "rarity": (0, 10, 20, 30, 40)}
# Published AUROC: rule level; best mix, trailing windows (looks back only, like our tool); best mix, centred
# windows (also uses later alerts).
PUBLISHED = {
    "ait_wazuh": (0.99, 0.99, 0.98), "ait_suricata": (0.81, 0.97, 0.99), "dedale_sigma": (0.53, 0.60, 1.00),
    "socbed_sigma": (0.67, 0.53, 0.93), "socbed_suricata": (1.00, 0.75, 0.90),
    "apt29_userbehavior_sigma": (0.74, 0.68, 0.84), "apt29_userbehavior_suricata": (0.50, 0.48, 0.73),
}


def label_of(record: Mapping[str, Any]) -> bool | None:
    return {True: True, "yes": True, False: False, "no": False}.get(record["metadata"]["misuse"])


def sensor_level(record: Mapping[str, Any]) -> float:
    """The detector's own level on a 0..1 scale."""
    source, level = record["metadata"]["alert_source"], record["features"]["rule_level"]
    if "sigma" in source:
        return SIGMA_LEVEL[level]
    return SURICATA_LEVEL.get(int(level), 0.25) if "suricata" in source else int(level) / 15


def to_alert(record: Mapping[str, Any]) -> dict[str, Any]:
    """One record -> our format, without the label. AIT uses Zeyad's conversion unchanged."""
    f, source = record["features"], record["metadata"]["alert_source"]
    if source.startswith("ait_"):
        alert = convert(record, **MAIN)
    else:
        sigma = "sigma" in source
        severity = f["rule_level"] if sigma else {1: "high", 2: "medium"}.get(int(f["rule_level"]), "low")
        techniques = f.get("rule_attacktechniques") or []
        alert = {
            "alert_id": record["metadata"]["alert_id"], "timestamp": f["timestamp"],
            "source": "edr" if sigma else "firewall", "event_type": str(f["rule_id"]),
            "user": f.get("username"), "host": f.get("hostname"),
            "src_ip": f.get("source_ip"), "dst_ip": f.get("destination_ip"), "dst_port": f.get("destination_port"),
            "severity": "info" if severity == "informational" else severity,
            "mitre_technique": techniques[0].upper() if techniques else None,
        }
    return {k: v for k, v in alert.items() if k not in ("label", "scenario")}


def export_alerts(records: Sequence[Mapping[str, Any]], out: Path) -> int:
    """Write one data set as a file the dashboard can load. Rule names replace rule ids, to be readable.

    The label is kept for the benchmark tab only; the score never reads it. "unknown" alerts are left out.
    """
    rows = []
    for record in records:
        if (attack := label_of(record)) is not None:
            alert = to_alert(record)
            alert["event_type"] = record["features"].get("rule_name") or alert["event_type"]
            rows.append({k: v for k, v in alert.items() if v is not None} | {"label": "malicious" if attack else "benign"})
    out.write_text(json.dumps(rows, indent=1), encoding="utf-8")
    return len(rows)


def rarity(alerts: Sequence[Mapping[str, Any]], window: timedelta = timedelta(days=1)) -> dict[str, float]:
    """1 = event type not seen in the last day, near 0 = it was most of the last day. Looks back only."""
    recent: deque = deque()
    counts: dict[str, int] = defaultdict(int)
    out = {}
    for ts, alert_id, event in sorted((parse_timestamp(a["timestamp"]), a["alert_id"], a["event_type"]) for a in alerts):
        while recent and recent[0][0] < ts - window:
            counts[recent.popleft()[1]] -= 1
        out[alert_id] = 1 - log(1 + counts[event]) / log(2 + len(recent))
        recent.append((ts, event))
        counts[event] += 1
    return out


def parts(records: list[dict[str, Any]], cfg: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Per alert: our current score, and the 0..1 level of each part that v2 adds up."""
    alerts = [to_alert(r) for r in records]
    order = {a["alert_id"]: i for i, a in enumerate(sorted(alerts, key=lambda a: parse_timestamp(a["timestamp"])))}
    seldom = rarity(alerts)
    by_id = {r["metadata"]["alert_id"]: r for r in records}
    budgets = cfg["triage"]["profiles"]["balanced"]["budgets"]
    rows = []
    for result in run_method("proposed", alerts, cfg, "balanced"):
        record = by_id[result["alert_id"]]
        points = {part: c["points"] for part, c in result["components"].items()}
        rows.append({
            "label": label_of(record), "order": order[result["alert_id"]], "v1": result["score"], "severity": sensor_level(record),
            "burst": points["burst"] / budgets["burst"], "rarity": seldom[result["alert_id"]],
            "mitre": 0.0 if result["mitre_technique"] == "T1078" else points["mitre"] / budgets["mitre"],
        })
    return rows


def score_v2(row: Mapping[str, Any], budgets: Mapping[str, float]) -> float:
    return min(100.0, sum(row[part] * points for part, points in budgets.items()))


def measure(scores: Sequence[float], labels: Sequence[bool | None]) -> float:
    known = [(s, y) for s, y in zip(scores, labels, strict=True) if y is not None]
    return auroc([s for s, _ in known], [y for _, y in known])


def tune(dev: Mapping[str, list[dict[str, Any]]]) -> tuple[dict[str, float], float]:
    """Best mean AUROC on the development sets. Ties go to the first setting in grid order."""
    best: tuple[float, dict[str, float]] = (-1.0, {})
    for values in itertools.product(*GRID.values()):
        budgets = dict(zip(GRID, values, strict=True))
        mean = sum(measure([score_v2(r, budgets) for r in rows], [r["label"] for r in rows])
                   for rows in dev.values()) / len(dev)
        if mean > best[0] + 1e-9:
            best = (mean, budgets)
    return best[1], best[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Our engine against published results on Fraunhofer's data sets.")
    parser.add_argument("--data-dir", type=Path, required=True, help="the `datasets` folder of 962012d09b/cats")
    parser.add_argument("--out", type=Path, default=Path("exports/cats_benchmark.csv"))
    parser.add_argument("--dev-only", action="store_true", help="tune only; do not touch the test sets")
    parser.add_argument("--export-alerts", nargs=2, metavar=("DATASET", "FILE"), help="write a dashboard file and stop")
    args = parser.parse_args(argv)
    if args.export_alerts:
        name, out = args.export_alerts
        print(export_alerts(list(read_records(args.data_dir / f"{name}.zip")), Path(out)), "alerts written to", out)
        return 0

    cfg = load_config()
    data = {name: parts(list(read_records(args.data_dir / f"{name}.zip")), cfg) for name in DEV}
    budgets, dev_mean = tune(data)
    print(f"v2 budgets chosen on {', '.join(DEV)}: {budgets} (mean AUROC {dev_mean:.4f})")
    if not args.dev_only:
        data |= {name: parts(list(read_records(args.data_dir / f"{name}.zip")), cfg) for name in TEST}
    rows = []
    for name, alerts in data.items():
        labels = [r["label"] for r in alerts]
        level, trailing, centred = PUBLISHED[name]
        rows.append({
            "dataset": name, "role": "development" if name in DEV else "test", "alerts": len(alerts),
            "attacks": labels.count(True), "unknown": labels.count(None),
            "arrival_order": measure([-r["order"] for r in alerts], labels),
            "severity_sorting": measure([r["severity"] for r in alerts], labels),
            "ours_v1": measure([r["v1"] for r in alerts], labels),
            "ours_v2": measure([score_v2(r, budgets) for r in alerts], labels),
            "published_level": level, "published_trailing": trailing, "published_centred": centred,
        })
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows({k: round(v, 4) if isinstance(v, float) else v for k, v in r.items()} for r in rows)
    metrics = list(rows[0])[5:]
    print("dataset, role, alerts, attacks, unknown, " + ", ".join(metrics))
    for r in rows:
        print("  ".join(f"{v:.3f}" if isinstance(v, float) else str(v) for v in r.values()))
    for role in dict.fromkeys(r["role"] for r in rows):
        group = [r for r in rows if r["role"] == role]
        print(f"mean {role}: " + ", ".join(f"{k} {sum(r[k] for r in group) / len(group):.3f}" for k in metrics))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
