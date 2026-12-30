"""Test the triage engine on the public AIT alert data (Wazuh and Suricata), outside the app.

Owner: Zeyad (Student 1)

    python src/ait_benchmark.py [--data-dir data/external] [--out exports/ait_benchmark.csv]

Needs ait_wazuh.zip and ait_suricata.zip in the data folder, downloaded by hand from
github.com/962012d09b/cats (folder `datasets`). The files are not committed. This script makes
no network calls, writes nothing to the app database, and does not change any weight.

The attack label is split off before scoring. The main run follows the plan written before the
data was opened: rule level -> severity, rule ID -> event type, hostname -> host, and the
alert's own MITRE technique. The other runs change one choice at a time, to show how much the
result depends on the conversion.
"""

from __future__ import annotations

import argparse
import csv
import json
import zipfile
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from soc_triage.config import load_config
from soc_triage.evaluate.evaluator_exporter import split_ground_truth, tier_metrics, top_k_critical_recall
from soc_triage.ingest.validator import validate_record
from soc_triage.triage.triage_engine import run_method

DATASETS = ("ait_wazuh", "ait_suricata")
# Lowest Wazuh rule level for each severity word. Our own choice: the Wazuh pages we read give no official bands.
WAZUH_BANDS = {
    "wide": ((15, "critical"), (12, "high"), (7, "medium"), (0, "low")),
    "fine": ((12, "critical"), (8, "high"), (4, "medium"), (0, "low")),
}
SURICATA_SEVERITY = {1: "high", 2: "medium", 3: "low"}  # Suricata: 1 is the most serious
MAIN = {"bands": "wide", "events": "rule_id", "mitre": True}
VARIANTS: dict[str, dict[str, Any]] = {
    "main": MAIN,
    "finer severity bands": {**MAIN, "bands": "fine"},
    "our event names": {**MAIN, "events": "ours"},
    "no MITRE from the alert": {**MAIN, "mitre": False},
    # Added after seeing the results above, to explain them. Not evidence that the tool works.
    "finer bands + no MITRE": {**MAIN, "bands": "fine", "mitre": False},
}
COLUMNS = ("dataset", "variant", "method", "alerts", "attacks", "auroc", "p_at_10", "p_at_20",
           "tp", "fp", "fn", "tn", "precision", "recall", "f1")


def read_records(path: Path) -> Iterator[dict[str, Any]]:
    """Yield the JSON lines inside one zip, without extracting it."""
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            if name.endswith(".jsonl"):
                with archive.open(name) as lines:
                    yield from (json.loads(line) for line in lines if line.strip())


def _event_name(groups: set[str], wazuh: bool) -> str:
    """Closest event type of ours, from the rule groups."""
    if not wazuh:
        return "connection"
    if "web" in groups:
        return "http_request"
    if groups & {"authentication_failed", "authentication_failures"}:
        return "login_failed"
    if "authentication_success" in groups:
        return "login_success"
    return "system"


def convert(record: Mapping[str, Any], bands: str, events: str, mitre: bool) -> dict[str, Any]:
    """One AIT record -> one alert in our format."""
    f, full, meta = record["features"], record["full_alert"], record["metadata"]
    wazuh = meta["alert_source"] == "ait_wazuh"
    level = int(f["rule_level"])
    groups = set(f["rule_category"])
    if wazuh:
        severity = next(word for low, word in WAZUH_BANDS[bands] if level >= low)
        name = _event_name(groups, wazuh)
        source = {"http_request": "proxy", "system": "edr"}.get(name, "auth")
    else:
        severity, source = SURICATA_SEVERITY[level], "firewall"
    techniques = f.get("rule_attacktechniques") or []
    return {
        "alert_id": meta["alert_id"],
        "timestamp": f["timestamp"],
        "source": source,
        "event_type": str(f["rule_id"]) if events == "rule_id" else _event_name(groups, wazuh),
        "user": (full.get("data") or {}).get("dstuser"),
        "host": f.get("hostname"),
        "src_ip": f.get("source_ip"),
        "dst_ip": f.get("destination_ip"),
        "dst_port": f.get("destination_port"),
        "severity": severity,
        "mitre_technique": techniques[0] if mitre and techniques else None,
        "label": "malicious" if meta["misuse"] else "benign",
        "scenario": "ait" if meta["misuse"] else None,
    }


def auroc(scores: Sequence[float], attacks: Sequence[bool]) -> float:
    """Chance that a random attack scores above a random harmless alert; a tie counts as half."""
    n_pos = sum(attacks)
    n_neg = len(attacks) - n_pos
    if not n_pos or not n_neg:
        raise ValueError("AUROC needs at least one attack and one harmless alert")
    totals: dict[float, list[int]] = {}
    for score, attack in zip(scores, attacks, strict=True):
        totals.setdefault(score, [0, 0])[bool(attack)] += 1
    wins, below = 0.0, 0
    for score in sorted(totals):
        neg, pos = totals[score]
        wins += pos * (below + neg / 2)
        below += neg
    return wins / (n_pos * n_neg)


def evaluate(
    alerts: list[dict[str, Any]], cfg: Mapping[str, Any], method: str, profile: str | None = None
) -> dict[str, Any]:
    """Score alerts with one method and compare with the labels, which the method never sees."""
    blind, labels, _ = split_ground_truth(alerts)
    results = run_method(method, blind, cfg, profile)
    attacks = [labels[r["alert_id"]] == "malicious" for r in results]
    # FIFO has no score: the earlier an alert arrived, the higher it ranks.
    scores = [-r["rank"] if r["score"] is None else r["score"] for r in results]
    flagged = tier_metrics(results, labels, cfg["evaluation"]["flagged_priorities"])
    return {
        "alerts": len(results),
        "attacks": sum(attacks),
        "auroc": auroc(scores, attacks),
        "p_at_10": top_k_critical_recall(results, labels, 10),
        "p_at_20": top_k_critical_recall(results, labels, 20),
        **{k: flagged[k] for k in ("tp", "fp", "fn", "tn", "precision", "recall", "f1")},
    }


def original_level_auroc(records: list[dict[str, Any]]) -> float:
    """AUROC of the tool's own level, before we turn it into a word. The published baseline."""
    levels = [int(r["features"]["rule_level"]) for r in records]
    if records[0]["metadata"]["alert_source"] == "ait_suricata":
        levels = [-v for v in levels]  # Suricata: 1 is the most serious
    return auroc(levels, [r["metadata"]["misuse"] for r in records])


def benchmark(dataset: str, records: list[dict[str, Any]], cfg: Mapping[str, Any]) -> list[dict[str, Any]]:
    rows = [{"dataset": dataset, "variant": "main", "method": "original level", "alerts": len(records),
             "attacks": sum(r["metadata"]["misuse"] for r in records), "auroc": original_level_auroc(records)}]
    for variant, options in VARIANTS.items():
        alerts = [convert(r, **options) for r in records]
        methods: list[tuple[str, str | None]] = [("raw_severity", None), ("proposed", "balanced")]
        if variant == "main":
            others = [("proposed", p) for p in cfg["evaluation"]["profiles"] if p != "balanced"]
            methods = [("fifo", None), *methods, *others]
        for method, profile in methods:
            name = f"{method}:{profile}" if profile else method
            rows.append({"dataset": dataset, "variant": variant, "method": name,
                         **evaluate(alerts, cfg, method, profile)})
    return rows


def rejected_by_import(records: list[dict[str, Any]], cfg: Mapping[str, Any]) -> int:
    """How many converted alerts our own import rules would refuse."""
    alerts = (convert(r, **MAIN) for r in records)
    return sum(validate_record(a, json.dumps(a), cfg)[1] is not None for a in alerts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Test the triage engine on the AIT alert data.")
    parser.add_argument("--data-dir", type=Path, default=Path("data/external"))
    parser.add_argument("--out", type=Path, default=Path("exports/ait_benchmark.csv"))
    args = parser.parse_args(argv)
    missing = [d for d in DATASETS if not (args.data_dir / f"{d}.zip").is_file()]
    if missing:
        parser.error(f"not found in {args.data_dir}: {', '.join(f'{d}.zip' for d in missing)}")

    cfg = load_config()
    rows: list[dict[str, Any]] = []
    for dataset in DATASETS:
        records = list(read_records(args.data_dir / f"{dataset}.zip"))
        print(f"{dataset}: {len(records)} alerts, {rejected_by_import(records, cfg)} refused by our import rules")
        rows += benchmark(dataset, records, cfg)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows({k: round(v, 4) if isinstance(v, float) else v for k, v in r.items()} for r in rows)
    print(f"{'dataset':13} {'variant':24} {'method':26} {'AUROC':>6} {'P@10':>5} {'P@20':>5} {'F1':>5}")
    for r in rows:
        cells = " ".join(f"{r[k]:5.2f}" if k in r else "    -" for k in ("p_at_10", "p_at_20", "f1"))
        print(f"{r['dataset']:13} {r['variant']:24} {r['method']:26} {r['auroc']:6.3f} {cells}")
    print(f"written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
