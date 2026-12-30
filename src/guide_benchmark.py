"""Compare our triage queue with expert rankings on Microsoft GUIDE (real, anonymised incidents).

Owner: Zeyad (Student 1)

    python src/guide_benchmark.py [--data-dir data/external/guide] [--out exports/guide_benchmark.csv]

Needs GUIDE_Test.csv and GUIDE_Test_Queue_Rankings.csv, downloaded by hand from
kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction (CDLA-Permissive-2.0). The files are
not committed. This script makes no network calls and changes no weight.

For each organisation: how many of our first K incidents are among the experts' first K? The rankings and
the triage grade are joined only after scoring. GUIDE has no severity, no list of important machines and no
usable indicators, so only the burst and MITRE parts of the score can tell alerts apart.
"""

from __future__ import annotations

import argparse
import csv
from collections import Counter
from collections.abc import Iterable, Mapping
from math import log
from pathlib import Path
from typing import Any

import pandas as pd
from ait_benchmark import auroc

from soc_triage.config import load_config
from soc_triage.triage.triage_engine import run_method

ALERTS, RANKINGS = "GUIDE_Test.csv", "GUIDE_Test_Queue_Rankings.csv"
KEYS = ["OrgId", "IncidentId", "AlertId"]
# Our field <- GUIDE columns, in order of preference.
ENTITIES = {
    "host": ("DeviceId", "DeviceName"),
    "src_ip": ("IpAddress",),
    "user": ("AccountUpn", "AccountObjectId", "AccountSid", "AccountName"),
}
ENTITY_COLUMNS = [c for columns in ENTITIES.values() for c in columns]
COLUMNS = [*KEYS, "Timestamp", "DetectorId", "MitreTechniques", "IncidentGrade", *ENTITY_COLUMNS]
TOP_K = (5, 10, 20)
# Top-10 match published for the same benchmark (arXiv 2607.16963, Table 2), to check our setup.
# "time" is reproduced exactly by "latest activity first". "random" is not: we get 7.3, reason unknown.
PUBLISHED_P10 = {"random": 10.9, "time": 7.7, "alert count": 28.1, "TF-IDF": 70.0, "BM25": 96.3, "BM25 + cap": 98.9}


def load_evidence(path: Path, orgs: Iterable[int]) -> pd.DataFrame:
    """Read the evidence rows of the ranked organisations; filler values become missing.

    GUIDE marks an empty entity with one constant number, which is the most common value in the column.
    """
    orgs, kept = set(orgs), []
    counts: dict[str, pd.Series] = {c: pd.Series(dtype="int64") for c in ENTITY_COLUMNS}
    for chunk in pd.read_csv(path, usecols=COLUMNS, chunksize=500_000):
        for c in ENTITY_COLUMNS:
            counts[c] = counts[c].add(chunk[c].value_counts(), fill_value=0)
        kept.append(chunk[chunk.OrgId.isin(orgs)])
    rows = pd.concat(kept, ignore_index=True)
    for c in ENTITY_COLUMNS:
        rows[c] = rows[c].astype("Int64").mask(rows[c] == counts[c].idxmax())
    return rows


def to_alerts(rows: pd.DataFrame) -> pd.DataFrame:
    """Join evidence rows into one row per alert, keeping the first filled-in value of each column."""
    return rows.groupby(KEYS, sort=True).first().reset_index()


def convert(alert: Any) -> dict[str, Any]:
    """One GUIDE alert (a row from `to_alerts`) -> one alert in our format."""
    entities = {}
    for ours, columns in ENTITIES.items():
        found = next((c for c in columns if pd.notna(getattr(alert, c))), None)
        entities[ours] = f"{found}-{getattr(alert, found)}" if found else None
    technique = alert.MitreTechniques
    return {
        "alert_id": f"{alert.IncidentId}/{alert.AlertId}",
        "timestamp": alert.Timestamp,
        "event_type": f"detector-{alert.DetectorId}",
        "mitre_technique": technique.split(";")[0] if isinstance(technique, str) and technique else None,
        **entities,
    }


def expected_hits(scores: Mapping[int, float], expert: set[int], k: int) -> float:
    """Average number of expert picks in our first k, if equal scores were put in random order."""
    if k >= len(scores):
        return float(len(expert & scores.keys()))
    cut = sorted(scores.values(), reverse=True)[k - 1]
    above = {i for i, s in scores.items() if s > cut}
    tied = {i for i, s in scores.items() if s == cut}
    return len(expert & above) + len(expert & tied) * (k - len(above)) / len(tied)


def signals(alert: Any) -> list[str]:
    """The detector and every MITRE technique of one alert."""
    techniques = alert.MitreTechniques
    return [f"detector-{alert.DetectorId}", *(techniques.split(";") if isinstance(techniques, str) else [])]


def rarity_scores(alerts: pd.DataFrame, k1: float = 2.0, b: float = 0.75) -> dict[tuple[int, int], float]:
    """Plain BM25 per incident: rare signals count more, repeats count less each time.

    Our own simple version of the published idea, added after the first run to check the setup.
    """
    found: dict[tuple[int, int], Counter[str]] = {}
    for a in alerts.itertuples(index=False):
        found.setdefault((a.OrgId, a.IncidentId), Counter()).update(signals(a))
    seen_in = Counter(s for c in found.values() for s in c)
    n, mean = len(found), sum(c.total() for c in found.values()) / len(found)
    return {
        key: sum(log(1 + (n - seen_in[s] + 0.5) / (seen_in[s] + 0.5)) * f * (k1 + 1)
                 / (f + k1 * (1 - b + b * c.total() / mean)) for s, f in c.items())
        for key, c in found.items()
    }


def rank_methods(alerts: pd.DataFrame, cfg: Mapping[str, Any]) -> dict[str, dict[int, float]]:
    """Scores per incident for one organisation, for every method. Higher means look at it sooner."""
    results = run_method("proposed", [convert(a) for a in alerts.itertuples(index=False)], cfg, "balanced")
    ours: dict[int, float] = {}
    queue: dict[int, float] = {}
    for r in results:  # already in queue order: best alert first, oldest first when scores are equal
        incident = int(r["alert_id"].split("/")[0])
        ours[incident] = max(ours.get(incident, 0.0), r["score"])
        queue.setdefault(incident, -float(r["rank"]))
    by_incident = alerts.groupby("IncidentId")
    times = pd.to_datetime(alerts.Timestamp, utc=True, format="ISO8601").map(lambda t: t.timestamp())
    started, last = times.groupby(alerts.IncidentId).min(), times.groupby(alerts.IncidentId).max()
    return {
        "random": dict.fromkeys(ours, 0.0),
        "oldest first": (-started).to_dict(),
        "newest first": started.to_dict(),
        "latest activity first": last.to_dict(),
        "alert count": by_incident.size().astype(float).to_dict(),
        "our tool, queue order": queue,
        "our tool, equal scores shuffled": ours,
    }


def benchmark(alerts: pd.DataFrame, rankings: pd.DataFrame, cfg: Mapping[str, Any]) -> tuple[list[dict], dict]:
    """Average top-K match over the organisations, plus how well our score finds true positives."""
    expert = {org: dict(zip(g.IncidentId, g.QueueRank, strict=True)) for org, g in rankings.groupby("OrgId")}
    totals: dict[str, dict[int, float]] = {}
    scores: list[float] = []
    grades: list[bool] = []
    distinct = 0
    rarity = rarity_scores(alerts)
    for org, group in alerts.groupby("OrgId"):
        methods = rank_methods(group, cfg)
        methods["rarity (our simple BM25)"] = {i: rarity[org, i] for i in group.IncidentId.unique()}
        for name, values in methods.items():
            row = totals.setdefault(name, dict.fromkeys(TOP_K, 0.0))
            for k in TOP_K:
                picks = {i for i, rank in expert[org].items() if rank <= k}
                row[k] += expected_hits(values, picks, k) / k
        ours = methods["our tool, equal scores shuffled"]
        distinct += len(set(ours.values()))
        for incident, grade in group.groupby("IncidentId").IncidentGrade.first().dropna().items():
            scores.append(ours[incident])
            grades.append(grade == "TruePositive")
    n = alerts.OrgId.nunique()
    rows = [{"method": m, **{f"p_at_{k}": 100 * v / n for k, v in row.items()}} for m, row in totals.items()]
    info = {"organisations": n, "incidents": len(alerts.drop_duplicates(["OrgId", "IncidentId"])),
            "alerts": len(alerts), "graded_incidents": len(grades), "true_positives": sum(grades),
            "true_positive_auroc": auroc(scores, grades), "distinct_scores_per_organisation": distinct / n}
    return rows, info


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare our queue with the GUIDE expert rankings.")
    parser.add_argument("--data-dir", type=Path, default=Path("data/external/guide"))
    parser.add_argument("--out", type=Path, default=Path("exports/guide_benchmark.csv"))
    args = parser.parse_args(argv)
    missing = [n for n in (ALERTS, RANKINGS) if not (args.data_dir / n).is_file()]
    if missing:
        parser.error(f"not found in {args.data_dir}: {', '.join(missing)}")

    rankings = pd.read_csv(args.data_dir / RANKINGS)
    alerts = to_alerts(load_evidence(args.data_dir / ALERTS, rankings.OrgId))
    known = set(zip(alerts.OrgId, alerts.IncidentId, strict=True))
    lost = sum(pair not in known for pair in zip(rankings.OrgId, rankings.IncidentId, strict=True))
    rows, info = benchmark(alerts, rankings, load_config())

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["method", *(f"p_at_{k}" for k in TOP_K)])
        writer.writeheader()
        writer.writerows({k: round(v, 2) if isinstance(v, float) else v for k, v in r.items()} for r in rows)
    for name, value in {**info, "ranked incidents not found": lost}.items():
        print(f"{name}: {round(value, 4)}")
    print(f"{'method':34} {'P@5':>6} {'P@10':>6} {'P@20':>6}")
    for r in rows:
        print(f"{r['method']:34} {r['p_at_5']:6.1f} {r['p_at_10']:6.1f} {r['p_at_20']:6.1f}")
    print("published P@10: " + ", ".join(f"{k} {v}" for k, v in PUBLISHED_P10.items()))
    print(f"written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
