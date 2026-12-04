"""Severity scoring, as agreed in config/config.yaml:

    score = min(max_score, severity_base[severity] x rule_weight
                           x asset_criticality x repeat_factor)
    repeat_factor = 1 + repeat_factor_step x (repeat_count - 1)

repeat_count is the number of detections of the same rule on the same
entity in the batch, so a first occurrence has factor 1.0 and each repeat
adds 10% (repeat_factor_step = 0.1). Asset criticality defaults to
scoring.default_asset_criticality; a host -> criticality mapping can be
passed in once the team has an asset inventory.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from soc_triage.detect.engine import Detection


def repeat_factor(repeat_count: int, step: float) -> float:
    if repeat_count < 1:
        raise ValueError("repeat_count must be >= 1")
    return 1 + step * (repeat_count - 1)


def score(severity: str, weight: float, criticality: float, repeat_count: int, scoring: Mapping[str, Any]) -> float:
    base = scoring["severity_base"]
    if severity not in base:
        raise ValueError(f"unknown severity {severity!r}")
    if weight <= 0 or criticality <= 0:
        raise ValueError("weight and criticality must be positive")
    raw = base[severity] * weight * criticality * repeat_factor(repeat_count, scoring["repeat_factor_step"])
    return round(float(min(scoring["max_score"], raw)), 2)  # float even when capped by the int max_score


@dataclass
class ScoredDetection:
    detection: Detection
    severity_base: float
    weight: float
    criticality: float
    repeat_count: int
    repeat_factor: float
    score: float


def _repeat_key(d: Detection) -> tuple:
    return d.rule_id, tuple(sorted(d.entity.items(), key=lambda kv: kv[0]))


def score_detections(
    detections: Iterable[Detection],
    cfg: Mapping[str, Any],
    asset_criticality: Mapping[str, float] | None = None,
) -> list[ScoredDetection]:
    detections = list(detections)
    scoring = cfg["scoring"]
    default = scoring["default_asset_criticality"]
    assets = asset_criticality or {}
    repeats = Counter(_repeat_key(d) for d in detections)
    scored = []
    for d in detections:
        crit = max((assets.get(h, default) for h in d.hosts), default=default)
        count = repeats[_repeat_key(d)]
        scored.append(
            ScoredDetection(
                detection=d,
                severity_base=scoring["severity_base"][d.severity],
                weight=d.weight,
                criticality=crit,
                repeat_count=count,
                repeat_factor=repeat_factor(count, scoring["repeat_factor_step"]),
                score=score(d.severity, d.weight, crit, count, scoring),
            )
        )
    return scored
