"""Severity scoring: score = rule weight x asset criticality x repeat factor.

    weight       = SEVERITY_WEIGHT[rule severity]           1..4
    criticality  = asset criticality of the most critical   1..5
                   host in the detection (3 if unknown)
    repeat       = 1 + log2(repeat_count)                   1, 2, 2.58, 3, ...
    repeat_count = detections of the same rule on the same entity in the
                   batch being scored

The score maps to a priority band through BANDS. See detect/README.md for the
rationale and a worked example.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from detect.engine import Detection

SEVERITY_WEIGHT = {"low": 1, "medium": 2, "high": 3, "critical": 4}
MIN_CRITICALITY, MAX_CRITICALITY = 1, 5
DEFAULT_CRITICALITY = 3  # unknown asset: treated as average, not as harmless
# (lower bound, band), checked top-down.
BANDS = ((16.0, "critical"), (8.0, "high"), (4.0, "medium"), (0.0, "low"))


def repeat_factor(repeat_count: int) -> float:
    if repeat_count < 1:
        raise ValueError("repeat_count must be >= 1")
    return 1 + math.log2(repeat_count)


def score(severity: str, criticality: int, repeat_count: int) -> float:
    if severity not in SEVERITY_WEIGHT:
        raise ValueError(f"unknown severity {severity!r}")
    if not MIN_CRITICALITY <= criticality <= MAX_CRITICALITY:
        raise ValueError(f"criticality must be {MIN_CRITICALITY}..{MAX_CRITICALITY}")
    return round(
        SEVERITY_WEIGHT[severity] * criticality * repeat_factor(repeat_count), 2
    )


def band(value: float) -> str:
    for lower, name in BANDS:
        if value >= lower:
            return name
    raise ValueError("score cannot be negative")


@dataclass
class ScoredDetection:
    detection: Detection
    weight: int
    criticality: int
    repeat_count: int
    score: float
    band: str


def _repeat_key(d: Detection) -> tuple:
    return d.rule_id, tuple(sorted(d.entity.items(), key=lambda kv: kv[0]))


def score_detections(
    detections: Iterable[Detection], asset_criticality: Mapping[str, int] | None = None
) -> list[ScoredDetection]:
    detections = list(detections)
    asset_criticality = asset_criticality or {}
    repeats = Counter(_repeat_key(d) for d in detections)
    scored = []
    for d in detections:
        crit = max(
            (asset_criticality.get(h, DEFAULT_CRITICALITY) for h in d.hosts),
            default=DEFAULT_CRITICALITY,
        )
        count = repeats[_repeat_key(d)]
        value = score(d.severity, crit, count)
        scored.append(
            ScoredDetection(
                d, SEVERITY_WEIGHT[d.severity], crit, count, value, band(value)
            )
        )
    return scored
