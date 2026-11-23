"""Detection module: YAML rules, rule engine and severity scoring."""

from detect.engine import Detection, RuleLoadError, load_rules, run_rules
from detect.scoring import ScoredDetection, score, score_detections

__all__ = [
    "Detection",
    "RuleLoadError",
    "ScoredDetection",
    "load_rules",
    "run_rules",
    "score",
    "score_detections",
]
