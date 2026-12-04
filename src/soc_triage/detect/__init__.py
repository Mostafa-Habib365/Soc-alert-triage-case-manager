"""Detection: YAML rule engine, severity scoring, correlation into incidents.

Owner: Zeyad. See docs/detection.md.
"""

from soc_triage.detect.engine import Detection, RuleLoadError, detect, load_rule_files
from soc_triage.detect.store import correlate, load_rules, run_rules

__all__ = ["Detection", "RuleLoadError", "correlate", "detect", "load_rule_files", "load_rules", "run_rules"]
