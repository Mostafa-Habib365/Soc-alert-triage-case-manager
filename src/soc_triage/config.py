"""Load and validate config/config.yaml.

Owner: Farah (Phase 1)

All modules read thresholds and paths from here, never from hard-coded values.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_PATH = Path("config/config.yaml")
SEVERITIES = ("low", "medium", "high", "critical")
REQUIRED_SECTIONS = ("project", "paths", "ingest", "detection", "scoring", "correlation", "cases", "safety")
_HHMM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


class ConfigError(ValueError):
    """Raised when the configuration file is missing values or has invalid ones."""


def _require(cond: bool, message: str) -> None:
    if not cond:
        raise ConfigError(message)


def _positive(value: Any, name: str) -> None:
    _require(
        isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0,
        f"{name} must be a positive number (got {value!r})",
    )


def validate_config(cfg: dict[str, Any]) -> dict[str, Any]:
    _require(isinstance(cfg, dict), "config file must contain a mapping at the top level")
    for section in REQUIRED_SECTIONS:
        _require(isinstance(cfg.get(section), dict), f"missing section: {section}")

    seed = cfg["project"].get("seed")
    _require(isinstance(seed, int) and not isinstance(seed, bool), f"project.seed must be an integer (got {seed!r})")

    for key in ("database", "datasets_dir", "rules_dir", "exports_dir"):
        _require(isinstance(cfg["paths"].get(key), str) and cfg["paths"][key], f"paths.{key} is required")

    _positive(cfg["ingest"].get("max_raw_bytes"), "ingest.max_raw_bytes")

    det = cfg["detection"]
    _positive(det["brute_force"]["failed_logins"], "detection.brute_force.failed_logins")
    _positive(det["brute_force"]["window_minutes"], "detection.brute_force.window_minutes")
    for edge in ("start", "end"):
        value = str(det["off_hours_admin"][edge])
        _require(bool(_HHMM.match(value)), f"detection.off_hours_admin.{edge} must be HH:MM (got {value!r})")
    _positive(det["impossible_travel"]["max_speed_kmh"], "detection.impossible_travel.max_speed_kmh")
    _positive(det["port_scan"]["distinct_ports"], "detection.port_scan.distinct_ports")
    _positive(det["port_scan"]["window_minutes"], "detection.port_scan.window_minutes")
    _positive(det["exfiltration"]["zscore"], "detection.exfiltration.zscore")

    base = cfg["scoring"].get("severity_base", {})
    _require(set(base) == set(SEVERITIES), f"scoring.severity_base needs exactly {SEVERITIES}")
    for sev in SEVERITIES:
        _require(0 <= base[sev] <= cfg["scoring"]["max_score"], f"scoring.severity_base.{sev} must be 0..max_score")

    _positive(cfg["correlation"].get("window_minutes"), "correlation.window_minutes")
    _require(
        cfg["cases"].get("auto_create_min_severity") in SEVERITIES,
        f"cases.auto_create_min_severity must be one of {SEVERITIES}",
    )

    ev = cfg.get("evaluation")
    if ev is not None:
        _require(isinstance(ev, dict), "evaluation must be a mapping")
        _positive(ev.get("top_k"), "evaluation.top_k")
        _positive(ev.get("consistency_runs"), "evaluation.consistency_runs")
        _positive(ev.get("case_window_minutes"), "evaluation.case_window_minutes")
        _positive(ev.get("heldout_size"), "evaluation.heldout_size")
        _require(isinstance(ev.get("heldout_standin_seed"), int), "evaluation.heldout_standin_seed must be an integer")
        for tier in ("flagged_priorities", "urgent_priorities"):
            prios = ev.get(tier)
            _require(
                isinstance(prios, list) and prios and set(prios) <= {"P1", "P2", "P3", "P4"},
                f"evaluation.{tier} must be a non-empty list of P1..P4",
            )
        _require(set(ev["urgent_priorities"]) <= set(ev["flagged_priorities"]),
                 "evaluation.urgent_priorities must be a subset of evaluation.flagged_priorities")
        _require(isinstance(ev.get("profiles"), list) and ev["profiles"], "evaluation.profiles must be a list")

    # Safety guard required by the course rules: no network contact, synthetic data only.
    _require(cfg["safety"].get("network_access") is False, "safety.network_access must be false")
    _require(cfg["safety"].get("synthetic_data_only") is True, "safety.synthetic_data_only must be true")
    return cfg


def load_config(path: str | Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    path = Path(path)
    _require(path.exists(), f"config file not found: {path}")
    try:
        cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"config file is not valid YAML: {exc}") from exc
    try:
        return validate_config(cfg)
    except (KeyError, TypeError) as exc:
        raise ConfigError(f"config value missing or wrong type: {exc}") from exc


def config_sha256(path: str | Path = DEFAULT_CONFIG_PATH) -> str:
    """SHA-256 of the config file bytes; stored in every run manifest."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
