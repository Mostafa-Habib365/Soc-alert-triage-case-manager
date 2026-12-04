"""Pydantic models for the YAML rule format.

A rule file holds the logic: what to match, how to group, which detector.
The numbers (thresholds, windows) live in config/config.yaml, as the team
agreed, and each rule names the config keys it reads. A rule file is
validated when it is loaded, so a typo fails loudly instead of never firing.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

RuleType = Literal["threshold", "time_of_day", "ioc_match", "rarity", "travel", "zscore"]

# Engine parameters each rule type reads from its config section, mapped to
# config keys in the rule's `config_keys`. Optional ones may be left out.
CONFIG_PARAMS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    #               required                          optional
    "threshold": (("min_count", "window_minutes"), ()),
    "time_of_day": (("start", "end"), ("users",)),
    "ioc_match": ((), ()),
    "rarity": (("max_hosts",), ()),
    "travel": (("max_speed_kmh",), ()),
    "zscore": (("zscore", "min_baseline_events"), ()),
}
NEEDS_FIELD = {"ioc_match", "rarity", "travel", "zscore"}


class RuleConfigError(KeyError):
    """A rule refers to a config section or key that config.yaml lacks."""


class Condition(BaseModel):
    """One filter on an alert field. All conditions in a rule must match.

    A missing, null or empty field never satisfies a condition (not even
    `ne`), so an incomplete alert can never make a rule fire.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    field: str
    op: Literal["eq", "ne", "in", "exists"]
    value: Any = None

    @model_validator(mode="after")
    def _check_value(self) -> Condition:
        if self.op == "in" and not isinstance(self.value, list):
            raise ValueError("op 'in' needs a list value")
        if self.op in ("eq", "ne") and self.value is None:
            raise ValueError(f"op {self.op!r} needs a value")
        return self

    def matches(self, event: Mapping[str, Any]) -> bool:
        actual = event.get(self.field)
        if actual is None or actual == "":
            return False
        if self.op == "exists":
            return True
        if self.op == "eq":
            return actual == self.value
        if self.op == "ne":
            return actual != self.value
        return actual in self.value  # op == "in"


class Mitre(BaseModel):
    """MITRE ATT&CK tag. The technique is optional for signals (rarity,
    volume anomaly) that do not map to one technique."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tactic: str = Field(pattern=r"^TA\d{4}$")
    technique: str | None = Field(default=None, pattern=r"^T\d{4}(\.\d{3})?$")

    @property
    def tag(self) -> str:
        return self.technique or self.tactic


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^R\d{3}_[A-Z0-9_]+$")
    name: str
    description: str
    type: RuleType
    version: str = "1"
    enabled: bool = True
    severity: Severity
    weight: float = Field(default=1.0, gt=0)
    mitre: Mitre
    conditions: list[Condition] = Field(default_factory=list)
    # threshold rules: each inner list is one way of grouping, counted separately
    group_by: list[list[str]] = Field(default_factory=list)
    distinct: str | None = None  # threshold rules: count distinct values of this field
    field: str | None = None  # the alert field ioc/rarity/travel/zscore rules look at
    config_section: str  # section under `detection:` in config/config.yaml
    config_keys: dict[str, str] = Field(default_factory=dict)  # engine param -> config key

    @model_validator(mode="after")
    def _check_type_requirements(self) -> Rule:
        required, optional = CONFIG_PARAMS[self.type]
        missing = [p for p in required if p not in self.config_keys]
        unknown = [p for p in self.config_keys if p not in required + optional]
        if missing or unknown:
            raise ValueError(f"{self.type} rule config_keys: missing {missing}, unknown {unknown}")
        if self.type == "threshold" and (not self.group_by or not all(self.group_by)):
            raise ValueError("threshold rules need group_by, e.g. [[user], [src_ip]]")
        if self.type != "threshold" and (self.group_by or self.distinct):
            raise ValueError("group_by and distinct are only for threshold rules")
        if self.type in NEEDS_FIELD and not self.field:
            raise ValueError(f"{self.type} rules need `field`")
        return self

    def matches(self, event: Mapping[str, Any]) -> bool:
        return all(c.matches(event) for c in self.conditions)

    def settings(self, cfg: Mapping[str, Any]) -> dict[str, Any]:
        """Read this rule's numbers from the loaded config."""
        try:
            section = cfg["detection"][self.config_section]
            return {param: section[key] for param, key in self.config_keys.items()}
        except KeyError as exc:
            raise RuleConfigError(f"{self.id}: config detection.{self.config_section} lacks {exc}") from exc

    def is_enabled(self, cfg: Mapping[str, Any]) -> bool:
        section = cfg.get("detection", {}).get(self.config_section, {})
        return self.enabled and section.get("enabled", True) is not False
