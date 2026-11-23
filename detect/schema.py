"""Pydantic models for the YAML rule format.

A rule file is validated when it is loaded, so a typo in a rule fails loudly
at start-up instead of silently never firing.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    field_validator,
    model_validator,
)

Severity = Literal["low", "medium", "high", "critical"]
RuleType = Literal["threshold", "time_of_day", "ioc_match", "rarity"]

DAY_INDEX = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}

# Parameters each rule type needs in its `params` block.
REQUIRED_PARAMS: dict[str, tuple[str, ...]] = {
    "threshold": (),
    "time_of_day": ("business_start", "business_end", "business_days"),
    "ioc_match": ("field", "ioc_file"),
    "rarity": ("field", "max_hosts"),
}

_DURATION = re.compile(r"^(\d+)([smhd])$")
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


def parse_duration(text: str) -> timedelta:
    """Turn '30s', '10m', '1h' or '1d' into a timedelta."""
    match = _DURATION.match(text.strip())
    if not match:
        raise ValueError(f"bad duration {text!r}; use e.g. 30s, 10m, 1h, 1d")
    amount, unit = match.groups()
    return timedelta(**{_UNITS[unit]: int(amount)})


class Condition(BaseModel):
    """One filter on an event field. All conditions in a rule must match.

    A missing or null field never satisfies a condition (not even `ne`), so an
    incomplete event can never make a rule fire.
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
    """MITRE ATT&CK tag. The technique is optional for signals, such as
    rarity, that do not map to one technique."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tactic: str = Field(pattern=r"^TA\d{4}$")
    technique: str | None = Field(default=None, pattern=r"^T\d{4}(\.\d{3})?$")

    @property
    def tag(self) -> str:
        return self.technique or self.tactic


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^DET-\d{3}$")
    name: str
    description: str
    type: RuleType
    enabled: bool = True
    severity: Severity
    mitre: Mitre
    conditions: list[Condition] = Field(default_factory=list)
    group_by: list[str] = Field(default_factory=list)
    threshold: int = Field(default=1, ge=1)
    window: timedelta | None = None
    params: dict[str, Any] = Field(default_factory=dict)

    # Folder of the YAML file, used to resolve relative paths such as ioc_file.
    _base_dir: Path = PrivateAttr(default_factory=Path.cwd)

    @field_validator("window", mode="before")
    @classmethod
    def _parse_window(cls, value: Any) -> Any:
        return parse_duration(value) if isinstance(value, str) else value

    @model_validator(mode="after")
    def _check_type_requirements(self) -> Rule:
        if self.window is not None and self.window <= timedelta(0):
            raise ValueError("window must be positive")
        if self.type == "threshold" and (self.window is None or not self.group_by):
            raise ValueError("threshold rules need both window and group_by")
        missing = [p for p in REQUIRED_PARAMS[self.type] if p not in self.params]
        if missing:
            raise ValueError(f"{self.type} rule is missing params: {missing}")
        if self.type == "time_of_day":
            start, end = self.params["business_start"], self.params["business_end"]
            if not (0 <= start < end <= 24):
                raise ValueError("need 0 <= business_start < business_end <= 24")
            bad_days = set(self.params["business_days"]) - DAY_INDEX.keys()
            if bad_days:
                raise ValueError(f"unknown business_days: {sorted(bad_days)}")
        if self.type == "rarity" and int(self.params["max_hosts"]) < 1:
            raise ValueError("max_hosts must be >= 1")
        return self

    def matches(self, event: Mapping[str, Any]) -> bool:
        return all(c.matches(event) for c in self.conditions)
