"""Rule engine: load YAML rules and run them over a batch of events.

Flow: events -> drop malformed (no valid timestamp) -> sort by time ->
for each enabled rule: keep events matching its `conditions` -> hand them to
the detector for the rule's `type` -> Detection objects.
"""

from __future__ import annotations

import logging
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from detect.schema import DAY_INDEX, Rule

log = logging.getLogger(__name__)

Event = Mapping[str, Any]
TimedEvent = tuple[datetime, Event]


class RuleLoadError(ValueError):
    """A rule file is not valid YAML or does not match the rule schema."""


@dataclass
class Detection:
    rule_id: str
    rule_name: str
    severity: str
    mitre: str
    entity: dict[str, Any]  # what the detection is about, e.g. {user, src_ip}
    first_seen: datetime
    last_seen: datetime
    event_ids: list[str]
    hosts: list[str]
    observed: Any  # e.g. 7 failed logins, "Sat 02:14 UTC"
    threshold: Any  # e.g. 5, "business hours 07-19 mon-fri"


# ---------------------------------------------------------------- loading


def load_rules(path: str | Path) -> list[Rule]:
    """Load one YAML rule file, or every *.yaml file in a folder."""
    path = Path(path)
    files = sorted(path.glob("*.yaml")) if path.is_dir() else [path]
    rules: list[Rule] = []
    for file in files:
        try:
            rule = Rule.model_validate(yaml.safe_load(file.read_text("utf-8")))
        except (yaml.YAMLError, ValidationError) as exc:
            raise RuleLoadError(f"{file.name}: {exc}") from exc
        rule._base_dir = file.parent
        rules.append(rule)
    ids = [r.id for r in rules]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise RuleLoadError(f"duplicate rule ids: {duplicates}")
    return rules


@lru_cache(maxsize=16)
def load_iocs(path: Path) -> frozenset[str]:
    """Read a local IOC list: one value per line, '#' comments, lower-cased."""
    lines = path.read_text("utf-8").splitlines()
    return frozenset(
        s.lower()
        for s in (line.strip() for line in lines)
        if s and not s.startswith("#")
    )


# ---------------------------------------------------------------- running


def run_rules(events: Iterable[Any], rules: Iterable[Rule]) -> list[Detection]:
    prepared = _prepare(events)
    detections: list[Detection] = []
    for rule in rules:
        if not rule.enabled:
            continue
        matched = [(ts, e) for ts, e in prepared if rule.matches(e)]
        detections.extend(DETECTORS[rule.type](rule, matched))
    return detections


def parse_timestamp(value: Any) -> datetime | None:
    """ISO 8601 string or datetime -> aware UTC datetime. Naive means UTC."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value)
        except ValueError:
            return None
    else:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _prepare(events: Iterable[Any]) -> list[TimedEvent]:
    good: list[TimedEvent] = []
    skipped = 0
    for event in events:
        ts = (
            parse_timestamp(event.get("timestamp"))
            if isinstance(event, Mapping)
            else None
        )
        if ts is None:
            skipped += 1
            continue
        good.append((ts, event))
    if skipped:
        log.warning(
            "skipped %d malformed events (not a mapping or bad timestamp)", skipped
        )
    good.sort(key=lambda pair: pair[0])
    return good


def _detection(
    rule: Rule,
    entity: dict[str, Any],
    items: list[TimedEvent],
    observed: Any,
    threshold: Any,
) -> Detection:
    return Detection(
        rule_id=rule.id,
        rule_name=rule.name,
        severity=rule.severity,
        mitre=rule.mitre.tag,
        entity=entity,
        first_seen=items[0][0],
        last_seen=items[-1][0],
        event_ids=[str(e.get("event_id")) for _, e in items],
        hosts=sorted({str(e["host"]) for _, e in items if e.get("host")}),
        observed=observed,
        threshold=threshold,
    )


# ---------------------------------------------------------------- detectors


def detect_threshold(rule: Rule, matched: list[TimedEvent]) -> list[Detection]:
    """>= threshold events per group_by key within `window`.

    One burst gives one detection: once the threshold is reached, later events
    within `window` of the burst's last event join the same burst. The window
    is inclusive, so 5 events exactly 10:00 apart count for window = 10m.
    Events with an empty group_by field are ignored.
    """
    assert rule.window is not None  # guaranteed by the schema
    groups: dict[tuple, list[TimedEvent]] = defaultdict(list)
    for ts, e in matched:
        key = tuple(e.get(f) for f in rule.group_by)
        if all(v not in (None, "") for v in key):
            groups[key].append((ts, e))

    out: list[Detection] = []
    for key, items in groups.items():
        entity = dict(zip(rule.group_by, key, strict=True))
        window: deque[TimedEvent] = deque()
        burst: list[TimedEvent] | None = None
        for ts, e in items:
            if burst is not None:
                if ts - burst[-1][0] <= rule.window:
                    burst.append((ts, e))
                    continue
                out.append(_detection(rule, entity, burst, len(burst), rule.threshold))
                burst = None
            window.append((ts, e))
            while ts - window[0][0] > rule.window:
                window.popleft()
            if len(window) >= rule.threshold:
                burst = list(window)
                window.clear()
        if burst is not None:
            out.append(_detection(rule, entity, burst, len(burst), rule.threshold))
    return out


def detect_time_of_day(rule: Rule, matched: list[TimedEvent]) -> list[Detection]:
    """Each matching event outside business hours (UTC) is one detection."""
    p = rule.params
    start, end = p["business_start"], p["business_end"]
    days = {DAY_INDEX[d] for d in p["business_days"]}
    expected = (
        f"business hours {start:02d}:00-{end:02d}:00 UTC {','.join(p['business_days'])}"
    )
    out: list[Detection] = []
    for ts, e in matched:
        if ts.weekday() in days and start <= ts.hour < end:
            continue
        entity = {"user": e.get("user"), "host": e.get("host")}
        out.append(
            _detection(rule, entity, [(ts, e)], ts.strftime("%a %H:%M UTC"), expected)
        )
    return out


def detect_ioc_match(rule: Rule, matched: list[TimedEvent]) -> list[Detection]:
    """Event field value (case-insensitive) is in the local IOC list."""
    field = rule.params["field"]
    ioc_path = (rule._base_dir / rule.params["ioc_file"]).resolve()
    iocs = load_iocs(ioc_path)
    out: list[Detection] = []
    for ts, e in matched:
        value = e.get(field)
        if isinstance(value, str) and value.strip().lower() in iocs:
            entity = {"host": e.get("host")}
            out.append(
                _detection(rule, entity, [(ts, e)], value, f"in {ioc_path.name}")
            )
    return out


def detect_rarity(rule: Rule, matched: list[TimedEvent]) -> list[Detection]:
    """Value of `field` seen on <= max_hosts distinct hosts in this batch.

    One detection per (host, value). Values are lower-cased because Windows
    process names are case-insensitive.
    """
    field, max_hosts = rule.params["field"], int(rule.params["max_hosts"])
    hosts_by_value: dict[str, set[str]] = defaultdict(set)
    events_by_pair: dict[tuple[str, str], list[TimedEvent]] = defaultdict(list)
    for ts, e in matched:
        value, host = e.get(field), e.get("host")
        if not value or not host:
            continue
        value = str(value).lower()
        hosts_by_value[value].add(str(host))
        events_by_pair[(str(host), value)].append((ts, e))

    out: list[Detection] = []
    for (host, value), items in events_by_pair.items():  # insertion = time order
        prevalence = len(hosts_by_value[value])
        if prevalence <= max_hosts:
            entity = {"host": host, field: value}
            out.append(_detection(rule, entity, items, prevalence, max_hosts))
    return out


DETECTORS: dict[str, Callable[[Rule, list[TimedEvent]], list[Detection]]] = {
    "threshold": detect_threshold,
    "time_of_day": detect_time_of_day,
    "ioc_match": detect_ioc_match,
    "rarity": detect_rarity,
}
