"""Rule engine: run YAML rules over a batch of alerts, in memory.

Flow: alerts -> drop malformed (no valid timestamp) -> sort by time ->
for each enabled rule: keep alerts matching its `conditions` -> the
detector for the rule's `type` (numbers from config) -> Detections ->
deduplicate.

This module never touches the database; store.py reads alerts from SQLite,
calls detect() and writes the results.
"""

from __future__ import annotations

import logging
import math
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from soc_triage.detect import geo
from soc_triage.detect.schema import Rule

log = logging.getLogger(__name__)

Event = Mapping[str, Any]
TimedEvent = tuple[datetime, Event]


class RuleLoadError(ValueError):
    """A rule file is not valid YAML or does not match the rule schema."""


@dataclass
class Detection:
    """One rule firing. `events` are the alerts it marks as detected."""

    rule_id: str
    rule_name: str
    severity: str
    weight: float
    mitre: str
    entity: dict[str, Any]  # what it is about, e.g. {"user": "alice"}
    events: list[Event]
    first_seen: datetime
    last_seen: datetime
    # Explainability: feeds the "why it fired" panel.
    observed: str  # observed value, e.g. "6"
    threshold: str  # what it was compared with, e.g. ">= 5 in 10 min"
    explanation: str  # one readable sentence
    matched_fields: dict[str, Any] = field(default_factory=dict)

    @property
    def hosts(self) -> list[str]:
        return sorted({str(e["host"]) for e in self.events if e.get("host")})


# ---------------------------------------------------------------- loading


def load_rule_files(rules_dir: str | Path) -> list[Rule]:
    """Load one YAML rule file, or every *.yaml file in a folder."""
    path = Path(rules_dir)
    files = sorted(path.glob("*.yaml")) if path.is_dir() else [path]
    rules: list[Rule] = []
    for file in files:
        try:
            rules.append(Rule.model_validate(yaml.safe_load(file.read_text("utf-8"))))
        except (yaml.YAMLError, ValidationError) as exc:
            raise RuleLoadError(f"{file.name}: {exc}") from exc
    ids = [r.id for r in rules]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise RuleLoadError(f"duplicate rule ids: {duplicates}")
    return rules


@lru_cache(maxsize=16)
def load_iocs(path: Path) -> frozenset[str]:
    """Read a local IOC list: one value per line, '#' comments, lower-cased."""
    lines = (line.strip() for line in path.read_text("utf-8").splitlines())
    return frozenset(s.lower() for s in lines if s and not s.startswith("#"))


# ---------------------------------------------------------------- running


def detect(events: Iterable[Any], rules: Iterable[Rule], cfg: Mapping[str, Any]) -> list[Detection]:
    prepared = _prepare(events)
    detections: list[Detection] = []
    for rule in rules:
        if not rule.is_enabled(cfg):
            continue
        matched = [(ts, e) for ts, e in prepared if rule.matches(e)]
        detections.extend(DETECTORS[rule.type](rule, matched, rule.settings(cfg), cfg))
    return deduplicate(detections)


def deduplicate(detections: list[Detection]) -> list[Detection]:
    """Drop a detection whose alerts are all covered by a bigger detection of
    the same rule. Example: 6 failed logins by alice from one IP are found by
    both the per-user and the per-source-IP count; only one detection stays."""
    kept: list[Detection] = []
    covered: list[tuple[str, set[int]]] = []
    for d in sorted(detections, key=lambda d: -len(d.events)):
        ids = {id(e) for e in d.events}
        if any(rule_id == d.rule_id and ids <= other for rule_id, other in covered):
            continue
        kept.append(d)
        covered.append((d.rule_id, ids))
    return sorted(kept, key=lambda d: (d.first_seen, d.rule_id))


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
        ts = parse_timestamp(event.get("timestamp")) if isinstance(event, Mapping) else None
        if ts is None:
            skipped += 1
            continue
        good.append((ts, event))
    if skipped:
        log.warning("skipped %d malformed alerts (not a mapping or bad timestamp)", skipped)
    good.sort(key=lambda pair: pair[0])
    return good


def _hhmm(ts: datetime) -> str:
    return ts.strftime("%H:%M")


def _iso(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def _entity_text(entity: Mapping[str, Any]) -> str:
    return ", ".join(f"{k}={v}" for k, v in entity.items())


def _detection(rule: Rule, entity: dict[str, Any], items: list[TimedEvent], **explain: Any) -> Detection:
    return Detection(
        rule_id=rule.id,
        rule_name=rule.name,
        severity=rule.severity,
        weight=rule.weight,
        mitre=rule.mitre.tag,
        entity=entity,
        events=[e for _, e in items],
        first_seen=items[0][0],
        last_seen=items[-1][0],
        **explain,
    )


# ---------------------------------------------------------------- detectors


def _measure(items: Iterable[TimedEvent], distinct: str | None) -> int:
    items = list(items)
    return len({e[distinct] for _, e in items}) if distinct else len(items)


def _bursts(items: list[TimedEvent], window: timedelta, need: int, distinct: str | None):
    """Yield bursts: once `need` is reached inside `window`, later alerts within
    `window` of the burst's last alert join the same burst. The window is
    inclusive: alerts exactly `window` apart still count together."""
    win: deque[TimedEvent] = deque()
    burst: list[TimedEvent] | None = None
    for ts, e in items:
        if burst is not None:
            if ts - burst[-1][0] <= window:
                burst.append((ts, e))
                continue
            yield burst
            burst = None
        win.append((ts, e))
        while ts - win[0][0] > window:
            win.popleft()
        if _measure(win, distinct) >= need:
            burst = list(win)
            win.clear()
    if burst is not None:
        yield burst


def detect_threshold(rule: Rule, matched: list[TimedEvent], s: dict, cfg: Mapping) -> list[Detection]:
    """>= min_count alerts (or distinct values of `distinct`) per group within
    window_minutes. Each `group_by` entry is counted separately."""
    window, need = timedelta(minutes=s["window_minutes"]), int(s["min_count"])
    what = f"distinct {rule.distinct} values" if rule.distinct else "matching alerts"
    out: list[Detection] = []
    for fields in rule.group_by:
        groups: dict[tuple, list[TimedEvent]] = defaultdict(list)
        for ts, e in matched:
            key = tuple(e.get(f) for f in fields)
            if rule.distinct and e.get(rule.distinct) in (None, ""):
                continue
            if all(v not in (None, "") for v in key):
                groups[key].append((ts, e))
        for key, items in groups.items():
            entity = dict(zip(fields, key, strict=True))
            for burst in _bursts(items, window, need, rule.distinct):
                observed = _measure(burst, rule.distinct)
                details: dict[str, Any] = {"count": observed, "window_minutes": s["window_minutes"]}
                if rule.distinct:
                    details[rule.distinct] = sorted({e[rule.distinct] for _, e in burst})
                out.append(
                    _detection(
                        rule,
                        entity,
                        burst,
                        observed=str(observed),
                        threshold=f">= {need} in {s['window_minutes']} min",
                        explanation=(
                            f"{rule.name}: {observed} {what} for {_entity_text(entity)} between "
                            f"{_hhmm(burst[0][0])} and {_hhmm(burst[-1][0])} UTC "
                            f"(threshold >= {need} within {s['window_minutes']} min)."
                        ),
                        matched_fields={**entity, **details},
                    )
                )
    return out


def detect_time_of_day(rule: Rule, matched: list[TimedEvent], s: dict, cfg: Mapping) -> list[Detection]:
    """Alert inside the off-hours window [start, end), UTC. A window whose
    start is later than its end wraps past midnight (20:00-07:00)."""
    start, end = str(s["start"]), str(s["end"])
    users = {str(u).lower() for u in s.get("users") or []}
    out: list[Detection] = []
    for ts, e in matched:
        now = _hhmm(ts)
        off_hours = (now >= start or now < end) if start > end else (start <= now < end)
        user = e.get("user")
        if not off_hours or (users and str(user).lower() not in users):
            continue
        entity = {"user": user, "host": e.get("host")}
        out.append(
            _detection(
                rule,
                entity,
                [(ts, e)],
                observed=f"{now} UTC",
                threshold=f"off-hours {start}-{end} UTC",
                explanation=(
                    f"{rule.name}: admin account {user} logged in to {e.get('host')} at {now} UTC, "
                    f"inside the off-hours window {start}-{end} UTC."
                ),
                matched_fields={**entity, "time_utc": now, "admin_users": sorted(users)},
            )
        )
    return out


def detect_ioc_match(rule: Rule, matched: list[TimedEvent], s: dict, cfg: Mapping) -> list[Detection]:
    """Alert field value (case-insensitive) is on the local IOC list
    (paths.ioc_file in config)."""
    ioc_path = Path(cfg["paths"]["ioc_file"]).resolve()
    iocs = load_iocs(ioc_path)
    out: list[Detection] = []
    for ts, e in matched:
        value = e.get(rule.field)
        if isinstance(value, str) and value.strip().lower() in iocs:
            entity = {"host": e.get("host")}
            out.append(
                _detection(
                    rule,
                    entity,
                    [(ts, e)],
                    observed=value,
                    threshold=f"listed in {ioc_path.name}",
                    explanation=(
                        f"{rule.name}: {rule.field} {value} on {e.get('host')} is on the local IOC list "
                        f"({ioc_path.name})."
                    ),
                    matched_fields={**entity, rule.field: value, "ioc_list": ioc_path.name},
                )
            )
    return out


def detect_rarity(rule: Rule, matched: list[TimedEvent], s: dict, cfg: Mapping) -> list[Detection]:
    """Value of `field` seen on <= max_hosts distinct hosts in this batch.
    One detection per (host, value); values are lower-cased."""
    max_hosts = int(s["max_hosts"])
    hosts_by_value: dict[str, set[str]] = defaultdict(set)
    by_pair: dict[tuple[str, str], list[TimedEvent]] = defaultdict(list)
    for ts, e in matched:
        value, host = e.get(rule.field), e.get("host")
        if not value or not host:
            continue
        value = str(value).lower()
        hosts_by_value[value].add(str(host))
        by_pair[(str(host), value)].append((ts, e))

    out: list[Detection] = []
    for (host, value), items in by_pair.items():  # insertion order = time order
        prevalence = len(hosts_by_value[value])
        if prevalence <= max_hosts:
            entity = {"host": host, rule.field: value}
            out.append(
                _detection(
                    rule,
                    entity,
                    items,
                    observed=f"{prevalence} host(s)",
                    threshold=f"<= {max_hosts} host(s)",
                    explanation=(
                        f"{rule.name}: {rule.field} {value} ran on only {prevalence} host(s) in this run, "
                        f"including {host} (threshold <= {max_hosts})."
                    ),
                    matched_fields={**entity, "hosts_seen": prevalence},
                )
            )
    return out


def detect_travel(rule: Rule, matched: list[TimedEvent], s: dict, cfg: Mapping) -> list[Detection]:
    """Two consecutive logins by one user from countries too far apart for
    the time between them (speed > max_speed_kmh). Marks the later login.
    Countries missing from the centroid table are skipped."""
    max_speed = float(s["max_speed_kmh"])
    by_user: dict[str, list[TimedEvent]] = defaultdict(list)
    for ts, e in matched:
        if e.get("user") and geo.lookup(e.get(rule.field)):
            by_user[str(e["user"])].append((ts, e))

    out: list[Detection] = []
    for user, logins in by_user.items():
        for (t1, e1), (t2, e2) in zip(logins, logins[1:], strict=False):
            c1, c2 = e1[rule.field], e2[rule.field]
            km = geo.haversine_km(geo.lookup(c1), geo.lookup(c2))
            if km == 0:
                continue
            hours = (t2 - t1).total_seconds() / 3600
            speed = math.inf if hours == 0 else km / hours
            if speed <= max_speed:
                continue
            speed_text = "instant (same timestamp)" if math.isinf(speed) else f"{speed:,.0f} km/h"
            entity = {"user": user}
            out.append(
                _detection(
                    rule,
                    entity,
                    [(t2, e2)],
                    observed=speed_text,
                    threshold=f"> {max_speed:,.0f} km/h",
                    explanation=(
                        f"{rule.name}: {user} logged in from {c1} at {_hhmm(t1)} and from {c2} at "
                        f"{_hhmm(t2)} UTC; {km:,.0f} km in {hours:.2f} h needs {speed_text} "
                        f"(threshold > {max_speed:,.0f} km/h)."
                    ),
                    matched_fields={
                        **entity,
                        "from_country": c1,
                        "to_country": c2,
                        "previous_alert_id": e1.get("alert_id"),
                        "distance_km": round(km),
                        "gap_hours": round(hours, 2),
                        "speed_kmh": None if math.isinf(speed) else round(speed),
                    },
                )
            )
    return out


def detect_zscore(rule: Rule, matched: list[TimedEvent], s: dict, cfg: Mapping) -> list[Detection]:
    """Value of `field` with z >= zscore against the host's leave-one-out
    baseline: mean and sample std of the host's OTHER alerts in this batch.
    Needs >= min_baseline_events other alerts, else the host is skipped."""
    z_limit, min_base = float(s["zscore"]), int(s["min_baseline_events"])
    by_host: dict[str, list[TimedEvent]] = defaultdict(list)
    for ts, e in matched:
        value = e.get(rule.field)
        if e.get("host") and isinstance(value, (int, float)) and not isinstance(value, bool):
            by_host[str(e["host"])].append((ts, e))

    out: list[Detection] = []
    for host, items in by_host.items():
        n = len(items)
        if n - 1 < max(min_base, 2):
            continue
        values = [float(e[rule.field]) for _, e in items]
        mean_all = sum(values) / n
        dev = [v - mean_all for v in values]  # centred: avoids float cancellation
        sq_total = sum(d * d for d in dev)
        for (ts, e), v, d in zip(items, values, dev, strict=True):
            other_mean = -d / (n - 1)  # mean of the others, centred
            other_var = max((sq_total - d * d - (n - 1) * other_mean**2) / (n - 2), 0.0)
            baseline = mean_all + other_mean
            if other_var == 0:
                z = math.inf if v > baseline else 0.0
            else:
                z = (d - other_mean) / math.sqrt(other_var)
            if z < z_limit:
                continue
            z_text = "infinite (flat baseline)" if math.isinf(z) else f"{z:.1f}"
            entity = {"host": host}
            out.append(
                _detection(
                    rule,
                    entity,
                    [(ts, e)],
                    observed=f"z = {z_text}",
                    threshold=f"z >= {z_limit}",
                    explanation=(
                        f"{rule.name}: {rule.field} {v:,.0f} on {host} is {z_text} standard deviations above "
                        f"its baseline (mean {baseline:,.0f} over {n - 1} other alerts; threshold z >= {z_limit})."
                    ),
                    matched_fields={
                        **entity,
                        rule.field: v,
                        "baseline_mean": round(baseline, 2),
                        "baseline_std": round(math.sqrt(other_var), 2),
                        "baseline_events": n - 1,
                        "zscore": None if math.isinf(z) else round(z, 2),
                    },
                )
            )
    return out


DETECTORS: dict[str, Callable[[Rule, list[TimedEvent], dict, Mapping], list[Detection]]] = {
    "threshold": detect_threshold,
    "time_of_day": detect_time_of_day,
    "ioc_match": detect_ioc_match,
    "rarity": detect_rarity,
    "travel": detect_travel,
    "zscore": detect_zscore,
}
