"""Explainable alert triage: composite score -> P1..P4 with a readable rationale.

Owner: Mostafa (Student 2), CN5010 Phase 1.

Contract (the shape Students 3, 4 and 5 code against):

    score_alert(alert, profile="balanced", context=None, cfg=None) -> dict
    score_alerts(alerts, profile="balanced", cfg=None)             -> list[dict]   ranked queue
    baseline_fifo(alerts, cfg=None)                                -> list[dict]   Baseline A
    baseline_raw_severity(alert, cfg=None)                         -> dict         Baseline B
    baseline_raw_severity_all(alerts, cfg=None)                    -> list[dict]   ranked queue

Every result dict has the same keys, so the evaluator can call all three methods
the same way:

    alert_id, method, score (float, or None for FIFO), priority ("P1".."P4"),
    priority_label ("P1-Critical".."P4-Low"), severity (critical/high/medium/low),
    rationale (one readable sentence), components (points per part),
    mitre_technique (or None), timestamp, and rank (batch functions only).

The composite score (weights live in config/config.yaml -> triage):

    score = min(max_score, severity + asset_criticality + ioc + burst + mitre)

where each part = its level (0..1) x its point budget in the chosen profile:

    severity           raw severity of the alert (its own `severity`, else the event-type table)
    asset_criticality  how important the host is (srv-db-01 critical, workstations medium)
    ioc                confidence that the file hash / IP is a known-bad indicator (FAKE IOCs only)
    burst              same event type from the same entity inside the burst window (looking back only)
    mitre              weight of the MITRE ATT&CK technique the alert points to

The score maps to a priority with the thresholds in config (P1 >= 80, P2 >= 60, P3 >= 40,
else P4). "Floors" then make sure an IOC hit or exfiltration is never below P2, and
ransomware (T1486) is always P1. Every number that went into the decision is written
into the rationale, so an analyst can see exactly why an alert got its priority.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict, deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from soc_triage.config import load_config

PRIORITIES: tuple[str, ...] = ("P1", "P2", "P3", "P4")
PRIORITY_LABELS: dict[str, str] = {"P1": "P1-Critical", "P2": "P2-High", "P3": "P3-Medium", "P4": "P4-Low"}
# Same words as cases.case_manager.SEVERITY_TO_PRIORITY, so a case can inherit peak priority.
PRIORITY_TO_SEVERITY: dict[str, str] = {"P1": "critical", "P2": "high", "P3": "medium", "P4": "low"}
COMPONENTS: tuple[str, ...] = ("severity", "asset_criticality", "ioc", "burst", "mitre")

MITRE_NAMES: dict[str, str] = {
    "T1486": "Data Encrypted for Impact",
    "T1041": "Exfiltration Over C2 Channel",
    "T1204": "User Execution",
    "T1078": "Valid Accounts",
    "T1110": "Brute Force",
    "T1071": "Application Layer Protocol",
    "T1059": "Command and Scripting Interpreter",
    "T1046": "Network Service Discovery",
}

# Fields an input file may carry on top of the data dictionary; kept if present.
EXTRA_FIELDS: tuple[str, ...] = ("severity", "mitre_technique", "asset_criticality")


class TriageError(ValueError):
    """Raised for a malformed alert or an invalid triage configuration."""


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
_DEFAULT_CFG: dict[str, Any] | None = None


def get_config(cfg: Mapping[str, Any] | None = None) -> Mapping[str, Any]:
    """Return `cfg` (checked), or load config/config.yaml once and reuse it."""
    global _DEFAULT_CFG
    if cfg is None:
        if _DEFAULT_CFG is None:
            _DEFAULT_CFG = load_config()
        cfg = _DEFAULT_CFG
    check_triage_config(cfg)
    return cfg


def check_triage_config(cfg: Mapping[str, Any]) -> None:
    """Fail early, with a clear message, if the triage section is wrong."""
    t = cfg.get("triage")
    if not isinstance(t, Mapping):
        raise TriageError("config is missing the `triage` section")
    th = t["priority_thresholds"]
    if not (t["max_score"] >= th["P1"] > th["P2"] > th["P3"] >= 0):
        raise TriageError(f"triage.priority_thresholds must satisfy max_score >= P1 > P2 > P3 >= 0 (got {th})")
    for name in t["profiles"]:
        _, budgets, eff = resolve_profile(cfg, name, check=False)
        if set(budgets) != set(COMPONENTS):
            raise TriageError(f"triage.profiles.{name}.budgets needs exactly {COMPONENTS}")
        if any(not isinstance(v, (int, float)) or v < 0 for v in budgets.values()):
            raise TriageError(f"triage.profiles.{name} budgets must be numbers >= 0")
        if eff["triage"]["burst"]["saturation_count"] < 2:
            raise TriageError(f"triage.profiles.{name}: burst saturation_count must be at least 2")
        if eff["triage"]["burst"]["window_minutes"] <= 0:
            raise TriageError(f"triage.profiles.{name}: burst window_minutes must be positive")
    for rule in t["floors"]["mitre"]:
        if not (0 <= rule["min_weight"] <= 1) or rule["priority"] not in PRIORITIES:
            raise TriageError(f"triage.floors.mitre entries need min_weight 0..1 and a priority P1-P4 (got {rule})")
    for value in t["levels"].values():
        if not 0 <= value <= 1:
            raise TriageError("triage.levels must all be between 0 and 1")


PROFILE_KEYS = {"description", "budgets", "burst", "mitre"}
OVERRIDABLE = {"burst": {"window_minutes", "saturation_count"},
               "mitre": {"port_scan_min_ports", "exfil_min_bytes", "travel_window_minutes"}}


def resolve_profile(
    cfg: Mapping[str, Any], profile: str | None, check: bool = False
) -> tuple[str, Mapping[str, float], Mapping[str, Any]]:
    """Return (profile name, point budgets, effective config).

    A profile holds its own point `budgets` and may override the burst window and
    saturation, and the port-scan / exfil / travel limits. Everything else (levels,
    tables, thresholds, floors) is shared, so every profile maps scores to P1-P4 the
    same way the dashboard does.
    """
    if check:
        check_triage_config(cfg)
    profiles = cfg["triage"]["profiles"]
    name = profile or cfg["triage"]["default_profile"]
    if name not in profiles:
        raise TriageError(f"unknown profile {name!r}; available: {sorted(profiles)}")
    spec = profiles[name]
    if not isinstance(spec, Mapping) or "budgets" not in spec or set(spec) - PROFILE_KEYS:
        raise TriageError(f"triage.profiles.{name} needs `budgets` and may only add {sorted(PROFILE_KEYS)}")
    triage = dict(cfg["triage"])
    for section, allowed in OVERRIDABLE.items():
        extra = spec.get(section) or {}
        if set(extra) - allowed:
            raise TriageError(f"triage.profiles.{name}.{section} may only set {sorted(allowed)}")
        triage[section] = {**cfg["triage"][section], **extra}
    effective = dict(cfg)
    effective["triage"] = triage
    return name, spec["budgets"], effective


# ---------------------------------------------------------------------------
# IOC list (fake indicators only)
# ---------------------------------------------------------------------------
def load_iocs(cfg: Mapping[str, Any]) -> tuple[frozenset[str], frozenset[str]]:
    """Return (hashes, ips) from paths.ioc_file; fall back to the generator's fake hash.

    The file holds FAKE indicators only: one per line, '#' starts a comment.
    """
    hashes: set[str] = set()
    ips: set[str] = set()
    path = Path(cfg["paths"].get("ioc_file") or "")
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            entry = line.split("#", 1)[0].strip().lower()
            if not entry:
                continue
            try:
                ips.add(str(ipaddress.ip_address(entry)))
            except ValueError:
                hashes.add(entry)
    else:
        from soc_triage.ingest.generator import FAKE_IOC_SHA256

        hashes.add(FAKE_IOC_SHA256.lower())
    return frozenset(hashes), frozenset(ips)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def parse_timestamp(value: Any) -> datetime:
    """ISO-8601 text -> aware UTC datetime. Raises TriageError if it is not a timestamp."""
    if not isinstance(value, str) or not value.strip():
        raise TriageError(f"timestamp must be ISO-8601 text (got {value!r})")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise TriageError(f"timestamp is not ISO-8601: {value!r}") from exc
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _text(alert: Mapping[str, Any], key: str) -> str | None:
    value = alert.get(key)
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def _int(alert: Mapping[str, Any], key: str) -> int | None:
    value = alert.get(key)
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def check_alert(alert: Any) -> datetime:
    """Make sure an alert has what triage needs; return its parsed timestamp."""
    if not isinstance(alert, Mapping):
        raise TriageError(f"alert must be a dict (got {type(alert).__name__})")
    for key in ("alert_id", "event_type"):
        if not _text(alert, key):
            raise TriageError(f"alert is missing required field {key!r}")
    try:
        return parse_timestamp(alert.get("timestamp"))
    except TriageError as exc:
        raise TriageError(f"alert {alert.get('alert_id')!r}: {exc}") from exc


def priority_from_score(score: float, cfg: Mapping[str, Any]) -> str:
    th = cfg["triage"]["priority_thresholds"]
    if score >= th["P1"]:
        return "P1"
    if score >= th["P2"]:
        return "P2"
    if score >= th["P3"]:
        return "P3"
    return "P4"


def _more_urgent(a: str, b: str) -> str:
    return a if PRIORITIES.index(a) <= PRIORITIES.index(b) else b


def _fmt(x: float) -> str:
    return f"{x:.1f}".rstrip("0").rstrip(".") if x != int(x) else str(int(x))


def _in_off_hours(dt: datetime, cfg: Mapping[str, Any]) -> bool:
    window = cfg["detection"]["off_hours_admin"]
    start = tuple(int(p) for p in str(window["start"]).split(":"))
    end = tuple(int(p) for p in str(window["end"]).split(":"))
    now = (dt.hour, dt.minute)
    if start <= end:
        return start <= now < end
    return now >= start or now < end  # window wraps past midnight, e.g. 20:00-07:00


# ---------------------------------------------------------------------------
# Batch context: facts that need more than one alert (burst, port scan, travel)
# ---------------------------------------------------------------------------
@dataclass
class AlertFacts:
    burst_count: int = 1
    burst_key: str | None = None
    distinct_ports: int = 0
    travel_from: tuple[str, float] | None = None  # (previous country, minutes earlier)


@dataclass
class TriageContext:
    facts: dict[str, AlertFacts] = field(default_factory=dict)

    def get(self, alert_id: str) -> AlertFacts:
        return self.facts.get(alert_id, AlertFacts())


def build_context(
    alerts: Iterable[Mapping[str, Any]], cfg: Mapping[str, Any] | None = None, profile: str | None = None
) -> TriageContext:
    """Walk the alerts in time order and record burst, port-scan and travel facts.

    Only earlier (or same-time) alerts are counted, so a score never depends on the
    future. That matches a live queue: the 1st failed login of a burst scores lower
    than the 5th.
    """
    _, _, cfg = resolve_profile(get_config(cfg), profile)
    t = cfg["triage"]
    window = timedelta(minutes=t["burst"]["window_minutes"])
    travel_window = timedelta(minutes=t["mitre"]["travel_window_minutes"])
    keys_by_event = t["burst"]["keys"]

    ordered = sorted(((check_alert(a), str(a["alert_id"]), a) for a in alerts), key=lambda x: (x[0], x[1]))
    recent: dict[tuple, deque[datetime]] = defaultdict(deque)
    ports: dict[str, deque[tuple[datetime, int]]] = defaultdict(deque)
    last_login: dict[str, tuple[datetime, str]] = {}
    ctx = TriageContext()

    for ts, alert_id, alert in ordered:
        facts = AlertFacts()
        event = str(alert["event_type"]).strip()

        # Burst: same event type + same entity value, inside the look-back window.
        for key_field in keys_by_event.get(event, keys_by_event["default"]):
            value = _text(alert, key_field)
            if value is None:
                continue
            q = recent[(event, key_field, value)]
            while q and q[0] < ts - window:
                q.popleft()
            q.append(ts)
            if len(q) > facts.burst_count or facts.burst_key is None:
                facts.burst_count, facts.burst_key = len(q), f"{key_field}={value}"

        # Port scan: distinct destination ports from one source IP in the window.
        src, port = _text(alert, "src_ip"), _int(alert, "dst_port")
        if event == "connection" and src and port is not None:
            pq = ports[src]
            while pq and pq[0][0] < ts - window:
                pq.popleft()
            pq.append((ts, port))
            facts.distinct_ports = len({p for _, p in pq})

        # Travel: the same user logs in from a new country soon after the last login.
        user, country = _text(alert, "user"), _text(alert, "geo_country")
        if event == "login_success" and user and country:
            prev = last_login.get(user)
            if prev and prev[1] != country and ts - prev[0] <= travel_window:
                facts.travel_from = (prev[1], (ts - prev[0]).total_seconds() / 60)
            last_login[user] = (ts, country)

        ctx.facts[alert_id] = facts
    return ctx


# ---------------------------------------------------------------------------
# The five parts of the score
# ---------------------------------------------------------------------------
def raw_severity(alert: Mapping[str, Any], cfg: Mapping[str, Any]) -> tuple[str, str]:
    """Return (severity word, where it came from)."""
    levels = cfg["triage"]["levels"]
    own = (_text(alert, "severity") or "").lower()
    if own in levels:
        return own, "alert field"
    table = cfg["triage"]["event_severity"]
    event = str(alert.get("event_type", "")).strip()
    return table.get(event, table["default"]), f"{event} default"


def asset_level(alert: Mapping[str, Any], cfg: Mapping[str, Any]) -> tuple[str, str]:
    levels = cfg["triage"]["levels"]
    own = (_text(alert, "asset_criticality") or "").lower()
    host = _text(alert, "host") or "unknown host"
    if own in levels:
        return own, host
    assets = cfg["triage"]["asset_criticality"]
    return assets["hosts"].get(host, assets["default"]), host


def ioc_confidence(
    alert: Mapping[str, Any], cfg: Mapping[str, Any], iocs: tuple[frozenset[str], frozenset[str]]
) -> tuple[float, str]:
    hashes, ips = iocs
    conf = cfg["triage"]["ioc"]
    file_hash = (_text(alert, "file_hash") or "").lower()
    if file_hash and file_hash in hashes:
        return float(conf["hash_confidence"]), f"file hash {file_hash[:12]}... on IOC list"
    for key in ("src_ip", "dst_ip"):
        ip = _text(alert, key)
        if ip and ip in ips:
            return float(conf["ip_confidence"]), f"{key} {ip} on IOC list"
    return 0.0, "no IOC match"


def infer_technique(
    alert: Mapping[str, Any],
    facts: AlertFacts,
    cfg: Mapping[str, Any],
    iocs: tuple[frozenset[str], frozenset[str]],
    ts: datetime,
) -> tuple[str | None, str]:
    """Map an alert to one MITRE ATT&CK technique, with the reason. First match wins."""
    m = cfg["triage"]["mitre"]
    event = str(alert.get("event_type", "")).strip()
    given = _text(alert, "mitre_technique")
    if given:
        return given.upper(), "given in the alert"
    if event == "process_start" and ioc_confidence(alert, cfg, iocs)[0] > 0:
        return "T1204", f"known-bad file executed: {_text(alert, 'process') or 'unknown process'}"
    bytes_out = _int(alert, "bytes_out")
    if bytes_out is not None and bytes_out >= m["exfil_min_bytes"]:
        return "T1041", f"{bytes_out / 1_000_000:.1f} MB sent out"
    if event == "login_success" and facts.travel_from:
        prev_country, minutes = facts.travel_from
        return "T1078", f"login from {_text(alert, 'geo_country')} {minutes:.0f} min after {prev_country}"
    admins = {u.lower() for u in cfg["detection"]["off_hours_admin"]["admin_users"]}
    if event == "login_success" and (_text(alert, "user") or "").lower() in admins and _in_off_hours(ts, cfg):
        return "T1078", f"admin login at {ts:%H:%M} UTC, off-hours"
    if event == "connection" and facts.distinct_ports >= m["port_scan_min_ports"]:
        return "T1046", f"{facts.distinct_ports} distinct ports from {_text(alert, 'src_ip')}"
    if event == "login_failed":
        return "T1110", "failed login"
    return None, "no technique"


def mitre_weight(technique: str | None, cfg: Mapping[str, Any]) -> float:
    if not technique:
        return 0.0
    weights = cfg["triage"]["mitre"]["weights"]
    return float(weights.get(technique, weights.get(technique.split(".")[0], 0.0)))


# ---------------------------------------------------------------------------
# Proposed engine
# ---------------------------------------------------------------------------
def score_alert(
    alert: Mapping[str, Any],
    profile: str | None = "balanced",
    context: TriageContext | None = None,
    cfg: Mapping[str, Any] | None = None,
    iocs: tuple[frozenset[str], frozenset[str]] | None = None,
) -> dict[str, Any]:
    """Score one alert. Without `context`, the alert is treated as if it arrived alone
    (no burst, no port-scan or travel history). Use score_alerts() for a whole file."""
    ts = check_alert(alert)
    profile_name, budgets, cfg = resolve_profile(get_config(cfg), profile)
    t = cfg["triage"]
    levels = t["levels"]
    iocs = iocs if iocs is not None else load_iocs(cfg)
    alert_id = str(alert["alert_id"]).strip()
    facts = context.get(alert_id) if context else AlertFacts()

    sev, sev_src = raw_severity(alert, cfg)
    asset, host = asset_level(alert, cfg)
    ioc_conf, ioc_note = ioc_confidence(alert, cfg, iocs)
    sat = t["burst"]["saturation_count"]
    burst_level = min(1.0, (facts.burst_count - 1) / (sat - 1))
    technique, tech_note = infer_technique(alert, facts, cfg, iocs, ts)
    tech_weight = mitre_weight(technique, cfg)

    parts = {
        "severity": (levels[sev], f"severity {sev} ({sev_src})"),
        "asset_criticality": (levels[asset], f"asset {host} {asset}"),
        "ioc": (ioc_conf, ioc_note),
        "burst": (
            burst_level,
            f"burst {facts.burst_count}x {alert['event_type']} for {facts.burst_key} "
            f"in {_fmt(t['burst']['window_minutes'])} min"
            if facts.burst_count > 1
            else "no burst",
        ),
        "mitre": (
            tech_weight,
            f"MITRE {technique} {MITRE_NAMES.get(technique.split('.')[0], '')} ({tech_note})".replace("  ", " ")
            if technique
            else "no MITRE technique",
        ),
    }
    components = {}
    total = 0.0
    for name in COMPONENTS:
        level, detail = parts[name]
        points = round(level * budgets[name], 2)
        total += points
        components[name] = {"level": round(level, 3), "points": points, "max": budgets[name], "detail": detail}

    score = round(min(float(t["max_score"]), total), 1)
    priority = priority_from_score(score, cfg)
    floor_notes = []
    floors = t["floors"]
    if ioc_conf > 0 and _more_urgent(floors["ioc_match"], priority) != priority:
        priority = floors["ioc_match"]
        floor_notes.append(f"raised to {priority}: IOC match")
    for rule in sorted(floors["mitre"], key=lambda f: -f["min_weight"]):
        if tech_weight >= rule["min_weight"]:
            if _more_urgent(rule["priority"], priority) != priority:
                priority = rule["priority"]
                floor_notes.append(f"raised to {priority}: high-impact technique {technique}")
            break

    pieces = [f"{c['detail']} +{_fmt(c['points'])}/{_fmt(c['max'])}" for c in components.values()]
    rationale = f"{PRIORITY_LABELS[priority]} (score {_fmt(score)}/{t['max_score']}): " + "; ".join(pieces)
    if floor_notes:
        rationale += ". " + "; ".join(floor_notes)
    return {
        "alert_id": alert_id,
        "method": f"proposed:{profile_name}",
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "score": score,
        "priority": priority,
        "priority_label": PRIORITY_LABELS[priority],
        "severity": PRIORITY_TO_SEVERITY[priority],
        "mitre_technique": technique,
        "components": components,
        "rationale": rationale + ".",
    }


def rank_queue(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order an analyst queue: most urgent priority, then highest score, then oldest first."""
    ordered = sorted(
        results,
        key=lambda r: (PRIORITIES.index(r["priority"]), -(r["score"] or 0.0), r["timestamp"], r["alert_id"]),
    )
    for i, r in enumerate(ordered, start=1):
        r["rank"] = i
    return ordered


def score_alerts(
    alerts: Iterable[Mapping[str, Any]],
    profile: str | None = "balanced",
    cfg: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Score a whole batch (bursts need the neighbours) and return the ranked queue."""
    cfg = get_config(cfg)
    alerts = list(alerts)
    context = build_context(alerts, cfg, profile)
    iocs = load_iocs(cfg)
    return rank_queue([score_alert(a, profile, context, cfg, iocs) for a in alerts])


# ---------------------------------------------------------------------------
# Baselines
# ---------------------------------------------------------------------------
def baseline_fifo(alerts: Iterable[Mapping[str, Any]], cfg: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """Baseline A: work the queue in arrival order. No score; every alert gets the same priority."""
    cfg = get_config(cfg)
    prio = cfg["triage"]["baselines"]["fifo_priority"]
    ordered = sorted(((check_alert(a), str(a["alert_id"]).strip()) for a in alerts))
    results = []
    for rank, (ts, alert_id) in enumerate(ordered, start=1):
        results.append(
            {
                "alert_id": alert_id,
                "method": "baseline_a_fifo",
                "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "score": None,
                "priority": prio,
                "priority_label": PRIORITY_LABELS[prio],
                "severity": PRIORITY_TO_SEVERITY[prio],
                "mitre_technique": None,
                "components": {},
                "rationale": f"FIFO baseline: #{rank} in arrival order; no triage signal, so every alert is {prio}.",
                "rank": rank,
            }
        )
    return results


def baseline_raw_severity(alert: Mapping[str, Any], cfg: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Baseline B: the alert's raw severity and nothing else."""
    cfg = get_config(cfg)
    ts = check_alert(alert)
    t = cfg["triage"]
    sev, src = raw_severity(alert, cfg)
    score = round(t["levels"][sev] * t["max_score"], 1)
    prio = t["baselines"]["severity_to_priority"][sev]
    return {
        "alert_id": str(alert["alert_id"]).strip(),
        "method": "baseline_b_raw_severity",
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "score": score,
        "priority": prio,
        "priority_label": PRIORITY_LABELS[prio],
        "severity": PRIORITY_TO_SEVERITY[prio],
        "mitre_technique": None,
        "components": {"severity": {"level": t["levels"][sev], "points": score, "max": t["max_score"], "detail": src}},
        "rationale": f"Raw-severity baseline: severity {sev} ({src}) -> {PRIORITY_LABELS[prio]} "
        f"(score {_fmt(score)}/{t['max_score']}); nothing else considered.",
    }


def baseline_raw_severity_all(
    alerts: Iterable[Mapping[str, Any]], cfg: Mapping[str, Any] | None = None
) -> list[dict[str, Any]]:
    cfg = get_config(cfg)
    return rank_queue([baseline_raw_severity(a, cfg) for a in alerts])


METHODS = {
    "proposed": lambda alerts, cfg, profile: score_alerts(alerts, profile, cfg),
    "fifo": lambda alerts, cfg, profile: baseline_fifo(alerts, cfg),
    "raw_severity": lambda alerts, cfg, profile: baseline_raw_severity_all(alerts, cfg),
}


def run_method(
    method: str, alerts: list[Mapping[str, Any]], cfg: Mapping[str, Any] | None = None, profile: str | None = None
) -> list[dict[str, Any]]:
    """One entry point for the evaluator: method is 'proposed', 'fifo' or 'raw_severity'."""
    if method not in METHODS:
        raise TriageError(f"unknown method {method!r}; use one of {sorted(METHODS)}")
    return METHODS[method](alerts, get_config(cfg), profile)
