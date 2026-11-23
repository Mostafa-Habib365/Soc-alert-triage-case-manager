"""Synthetic event builders. IPs come only from the RFC 5737 documentation
ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)."""

from __future__ import annotations

import itertools
from datetime import UTC, datetime, timedelta
from pathlib import Path

from detect.engine import Detection, load_rules, run_rules

DETECT_DIR = Path(__file__).resolve().parents[1]
RULES = {r.id: r for r in load_rules(DETECT_DIR / "rules")}

TUE_10AM = datetime(2026, 11, 24, 10, 0, tzinfo=UTC)  # a Tuesday

_ids = itertools.count(1)


def minutes(m: float) -> timedelta:
    return timedelta(minutes=m)


def event(ts: datetime | str, host: str = "ws-07", **fields) -> dict:
    stamp = ts.isoformat() if isinstance(ts, datetime) else ts
    return {
        "event_id": f"E{next(_ids):04d}",
        "timestamp": stamp,
        "host": host,
        **fields,
    }


def failed_login(ts, user="alice", src_ip="192.0.2.10", host="ws-07") -> dict:
    return event(
        ts, host, event_type="auth", outcome="failure", user=user, src_ip=src_ip
    )


def admin_login(ts, user="adm-bob", is_admin=True, host="dc-01") -> dict:
    return event(
        ts,
        host,
        event_type="auth",
        outcome="success",
        user=user,
        src_ip="198.51.100.20",
        is_admin=is_admin,
    )


def process(ts, host, name, file_hash=None) -> dict:
    fields = {"event_type": "process", "process_name": name}
    if file_hash is not None:
        fields["file_hash"] = file_hash
    return event(ts, host, **fields)


def first_ioc_hash() -> str:
    for line in (
        (DETECT_DIR / "iocs" / "bad_hashes.txt").read_text("utf-8").splitlines()
    ):
        if line.strip() and not line.startswith("#"):
            return line.strip()
    raise AssertionError("IOC list is empty")


def run(events, *rule_ids: str) -> list[Detection]:
    return run_rules(events, [RULES[i] for i in rule_ids])


def summary(detections: list[Detection]) -> str:
    """Compact, comparable text form of a detection list."""
    if not detections:
        return "no detection"
    return "; ".join(f"{d.rule_id} observed={d.observed}" for d in detections)
