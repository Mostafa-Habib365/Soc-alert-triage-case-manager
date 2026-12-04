"""Shared builders for detect/ tests. Synthetic data only: IPs from the
RFC 5737 documentation ranges, and the fake IOC list in data/ioc/."""

from __future__ import annotations

import copy
import itertools
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.detect import detect, load_rule_files

REPO = Path(__file__).resolve().parents[2]
RULES = {r.id: r for r in load_rule_files(REPO / "rules")}
TUE_10AM = datetime(2026, 11, 24, 10, 0, tzinfo=UTC)  # a Tuesday
RUN_ID = "run-test"

_ids = itertools.count(1)


def config() -> dict:
    """The team config with repo-relative paths made absolute."""
    cfg = copy.deepcopy(load_config(REPO / "config" / "config.yaml"))
    for key in ("rules_dir", "ioc_file"):
        cfg["paths"][key] = str(REPO / cfg["paths"][key])
    return cfg


CFG = config()


def minutes(m: float) -> timedelta:
    return timedelta(minutes=m)


def alert(ts: datetime | str, source: str, event_type: str, **fields) -> dict:
    n = next(_ids)
    stamp = ts.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(ts, datetime) else ts
    return {"id": n, "alert_id": f"A{n:05d}", "timestamp": stamp, "source": source, "event_type": event_type, **fields}


def failed_login(ts, user="alice", src_ip="192.0.2.10", host="ws-07") -> dict:
    return alert(ts, "auth", "login_failed", user=user, src_ip=src_ip, host=host)


def login(ts, user="alice", host="ws-07", src_ip="198.51.100.20", country=None) -> dict:
    return alert(ts, "auth", "login_success", user=user, host=host, src_ip=src_ip, geo_country=country)


def process(ts, host, name, file_hash=None) -> dict:
    return alert(ts, "edr", "process_start", host=host, process=name, file_hash=file_hash)


def connection(ts, dst_port, src_ip="203.0.113.7", dst_ip="198.51.100.50") -> dict:
    return alert(ts, "firewall", "connection", src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port)


def transfer(ts, host, bytes_out) -> dict:
    return alert(ts, "proxy", "http_request", host=host, bytes_out=bytes_out)


def first_ioc_hash() -> str:
    for line in (REPO / "data" / "ioc" / "fake_iocs.txt").read_text("utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            return line.strip()
    raise AssertionError("IOC list is empty")


def run(events, *rule_ids: str):
    return detect(events, [RULES[i] for i in rule_ids], CFG)


def summary(detections, observed: bool = True) -> str:
    """Compact, comparable text form of a detection list."""
    if not detections:
        return "no detection"
    if observed:
        return "; ".join(f"{d.rule_id} observed={d.observed}" for d in detections)
    return "; ".join(f"{d.rule_id} " + ",".join(f"{k}={v}" for k, v in d.entity.items()) for d in detections)


# ---------------------------------------------------------------- database

ALERT_COLUMNS = (
    "id", "alert_id", "timestamp", "source", "event_type", "user", "host", "src_ip",
    "dst_ip", "dst_port", "process", "file_hash", "bytes_out", "geo_country",
)  # fmt: skip


def new_db(tmp_path: Path) -> sqlite3.Connection:
    conn = connect(init_db(tmp_path / "soc.db"))
    with conn:
        conn.execute("INSERT INTO runs (run_id) VALUES (?)", (RUN_ID,))
    return conn


def insert_alerts(conn: sqlite3.Connection, events) -> None:
    columns = ", ".join(ALERT_COLUMNS)
    marks = ", ".join("?" * len(ALERT_COLUMNS))
    with conn:
        conn.executemany(
            f"INSERT INTO alerts ({columns}, run_id) VALUES ({marks}, ?)",
            [tuple(e.get(c) for c in ALERT_COLUMNS) + (RUN_ID,) for e in events],
        )
