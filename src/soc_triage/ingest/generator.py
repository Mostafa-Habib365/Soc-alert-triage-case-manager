"""Deterministic synthetic security alert generator (offline & RFC 5737 safe).

Owner: Adham (Phase 1)

Generates reproducible CSV and JSON datasets seeded from `config/config.yaml`
(`project.seed`). Includes benign background telemetry across all five allowed
sources (`auth`, `edr`, `firewall`, `proxy`, `dns`) plus planted attack
scenarios aligned with team rules R001-R007, and an optional fault-injected
file exercising quarantine reason codes.

Safety compliance (CONTRIBUTING.md §6):
- IPs strictly from RFC 5737 documentation blocks:
  192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
- Domains strictly *.test / example.com / example.org
- File hashes strictly synthetic random 64-hex values (matching data/ioc/fake_iocs.txt)
- Zero network calls.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ALERT_FIELDNAMES: tuple[str, ...] = (
    "alert_id",
    "timestamp",
    "source",
    "event_type",
    "user",
    "host",
    "src_ip",
    "dst_ip",
    "dst_port",
    "process",
    "file_hash",
    "bytes_out",
    "geo_country",
    "label",
    "scenario",
)

# Synthetic fake IOC hash #1 from `data/ioc/fake_iocs.txt` (generated via secrets.token_hex(32))
FAKE_IOC_SHA256 = "8dcd00aa87cd2f77c60d854cca986e848f0172b1157b9de40db0ca90785039d1"

HOSTS: tuple[str, ...] = ("ws-01", "ws-02", "ws-03", "ws-04", "srv-db-01", "srv-web-01")
USERS: tuple[str, ...] = ("alice", "bob", "charlie", "diana", "omar", "sara")
COMMON_PROCESSES: tuple[str, ...] = ("sshd", "systemd", "python3", "nginx", "bash")
COUNTRIES_NORMAL: tuple[str, ...] = ("EG", "GB", "DE")


def _fmt_ts(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _synthetic_benign_hash(rng: random.Random, tag: str) -> str:
    return hashlib.sha256(f"synthetic-benign-{tag}-{rng.randint(1, 10**9)}".encode()).hexdigest()


def _blank_row(**kwargs: Any) -> dict[str, Any]:
    base: dict[str, Any] = {k: None for k in ALERT_FIELDNAMES}
    base.update(kwargs)
    return base


def generate_synthetic_alerts(
    *,
    seed: int = 42,
    benign_count: int = 180,
    include_attacks: bool = True,
) -> list[dict[str, Any]]:
    """Build a deterministic list of synthetic alert dicts sorted by timestamp."""
    rng = random.Random(seed)
    base_day = datetime(2026, 11, 24, 8, 0, 0, tzinfo=UTC)
    events: list[tuple[datetime, dict[str, Any]]] = []
    counter = 1

    def add_event(dt: datetime, **fields: Any) -> None:
        nonlocal counter
        row = _blank_row(alert_id=f"SYN-{counter:05d}", timestamp=_fmt_ts(dt), **fields)
        counter += 1
        events.append((dt, row))

    # 1. Ensure every common process runs on >= 3 hosts so rarity rule R004 only flags true outliers
    for h_idx, host in enumerate(HOSTS[:4]):
        for p_idx, proc in enumerate(COMMON_PROCESSES):
            ts = base_day + timedelta(minutes=5 * h_idx + p_idx)
            add_event(
                ts,
                source="edr",
                event_type="process_start",
                user=USERS[h_idx % len(USERS)],
                host=host,
                process=proc,
                file_hash=_synthetic_benign_hash(rng, proc),
                label="benign",
                scenario="benign_baseline",
            )

    # 2. Ensure ws-03 has >= 15 steady proxy baseline transfers so zscore rule R007 has a clean baseline
    for i in range(16):
        ts = base_day + timedelta(minutes=20 + i * 12)
        add_event(
            ts,
            source="proxy",
            event_type="http_request",
            user="charlie",
            host="ws-03",
            src_ip="192.0.2.33",
            dst_ip=f"198.51.100.{10 + (i % 5)}",
            dst_port=443,
            bytes_out=rng.randint(4200, 5800),
            label="benign",
            scenario="benign_baseline",
        )

    # 3. Remaining mixed benign daytime activity (08:00 - 18:30 UTC)
    remaining = max(0, benign_count - len(events))
    for _ in range(remaining):
        offset_sec = rng.randint(0, 10 * 3600)
        ts = base_day + timedelta(seconds=offset_sec)
        source = rng.choice(("auth", "edr", "firewall", "proxy", "dns"))
        host = rng.choice(HOSTS)
        user = rng.choice(USERS)
        src_ip = f"192.0.2.{rng.randint(10, 90)}"
        dst_ip = f"198.51.100.{rng.randint(10, 90)}"

        if source == "auth":
            ev_type = "login_failed" if rng.random() < 0.08 else "login_success"
            add_event(
                ts,
                source="auth",
                event_type=ev_type,
                user=user,
                host=host,
                src_ip=src_ip,
                geo_country="EG",
                label="benign",
                scenario="benign_auth",
            )
        elif source == "edr":
            proc = rng.choice(COMMON_PROCESSES)
            add_event(
                ts,
                source="edr",
                event_type="process_start",
                user=user,
                host=host,
                process=proc,
                file_hash=_synthetic_benign_hash(rng, f"{host}-{proc}"),
                label="benign",
                scenario="benign_edr",
            )
        elif source == "firewall":
            add_event(
                ts,
                source="firewall",
                event_type="connection",
                host=host,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=rng.choice((53, 80, 443, 8443)),
                label="benign",
                scenario="benign_firewall",
            )
        elif source == "proxy":
            add_event(
                ts,
                source="proxy",
                event_type="http_request",
                user=user,
                host=host,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=443,
                bytes_out=rng.randint(1500, 9000),
                label="benign",
                scenario="benign_proxy",
            )
        else:
            add_event(
                ts,
                source="dns",
                event_type="dns_query",
                host=host,
                src_ip=src_ip,
                dst_ip="198.51.100.53",
                dst_port=53,
                process="systemd",
                label="benign",
                scenario="benign_dns",
            )

    if include_attacks:
        # Scenario R001: Brute force (7 failed logins in 3 minutes for alice from 203.0.113.45)
        bf_start = base_day + timedelta(hours=2, minutes=10)
        for i in range(7):
            add_event(
                bf_start + timedelta(seconds=20 * i),
                source="auth",
                event_type="login_failed",
                user="alice",
                host="ws-01",
                src_ip="203.0.113.45",
                geo_country="EG",
                label="malicious",
                scenario="R001_brute_force",
            )

        # Scenario R002: Off-hours admin login (23:15 UTC by 'admin')
        off_hours_ts = datetime(2026, 11, 24, 23, 15, 0, tzinfo=UTC)
        add_event(
            off_hours_ts,
            source="auth",
            event_type="login_success",
            user="admin",
            host="srv-db-01",
            src_ip="198.51.100.200",
            geo_country="EG",
            label="malicious",
            scenario="R002_off_hours_admin",
        )

        # Scenario R003 + R004: Known-bad fake IOC hash & unique rare process on ws-02
        mal_exec_ts = base_day + timedelta(hours=3, minutes=30)
        add_event(
            mal_exec_ts,
            source="edr",
            event_type="process_start",
            user="bob",
            host="ws-02",
            process="stage2_Dropper_sim.bin",
            file_hash=FAKE_IOC_SHA256,
            label="malicious",
            scenario="R003_R004_ioc_and_rare_proc",
        )

        # Scenario R005: Impossible travel (omar logs in from EG at 12:00 and US at 12:12 UTC)
        travel_ts = base_day + timedelta(hours=4)
        add_event(
            travel_ts,
            source="auth",
            event_type="login_success",
            user="omar",
            host="srv-web-01",
            src_ip="192.0.2.88",
            geo_country="EG",
            label="malicious",
            scenario="R005_impossible_travel",
        )
        add_event(
            travel_ts + timedelta(minutes=12),
            source="auth",
            event_type="login_success",
            user="omar",
            host="srv-web-01",
            src_ip="203.0.113.88",
            geo_country="US",
            label="malicious",
            scenario="R005_impossible_travel",
        )

        # Scenario R006: Port scan (24 distinct ports from 203.0.113.77 within 2 minutes)
        scan_ts = base_day + timedelta(hours=5)
        for p_offset in range(24):
            add_event(
                scan_ts + timedelta(seconds=4 * p_offset),
                source="firewall",
                event_type="connection",
                host="srv-web-01",
                src_ip="203.0.113.77",
                dst_ip="198.51.100.50",
                dst_port=1000 + p_offset,
                label="malicious",
                scenario="R006_port_scan",
            )

        # Scenario R007: Exfiltration spike on ws-03 (z >> 3.0 against its 16 baseline events)
        exfil_ts = base_day + timedelta(hours=6, minutes=15)
        add_event(
            exfil_ts,
            source="proxy",
            event_type="http_request",
            user="charlie",
            host="ws-03",
            src_ip="192.0.2.33",
            dst_ip="203.0.113.250",
            dst_port=443,
            bytes_out=18_500_000,
            label="malicious",
            scenario="R007_exfiltration",
        )

    events.sort(key=lambda pair: (pair[0], pair[1]["alert_id"]))
    return [row for _, row in events]


def build_fault_samples() -> list[dict[str, Any]]:
    """Return synthetic malformed records exercising quarantine reason codes."""
    return [
        _blank_row(
            alert_id="",
            timestamp="2026-11-24T10:00:00Z",
            source="auth",
            event_type="login_failed",
            scenario="fault_missing_id",
        ),
        _blank_row(
            alert_id="BAD-TS-01",
            timestamp="24/11/2026-not-iso",
            source="auth",
            event_type="login_failed",
            scenario="fault_bad_ts",
        ),
        _blank_row(
            alert_id="BAD-SRC-01",
            timestamp="2026-11-24T10:05:00Z",
            source="unknown_sensor",
            event_type="alert",
            scenario="fault_bad_enum",
        ),
        _blank_row(
            alert_id="BAD-IP-01",
            timestamp="2026-11-24T10:06:00Z",
            source="firewall",
            event_type="connection",
            src_ip="999.999.0.1",
            scenario="fault_bad_ip",
        ),
        _blank_row(
            alert_id="BAD-PORT-01",
            timestamp="2026-11-24T10:07:00Z",
            source="firewall",
            event_type="connection",
            src_ip="192.0.2.5",
            dst_port=99999,
            scenario="fault_bad_port",
        ),
    ]


def write_synthetic_dataset(
    rows: list[dict[str, Any]],
    out_path: str | Path,
) -> Path:
    """Write alert records to `.csv` or `.json` based on `out_path` extension."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    ext = target.suffix.lower()

    if ext == ".csv":
        with target.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(ALERT_FIELDNAMES))
            writer.writeheader()
            for r in rows:
                writer.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in ALERT_FIELDNAMES})
    elif ext == ".json":
        clean_rows = [{k: v for k, v in r.items() if v is not None} for r in rows]
        target.write_text(json.dumps(clean_rows, indent=2) + "\n", encoding="utf-8")
    else:
        raise ValueError(f"Output path must end with .csv or .json (got {target})")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate seeded synthetic SOC alert datasets.")
    parser.add_argument("--config", default="config/config.yaml", help="Path to config.yaml")
    parser.add_argument("--out-dir", help="Override paths.datasets_dir from config")
    parser.add_argument("--benign-count", type=int, default=180, help="Number of benign background events")
    args = parser.parse_args(argv)

    from soc_triage.config import load_config

    cfg = load_config(args.config)
    seed = int(cfg["project"]["seed"])
    out_dir = Path(args.out_dir or cfg["paths"]["datasets_dir"])

    clean_rows = generate_synthetic_alerts(seed=seed, benign_count=args.benign_count, include_attacks=True)
    csv_path = write_synthetic_dataset(clean_rows, out_dir / "synthetic_alerts.csv")
    json_path = write_synthetic_dataset(clean_rows, out_dir / "synthetic_alerts.json")

    mixed_rows = clean_rows[:20] + build_fault_samples() + [clean_rows[0]]  # includes DUPLICATE_ID
    fault_path = write_synthetic_dataset(mixed_rows, out_dir / "synthetic_mixed_faults.csv")

    print(f"Generated {len(clean_rows)} clean synthetic alerts (seed={seed}) -> {csv_path}, {json_path}")
    print(f"Generated {len(mixed_rows)} mixed/fault test rows -> {fault_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
