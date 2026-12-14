"""Deterministic synthetic security alert generator (offline & RFC 5737 safe).

Owner: Adham (Phase 1)

Generates reproducible CSV and JSON datasets seeded from `config/config.yaml`
(`project.seed`). Includes benign background telemetry across all five allowed
sources (`auth`, `edr`, `firewall`, `proxy`, `dns`) plus planted attack
scenarios aligned with team rules R001-R007, and an optional fault-injected
file exercising quarantine reason codes.

The planted attacks (users, hosts, IPs, times, counts) are drawn from the seed, so
two seeds give independent attacks. Seed 42 (REFERENCE_SEED) keeps the original
hand-written attacks that the sample files and Phase 1 tests describe.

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


# The seed the sample data, demo and Phase 1 tests were built on. It keeps its original,
# hand-written attacks so those stay valid; every other seed draws new ones.
REFERENCE_SEED = 42
ADMIN_USERS: tuple[str, ...] = ("admin", "root", "administrator")  # config detection.off_hours_admin
WORKSTATIONS: tuple[str, ...] = tuple(h for h in HOSTS if h.startswith("ws-"))
SERVERS: tuple[str, ...] = tuple(h for h in HOSTS if h.startswith("srv-"))
RARE_PROCESSES: tuple[str, ...] = ("stage2_Dropper_sim.bin", "loader_sim.exe", "beacon_sim.bin", "implant_test.bin")
FAR_COUNTRIES: tuple[str, ...] = ("US", "BR", "JP", "AU")

_REFERENCE_ATTACKS: dict[str, dict[str, Any]] = {
    "brute_force": {"user": "alice", "host": "ws-01", "src_ip": "203.0.113.45", "count": 7, "gap_s": 20, "at_min": 130},
    "off_hours": {"user": "admin", "host": "srv-db-01", "src_ip": "198.51.100.200", "at_min": 915},
    "ioc": {"user": "bob", "host": "ws-02", "process": "stage2_Dropper_sim.bin", "at_min": 210},
    "travel": {
        "user": "omar", "host": "srv-web-01", "home_ip": "192.0.2.88", "far_ip": "203.0.113.88",
        "far_country": "US", "at_min": 240, "gap_min": 12,
    },
    "scan": {
        "src_ip": "203.0.113.77", "host": "srv-web-01", "dst_ip": "198.51.100.50",
        "ports": 24, "first_port": 1000, "gap_s": 4, "at_min": 300,
    },
    "exfil": {
        "user": "charlie", "host": "ws-03", "src_ip": "192.0.2.33", "dst_ip": "203.0.113.250",
        "bytes_out": 18_500_000, "at_min": 375,
    },
}


def _attack_plan(seed: int) -> dict[str, dict[str, Any]]:
    """Who, where and when for each planted attack.

    Drawn from its own random stream, so the benign background for a seed is unchanged.
    Values stay inside the detection thresholds in config.yaml, so each attack still fires
    its rule: >= 6 failed logins within 4 min, admin login 21:00-05:59 UTC, >= 20 ports
    within 2 min, and a transfer of megabytes against a baseline of a few kilobytes.
    """
    if seed == REFERENCE_SEED:
        return {name: dict(values) for name, values in _REFERENCE_ATTACKS.items()}
    rng = random.Random(f"attacks-{seed}")
    ext = [f"203.0.113.{octet}" for octet in rng.sample(range(100, 250), 4)]  # attacker / outside IPs

    def daytime() -> int:
        return rng.randint(30, 600)  # minutes after 08:00 -> 08:30-18:00 UTC

    return {
        "brute_force": {
            "user": rng.choice(USERS), "host": rng.choice(WORKSTATIONS), "src_ip": ext[0],
            "count": rng.randint(6, 9), "gap_s": rng.randint(10, 25), "at_min": daytime(),
        },
        "off_hours": {
            "user": rng.choice(ADMIN_USERS), "host": rng.choice(SERVERS),
            "src_ip": f"198.51.100.{rng.randint(100, 250)}", "at_min": rng.randint(13 * 60, 22 * 60 - 1),
        },
        "ioc": {
            "user": rng.choice(USERS), "host": rng.choice(WORKSTATIONS),
            "process": rng.choice(RARE_PROCESSES), "at_min": daytime(),
        },
        "travel": {
            "user": rng.choice(USERS), "host": rng.choice(SERVERS), "home_ip": f"192.0.2.{rng.randint(100, 199)}",
            "far_ip": ext[1], "far_country": rng.choice(FAR_COUNTRIES), "at_min": daytime(),
            "gap_min": rng.randint(5, 50),
        },
        "scan": {
            "src_ip": ext[2], "host": rng.choice(SERVERS), "dst_ip": f"198.51.100.{rng.randint(100, 199)}",
            "ports": rng.randint(20, 28), "first_port": rng.randint(1000, 9000), "gap_s": rng.randint(2, 4),
            "at_min": daytime(),
        },
        "exfil": {
            "user": rng.choice(USERS), "host": rng.choice(WORKSTATIONS), "src_ip": f"192.0.2.{rng.randint(100, 199)}",
            "dst_ip": ext[3], "bytes_out": rng.randint(12_000_000, 40_000_000), "at_min": daytime(),
        },
    }


def generate_synthetic_alerts(
    *,
    seed: int = 42,
    benign_count: int = 180,
    include_attacks: bool = True,
) -> list[dict[str, Any]]:
    """Build a deterministic list of synthetic alert dicts sorted by timestamp."""
    rng = random.Random(seed)
    plan = _attack_plan(seed)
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

    # 2. Ensure the exfiltration host has >= 15 steady proxy baseline transfers so zscore rule R007
    #    has a clean baseline (ws-03 / charlie for the reference seed)
    exfil = plan["exfil"]
    for i in range(16):
        ts = base_day + timedelta(minutes=20 + i * 12)
        add_event(
            ts,
            source="proxy",
            event_type="http_request",
            user=exfil["user"],
            host=exfil["host"],
            src_ip=exfil["src_ip"],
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
        # Scenario R001: Brute force (6-9 failed logins seconds apart; alice from 203.0.113.45 for the reference seed)
        bf = plan["brute_force"]
        bf_start = base_day + timedelta(minutes=bf["at_min"])
        for i in range(bf["count"]):
            add_event(
                bf_start + timedelta(seconds=bf["gap_s"] * i),
                source="auth",
                event_type="login_failed",
                user=bf["user"],
                host=bf["host"],
                src_ip=bf["src_ip"],
                geo_country="EG",
                label="malicious",
                scenario="R001_brute_force",
            )

        # Scenario R002: Off-hours admin login (21:00-05:59 UTC; 'admin' at 23:15 for the reference seed)
        oh = plan["off_hours"]
        add_event(
            base_day + timedelta(minutes=oh["at_min"]),
            source="auth",
            event_type="login_success",
            user=oh["user"],
            host=oh["host"],
            src_ip=oh["src_ip"],
            geo_country="EG",
            label="malicious",
            scenario="R002_off_hours_admin",
        )

        # Scenario R003 + R004: Known-bad fake IOC hash & unique rare process on one workstation
        ioc = plan["ioc"]
        add_event(
            base_day + timedelta(minutes=ioc["at_min"]),
            source="edr",
            event_type="process_start",
            user=ioc["user"],
            host=ioc["host"],
            process=ioc["process"],
            file_hash=FAKE_IOC_SHA256,
            label="malicious",
            scenario="R003_R004_ioc_and_rare_proc",
        )

        # Scenario R005: Impossible travel (login from EG, then a far country 5-50 minutes later)
        tr = plan["travel"]
        travel_ts = base_day + timedelta(minutes=tr["at_min"])
        add_event(
            travel_ts,
            source="auth",
            event_type="login_success",
            user=tr["user"],
            host=tr["host"],
            src_ip=tr["home_ip"],
            geo_country="EG",
            label="malicious",
            scenario="R005_impossible_travel",
        )
        add_event(
            travel_ts + timedelta(minutes=tr["gap_min"]),
            source="auth",
            event_type="login_success",
            user=tr["user"],
            host=tr["host"],
            src_ip=tr["far_ip"],
            geo_country=tr["far_country"],
            label="malicious",
            scenario="R005_impossible_travel",
        )

        # Scenario R006: Port scan (20-28 distinct ports from one outside IP within 2 minutes)
        sc = plan["scan"]
        scan_ts = base_day + timedelta(minutes=sc["at_min"])
        for p_offset in range(sc["ports"]):
            add_event(
                scan_ts + timedelta(seconds=sc["gap_s"] * p_offset),
                source="firewall",
                event_type="connection",
                host=sc["host"],
                src_ip=sc["src_ip"],
                dst_ip=sc["dst_ip"],
                dst_port=sc["first_port"] + p_offset,
                label="malicious",
                scenario="R006_port_scan",
            )

        # Scenario R007: Exfiltration spike (z >> 3.0 against the host's 16 baseline events)
        add_event(
            base_day + timedelta(minutes=exfil["at_min"]),
            source="proxy",
            event_type="http_request",
            user=exfil["user"],
            host=exfil["host"],
            src_ip=exfil["src_ip"],
            dst_ip=exfil["dst_ip"],
            dst_port=443,
            bytes_out=exfil["bytes_out"],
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
        target.write_text(json.dumps(clean_rows, indent=2) + "\n", encoding="utf-8", newline="\n")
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
