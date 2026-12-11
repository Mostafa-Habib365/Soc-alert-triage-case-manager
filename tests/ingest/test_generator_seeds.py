"""Seed independence of the synthetic generator (GEN-01..GEN-06).

Before this fix every seed planted the same attacks (alice from 203.0.113.45 and so on),
so a "held-out" stand-in built with another seed repeated the dev attacks exactly.
"""

from __future__ import annotations

import ipaddress
import json
import statistics
from datetime import datetime

import pytest

from soc_triage.config import load_config
from soc_triage.ingest.generator import FAKE_IOC_SHA256, REFERENCE_SEED, generate_synthetic_alerts

RFC5737 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
SEEDS = range(1, 41)


def _attacks(rows: list[dict]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for r in rows:
        if r["label"] == "malicious":
            out.setdefault(r["scenario"], []).append(r)
    return out


def _ts(row: dict) -> datetime:
    return datetime.strptime(row["timestamp"], "%Y-%m-%dT%H:%M:%SZ")


def _signature(seed: int) -> str:
    rows = generate_synthetic_alerts(seed=seed, benign_count=0)
    return json.dumps(sorted((r["scenario"], r["user"], r["host"], r["src_ip"], r["timestamp"]) for r in rows
                             if r["label"] == "malicious"))


def test_gen01_reference_seed_keeps_documented_attacks():
    """normal: seed 42 still plants the attacks the sample data, demo and Phase 1 tests describe."""
    attacks = _attacks(generate_synthetic_alerts(seed=REFERENCE_SEED))
    bf = attacks["R001_brute_force"]
    assert {(r["user"], r["host"], r["src_ip"]) for r in bf} == {("alice", "ws-01", "203.0.113.45")}
    assert len(bf) == 7
    assert attacks["R002_off_hours_admin"][0]["timestamp"] == "2026-11-24T23:15:00Z"
    assert attacks["R006_port_scan"][0]["src_ip"] == "203.0.113.77"
    assert attacks["R007_exfiltration"][0]["host"] == "ws-03"


def test_gen02_each_seed_plants_different_attacks():
    """edge: 40 seeds give 40 different attack sets (the bug gave 1)."""
    assert len({_signature(s) for s in SEEDS}) == len(SEEDS)


def test_gen03_same_seed_is_reproducible():
    """normal: the same seed still gives byte-identical output."""
    assert generate_synthetic_alerts(seed=2026) == generate_synthetic_alerts(seed=2026)


@pytest.mark.parametrize("seed", SEEDS)
def test_gen04_attacks_still_meet_rule_thresholds(seed):
    """suspicious: every planted attack still crosses its detection threshold from config.yaml."""
    det = load_config()["detection"]
    rows = generate_synthetic_alerts(seed=seed)
    attacks = _attacks(rows)

    bf = attacks["R001_brute_force"]
    assert len({(r["user"], r["src_ip"]) for r in bf}) == 1
    assert len(bf) >= det["brute_force"]["failed_logins"]
    assert (_ts(bf[-1]) - _ts(bf[0])).total_seconds() <= det["brute_force"]["window_minutes"] * 60

    (oh,) = attacks["R002_off_hours_admin"]
    assert oh["user"] in det["off_hours_admin"]["admin_users"]
    assert _ts(oh).hour >= 20 or _ts(oh).hour < 7

    (ioc,) = attacks["R003_R004_ioc_and_rare_proc"]
    assert ioc["file_hash"] == FAKE_IOC_SHA256
    hosts_running = {r["host"] for r in rows if r["process"] == ioc["process"]}
    assert len(hosts_running) <= det["rare_process"]["max_hosts_seen"]

    home, far = attacks["R005_impossible_travel"]
    assert home["user"] == far["user"] and home["geo_country"] != far["geo_country"]
    assert 0 < (_ts(far) - _ts(home)).total_seconds() <= 50 * 60

    scan = attacks["R006_port_scan"]
    assert len({r["dst_port"] for r in scan}) >= det["port_scan"]["distinct_ports"]
    assert (_ts(scan[-1]) - _ts(scan[0])).total_seconds() <= det["port_scan"]["window_minutes"] * 60

    (exfil,) = attacks["R007_exfiltration"]
    baseline = [r["bytes_out"] for r in rows
                if r["label"] == "benign" and r["source"] == "proxy" and r["host"] == exfil["host"]]
    assert len(baseline) >= det["exfiltration"]["min_baseline_events"]
    z = (exfil["bytes_out"] - statistics.mean(baseline)) / statistics.pstdev(baseline)
    assert z > det["exfiltration"]["zscore"]


@pytest.mark.parametrize("seed", SEEDS)
def test_gen05_all_ips_stay_in_documentation_ranges(seed):
    """malformed-guard: randomised attacker IPs never leave RFC 5737."""
    for r in generate_synthetic_alerts(seed=seed):
        for field in ("src_ip", "dst_ip"):
            if r[field]:
                assert any(ipaddress.ip_address(r[field]) in net for net in RFC5737), (field, r[field])


def test_gen06_attacks_do_not_change_benign_background():
    """edge: turning attacks on or off leaves the benign rows of a seed unchanged."""
    with_attacks = [r for r in generate_synthetic_alerts(seed=7) if r["label"] == "benign"]
    without = generate_synthetic_alerts(seed=7, include_attacks=False)
    assert with_attacks == without
