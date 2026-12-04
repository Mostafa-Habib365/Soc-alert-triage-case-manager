"""Rules R001-R007: a firing and a non-firing case each, plus window
boundaries, malformed input and known blind spots. Thresholds come from
config/config.yaml."""

from datetime import timedelta

from detect_helpers import (
    TUE_10AM,
    connection,
    failed_login,
    first_ioc_hash,
    login,
    minutes,
    process,
    run,
    summary,
    transfer,
)

# ------------------------------------------------------------ R001 brute force (5 in 10 min)


def test_dt01_typos_then_success_do_not_fire(case):
    events = [failed_login(TUE_10AM), failed_login(TUE_10AM + minutes(1)), login(TUE_10AM + minutes(2))]
    case(
        "DT-01",
        "normal",
        "alice: 2 failures then success in 2 min",
        "no detection",
        summary(run(events, "R001_BRUTE_FORCE")),
        "Typical typo behaviour stays below 5.",
    )


def test_dt02_six_failures_fire_once(case):
    events = [failed_login(TUE_10AM + minutes(i)) for i in range(6)]
    case(
        "DT-02",
        "suspicious",
        "alice@192.0.2.10: 6 failures, 1/min",
        "R001_BRUTE_FORCE observed=6",
        summary(run(events, "R001_BRUTE_FORCE")),
        "Found by both the per-user and per-IP count; deduplication keeps one detection.",
    )


def test_dt03_window_is_inclusive(case):
    events = [failed_login(TUE_10AM + minutes(m)) for m in (0, 2.5, 5, 7.5, 10)]
    case(
        "DT-03",
        "edge",
        "5 failures, first-to-last exactly 10:00",
        "R001_BRUTE_FORCE observed=5",
        summary(run(events, "R001_BRUTE_FORCE")),
        "Window boundary is inclusive (<= 10 min).",
    )


def test_dt04_just_outside_window(case):
    times = [minutes(m) for m in (0, 2.5, 5, 7.5)] + [timedelta(minutes=10, seconds=1)]
    events = [failed_login(TUE_10AM + t) for t in times]
    case(
        "DT-04",
        "edge",
        "5 failures, first-to-last 10:01",
        "no detection",
        summary(run(events, "R001_BRUTE_FORCE")),
        "One second past the window: the first failure drops out.",
    )


def test_dt05_distributed_guessing_caught_per_user(case):
    events = [failed_login(TUE_10AM + minutes(i), src_ip=f"203.0.113.{i + 1}") for i in range(5)]
    case(
        "DT-05",
        "suspicious",
        "alice: 5 failures from 5 different IPs",
        "R001_BRUTE_FORCE observed=5",
        summary(run(events, "R001_BRUTE_FORCE")),
        "Caught by the per-user count; no single IP reaches 5.",
    )


def test_dt06_slow_guessing_is_missed(case):
    events = [failed_login(TUE_10AM + minutes(3 * i)) for i in range(8)]
    case(
        "DT-06",
        "suspicious",
        "alice: 8 failures, one every 3 min (21 min)",
        "no detection",
        summary(run(events, "R001_BRUTE_FORCE")),
        "KNOWN BLIND SPOT: at most 4 failures in any 10 min, so a slow attack stays under the threshold.",
    )


# ------------------------------------------------------------ R002 off-hours admin (20:00-07:00 UTC)


def test_dt07_admin_in_working_hours(case):
    events = [login(TUE_10AM, user="admin", host="dc-01")]
    case("DT-07", "normal", "admin login Tue 10:00 UTC", "no detection", summary(run(events, "R002_OFF_HOURS_ADMIN")))


def test_dt08_admin_at_night(case):
    events = [login(TUE_10AM.replace(hour=2, minute=30), user="admin", host="dc-01")]
    case(
        "DT-08",
        "suspicious",
        "admin login Tue 02:30 UTC",
        "R002_OFF_HOURS_ADMIN observed=02:30 UTC",
        summary(run(events, "R002_OFF_HOURS_ADMIN")),
        "Inside 20:00-07:00, user is in admin_users.",
    )


# ------------------------------------------------------------ R003 known-bad hash


def test_dt09_ioc_hash_matches_case_insensitively(case):
    bad = first_ioc_hash().upper()
    events = [process(TUE_10AM, "ws-07", "invoice_viewer.exe", file_hash=bad)]
    case(
        "DT-09",
        "suspicious",
        "process with IOC hash in UPPER case",
        f"R003_KNOWN_BAD_HASH observed={bad}",
        summary(run(events, "R003_KNOWN_BAD_HASH")),
        "Hex hashes are compared lower-cased.",
    )


def test_dt10_unlisted_hash(case):
    events = [process(TUE_10AM, "ws-07", "notepad.exe", file_hash="ab" * 32)]
    case(
        "DT-10",
        "normal",
        "process with a hash not in the IOC list",
        "no detection",
        summary(run(events, "R003_KNOWN_BAD_HASH")),
    )


def test_dt11_non_string_hash(case):
    events = [process(TUE_10AM, "ws-07", "a.exe", file_hash=12345), process(TUE_10AM, "ws-07", "b.exe", file_hash="")]
    case(
        "DT-11",
        "malformed",
        "file_hash = 12345 (int) and '' (empty)",
        "no detection",
        summary(run(events, "R003_KNOWN_BAD_HASH")),
        "Wrong-typed and empty hashes are ignored, with no crash.",
    )


# ------------------------------------------------------------ R004 rare process (<= 1 host)


def test_dt12_common_process(case):
    events = [process(TUE_10AM, h, "svchost.exe") for h in ("ws-01", "ws-02", "ws-03")]
    case("DT-12", "normal", "svchost.exe on 3 hosts", "no detection", summary(run(events, "R004_RARE_PROCESS")))


def test_dt13_process_on_one_host(case):
    events = [process(TUE_10AM, h, "svchost.exe") for h in ("ws-01", "ws-02")]
    events.append(process(TUE_10AM, "ws-02", "zq_updater.exe"))
    case(
        "DT-13",
        "suspicious",
        "zq_updater.exe on 1 host (fleet of 2)",
        "R004_RARE_PROCESS observed=1 host(s)",
        summary(run(events, "R004_RARE_PROCESS")),
        "Prevalence 1 <= max_hosts_seen 1.",
    )


# ------------------------------------------------------------ engine: malformed input


def test_dt14_bad_timestamps_do_not_count(case):
    events = [failed_login(TUE_10AM + minutes(i)) for i in range(4)]
    events += [failed_login("not-a-date"), failed_login("2026-13-45T99:00:00Z")]
    case(
        "DT-14",
        "malformed",
        "4 valid failures + 2 with invalid timestamps",
        "no detection",
        summary(run(events, "R001_BRUTE_FORCE")),
        "Alerts without a valid timestamp are skipped before any rule runs.",
    )


# ------------------------------------------------------------ R005 impossible travel (> 900 km/h)


def test_dt15_egypt_to_us_in_one_hour(case):
    events = [login(TUE_10AM, country="EG"), login(TUE_10AM + minutes(60), country="US")]
    case(
        "DT-15",
        "suspicious",
        "alice: login EG 10:00, then US 11:00",
        "R005_IMPOSSIBLE_TRAVEL user=alice",
        summary(run(events, "R005_IMPOSSIBLE_TRAVEL"), observed=False),
        "About 10,900 km in 1 h, far above 900 km/h. The later login is marked.",
    )


def test_dt16_neighbouring_country_slowly(case):
    events = [login(TUE_10AM, country="EG"), login(TUE_10AM + minutes(120), country="JO")]
    case(
        "DT-16",
        "normal",
        "alice: login EG 10:00, then JO 12:00",
        "no detection",
        summary(run(events, "R005_IMPOSSIBLE_TRAVEL")),
        "About 675 km in 2 h is about 340 km/h: possible.",
    )


def test_dt17_two_countries_same_second(case):
    events = [login(TUE_10AM, country="EG"), login(TUE_10AM, country="GB")]
    case(
        "DT-17",
        "edge",
        "alice: logins from EG and GB at the same second",
        "R005_IMPOSSIBLE_TRAVEL observed=instant (same timestamp)",
        summary(run(events, "R005_IMPOSSIBLE_TRAVEL")),
        "Zero time gap means infinite speed; handled without dividing by zero.",
    )


def test_dt18_unknown_country_is_skipped(case):
    events = [login(TUE_10AM, country="Atlantis"), login(TUE_10AM + minutes(60), country="US")]
    case(
        "DT-18",
        "edge",
        "alice: login 'Atlantis' 10:00, then US 11:00",
        "no detection",
        summary(run(events, "R005_IMPOSSIBLE_TRAVEL")),
        "KNOWN BLIND SPOT: a country missing from the centroid table cannot be measured.",
    )


# ------------------------------------------------------------ R006 port scan (20 distinct ports in 5 min)


def test_dt19_many_ports_fast(case):
    events = [connection(TUE_10AM + timedelta(seconds=5 * i), dst_port=20 + i) for i in range(25)]
    case(
        "DT-19",
        "suspicious",
        "203.0.113.7: 25 distinct ports in 2 min",
        "R006_PORT_SCAN observed=25",
        summary(run(events, "R006_PORT_SCAN")),
        "Above 20 distinct ports; one burst, one detection.",
    )


def test_dt20_many_connections_one_port(case):
    events = [connection(TUE_10AM + timedelta(seconds=5 * i), dst_port=443) for i in range(30)]
    case(
        "DT-20",
        "normal",
        "30 connections to port 443 in 2.5 min",
        "no detection",
        summary(run(events, "R006_PORT_SCAN")),
        "Counts distinct ports, not connections: busy HTTPS is fine.",
    )


def test_dt21_exactly_twenty_ports_in_five_minutes(case):
    events = [connection(TUE_10AM + timedelta(seconds=300 * i / 19), dst_port=1000 + i) for i in range(20)]
    case(
        "DT-21",
        "edge",
        "20 distinct ports, first-to-last exactly 5:00",
        "R006_PORT_SCAN observed=20",
        summary(run(events, "R006_PORT_SCAN")),
        "Both limits are inclusive (>= 20 ports, <= 5 min).",
    )


# ------------------------------------------------------------ R007 exfiltration (z >= 3, >= 10 baseline)


def _normal_traffic(host, count):
    return [transfer(TUE_10AM + minutes(i), host, 1_000_000 + 10_000 * (i % 21 - 10)) for i in range(count)]


def test_dt22_one_huge_upload(case):
    events = _normal_traffic("fs-01", 20) + [transfer(TUE_10AM + minutes(30), "fs-01", 50_000_000)]
    case(
        "DT-22",
        "suspicious",
        "fs-01: 20 uploads of 0.9-1.1 MB, then one of 50 MB",
        "R007_EXFILTRATION host=fs-01",
        summary(run(events, "R007_EXFILTRATION"), observed=False),
        "Leave-one-out: the 50 MB upload is not part of its own baseline.",
    )


def test_dt23_steady_traffic(case):
    events = _normal_traffic("fs-01", 21)
    case(
        "DT-23",
        "normal",
        "fs-01: 21 uploads of 0.9-1.1 MB",
        "no detection",
        summary(run(events, "R007_EXFILTRATION")),
        "The largest upload is under 2 std-devs from the rest.",
    )


def test_dt24_too_little_baseline(case):
    events = _normal_traffic("fs-02", 9) + [transfer(TUE_10AM + minutes(30), "fs-02", 50_000_000)]
    case(
        "DT-24",
        "edge",
        "fs-02: 9 normal uploads + one of 50 MB",
        "no detection",
        summary(run(events, "R007_EXFILTRATION")),
        "Only 9 other alerts, below min_baseline_events = 10: no baseline, no detection.",
    )
