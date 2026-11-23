"""Phase 1 rules DET-001..DET-004: one firing and one non-firing case each,
plus window-boundary, malformed-input and known-blind-spot cases."""

from datetime import timedelta

from detect.tests.helpers import (
    TUE_10AM,
    admin_login,
    event,
    failed_login,
    first_ioc_hash,
    minutes,
    process,
    run,
    summary,
)

# ------------------------------------------------------------ DET-001 brute force


def test_dt01_typos_then_success_do_not_fire(case):
    events = [failed_login(TUE_10AM), failed_login(TUE_10AM + minutes(1))]
    events.append(
        event(
            TUE_10AM + minutes(2),
            event_type="auth",
            outcome="success",
            user="alice",
            src_ip="192.0.2.10",
        )
    )
    case(
        "DT-01",
        "normal",
        "alice: 2 failures then success in 2 min",
        "no detection",
        summary(run(events, "DET-001")),
        "Typical typo behaviour stays below N = 5.",
    )


def test_dt02_six_failures_fire(case):
    events = [failed_login(TUE_10AM + minutes(i)) for i in range(6)]
    case(
        "DT-02",
        "suspicious",
        "alice@192.0.2.10: 6 failures, 1/min",
        "DET-001 observed=6",
        summary(run(events, "DET-001")),
        "Above N = 5 within 10m. All six failures are in one burst.",
    )


def test_dt03_window_is_inclusive(case):
    events = [failed_login(TUE_10AM + minutes(m)) for m in (0, 2.5, 5, 7.5, 10)]
    case(
        "DT-03",
        "edge",
        "5 failures, first-to-last exactly 10:00",
        "DET-001 observed=5",
        summary(run(events, "DET-001")),
        "Window boundary is inclusive (<= 10m).",
    )


def test_dt04_just_outside_window(case):
    times = [minutes(m) for m in (0, 2.5, 5, 7.5)] + [timedelta(minutes=10, seconds=1)]
    events = [failed_login(TUE_10AM + t) for t in times]
    case(
        "DT-04",
        "edge",
        "5 failures, first-to-last 10:01",
        "no detection",
        summary(run(events, "DET-001")),
        "One second past the window: the first failure drops out.",
    )


def test_dt05_distributed_guessing_is_missed(case):
    events = [
        failed_login(TUE_10AM + minutes(i), src_ip=f"203.0.113.{i + 1}")
        for i in range(5)
    ]
    case(
        "DT-05",
        "suspicious",
        "alice: 5 failures from 5 different IPs",
        "no detection",
        summary(run(events, "DET-001")),
        "KNOWN BLIND SPOT: grouping by user+src_ip misses distributed guessing.",
    )


# ------------------------------------------------------------ DET-002 off-hours admin


def test_dt06_admin_in_business_hours(case):
    case(
        "DT-06",
        "normal",
        "admin login Tue 10:00 UTC",
        "no detection",
        summary(run([admin_login(TUE_10AM)], "DET-002")),
    )


def test_dt07_admin_at_night(case):
    ts = TUE_10AM.replace(hour=2, minute=30)
    case(
        "DT-07",
        "suspicious",
        "admin login Tue 02:30 UTC",
        "DET-002 observed=Tue 02:30 UTC",
        summary(run([admin_login(ts)], "DET-002")),
    )


# ------------------------------------------------------------ DET-003 known-bad hash


def test_dt08_ioc_hash_matches_case_insensitively(case):
    bad = first_ioc_hash().upper()
    ev = process(TUE_10AM, "ws-07", "invoice_viewer.exe", file_hash=bad)
    case(
        "DT-08",
        "suspicious",
        "process with IOC hash in UPPER case",
        f"DET-003 observed={bad}",
        summary(run([ev], "DET-003")),
        "Hex hashes are compared lower-cased.",
    )


def test_dt09_unlisted_hash(case):
    ev = process(TUE_10AM, "ws-07", "notepad.exe", file_hash="ab" * 32)
    case(
        "DT-09",
        "normal",
        "process with a hash not in the IOC list",
        "no detection",
        summary(run([ev], "DET-003")),
    )


def test_dt10_non_string_hash(case):
    events = [
        process(TUE_10AM, "ws-07", "a.exe", file_hash=12345),
        process(TUE_10AM, "ws-07", "b.exe", file_hash=""),
    ]
    case(
        "DT-10",
        "malformed",
        "file_hash = 12345 (int) and '' (empty)",
        "no detection",
        summary(run(events, "DET-003")),
        "Wrong-typed and empty hashes are ignored, with no crash.",
    )


# ------------------------------------------------------------ DET-004 rare process


def test_dt11_common_process(case):
    events = [process(TUE_10AM, h, "svchost.exe") for h in ("ws-01", "ws-02", "ws-03")]
    case(
        "DT-11",
        "normal",
        "svchost.exe on 3 hosts",
        "no detection",
        summary(run(events, "DET-004")),
    )


def test_dt12_process_on_one_host(case):
    events = [process(TUE_10AM, h, "svchost.exe") for h in ("ws-01", "ws-02")]
    events.append(process(TUE_10AM, "ws-02", "zq_updater.exe"))
    case(
        "DT-12",
        "suspicious",
        "zq_updater.exe on 1 host (fleet of 2)",
        "DET-004 observed=1",
        summary(run(events, "DET-004")),
        "Prevalence 1 <= max_hosts 1.",
    )


# ------------------------------------------------------------ engine: malformed input


def test_dt13_bad_timestamps_do_not_count(case):
    events = [failed_login(TUE_10AM + minutes(i)) for i in range(4)]
    events += [failed_login("not-a-date"), failed_login("2026-13-45T99:00:00")]
    case(
        "DT-13",
        "malformed",
        "4 valid failures + 2 with invalid timestamps",
        "no detection",
        summary(run(events, "DET-001")),
        "Events without a valid timestamp are skipped before any rule runs.",
    )
