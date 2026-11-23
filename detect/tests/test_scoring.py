"""Severity scoring: the README worked example, cases A-D (DT-14..DT-17)."""

from detect.scoring import score_detections
from detect.tests.helpers import (
    TUE_10AM,
    failed_login,
    first_ioc_hash,
    minutes,
    process,
    run,
)

ASSETS = {"ws-07": 2, "fin-db-01": 5}


def _scores(detections) -> str:
    return "; ".join(
        f"{s.score} {s.band}" for s in score_detections(detections, ASSETS)
    )


def test_dt14_worked_example_a(case):
    events = [failed_login(TUE_10AM + minutes(i), host="ws-07") for i in range(5)]
    case(
        "DT-14",
        "normal",
        "DET-001 (w=3) on ws-07 (crit 2), 1 burst",
        "6.0 medium",
        _scores(run(events, "DET-001")),
        "3 x 2 x (1+log2 1) = 6",
    )


def test_dt15_worked_example_b(case):
    events = [failed_login(TUE_10AM + minutes(i), host="fin-db-01") for i in range(5)]
    events += [
        failed_login(TUE_10AM + minutes(40 + i), host="fin-db-01") for i in range(5)
    ]
    case(
        "DT-15",
        "suspicious",
        "DET-001 on fin-db-01 (crit 5), 2 bursts same user+IP",
        "30.0 critical; 30.0 critical",
        _scores(run(events, "DET-001")),
        "3 x 5 x (1+log2 2) = 30",
    )


def test_dt16_worked_example_c_unknown_host(case):
    ev = process(TUE_10AM, "lab-03", "x.exe", file_hash=first_ioc_hash())
    case(
        "DT-16",
        "edge",
        "DET-003 (w=4) on lab-03 (not in inventory)",
        "12.0 high",
        _scores(run([ev], "DET-003")),
        "Unknown asset defaults to criticality 3: 4 x 3 x 1 = 12",
    )


def test_dt17_worked_example_d(case):
    events = [
        process(TUE_10AM, "ws-07", "zq_updater.exe"),
        process(TUE_10AM, "ws-01", "svchost.exe"),
        process(TUE_10AM, "ws-07", "svchost.exe"),
    ]
    case(
        "DT-17",
        "normal",
        "DET-004 (w=1) on ws-07 (crit 2)",
        "2.0 low",
        _scores(run(events, "DET-004")),
        "1 x 2 x 1 = 2",
    )
