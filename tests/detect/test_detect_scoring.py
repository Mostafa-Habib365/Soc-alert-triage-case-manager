"""Scoring, as in config/config.yaml:
min(100, severity_base x weight x criticality x (1 + 0.1 x repeats))."""

from detect_helpers import CFG, TUE_10AM, failed_login, minutes, process, run

from soc_triage.detect.scoring import score, score_detections


def _scores(detections) -> str:
    return "; ".join(str(s.score) for s in score_detections(detections, CFG))


def test_dt25_single_high_detection(case):
    events = [failed_login(TUE_10AM + minutes(i)) for i in range(5)]
    case(
        "DT-25",
        "normal",
        "R001 (high) once, default criticality 1.0",
        "70.0",
        _scores(run(events, "R001_BRUTE_FORCE")),
        "70 x 1.0 x 1.0 x 1.0 = 70",
    )


def test_dt26_repeat_adds_ten_percent(case):
    events = [failed_login(TUE_10AM + minutes(i)) for i in range(5)]
    events += [failed_login(TUE_10AM + minutes(40 + i)) for i in range(5)]
    case(
        "DT-26",
        "suspicious",
        "R001 twice on alice (2 bursts 40 min apart)",
        "77.0; 77.0",
        _scores(run(events, "R001_BRUTE_FORCE")),
        "70 x 1.0 x 1.0 x (1 + 0.1 x 1) = 77",
    )


def test_dt27_score_is_capped(case):
    case(
        "DT-27",
        "edge",
        "critical, weight 1, criticality 1, 4 repeats",
        "100.0",
        str(score("critical", 1.0, 1.0, 4, CFG["scoring"])),
        "90 x 1.3 = 117, capped at max_score 100.",
    )


def test_dt28_single_low_detection(case):
    events = [
        process(TUE_10AM, "ws-07", "zq_updater.exe"),
        process(TUE_10AM, "ws-01", "svchost.exe"),
        process(TUE_10AM, "ws-07", "svchost.exe"),
    ]
    case("DT-28", "normal", "R004 (low) once", "10.0", _scores(run(events, "R004_RARE_PROCESS")), "10 x 1 x 1 x 1 = 10")
