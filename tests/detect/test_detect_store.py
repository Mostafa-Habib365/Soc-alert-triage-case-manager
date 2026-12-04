"""Database side: run_rules() writes explained detections, correlate()
groups them into cases. Each test uses a fresh SQLite file."""

import json

import pytest
from detect_helpers import (
    CFG,
    RUN_ID,
    TUE_10AM,
    failed_login,
    first_ioc_hash,
    insert_alerts,
    login,
    minutes,
    new_db,
    process,
)

from soc_triage.detect import correlate, run_rules


@pytest.fixture
def conn(tmp_path):
    connection = new_db(tmp_path)
    yield connection
    connection.close()


def _burst(start, host="ws-07", user="alice", count=6):
    return [failed_login(start + minutes(i), user=user, host=host) for i in range(count)]


def _ioc_on(ts, host):
    # The same process also runs on ws-01, so only the IOC rule fires, not the rarity rule.
    return [
        process(ts, host, "invoice_viewer.exe", file_hash=first_ioc_hash()),
        process(ts, "ws-01", "invoice_viewer.exe"),
    ]


def _case_view(conn, case_ids):
    parts = []
    for cid in case_ids:
        title, sev = conn.execute("SELECT title, severity FROM cases WHERE id = ?", (cid,)).fetchone()
        rows = conn.execute(
            "SELECT DISTINCT a.host FROM case_alerts c JOIN alerts a ON a.id = c.alert_id "
            "WHERE c.case_id = ? ORDER BY a.host",
            (cid,),
        )
        hosts = [r[0] for r in rows]
        (n,) = conn.execute("SELECT COUNT(*) FROM case_alerts WHERE case_id = ?", (cid,)).fetchone()
        parts.append(f"{n} alerts, {sev}, hosts {hosts}, '{title}'")
    return f"{len(case_ids)} case(s): " + " | ".join(parts)


def test_dt29_detections_are_stored_with_explanation(case, conn):
    insert_alerts(conn, _burst(TUE_10AM))
    written = run_rules(conn, CFG, RUN_ID)
    expl, fields, score = conn.execute("SELECT explanation, matched_fields, score FROM detections LIMIT 1").fetchone()
    fields = json.loads(fields)
    case(
        "DT-29",
        "normal",
        "run_rules on 6 failed logins by alice",
        "6 rows; score 70.0; user=alice, count=6; Brute-force login attempts: 6 matching alerts for user=alice "
        "between 10:00 and 10:05 UTC (threshold >= 5 within 10 min).",
        f"{written} rows; score {score}; user={fields['user']}, count={fields['count']}; {expl}",
        "One row per alert, each with the 'why it fired' sentence and matched_fields JSON.",
    )


def test_dt30_rerun_writes_nothing_new(case, conn):
    insert_alerts(conn, _burst(TUE_10AM))
    first, second = run_rules(conn, CFG, RUN_ID), run_rules(conn, CFG, RUN_ID)
    (total,) = conn.execute("SELECT COUNT(*) FROM detections").fetchone()
    case(
        "DT-30",
        "edge",
        "run_rules twice on the same run",
        "first 6, second 0, total 6",
        f"first {first}, second {second}, total {total}",
        "UNIQUE (alert, rule, run) stops re-runs from duplicating rows.",
    )


def test_dt31_same_host_merges_into_one_case(case, conn):
    insert_alerts(conn, _burst(TUE_10AM) + _ioc_on(TUE_10AM + minutes(20), "ws-07"))
    run_rules(conn, CFG, RUN_ID)
    ids = correlate(conn, CFG, RUN_ID)
    case(
        "DT-31",
        "suspicious",
        "brute force on ws-07 at 10:00, IOC hash on ws-07 at 10:20",
        "1 case(s): 7 alerts, critical, hosts ['ws-07'], "
        "'Brute-force login attempts + 1 more rule(s) - host ws-07, user alice'",
        _case_view(conn, ids),
        "Shared host, 15 min after the last failure: one incident at the highest severity.",
    )


def test_dt32_shared_user_chains_hosts(case, conn):
    logins = [
        login(TUE_10AM + minutes(10), host="vpn-01", country="EG"),
        login(TUE_10AM + minutes(20), host="vpn-01", country="US"),
    ]
    insert_alerts(conn, _burst(TUE_10AM) + logins)
    run_rules(conn, CFG, RUN_ID)
    ids = correlate(conn, CFG, RUN_ID)
    case(
        "DT-32",
        "suspicious",
        "brute force alice on ws-07, then impossible travel alice on vpn-01",
        "1 case(s): 7 alerts, high, hosts ['vpn-01', 'ws-07'], "
        "'Brute-force login attempts + 1 more rule(s) - host vpn-01, host ws-07, user alice'",
        _case_view(conn, ids),
        "Linked by user alice although the hosts differ (host OR user).",
    )


def test_dt33_gap_longer_than_window_splits(case, conn):
    insert_alerts(conn, _burst(TUE_10AM) + _ioc_on(TUE_10AM + minutes(60), "ws-07"))
    run_rules(conn, CFG, RUN_ID)
    ids = correlate(conn, CFG, RUN_ID)
    case(
        "DT-33",
        "normal",
        "brute force on ws-07 at 10:00, IOC hash on ws-07 at 11:00",
        "2 case(s)",
        _case_view(conn, ids).split(":")[0],
        "55 min after the last failure is beyond the 30 min window: two incidents.",
    )


def test_dt34_correlate_twice_is_idempotent(case, conn):
    insert_alerts(conn, _burst(TUE_10AM))
    run_rules(conn, CFG, RUN_ID)
    first, second = correlate(conn, CFG, RUN_ID), correlate(conn, CFG, RUN_ID)
    (cases,) = conn.execute("SELECT COUNT(*) FROM cases").fetchone()
    (links,) = conn.execute("SELECT COUNT(*) FROM case_alerts").fetchone()
    case(
        "DT-34",
        "edge",
        "correlate twice on the same run",
        f"same ids {first}, 1 case, 6 links",
        f"same ids {second}, {cases} case, {links} links",
        "The second run updates the existing case.",
    )


def test_dt35_low_severity_only_opens_no_case(case, conn):
    events = [
        process(TUE_10AM, "ws-07", "zq_updater.exe"),
        process(TUE_10AM, "ws-01", "svchost.exe"),
        process(TUE_10AM, "ws-07", "svchost.exe"),
    ]
    insert_alerts(conn, events)
    written = run_rules(conn, CFG, RUN_ID)
    case(
        "DT-35",
        "normal",
        "only a rare process (low) on ws-07",
        "1 detection(s), cases []",
        f"{written} detection(s), cases {correlate(conn, CFG, RUN_ID)}",
        "cases.auto_create_min_severity is medium, so a low-only group opens no case.",
    )
