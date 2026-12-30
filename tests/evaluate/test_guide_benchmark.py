"""Tests for src/guide_benchmark.py on small made-up rows. The real GUIDE files are not needed."""

import itertools

import guide_benchmark as gb
import pandas as pd
import pytest

from soc_triage.config import load_config

EMPTY = 999  # filler number for "no value", as in GUIDE


def row(incident, alert, minute=0, org=1, **changes):
    base = {"OrgId": org, "IncidentId": incident, "AlertId": alert, "DetectorId": 7,
            "Timestamp": f"2026-01-01T00:{minute:02d}:00.000Z", "MitreTechniques": None,
            "IncidentGrade": "BenignPositive", **dict.fromkeys(gb.ENTITY_COLUMNS, EMPTY)}
    return {**base, **changes}


def write(folder, rows, ranked):
    pd.DataFrame(rows).to_csv(folder / gb.ALERTS, index=False)
    pd.DataFrame(ranked, columns=["OrgId", "IncidentId", "QueueRank"]).to_csv(folder / gb.RANKINGS, index=False)


def test_evidence_rows_join_into_one_alert(tmp_path):  # normal
    rows = [row(1, 1, DeviceId=5), row(1, 1, IpAddress=6, MitreTechniques="T1110;T1078"), row(2, 2), row(3, 3, org=8)]
    write(tmp_path, rows, [(1, 1, 1)])
    alerts = gb.to_alerts(gb.load_evidence(tmp_path / gb.ALERTS, [1]))
    assert len(alerts) == 2  # organisation 8 has no expert ranking
    first = gb.convert(next(alerts.itertuples(index=False)))
    assert (first["host"], first["src_ip"], first["mitre_technique"]) == ("DeviceId-5", "IpAddress-6", "T1110")


def test_filler_number_is_not_used_as_an_entity(tmp_path):  # edge: would look like one very busy machine
    write(tmp_path, [row(i, i) for i in range(5)], [(1, 1, 1)])
    alerts = gb.to_alerts(gb.load_evidence(tmp_path / gb.ALERTS, [1]))
    for a in alerts.itertuples(index=False):
        converted = gb.convert(a)
        assert converted["host"] is converted["src_ip"] is converted["user"] is None
        assert converted["mitre_technique"] is None


def test_expected_hits_equals_trying_every_order():  # edge: equal scores
    scores, expert = {1: 9.0, 2: 5.0, 3: 5.0, 4: 5.0, 5: 1.0}, {1, 3, 5}
    orders = [o for o in itertools.permutations(scores) if [scores[i] for i in o] == sorted(scores.values())[::-1]]
    for k in range(1, 6):
        average = sum(len(expert & set(o[:k])) for o in orders) / len(orders)
        assert gb.expected_hits(scores, expert, k) == pytest.approx(average)


def test_rare_signal_scores_higher_and_repeats_help_less(tmp_path):  # normal
    rows = [row(i, i) for i in range(1, 21)] + [row(30, 30, DetectorId=8), row(31, 31), row(31, 32)]
    write(tmp_path, rows, [(1, 1, 1)])
    scores = gb.rarity_scores(gb.to_alerts(gb.load_evidence(tmp_path / gb.ALERTS, [1])), b=0.0)
    assert scores[1, 30] > scores[1, 1]
    assert scores[1, 1] < scores[1, 31] < 2 * scores[1, 1]


def test_attack_technique_ranks_first_and_grade_is_not_an_input(tmp_path):  # suspicious
    rows = [row(i, i, minute=i) for i in range(1, 30)]
    rows.append(row(50, 50, minute=59, MitreTechniques="T1486", IncidentGrade="TruePositive"))
    write(tmp_path, rows, [(1, 50, 1)])
    alerts = gb.to_alerts(gb.load_evidence(tmp_path / gb.ALERTS, [1]))
    queue = gb.rank_methods(alerts, load_config())["our tool, queue order"]
    assert max(queue, key=queue.get) == 50
    assert "IncidentGrade" not in gb.convert(next(alerts.itertuples(index=False)))
    _, info = gb.benchmark(alerts, pd.read_csv(tmp_path / gb.RANKINGS), load_config())
    assert info["true_positive_auroc"] == 1.0


def test_whole_run_and_random_baseline(tmp_path):  # normal
    rows = [row(i, i, minute=i, IncidentGrade="TruePositive" if i % 2 else "FalsePositive") for i in range(1, 41)]
    write(tmp_path, rows, [(1, i, i) for i in range(1, 21)])
    out = tmp_path / "out.csv"
    assert gb.main(["--data-dir", str(tmp_path), "--out", str(out)]) == 0
    table = pd.read_csv(out).set_index("method")
    assert table.loc["random", "p_at_10"] == 25.0  # 10 of 40
    assert table.loc["oldest first", "p_at_10"] == 100.0


def test_missing_files_stop_with_a_clear_message(tmp_path, capsys):  # malformed
    with pytest.raises(SystemExit):
        gb.main(["--data-dir", str(tmp_path)])
    assert gb.RANKINGS in capsys.readouterr().err
