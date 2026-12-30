"""Checks for the comparison on Fraunhofer's data sets. Uses tiny made-up records, so no download is needed."""

import json
import zipfile

import cats_benchmark as cats
import pytest

from soc_triage.config import load_config


def record(i, rule="r1", level="medium", source="dedale_sigma", misuse=False, technique=None, minute=0):
    return {
        "full_alert": {},
        "features": {"timestamp": f"2024-01-01T00:{minute:02d}:00.000Z", "rule_id": rule, "rule_level": level,
                     "hostname": "h1", "rule_category": [], **({"rule_attacktechniques": [technique]} if technique else {})},
        "metadata": {"alert_source": source, "alert_id": f"a{i}", "misuse": misuse},
    }


def test_labels_and_unknown():
    assert [cats.label_of(record(0, misuse=m)) for m in (True, "yes", False, "no", "unknown - x")] == [
        True, True, False, False, None]


def test_label_never_reaches_the_engine():
    for source, level in (("dedale_sigma", "high"), ("socbed_suricata", "1")):
        alert = cats.to_alert(record(0, source=source, level=level, misuse=True))
        assert not {"label", "scenario", "misuse"} & set(alert)


def test_sensor_level_scale():
    assert cats.sensor_level(record(0, level="high")) == 0.75
    assert cats.sensor_level(record(0, source="socbed_suricata", level="1")) == 0.75
    assert cats.sensor_level(record(0, source="ait_wazuh", level="15")) == 1.0


def test_rarity_looks_back_only_and_drops_with_repeats():
    alerts = [cats.to_alert(record(i, rule=r, minute=i)) for i, r in enumerate(["x", "x", "x", "y"])]
    full = cats.rarity(alerts)
    assert full["a0"] == full["a3"] == 1.0
    assert full["a2"] < 0.5
    assert cats.rarity(alerts[:2]) == {k: full[k] for k in ("a0", "a1")}  # later alerts change nothing


def test_valid_accounts_gives_no_mitre_points():
    rows = cats.parts([record(0, technique="t1078"), record(1, technique="t1059")], load_config())
    assert sorted(r["mitre"] for r in rows) == [0.0, 0.5]


def test_measure_ignores_unknown():
    assert cats.measure([9, 2, 1], [None, True, False]) == 1.0


def test_dev_only_does_not_need_the_test_sets(tmp_path, capsys):
    for name in cats.DEV:
        rows = [record(i, source=name, level=str(3 - 2 * (i % 2)), misuse=bool(i % 2)) for i in range(4)]
        with zipfile.ZipFile(tmp_path / f"{name}.zip", "w") as archive:
            archive.writestr(f"{name}.jsonl", "\n".join(json.dumps(r) for r in rows))
    assert cats.main(["--data-dir", str(tmp_path), "--dev-only", "--out", str(tmp_path / "o.csv")]) == 0
    assert "mean test" not in capsys.readouterr().out
    with pytest.raises(FileNotFoundError):
        cats.main(["--data-dir", str(tmp_path), "--out", str(tmp_path / "o.csv")])
