"""Tests for src/ait_benchmark.py on small made-up records. The real AIT files are not needed."""

import json
import random
import zipfile

import ait_benchmark as ab
import pytest

from soc_triage.config import load_config
from soc_triage.ingest.validator import validate_record


def record(n, source="ait_wazuh", level=5, misuse=False, groups=("web",), **features):
    return {
        "full_alert": {"data": {"dstuser": "alice"}},
        "features": {"timestamp": f"2026-01-01T00:00:{n:02d}.000Z", "rule_id": "31101", "rule_level": str(level),
                     "rule_category": list(groups), "source_ip": "192.0.2.10", "hostname": "web-test", **features},
        "metadata": {"alert_source": source, "alert_id": f"T-{n}", "misuse": misuse},
    }


def test_wazuh_record_becomes_a_valid_alert():  # normal
    alert = ab.convert(record(1, level=10, rule_attacktechniques=["T1110.001", "T1078"]), **ab.MAIN)
    assert (alert["severity"], alert["event_type"], alert["host"]) == ("medium", "31101", "web-test")
    assert alert["mitre_technique"] == "T1110.001"
    assert validate_record(alert, json.dumps(alert), load_config())[1] is None


def test_attack_record_is_labelled_and_label_is_hidden_from_scoring(monkeypatch):  # suspicious
    alerts = [ab.convert(record(i, misuse=i > 2), **ab.MAIN) for i in range(5)]
    assert [a["label"] for a in alerts] == ["benign"] * 3 + ["malicious"] * 2
    seen, real = [], ab.run_method
    monkeypatch.setattr(ab, "run_method", lambda m, blind, *rest: seen.extend(blind) or real(m, blind, *rest))
    assert ab.evaluate(alerts, load_config(), "proposed", "balanced")["attacks"] == 2
    assert seen and not any({"label", "scenario", "raw"} & set(a) for a in seen)


@pytest.mark.parametrize(("level", "word"), [(1, "high"), (2, "medium"), (3, "low")])
def test_suricata_level_one_is_the_most_serious(level, word):  # normal
    alert = ab.convert(record(1, source="ait_suricata", level=level), **ab.MAIN)
    assert (alert["severity"], alert["source"]) == (word, "firewall")


@pytest.mark.parametrize(("bands", "level", "word"), [
    ("wide", 6, "low"), ("wide", 7, "medium"), ("wide", 12, "high"), ("wide", 15, "critical"),
    ("fine", 3, "low"), ("fine", 4, "medium"), ("fine", 8, "high"), ("fine", 12, "critical"),
])
def test_wazuh_band_edges(bands, level, word):  # edge
    assert ab.convert(record(1, level=level), bands, "rule_id", True)["severity"] == word


def test_auroc_matches_counting_every_pair():  # edge: many ties
    rng = random.Random(42)
    scores = [rng.randint(0, 5) for _ in range(200)]
    attacks = [rng.random() < 0.3 for _ in range(200)]
    pos = [s for s, a in zip(scores, attacks, strict=True) if a]
    neg = [s for s, a in zip(scores, attacks, strict=True) if not a]
    pairs = sum((p > n) + (p == n) / 2 for p in pos for n in neg)
    assert ab.auroc(scores, attacks) == pytest.approx(pairs / (len(pos) * len(neg)))
    assert ab.auroc([1, 2], [False, True]) == 1.0
    assert ab.auroc([1, 1], [False, True]) == 0.5


def test_auroc_needs_both_classes():  # malformed
    with pytest.raises(ValueError, match="at least one attack"):
        ab.auroc([1, 2], [False, False])


def test_missing_files_stop_with_a_clear_message(tmp_path, capsys):  # malformed
    with pytest.raises(SystemExit):
        ab.main(["--data-dir", str(tmp_path)])
    assert "ait_wazuh.zip" in capsys.readouterr().err


def test_whole_run_writes_every_method(tmp_path):  # normal
    for name in ab.DATASETS:
        lines = [json.dumps(record(i, source=name, level=1 + i % 3, misuse=i % 4 == 0)) for i in range(30)]
        with zipfile.ZipFile(tmp_path / f"{name}.zip", "w") as z:
            z.writestr(f"{name}.jsonl", "\n".join(lines) + "\n")
    out = tmp_path / "out.csv"
    assert ab.main(["--data-dir", str(tmp_path), "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "proposed:balanced" in text and "raw_severity" in text and "fifo" in text
