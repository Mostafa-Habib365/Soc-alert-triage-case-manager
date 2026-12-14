"""Dashboard smoke tests through Streamlit's AppTest (no browser needed).

Owner: Farah (Student 5, Phase 3). Brief section H: "saved classification remains after
restart" and "filter by host returns only matching rows", exercised through the real app.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

APP = str(Path(__file__).resolve().parents[2] / "src" / "soc_triage" / "ui" / "app.py")


def _by_label(widgets, label):
    return next(w for w in widgets if w.label == label)


def _metrics(at) -> dict[str, str]:
    return {m.label: m.value for m in at.metric}


@pytest.fixture
def loaded(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # the app's default database is data/soc.db relative to the working folder
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    at.sidebar.button[0].click().run()  # "Load sample data"
    assert not at.exception
    return at


def test_classification_saved_in_app_remains_after_restart(loaded) -> None:
    before = _metrics(loaded)
    assert before["True Positive"] == "0"
    alert = _by_label(loaded.selectbox, "Inspect alert").value
    _by_label(loaded.radio, "Classification").set_value("False Positive")
    _by_label(loaded.button, "Save review").click().run()
    assert not loaded.exception
    assert _metrics(loaded)["False Positive"] == "1"

    restarted = AppTest.from_file(APP, default_timeout=60).run()  # new app process, same SQLite file
    assert not restarted.exception
    assert _metrics(restarted)["False Positive"] == "1"
    assert int(_metrics(restarted)["Needs Review"]) == int(before["Needs Review"]) - 1
    _by_label(restarted.selectbox, "Inspect alert").set_value(alert).run()
    assert _by_label(restarted.radio, "Classification").value == "False Positive"


def test_host_filter_shows_only_that_host(loaded) -> None:
    host = _by_label(loaded.selectbox, "Host")
    target = host.options[1]
    host.set_value(target).run()
    assert not loaded.exception
    table = loaded.dataframe[0].value
    ids = set(table["alert_id"])
    assert ids
    import sqlite3
    conn = sqlite3.connect("data/soc.db")
    hosts = {r[0] for r in conn.execute(
        f"SELECT host FROM alerts WHERE alert_id IN ({','.join('?' * len(ids))})", list(ids))}
    total = conn.execute("SELECT COUNT(*) FROM alerts WHERE host = ?", (target,)).fetchone()[0]
    conn.close()
    assert hosts == {target}
    assert len(ids) == total
