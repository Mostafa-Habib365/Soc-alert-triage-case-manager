import csv
import sys
from pathlib import Path

import pytest

sys.path.insert(0, "src/soc_triage/ui")
rows = []


@pytest.fixture
def log():
    def _log(name, exp, act):
        rows.append([name, exp, act, "PASS" if exp == act else "FAIL"])
        assert exp == act
    return _log


def pytest_sessionfinish(session):
    with open(Path(__file__).resolve().parents[1] / "docs" / "results" / "test_results_table.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["test", "expected", "actual", "result"])
        w.writerows(rows)
