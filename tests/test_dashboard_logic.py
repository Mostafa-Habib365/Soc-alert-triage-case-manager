import pytest

from soc_triage.ui.logic import is_valid, priority

OK = {"source_host": "pc1", "username": "alice", "severity_score": 10}


@pytest.mark.parametrize("s", [0, 10, 20, 30, 39])
def test_normal_benign(s, log):
    log(f"normal_{s}", "P4", priority(s))


@pytest.mark.parametrize("s", [80, 85, 90, 95, 100])
def test_suspicious(s, log):
    log(f"suspicious_{s}", "P1", priority(s))


@pytest.mark.parametrize("k,v", [("source_host", None), ("source_host", ""),
                                 ("username", None), ("severity_score", "high"),
                                 ("severity_score", -5)])
def test_malformed(k, v, log):
    log(f"malformed_{k}_{v}", False, is_valid({**OK, k: v}))


@pytest.mark.parametrize("s,exp", [(39, "P4"), (40, "P3"), (60, "P2"), (79, "P2"), (80, "P1")])
def test_edge_thresholds(s, exp, log):
    log(f"edge_{s}", exp, priority(s))
