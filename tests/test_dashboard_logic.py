import pytest

from logic import is_valid, priority

OK = {"alert_id": "A1", "timestamp": "2026-12-05T10:00:00Z", "source": "auth",
      "event_type": "login_failed", "dst_port": 443}


@pytest.mark.parametrize("s", [0, 10, 20, 30, 39])
def test_normal_benign(s, log):
    log(f"normal_{s}", "P4", priority(s))


@pytest.mark.parametrize("s", [80, 85, 90, 95, 100])
def test_suspicious(s, log):
    log(f"suspicious_{s}", "P1", priority(s))


@pytest.mark.parametrize("k,v", [("alert_id", None), ("timestamp", ""), ("source", None),
                                 ("event_type", ""), ("dst_port", 70000)])
def test_malformed(k, v, log):
    log(f"malformed_{k}_{v}", False, is_valid({**OK, k: v}))


@pytest.mark.parametrize("s,exp", [(39, "P4"), (40, "P3"), (60, "P2"), (79, "P2"), (80, "P1")])
def test_edge_thresholds(s, exp, log):
    log(f"edge_{s}", exp, priority(s))
